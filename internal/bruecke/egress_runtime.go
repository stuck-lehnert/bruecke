package bruecke

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

const egressRulePriority = "11000"

type domainEgressRuntime struct {
	applied map[string]string
}

func domainEgressSpecs(inbound string, domains []Domain, clients ...Client) ([]domainEgress, error) {
	var specs []domainEgress
	profiles := make(map[string]int)
	marks := make(map[uint32]bool)
	devices := make(map[string]bool)
	ensure := func(id, raw string) (int, error) {
		if index, exists := profiles[id]; exists {
			return index, nil
		}
		dev, mark := domainEgressIdentity(inbound, id)
		if dev == inbound || devices[dev] || marks[mark] {
			return 0, fmt.Errorf("outbound VPN interface or routing table collision")
		}

		index := len(specs)
		marks[mark], devices[dev] = true, true
		profiles[id] = index
		specs = append(specs, domainEgress{device: dev, mark: mark, raw: raw})
		return index, nil
	}

	for _, domain := range domains {
		if !domain.OutboundVPNEnabled {
			continue
		}
		v4, _, v6, _, err := domain.VPNSettings().Pools()
		if err != nil {
			return nil, err
		}
		index, err := ensure(domain.outboundVPNIdentity(), domain.outboundVPN)
		if err != nil {
			return nil, err
		}
		specs[index].pools = append(specs[index].pools, v4, v6)
	}

	for _, client := range clients {
		if client.Disabled || client.Type == "ssh" || client.OutboundVPNID == "" {
			continue
		}
		index, err := ensure(client.OutboundVPNID, client.outboundVPN)
		if err != nil {
			return nil, err
		}
		for _, ip := range []string{client.IP, client.IPv6} {
			if ip == "" {
				continue
			}
			addr, err := netip.ParseAddr(ip)
			if err != nil {
				return nil, fmt.Errorf("invalid outbound VPN source address for client %s: %w", client.ID, err)
			}
			specs[index].hosts = append(specs[index].hosts, netip.PrefixFrom(addr, addr.BitLen()))
		}
	}
	return specs, nil
}

type egressLink struct {
	Name  string `json:"ifname"`
	Alias string `json:"ifalias"`
}

func egressLinkAlias(inbound string, mark uint32) string {
	return fmt.Sprintf("bruecke-egress:%s:%d", inbound, mark)
}

func (r *domainEgressRuntime) sync(ctx context.Context, inbound string, specs []domainEgress, vpn4, vpn6 []string) error {
	// Install the policy before touching the links: a broken or missing link
	// must not cause these peers' traffic to use the main routing table.
	if err := installEgressRules(ctx, inbound, specs, vpn4, vpn6); err != nil {
		return err
	}
	linksJSON, err := egressIP(ctx, "-j", "link", "show", "type", "wireguard")
	if err != nil {
		return err
	}
	var links []egressLink
	if err := json.Unmarshal(linksJSON, &links); err != nil {
		return fmt.Errorf("read outbound VPN interfaces: %w", err)
	}
	if r.applied == nil {
		r.applied = make(map[string]string)
	}

	wanted := make(map[string]domainEgress, len(specs))
	existing := make(map[string]string, len(links))
	for _, spec := range specs {
		wanted[spec.device] = spec
	}
	for _, link := range links {
		existing[link.Name] = link.Alias
		prefix := "bruecke-egress:" + inbound + ":"
		mark, ok := strings.CutPrefix(link.Alias, prefix)
		if !ok || link.Name == inbound {
			continue
		}
		if _, ok := wanted[link.Name]; ok {
			continue
		}
		value, err := strconv.ParseUint(mark, 10, 32)
		if err != nil || value < 0x40000000 || value >= 0x80000000 {
			continue
		}
		if err := removeDomainEgress(ctx, link.Name, uint32(value)); err != nil {
			return err
		}
		delete(r.applied, link.Name)
	}

	var firstErr error
	for _, spec := range specs {
		alias, exists := existing[spec.device]
		if exists && alias != egressLinkAlias(inbound, spec.mark) {
			if firstErr == nil {
				firstErr = fmt.Errorf("outbound VPN interface %s is already in use", spec.device)
			}
			continue
		}
		if exists && r.applied[spec.device] == spec.raw {
			continue
		}
		delete(r.applied, spec.device)
		if err := configureDomainEgress(ctx, inbound, spec, exists); err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("configure outbound VPN %s: %w", spec.device, err)
			}
			continue
		}
		r.applied[spec.device] = spec.raw
	}
	return firstErr
}

func configureDomainEgress(ctx context.Context, inbound string, spec domainEgress, exists bool) error {
	config, err := parseEgressConfig(spec.raw)
	if err != nil {
		return err
	}
	if exists {
		// Recreate the link so addresses and absent optional settings from
		// the previous configuration cannot survive a configuration change.
		if _, err := egressIP(ctx, "link", "del", "dev", spec.device); err != nil {
			return err
		}
	}
	if _, err := egressIP(ctx, "link", "add", "dev", spec.device, "type", "wireguard"); err != nil {
		return err
	}
	if _, err := egressIP(ctx, "link", "set", "dev", spec.device, "alias", egressLinkAlias(inbound, spec.mark)); err != nil {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_, _ = egressIP(cleanup, "link", "del", "dev", spec.device)
		return err
	}
	cmd := exec.CommandContext(ctx, "wg", "setconf", spec.device, "/dev/stdin")
	cmd.Env = append(cmd.Environ(), "WG_ENDPOINT_RESOLUTION_RETRIES=0")
	cmd.Stdin = strings.NewReader(config.wireguard)
	if err := cmd.Run(); err != nil {
		// wg may echo a rejected line containing a private or preshared key.
		return fmt.Errorf("wg setconf failed (check the tunnel config and endpoint): %w", err)
	}

	for _, address := range config.addresses {
		if _, err := egressIP(ctx, "address", "add", address.String(), "dev", spec.device, "noprefixroute"); err != nil {
			return err
		}
	}
	if config.mtu != 0 {
		if _, err := egressIP(ctx, "link", "set", "dev", spec.device, "mtu", strconv.FormatUint(config.mtu, 10)); err != nil {
			return err
		}
	}
	if config.default4 {
		// Return traffic arrives through this tunnel even though the main
		// routing table points at the physical interface for the sender.
		path := "/proc/sys/net/ipv4/conf/" + spec.device + "/rp_filter"
		if err := os.WriteFile(path, []byte("2\n"), 0); err != nil {
			// Containers commonly mount these sysctls read-only. Only require
			// a write if the effective filter is strict.
			if strict, readErr := strictReversePathFilter(path); strict || readErr != nil {
				return fmt.Errorf("set loose reverse-path filtering on %s: %w", spec.device, err)
			}
		}
	}
	if _, err := egressIP(ctx, "link", "set", "dev", spec.device, "up"); err != nil {
		return err
	}

	for i, family := range []string{"-4", "-6"} {
		defaultRoute := [2]bool{config.default4, config.default6}[i]
		table := strconv.FormatUint(uint64(spec.mark), 10)
		if _, err := egressIP(ctx, family, "route", "replace", "blackhole", "default", "table", table, "metric", "32767"); err != nil {
			return err
		}
		if defaultRoute {
			if _, err := egressIP(ctx, family, "route", "replace", "default", "dev", spec.device, "table", table, "metric", "100"); err != nil {
				return err
			}
		}
		exists, err := egressRuleExists(ctx, family, spec.mark)
		if err != nil {
			return err
		}
		if !exists {
			if _, err := egressIP(ctx, append([]string{family, "rule", "add"}, egressRule(spec.mark)...)...); err != nil {
				return err
			}
		}
	}
	return nil
}

func strictReversePathFilter(path string) (bool, error) {
	all, err := os.ReadFile("/proc/sys/net/ipv4/conf/all/rp_filter")
	if err != nil {
		return false, err
	}
	device, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	global, local := strings.TrimSpace(string(all)), strings.TrimSpace(string(device))
	return global != "2" && local != "2" && (global == "1" || local == "1"), nil
}

func egressRule(mark uint32) []string {
	return []string{"pref", egressRulePriority, "fwmark", fmt.Sprintf("%#x/0xffffffff", mark), "lookup", strconv.FormatUint(uint64(mark), 10)}
}

func egressRuleExists(ctx context.Context, family string, mark uint32) (bool, error) {
	output, err := egressIP(ctx, append([]string{"-j", family, "rule", "show"}, egressRule(mark)...)...)
	return strings.TrimSpace(string(output)) != "[]", err
}

func removeDomainEgress(ctx context.Context, device string, mark uint32) error {
	for _, family := range []string{"-4", "-6"} {
		exists, err := egressRuleExists(ctx, family, mark)
		if err != nil {
			return err
		}
		if exists {
			if _, err := egressIP(ctx, append([]string{family, "rule", "del"}, egressRule(mark)...)...); err != nil {
				return err
			}
		}
		table := strconv.FormatUint(uint64(mark), 10)
		if _, err := egressIP(ctx, family, "route", "show", "table", table); err == nil {
			if _, err := egressIP(ctx, family, "route", "flush", "table", table); err != nil {
				return err
			}
		}
	}
	_, err := egressIP(ctx, "link", "del", "dev", device)
	return err
}

func egressIP(ctx context.Context, args ...string) ([]byte, error) {
	output, err := exec.CommandContext(ctx, "ip", args...).CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("ip %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(output)))
	}
	return output, nil
}
