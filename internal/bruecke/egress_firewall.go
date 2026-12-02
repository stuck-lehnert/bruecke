package bruecke

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
)

type domainEgress struct {
	device string
	mark   uint32
	hosts  []netip.Prefix
	pools  []netip.Prefix
	raw    string
}

func (spec domainEgress) sources() []netip.Prefix {
	return slices.Concat(spec.hosts, spec.pools)
}

func domainEgressIdentity(inbound, id string) (string, uint32) {
	sum := sha256.Sum256([]byte(inbound + ":" + id))
	return fmt.Sprintf("bre%x", sum[:6]), binary.BigEndian.Uint32(sum[:4])&0x3fffffff | 0x40000000
}

func installEgressRules(ctx context.Context, inbound string, specs []domainEgress, vpn4, vpn6 []string) error {
	if !wireGuardInterfaceName.MatchString(inbound) {
		return fmt.Errorf("invalid WireGuard interface name %q", inbound)
	}
	table := "egress_" + wireGuardDomainIsolationTableName(inbound)
	output, err := exec.CommandContext(ctx, "nft", "list", "tables").Output()
	if err != nil {
		return fmt.Errorf("list nftables for outbound VPN: %w", err)
	}

	var batch strings.Builder
	if slices.Contains(strings.Split(string(output), "\n"), "table inet "+table) {
		fmt.Fprintf(&batch, "delete table inet %s\n", table)
	}
	if len(specs) != 0 {
		batch.WriteString(domainEgressRules(table, inbound, specs, vpn4, vpn6))
	}
	if batch.Len() == 0 {
		return nil
	}

	cmd := exec.CommandContext(ctx, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(batch.String())
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("install outbound VPN firewall: %w: %s", err, strings.TrimSpace(string(output)))
	}
	return nil
}

func domainEgressRules(table, inbound string, specs []domainEgress, vpn4, vpn6 []string) string {
	var rules strings.Builder
	fmt.Fprintf(&rules, `table inet %s {
	chain prerouting {
		type filter hook prerouting priority mangle; policy accept;
		iifname %q fib daddr type != local jump select_tunnel
	}
	chain select_tunnel {
		fib daddr oifname "brs*" return
`, table, inbound)

	// These destinations are governed by the existing WireGuard and OpenVPN
	// access policies, not by the Internet exit preference of the source.
	for _, pool := range vpn4 {
		fmt.Fprintf(&rules, "\t\tip daddr %s return\n", pool)
	}
	for _, pool := range vpn6 {
		fmt.Fprintf(&rules, "\t\tip6 daddr %s return\n", pool)
	}
	// An individual device overrides every domain pool, regardless of tunnel order.
	for _, spec := range specs {
		for _, host := range spec.hosts {
			fmt.Fprintf(&rules, "\t\t%s saddr %s meta mark set %d return\n", nftIPFamily(host.Addr()), host, spec.mark)
		}
	}
	for _, spec := range specs {
		for _, pool := range spec.pools {
			if pool.IsValid() {
				fmt.Fprintf(&rules, "\t\t%s saddr %s meta mark set %d return\n", nftIPFamily(pool.Addr()), pool, spec.mark)
			}
		}
	}

	rules.WriteString("\t}\n\tchain forward {\n\t\ttype filter hook forward priority -20; policy accept;\n")
	for _, spec := range specs {
		// Marked packets may never fall back to another interface, even during
		// initial setup or if Linux removes the tunnel's routes.
		fmt.Fprintf(&rules, "\t\tiifname %q meta mark %d oifname != %q counter drop\n", inbound, spec.mark, spec.device)
	}
	// A recognized mark has passed the interface check above; do not subject
	// it to another tunnel's overlapping source guard.
	for _, spec := range specs {
		fmt.Fprintf(&rules, "\t\tiifname %q meta mark %d return\n", inbound, spec.mark)
	}
	for _, spec := range specs {
		for _, pool := range spec.sources() {
			if !pool.IsValid() {
				continue
			}
			family := nftIPFamily(pool.Addr())
			fmt.Fprintf(&rules, "\t\tiifname %q oifname %q %s daddr %s ct direction reply ct state { established, related } return\n", spec.device, inbound, family, pool)
			fmt.Fprintf(&rules, "\t\tiifname %q %s saddr %s jump %s\n", inbound, family, pool, spec.device)
		}
		fmt.Fprintf(&rules, "\t\tiifname %q counter drop\n", spec.device)
	}
	rules.WriteString("\t}\n\tchain input {\n\t\ttype filter hook input priority -20; policy accept;\n")
	for _, spec := range specs {
		fmt.Fprintf(&rules, "\t\tiifname %q ct direction reply ct state { established, related } return\n", spec.device)
		fmt.Fprintf(&rules, "\t\tiifname %q counter drop\n", spec.device)
	}
	rules.WriteString("\t}\n\tchain output {\n\t\ttype filter hook output priority -20; policy accept;\n")
	for _, spec := range specs {
		fmt.Fprintf(&rules, "\t\tmeta mark %d oifname != %q counter drop\n", spec.mark, spec.device)
	}
	rules.WriteString("\t}\n")
	for _, spec := range specs {
		fmt.Fprintf(&rules, `	chain %s {
		oifname { %q, %q } return
		oifname "brs*" return
		counter drop
	}
`, spec.device, spec.device, inbound)
	}

	rules.WriteString("\tchain postrouting {\n\t\ttype nat hook postrouting priority srcnat - 1; policy accept;\n")
	for _, spec := range specs {
		for _, pool := range spec.sources() {
			if pool.IsValid() {
				fmt.Fprintf(&rules, "\t\toifname %q %s saddr %s masquerade\n", spec.device, nftIPFamily(pool.Addr()), pool)
			}
		}
	}
	rules.WriteString("\t}\n}\n")
	return rules.String()
}
