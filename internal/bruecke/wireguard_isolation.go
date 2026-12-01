package bruecke

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/netip"
	"os/exec"
	"regexp"
	"strings"
)

var wireGuardInterfaceName = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,15}$`)

// ValidateClientDomainAddresses checks that stored client addresses can be
// classified by the same domain pools used by the WireGuard firewall.
func ValidateClientDomainAddresses(domains []Domain, clients []Client) error {
	type addressPool struct {
		network netip.Prefix
		server  netip.Addr
	}
	type domainPools struct {
		ipv4 addressPool
		ipv6 addressPool
	}

	poolsByID := make(map[string]domainPools, len(domains))
	for _, domain := range domains {
		ipv4, server4, ipv6, server6, err := domain.VPNSettings().Pools()
		if err != nil {
			return fmt.Errorf("domain %s: %w", domain.ID, err)
		}
		poolsByID[domain.ID] = domainPools{
			ipv4: addressPool{network: ipv4, server: server4},
			ipv6: addressPool{network: ipv6, server: server6},
		}
	}

	for _, client := range clients {
		pools, ok := poolsByID[client.DomainID]
		if !ok {
			return fmt.Errorf("stored client %s references unknown domain %s", client.ID, client.DomainID)
		}

		ipv4, err := netip.ParseAddr(client.IP)
		if err != nil || !pools.ipv4.network.Contains(ipv4) || ipv4 == pools.ipv4.server {
			return fmt.Errorf("stored client %s has IPv4 address %q outside its usable domain pool %s", client.ID, client.IP, pools.ipv4.network)
		}
		if client.IPv6 != "" {
			ipv6, err := netip.ParseAddr(client.IPv6)
			if err != nil || !pools.ipv6.network.Contains(ipv6) || ipv6 == pools.ipv6.server {
				return fmt.Errorf("stored client %s has IPv6 address %q outside its usable domain pool %s", client.ID, client.IPv6, pools.ipv6.network)
			}
		}
	}
	return nil
}

func installWireGuardDomainIsolation(ctx context.Context, iface string, ipv4, ipv6 []string) error {
	rules, err := wireGuardDomainIsolationRules(iface, ipv4, ipv6)
	if err != nil {
		return err
	}

	cmd := exec.CommandContext(ctx, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(rules)
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("install WireGuard domain isolation: nft: %w: %s", err, strings.TrimSpace(string(output)))
	}
	return nil
}

func wireGuardDomainIsolationRules(iface string, ipv4, ipv6 []string) (string, error) {
	if !wireGuardInterfaceName.MatchString(iface) {
		return "", fmt.Errorf("invalid WireGuard interface name %q", iface)
	}

	if err := validateWireGuardDomainPools(ipv4, false); err != nil {
		return "", err
	}
	if err := validateWireGuardDomainPools(ipv6, true); err != nil {
		return "", err
	}

	table := wireGuardDomainIsolationTableName(iface)
	var rules strings.Builder

	// Unlike `create table`, `add table` succeeds even if the table exists.
	// Ensure it exists so `delete table` succeeds on the first install as well.
	// The entire replacement is one transaction, with no gap in filtering.
	fmt.Fprintf(&rules, "add table inet %[1]s\ndelete table inet %[1]s\n", table)
	fmt.Fprintf(&rules, "table inet %s {\n", table)
	fmt.Fprintf(&rules, `	chain input {
		type filter hook input priority -10; policy accept;
		iifname %[1]q jump vpn_destination
	}
	chain forward {
		type filter hook forward priority -10; policy accept;
		iifname %[1]q jump vpn_destination
		iifname %[1]q oifname %[1]q counter drop
	}
	chain vpn_destination {
`, iface)

	// WireGuard validates the packet source against each peer's host routes.
	// Same-domain accepts here do not override the host's other firewall chains.
	for _, pool := range ipv4 {
		fmt.Fprintf(&rules, "\t\tip saddr %[1]s ip daddr %[1]s accept\n", pool)
	}
	for _, pool := range ipv6 {
		fmt.Fprintf(&rules, "\t\tip6 saddr %[1]s ip6 daddr %[1]s accept\n", pool)
	}
	if len(ipv4) > 0 {
		fmt.Fprintf(&rules, "\t\tip daddr { %s } counter drop\n", strings.Join(ipv4, ", "))
	}
	if len(ipv6) > 0 {
		fmt.Fprintf(&rules, "\t\tip6 daddr { %s } counter drop\n", strings.Join(ipv6, ", "))
	}
	rules.WriteString("\t}\n}\n")
	return rules.String(), nil
}

func wireGuardDomainIsolationTableName(iface string) string {
	hash := sha256.Sum256([]byte(iface))
	return fmt.Sprintf("bruecke_wg_%x", hash[:8])
}

func validateWireGuardDomainPools(pools []string, ipv6 bool) error {
	parsed := make([]netip.Prefix, 0, len(pools))
	for _, pool := range pools {
		prefix, err := netip.ParsePrefix(pool)
		if err != nil || prefix.Addr().Is6() != ipv6 || prefix.Addr().Is4In6() {
			return fmt.Errorf("invalid WireGuard domain pool %q", pool)
		}

		for _, other := range parsed {
			if prefix.Overlaps(other) {
				return fmt.Errorf("overlapping WireGuard domain pools %s and %s", prefix, other)
			}
		}
		parsed = append(parsed, prefix)
	}
	return nil
}
