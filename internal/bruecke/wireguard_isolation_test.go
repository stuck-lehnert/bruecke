package bruecke

import (
	"context"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestDomainInterfaceSettingsRejectsOverlappingPools(t *testing.T) {
	a := Domain{WGCIDR: "10.77.0.0/24", WGServerIP: "10.77.0.1", WGIPv6CIDR: "fd77::/64", WGIPv6ServerIP: "fd77::1"}
	b := Domain{WGCIDR: "10.77.1.0/24", WGServerIP: "10.77.1.1", WGIPv6CIDR: "fd77:1::/64", WGIPv6ServerIP: "fd77:1::1"}
	if _, err := DomainInterfaceSettings([]Domain{a, b}, VPNSettings{}); err != nil {
		t.Fatalf("disjoint domain pools: %v", err)
	}

	t.Run("duplicate IPv4", func(t *testing.T) {
		other := b
		other.WGCIDR, other.WGServerIP = a.WGCIDR, a.WGServerIP
		assertOverlappingDomainPools(t, a, other)
	})
	t.Run("nested IPv6", func(t *testing.T) {
		other := b
		other.WGIPv6CIDR, other.WGIPv6ServerIP = "fd77::100/120", "fd77::101"
		assertOverlappingDomainPools(t, a, other)
	})
}

func assertOverlappingDomainPools(t *testing.T, a, b Domain) {
	t.Helper()
	_, err := DomainInterfaceSettings([]Domain{a, b}, VPNSettings{})
	if err == nil || !strings.Contains(err.Error(), "overlapping WireGuard domain pools") {
		t.Fatalf("expected overlapping pool error, got %v", err)
	}
}

func TestValidateClientDomainAddresses(t *testing.T) {
	domains := []Domain{
		{ID: "a", WGCIDR: "10.77.0.0/24", WGServerIP: "10.77.0.1", WGIPv6CIDR: "fd77::/64", WGIPv6ServerIP: "fd77::1"},
		{ID: "b", WGCIDR: "10.77.1.0/24", WGServerIP: "10.77.1.1", WGIPv6CIDR: "fd77:1::/64", WGIPv6ServerIP: "fd77:1::1"},
	}
	tests := []struct {
		name     string
		domainID string
		ipv4     string
		ipv6     string
		wantErr  string
	}{
		{name: "dual stack", domainID: "a", ipv4: "10.77.0.2", ipv6: "fd77::2"},
		{name: "legacy IPv4 only", domainID: "b", ipv4: "10.77.1.2"},
		{name: "unknown domain", domainID: "unknown", ipv4: "10.77.0.2", wantErr: "unknown domain"},
		{name: "IPv4 in wrong domain", domainID: "a", ipv4: "10.77.1.2", wantErr: "IPv4 address"},
		{name: "IPv6 in wrong domain", domainID: "b", ipv4: "10.77.1.2", ipv6: "fd77::2", wantErr: "IPv6 address"},
		{name: "server address", domainID: "b", ipv4: "10.77.1.1", wantErr: "IPv4 address"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := Client{ID: "client", DomainID: test.domainID, IP: test.ipv4, IPv6: test.ipv6}
			err := ValidateClientDomainAddresses(domains, []Client{client})
			if test.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), test.wantErr) {
				t.Fatalf("expected error containing %q, got %v", test.wantErr, err)
			}
		})
	}
}

func TestWireGuardConfigureRequiresDomainFirewall(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses shell command stubs")
	}

	dir := t.TempDir()
	logFile := filepath.Join(dir, "commands")
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("BRUECKE_TEST_COMMANDS", logFile)
	writeScript := func(name, script string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script), 0o700); err != nil {
			t.Fatal(err)
		}
		return path
	}
	wgUp := writeScript("wg-up", `echo up >> "$BRUECKE_TEST_COMMANDS"`)
	writeScript("nft", `echo nft >> "$BRUECKE_TEST_COMMANDS"; cat >/dev/null; exit 1`)
	wg := NewScriptWireGuard(Config{ApplyWireGuard: true, WGInterface: "wg0", WGUpScript: wgUp}, nil)
	settings := VPNSettings{WGCIDR: "10.77.0.0/24", WGServerIP: "10.77.0.1", WGIPv6CIDR: "fd77::/64", WGIPv6ServerIP: "fd77::1"}

	if err := wg.Configure(context.Background(), settings, nil, nil); err == nil || !strings.Contains(err.Error(), "domain isolation") {
		t.Fatalf("expected firewall installation error, got %v", err)
	}
	commands, err := os.ReadFile(logFile)
	if err != nil || string(commands) != "nft\n" {
		t.Fatalf("started tunnel without isolation: commands=%q err=%v", commands, err)
	}

	writeScript("nft", `echo nft >> "$BRUECKE_TEST_COMMANDS"; cat >/dev/null`)
	if err := wg.Configure(context.Background(), settings, nil, nil); err != nil {
		t.Fatal(err)
	}
	commands, err = os.ReadFile(logFile)
	if err != nil || string(commands) != "nft\nnft\nup\n" {
		t.Fatalf("expected filter before tunnel setup: commands=%q err=%v", commands, err)
	}
}

func TestWireGuardDomainIsolationIntegration(t *testing.T) {
	if runtime.GOOS != "linux" || os.Getenv("BRUECKE_TEST_WG_ISOLATION") != "1" {
		t.Skip("set BRUECKE_TEST_WG_ISOLATION=1 on Linux to test netfilter in isolated network namespaces")
	}

	const iface = "wg-test"
	ipv4 := []string{"10.77.0.0/24", "10.77.1.0/24"}
	ipv6 := []string{"fd77::/64", "fd77:1::/64"}
	rules, err := wireGuardDomainIsolationRules(iface, ipv4, ipv6)
	if err != nil {
		t.Fatal(err)
	}
	shared, err := wireGuardDomainIsolationRules(iface, ipv4, ipv6,
		wireGuardDomainGrant{source: netip.MustParseAddr("10.77.0.2"), target: netip.MustParsePrefix(ipv4[1])},
		wireGuardDomainGrant{source: netip.MustParseAddr("fd77::2"), target: netip.MustParsePrefix(ipv6[1])},
	)
	if err != nil {
		t.Fatal(err)
	}
	reversed, err := wireGuardDomainIsolationRules(iface, ipv4, ipv6,
		wireGuardDomainGrant{source: netip.MustParseAddr("10.77.1.2"), target: netip.MustParsePrefix(ipv4[0])},
		wireGuardDomainGrant{source: netip.MustParseAddr("fd77:1::2"), target: netip.MustParsePrefix(ipv6[0])},
	)
	if err != nil {
		t.Fatal(err)
	}

	fixtureDir := t.TempDir()
	const egressTable = "egress_test"
	egress := domainEgressRules(egressTable, iface, []domainEgress{{
		device: "vpn-exit",
		mark:   0x40000000,
		pools:  []netip.Prefix{netip.MustParsePrefix(ipv4[0]), netip.MustParsePrefix(ipv6[0])},
	}}, ipv4, ipv6)
	fixtures := map[string]string{
		"isolated.nft": rules, "shared.nft": shared, "reversed.nft": reversed, "egress.nft": egress,
	}
	for name, contents := range fixtures {
		if err := os.WriteFile(filepath.Join(fixtureDir, name), []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	table := wireGuardDomainIsolationTableName(iface)
	cmd := exec.CommandContext(ctx, "bash", "../../scripts/tests/wireguard-isolation.sh", table, fixtureDir)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("packet forwarding test: %v\n%s", err, output)
	}
}
