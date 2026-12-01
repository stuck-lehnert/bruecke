package bruecke

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testEgressConfig = `[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=
Address = 192.0.2.2/32, 2001:db8::2/128
DNS = 192.0.2.53
Table = off
MTU = 1380

[Peer]
PublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAI=
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = [2001:db8::1]:51820
PersistentKeepalive = 25`

func TestParseEgressConfig(t *testing.T) {
	config, err := parseEgressConfig(testEgressConfig)
	if err != nil {
		t.Fatal(err)
	}
	if len(config.addresses) != 2 || !config.default4 || !config.default6 || config.mtu != 1380 {
		t.Fatal("expected dual-stack settings and configured MTU")
	}
	for _, option := range []string{"Address =", "DNS =", "Table =", "MTU ="} {
		if strings.Contains(config.wireguard, option) {
			t.Errorf("unexpected wg-quick setting in native config: %s", option)
		}
	}
	if !strings.Contains(config.wireguard, "Endpoint = [2001:db8::1]:51820") {
		t.Error("missing WireGuard peer endpoint")
	}

	for _, test := range []struct{ name, old, replacement string }{
		{"hook", "Table = off", "PostUp = must-not-run"},
		{"no default", "0.0.0.0/0, ::/0", "192.0.2.0/24"},
		{"missing family address", "192.0.2.2/32, 2001:db8::2/128", "192.0.2.2/32"},
		{"invalid key", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=", "not-a-key"},
		{"invalid endpoint", "[2001:db8::1]:51820", "vpn.example:0"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := validateOutboundVPN(strings.Replace(testEgressConfig, test.old, test.replacement, 1)); err == nil {
				t.Fatal("accepted an invalid configuration")
			}
		})
	}

	if err := validateOutboundVPN(strings.Replace(testEgressConfig, "0.0.0.0/0, ::/0", "0.0.0.0/0", 1)); err != nil {
		t.Fatalf("IPv4-only exit should be supported: %v", err)
	}
}

func TestOutboundVPNPersistenceAndClientRouting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "domains.json")
	store, err := OpenRootStore(path, nil, testVPNSettings())
	if err != nil {
		t.Fatal(err)
	}
	domain, err := store.AddDomain("VPN exit", "", nil, "local.example", nil, nil, false, time.Now(), testEgressConfig)
	if err != nil {
		t.Fatal(err)
	}

	store, err = OpenRootStore(path, nil, testVPNSettings())
	if err != nil {
		t.Fatal(err)
	}
	domain, err = store.Domain(domain.ID)
	if err != nil || !domain.OutboundVPNEnabled || domain.outboundVPN != testEgressConfig {
		t.Fatal("outbound VPN was not restored from the domain store")
	}
	public, err := json.Marshal(domain)
	if err != nil || !strings.Contains(string(public), `"outbound_vpn_enabled":true`) || strings.Contains(string(public), "PrivateKey") {
		t.Fatal("public domain JSON should only disclose whether the VPN is enabled")
	}

	base := "192.0.2.0/24"
	client := Client{DomainID: domain.ID}
	if got := allowedIPsWithDomainAccess(base, []Domain{domain}, nil, client); got != "0.0.0.0/0, ::/0" {
		t.Fatalf("expected a dual-stack full-tunnel profile, got %q", got)
	}
	if got := allowedIPsWithDomainAccess(base, []Domain{domain}, nil, Client{DomainID: "another"}); got != base {
		t.Fatalf("outbound VPN affected another domain: %q", got)
	}

	empty := ""
	domain, err = store.UpdateDomain(domain.ID, DomainPatch{OutboundVPN: &empty})
	if err != nil || domain.OutboundVPNEnabled || domain.outboundVPN != "" {
		t.Fatal("outbound VPN was not removed")
	}
	if got := allowedIPsWithDomainAccess(base, []Domain{domain}, nil, client); got != base {
		t.Fatalf("expected the original routing after removal, got %q", got)
	}
}
