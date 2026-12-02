package bruecke

import (
	"fmt"
	"strings"
	"testing"
)

func TestClientEgressPrecedesDomainPool(t *testing.T) {
	home := Domain{ID: "home", WGCIDR: "10.44.8.0/24", WGServerIP: "10.44.8.1", WGIPv6CIDR: "fd44:44:44:1::/64", WGIPv6ServerIP: "fd44:44:44:1::1", OutboundVPNEnabled: true, OutboundVPNID: "home-exit"}
	peer := Client{ID: "phone", DomainID: home.ID, IP: "10.44.8.4", IPv6: "fd44:44:44:1::4", OutboundVPNID: "peer-exit"}
	specs, err := domainEgressSpecs("wg0", []Domain{home}, peer)
	if err != nil || len(specs) != 2 || len(specs[1].hosts) != 2 {
		t.Fatalf("expected one domain and one dual-stack device exit; got %v, %v", specs, err)
	}

	rules := domainEgressRules("test", "wg0", specs, []string{home.WGCIDR}, []string{home.WGIPv6CIDR})
	for _, route := range []struct{ family, host, pool string }{
		{"ip", "10.44.8.4/32", home.WGCIDR},
		{"ip6", "fd44:44:44:1::4/128", home.WGIPv6CIDR},
	} {
		host := strings.Index(rules, fmt.Sprintf("saddr %s meta mark set %d return", route.host, specs[1].mark))
		domain := strings.Index(rules, fmt.Sprintf("saddr %s meta mark set %d return", route.pool, specs[0].mark))
		exempt := strings.Index(rules, "daddr "+route.pool+" return")
		if exempt < 0 || host <= exempt || domain <= host {
			t.Fatalf("destination exemptions and source rules are out of order:\n%s", rules)
		}
		if !strings.Contains(rules, fmt.Sprintf("oifname %q %s saddr %s masquerade", specs[1].device, route.family, route.host)) {
			t.Fatalf("missing masquerade rule for %s", route.host)
		}
	}

	drop := strings.Index(rules, fmt.Sprintf("meta mark %d oifname != %q counter drop", specs[1].mark, specs[1].device))
	pass := strings.Index(rules, fmt.Sprintf("meta mark %d return", specs[1].mark))
	guard := strings.Index(rules, "jump "+specs[0].device)
	if drop < 0 || pass <= drop || guard <= pass {
		t.Fatalf("expected fail-closed mark check before the domain's source guard:\n%s", rules)
	}
	if got := effectiveOutboundVPN(peer, home); got != "peer-exit" {
		t.Fatalf("device should override domain, got %q", got)
	}
	peer.OutboundVPNID = ""
	if got := effectiveOutboundVPN(peer, home); got != "home-exit" {
		t.Fatalf("device should inherit domain when the override is removed, got %q", got)
	}
}
