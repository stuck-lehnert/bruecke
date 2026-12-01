package bruecke

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestDomainDNSRoutes(t *testing.T) {
	peer := Client{ID: "device", GroupIDs: []string{customGroupID("dns-test")}, DomainID: "home"}
	domains := []Domain{
		{ID: "home", SearchDomain: "home.example", LocalSearchDomains: []string{"alias.example", "shared.example"}},
		{ID: "device-grant", SearchDomain: "device.example", LocalSearchDomains: []string{"shared.example"}, Access: DomainAccess{ClientIDs: []string{"device"}}},
		{ID: "group-grant", SearchDomain: "group.example", LocalSearchDomains: []string{"group-alias.example", "ambiguous.example"}, Access: DomainAccess{GroupIDs: peer.GroupIDs}},
		{ID: "domain-grant", SearchDomain: "domain.example", LocalSearchDomains: []string{"sub.home.example", "ambiguous.example"}, Access: DomainAccess{DomainIDs: []string{"home"}}},
		{ID: "private", SearchDomain: "private.example", LocalSearchDomains: []string{"secret.group.example"}},
	}
	tests := []struct {
		name, target string
		rcode        int
	}{
		{"host.home.example.", "home", dns.RcodeSuccess},
		{"ALIAS.Example.", "home", dns.RcodeSuccess},
		{"host.shared.example.", "home", dns.RcodeSuccess},
		{"host.device.example.", "device-grant", dns.RcodeSuccess},
		{"host.group-alias.example.", "group-grant", dns.RcodeSuccess},
		{"host.domain.example.", "domain-grant", dns.RcodeSuccess},
		{"host.sub.home.example.", "domain-grant", dns.RcodeSuccess},
		{"host.private.example.", "", dns.RcodeRefused},
		{"host.secret.group.example.", "", dns.RcodeRefused},
		{"ambiguous.example.", "", dns.RcodeServerFailure},
		{"nothome.example.", "", dns.RcodeSuccess},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			target, rcode := domainDNSRoute(test.name, peer, domains)
			if target.ID != test.target || rcode != test.rcode {
				t.Fatalf("got target %q and code %d, want %q and %d", target.ID, rcode, test.target, test.rcode)
			}
		})
	}
}

type recordingDNSWriter struct {
	dns.ResponseWriter
	addr  net.Addr
	reply *dns.Msg
}

func (w *recordingDNSWriter) RemoteAddr() net.Addr { return w.addr }

func (w *recordingDNSWriter) WriteMsg(reply *dns.Msg) error {
	w.reply = reply
	return nil
}

func TestDNSProxyUsesSecureUpstreamOnlyForPublicQueries(t *testing.T) {
	var upstreamCalls atomic.Int32
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
		body, err := io.ReadAll(r.Body)
		query := new(dns.Msg)
		if err != nil || query.Unpack(body) != nil || r.Method != http.MethodPost || r.Header.Get("Content-Type") != dnsMessageMediaType {
			t.Error("invalid DoH request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if edns := query.IsEdns0(); edns == nil || len(edns.Option) != 0 {
			t.Error("unexpected client EDNS options at the upstream")
		}
		answer := new(dns.Msg).SetRcode(query, dns.RcodeNameError)
		wire, err := answer.Pack()
		if err != nil {
			t.Error(err)
			return
		}
		w.Header().Set("Content-Type", dnsMessageMediaType)
		_, _ = w.Write(wire)
	}))
	defer secure.Close()

	upstreams, err := parseGlobalDNSUpstreams([]string{secure.URL})
	if err != nil {
		t.Fatal(err)
	}
	known := netip.MustParseAddr("10.44.0.2")
	gateway := netip.MustParseAddr("10.44.0.1")
	p := &DNSProxy{
		global: upstreams, dohClient: secure.Client(),
		peer: func(ip netip.Addr) (Client, bool) {
			return Client{DomainID: "home"}, ip == known
		},
		domains: func() []Domain {
			return []Domain{
				{ID: "home", WGServerIP: gateway.String(), SearchDomain: "home.example", DNSServers: []string{gateway.String()}},
				{ID: "remote", WGServerIP: "10.44.1.1", SearchDomain: "remote.example"},
			}
		},
	}
	tests := []struct {
		name        string
		source, dst netip.Addr
		rcode       int
	}{
		{"public.example.", known, gateway, dns.RcodeNameError},
		{"home.example.", known, gateway, dns.RcodeServerFailure},
		{"remote.example.", known, gateway, dns.RcodeRefused},
		{"public.example.", netip.MustParseAddr("10.44.0.3"), gateway, dns.RcodeRefused},
		{"public.example.", known, netip.MustParseAddr("10.44.1.1"), dns.RcodeRefused},
	}
	for _, test := range tests {
		writer := &recordingDNSWriter{addr: net.UDPAddrFromAddrPort(netip.AddrPortFrom(test.source, 40000))}
		request := new(dns.Msg).SetQuestion(test.name, dns.TypeA).SetEdns0(1232, false)
		request.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: "0102030405060708"}}
		p.serveDNS(context.Background(), test.dst, writer, request)
		if writer.reply == nil || writer.reply.Id != request.Id || writer.reply.Rcode != test.rcode {
			t.Fatalf("query %q from %v to %v: got %v, want code %d", test.name, test.source, test.dst, writer.reply, test.rcode)
		}
	}
	if count := upstreamCalls.Load(); count != 1 {
		t.Fatalf("public upstream handled %d requests, want 1", count)
	}
}

func TestDomainDNSRetriesTruncatedReplyOverTCP(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	packet, err := net.ListenPacket("udp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = packet.Close() })

	var udpCalls, tcpCalls atomic.Int32
	proxy := &DNSProxy{}
	servers := []*dns.Server{
		{PacketConn: packet, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
			udpCalls.Add(1)
			answer := new(dns.Msg).SetReply(req)
			answer.Truncated = true
			_ = w.WriteMsg(answer)
		})},
		{Listener: listener, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
			tcpCalls.Add(1)
			_ = w.WriteMsg(new(dns.Msg).SetReply(req))
		})},
	}
	for _, server := range servers {
		if err := proxy.startDNSServer(server); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = server.Shutdown() })
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	query := new(dns.Msg).SetQuestion("host.home.example.", dns.TypeA)
	answer, err := exchangeDomainDNS(ctx, listener.Addr().String(), query, false)
	if err != nil || !validDNSReply(query, answer) || answer.Truncated || udpCalls.Load() != 1 || tcpCalls.Load() != 1 {
		t.Fatalf("got %v and error %v (UDP calls %d, TCP calls %d)", answer, err, udpCalls.Load(), tcpCalls.Load())
	}
}

func TestParseGlobalDNSUpstreams(t *testing.T) {
	upstreams, err := parseGlobalDNSUpstreams(nil)
	if err != nil || len(upstreams) != 1 || upstreams[0].String() != defaultGlobalDNSUpstream {
		t.Fatalf("unexpected default secure upstream: %v, %v", upstreams, err)
	}
	upstreams, err = parseGlobalDNSUpstreams([]string{"tls://resolver.example", "https://resolver.example"})
	if err != nil || upstreams[0].Host != "resolver.example:853" || upstreams[1].Path != "/dns-query" {
		t.Fatalf("unexpected custom secure upstreams: %v, %v", upstreams, err)
	}
	for _, value := range []string{"9.9.9.9", "udp://resolver.example", "http://resolver.example", "tls://resolver.example/path"} {
		if _, err := parseGlobalDNSUpstreams([]string{value}); err == nil {
			t.Errorf("accepted invalid or insecure upstream %q", value)
		}
	}
}
