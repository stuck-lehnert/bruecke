package bruecke

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sync"
	"time"

	"github.com/miekg/dns"
)

type DNSProxy struct {
	peer      func(netip.Addr) (Client, bool)
	domains   func() []Domain
	policy    func(netip.Addr) (Client, []Domain, bool)
	global    []*url.URL
	dohClient *http.Client
	logger    Logger
	inbound   string

	mu       sync.Mutex
	gateways map[netip.Addr]*dnsGateway
}

func NewDNSProxy(cfg Config, clients *Store, roots *RootStore, logger Logger) (*DNSProxy, error) {
	return newDNSProxy(cfg, func(ip netip.Addr) (Client, []Domain, bool) {
		client, ok := clients.wireGuardClientByIP(ip)
		if !ok {
			return Client{}, nil, false
		}
		return client, roots.Domains(), true
	}, logger)
}

func NewNetworkDNSProxy(cfg Config, state *NetworkState, logger Logger) (*DNSProxy, error) {
	return newDNSProxy(cfg, state.dnsPolicy, logger)
}

func newDNSProxy(cfg Config, policy func(netip.Addr) (Client, []Domain, bool), logger Logger) (*DNSProxy, error) {
	upstreams, err := parseGlobalDNSUpstreams(cfg.GlobalDNSUpstreams)
	if err != nil {
		return nil, fmt.Errorf("BRUECKE_GLOBAL_DNS_UPSTREAMS: %w", err)
	}
	return &DNSProxy{
		policy: policy,
		global: upstreams, dohClient: newDoHClient(nil), logger: logger,
		gateways: make(map[netip.Addr]*dnsGateway),
	}, nil
}

// domainDNSRoute selects the longest matching suffix. The home domain wins an
// equally specific match. An unshared zone never falls through to public DNS.
func domainDNSRoute(question string, peer Client, domains []Domain) (target Domain, rcode int) {
	name := dns.CanonicalName(question)
	var best, private int
	var ambiguous bool
	for _, domain := range domains {
		home := domain.ID == peer.DomainID
		allowed := home || domain.sharedWith(peer)
		suffixes := append([]string{domain.SearchDomain}, domain.LocalSearchDomains...)
		for _, suffix := range suffixes {
			if suffix == "" {
				continue
			}
			zone := dns.CanonicalName(suffix)
			if !dns.IsSubDomain(zone, name) {
				continue
			}
			labels := dns.CountLabel(zone)
			private = max(private, labels)
			if !allowed || labels < best {
				continue
			}
			if labels > best || (home && target.ID != peer.DomainID) {
				best, target, ambiguous = labels, domain, false
			} else if target.ID != domain.ID && target.ID != peer.DomainID {
				ambiguous = true
			}
		}
	}
	if private > best {
		return Domain{}, dns.RcodeRefused
	}
	if ambiguous {
		return Domain{}, dns.RcodeServerFailure
	}
	return target, dns.RcodeSuccess
}

func (p *DNSProxy) serveDNS(ctx context.Context, gateway netip.Addr, w dns.ResponseWriter, request *dns.Msg) {
	if request.Opcode != dns.OpcodeQuery || len(request.Question) != 1 || request.IsTsig() != nil {
		_ = w.WriteMsg(new(dns.Msg).SetRcode(request, dns.RcodeRefused))
		return
	}
	question := request.Question[0]
	if question.Qtype == dns.TypeAXFR || question.Qtype == dns.TypeIXFR || question.Qclass != dns.ClassINET {
		_ = w.WriteMsg(new(dns.Msg).SetRcode(request, dns.RcodeRefused))
		return
	}

	var source netip.Addr
	switch addr := w.RemoteAddr().(type) {
	case *net.UDPAddr:
		source = addr.AddrPort().Addr().Unmap()
	case *net.TCPAddr:
		source = addr.AddrPort().Addr().Unmap()
	}
	var peer Client
	var domains []Domain
	var ok bool
	if p.policy != nil {
		peer, domains, ok = p.policy(source)
	} else {
		peer, ok = p.peer(source)
		if ok {
			domains = p.domains()
		}
	}
	if !ok || peer.Disabled || peer.DomainID == "" {
		_ = w.WriteMsg(new(dns.Msg).SetRcode(request, dns.RcodeRefused))
		return
	}

	var home Domain
	for _, domain := range domains {
		if domain.ID == peer.DomainID && (gateway.String() == domain.WGServerIP || gateway.String() == domain.WGIPv6ServerIP) {
			home = domain
			break
		}
	}
	if home.ID == "" {
		_ = w.WriteMsg(new(dns.Msg).SetRcode(request, dns.RcodeRefused))
		return
	}

	target, rcode := domainDNSRoute(question.Name, peer, domains)
	if rcode != dns.RcodeSuccess {
		_ = w.WriteMsg(new(dns.Msg).SetRcode(request, rcode))
		return
	}

	// Do not forward peer-supplied EDNS options such as client subnet or cookies.
	edns := request.IsEdns0()
	query := new(dns.Msg).SetQuestion(question.Name, question.Qtype)
	query.RecursionDesired = request.RecursionDesired
	query.CheckingDisabled = request.CheckingDisabled
	query.AuthenticatedData = request.AuthenticatedData
	query.SetEdns0(dnsUDPPayload, edns != nil && edns.Do())
	_, stream := w.RemoteAddr().(*net.TCPAddr)

	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	answer := p.resolve(ctx, query, effectiveOutboundVPN(peer, home), target, domains, stream)
	if answer == nil || (edns == nil && answer.Rcode > 15) {
		answer = new(dns.Msg).SetRcode(request, dns.RcodeServerFailure)
	} else {
		answer.Id = request.Id
		answer.Question = request.Question
	}

	if edns == nil {
		extra := answer.Extra[:0]
		for _, rr := range answer.Extra {
			if rr.Header().Rrtype != dns.TypeOPT {
				extra = append(extra, rr)
			}
		}
		answer.Extra = extra
	}
	if !stream {
		limit := dns.MinMsgSize
		if edns != nil {
			limit = max(limit, min(int(edns.UDPSize()), dnsUDPPayload))
		}
		answer.Truncate(limit)
	}
	_ = w.WriteMsg(answer)
}

func (p *DNSProxy) resolve(ctx context.Context, query *dns.Msg, exitID string, target Domain, domains []Domain, stream bool) *dns.Msg {
	if target.ID != "" {
		for _, upstream := range target.DNSServers {
			if dnsGatewayAddress(upstream, domains) {
				continue
			}
			attempt, cancel := context.WithTimeout(ctx, dnsAttemptTimeout)
			answer, err := exchangeDomainDNS(attempt, net.JoinHostPort(upstream, "53"), query, stream)
			cancel()
			if usableDNSReply(query, answer, err) {
				return answer
			}
		}
		return nil
	}

	// Public DNS follows the requesting peer's effective Internet exit policy.
	client := p.dohClient
	var dialer *net.Dialer
	if exitID != "" {
		device, mark := domainEgressIdentity(p.inbound, exitID)
		dialer = &net.Dialer{Control: bindEgressSocket(device, mark)}
		client = newDoHClient(dialer)
		defer client.CloseIdleConnections()
	}

	for _, upstream := range p.global {
		attempt, cancel := context.WithTimeout(ctx, dnsAttemptTimeout)
		var answer *dns.Msg
		var err error
		if upstream.Scheme == "https" {
			answer, err = exchangeDoH(attempt, client, upstream, query)
		} else {
			answer, err = exchangeDoT(attempt, dialer, upstream, query)
		}
		cancel()
		if usableDNSReply(query, answer, err) {
			return answer
		}
	}
	return nil
}

func dnsGatewayAddress(upstream string, domains []Domain) bool {
	for _, domain := range domains {
		if upstream == domain.WGServerIP || upstream == domain.WGIPv6ServerIP {
			return true
		}
	}
	return false
}

func usableDNSReply(query, answer *dns.Msg, err error) bool {
	return err == nil && validDNSReply(query, answer) && answer.Rcode != dns.RcodeServerFailure && answer.Rcode != dns.RcodeRefused
}
