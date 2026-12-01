package bruecke

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/miekg/dns"
)

type dnsGateway struct {
	servers []*dns.Server
	cancel  context.CancelFunc
}

func (p *DNSProxy) syncGateways(ctx context.Context, iface, addressCIDRs string) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	next := make(map[netip.Addr]*dnsGateway)
	for raw := range strings.SplitSeq(addressCIDRs, ",") {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil {
			closeDNSGateways(next, p.gateways)
			return fmt.Errorf("invalid DNS gateway %q: %w", raw, err)
		}
		addr := prefix.Addr()
		if gateway := p.gateways[addr]; gateway != nil {
			next[addr] = gateway
			continue
		}
		gateway, err := p.startGateway(ctx, iface, addr)
		if err != nil {
			closeDNSGateways(next, p.gateways)
			return fmt.Errorf("listen for DNS on %s: %w", addr, err)
		}
		next[addr] = gateway
	}
	closeDNSGateways(p.gateways, next)
	p.gateways = next
	return nil
}

func (p *DNSProxy) Close() {
	p.mu.Lock()
	defer p.mu.Unlock()

	closeDNSGateways(p.gateways, nil)
	clear(p.gateways)
	p.dohClient.CloseIdleConnections()
}

func closeDNSGateways(gateways, keep map[netip.Addr]*dnsGateway) {
	for addr, gateway := range gateways {
		if keep[addr] == nil {
			gateway.close()
		}
	}
}

func (g *dnsGateway) close() {
	g.cancel()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	for _, server := range g.servers {
		_ = server.ShutdownContext(ctx)
	}
}

func (p *DNSProxy) startGateway(ctx context.Context, iface string, addr netip.Addr) (*dnsGateway, error) {
	// Only the WireGuard interface authenticates the source as the peer that
	// owns the address. Binding just the IP would accept other interfaces too.
	config := net.ListenConfig{Control: bindDNSInterface(iface)}
	address := netip.AddrPortFrom(addr, 53).String()
	packet, err := config.ListenPacket(ctx, "udp", address)
	if err != nil {
		return nil, err
	}
	stream, err := config.Listen(ctx, "tcp", address)
	if err != nil {
		_ = packet.Close()
		return nil, err
	}

	serveCtx, cancel := context.WithCancel(context.Background())
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		p.serveDNS(serveCtx, addr, w, req)
	})
	gateway := &dnsGateway{cancel: cancel}
	for _, server := range []*dns.Server{
		{PacketConn: packet, Handler: handler, UDPSize: dnsUDPPayload},
		{Listener: stream, Handler: handler, IdleTimeout: func() time.Duration { return 10 * time.Second }},
	} {
		if err := p.startDNSServer(server); err != nil {
			gateway.close()
			_ = packet.Close()
			_ = stream.Close()
			return nil, err
		}
		gateway.servers = append(gateway.servers, server)
	}
	return gateway, nil
}

func (p *DNSProxy) startDNSServer(server *dns.Server) error {
	ready := make(chan error, 1)
	server.NotifyStartedFunc = func() { ready <- nil }
	go func() {
		if err := server.ActivateAndServe(); err != nil {
			select {
			case ready <- err:
			default:
			}
			if p.logger != nil {
				p.logger.Printf("DNS server: %v", err)
			}
		}
	}()
	return <-ready
}
