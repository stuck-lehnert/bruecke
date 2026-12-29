package bruecke

import (
	"fmt"
	"strings"
)

type clientProfile struct {
	client              Client
	settings            VPNSettings
	privateKey          string
	serverPublicKey     string
	endpoint            string
	allowedIPs          string
	persistentKeepalive int
}

func (s *Server) clientProfile(privateKey string, client Client) clientProfile {
	settings := s.effectiveClientSettings(client)
	routes := allowedIPsWithDomainAccess(s.cfg.WGClientAllowedIPs, s.domains(), s.domainPolicyClients(), client)
	return clientProfile{
		client:              client,
		settings:            settings,
		privateKey:          privateKey,
		serverPublicKey:     s.cfg.WGServerPublicKey,
		endpoint:            s.cfg.WGEndpoint,
		allowedIPs:          withDNSGatewayRoute(routes, settings.WGServerIP),
		persistentKeepalive: s.cfg.WGPersistentKeepalive,
	}
}

func (p clientProfile) wireGuardConfig() string {
	return p.renderWireGuardConfig(dnsConfigLine(p.settings))
}

func (p clientProfile) networkManagerConfig() string {
	dns := dnsConfigLine(p.settings)
	if dns != "" {
		// NetworkManager imports ~. as a routing domain for the DNS root.
		dns += ", ~."
	}
	return p.renderWireGuardConfig(dns)
}

func (p clientProfile) renderWireGuardConfig(dns string) string {
	var builder strings.Builder
	fmt.Fprintf(&builder, "[Interface]\nPrivateKey = %s\nAddress = %s\n", p.privateKey, clientAddressLine(p.client))
	if dns != "" {
		fmt.Fprintf(&builder, "DNS = %s\n", dns)
	}
	fmt.Fprintf(&builder, "\n[Peer]\nPublicKey = %s\nEndpoint = %s\nAllowedIPs = %s\n", p.serverPublicKey, p.endpoint, p.allowedIPs)
	if p.persistentKeepalive > 0 {
		fmt.Fprintf(&builder, "PersistentKeepalive = %d\n", p.persistentKeepalive)
	}
	return builder.String()
}
