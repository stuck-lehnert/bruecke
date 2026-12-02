package bruecke

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// DomainAccess lists sources allowed to initiate connections to a domain's
// WireGuard peers. An empty list leaves the domain isolated from other domains.
type DomainAccess struct {
	ClientIDs []string `json:"client_ids,omitempty"`
	GroupIDs  []string `json:"group_ids,omitempty"`
	DomainIDs []string `json:"domain_ids,omitempty"`
}

type grantChange struct {
	Kind   string `json:"kind"`
	ID     string `json:"id"`
	Remove bool   `json:"remove"`
}

func (g grantChange) apply(ids []string) []string {
	if g.Remove {
		return removeID(ids, g.ID)
	}
	return normalizeIDs(append(slices.Clone(ids), g.ID))
}

func (g grantChange) updateDomain(access DomainAccess) (DomainAccess, error) {
	if strings.TrimSpace(g.ID) == "" {
		return DomainAccess{}, fmt.Errorf("grant source is required")
	}
	switch g.Kind {
	case "peer":
		access.ClientIDs = g.apply(access.ClientIDs)
	case "group":
		access.GroupIDs = g.apply(access.GroupIDs)
	case "domain":
		access.DomainIDs = g.apply(access.DomainIDs)
	default:
		return DomainAccess{}, fmt.Errorf("invalid domain grant source")
	}
	return access, nil
}

func (a DomainAccess) normalized() DomainAccess {
	return DomainAccess{
		ClientIDs: normalizeIDs(a.ClientIDs),
		GroupIDs:  normalizeIDs(a.GroupIDs),
		DomainIDs: normalizeIDs(a.DomainIDs),
	}
}

func (a DomainAccess) copy() DomainAccess {
	return DomainAccess{
		ClientIDs: slices.Clone(a.ClientIDs),
		GroupIDs:  slices.Clone(a.GroupIDs),
		DomainIDs: slices.Clone(a.DomainIDs),
	}
}

func (d Domain) sharedWith(client Client) bool {
	if client.Disabled || client.DomainID == "" || client.DomainID == d.ID {
		return false
	}
	if containsID(d.Access.ClientIDs, client.ID) || containsID(d.Access.DomainIDs, client.DomainID) {
		return true
	}
	for _, id := range d.Access.GroupIDs {
		if isCustomGroupID(id) && containsID(client.GroupIDs, id) {
			return true
		}
	}
	return false
}

func (s *Server) validateDomainAccess(targetID string, access DomainAccess) (DomainAccess, error) {
	for _, id := range access.GroupIDs {
		if !isCustomGroupID(strings.TrimSpace(id)) {
			return DomainAccess{}, fmt.Errorf("invalid source group %s: use domain_ids for domains", id)
		}
	}

	if s.store == nil && (len(access.ClientIDs) > 0 || len(access.GroupIDs) > 0) {
		return DomainAccess{}, fmt.Errorf("client store is not configured")
	}
	if s.store != nil {
		clientIDs, groupIDs, err := s.store.NormalizeAssignmentReferences(access.ClientIDs, access.GroupIDs)
		if err != nil {
			return DomainAccess{}, err
		}
		access.ClientIDs, access.GroupIDs = clientIDs, groupIDs
		for _, id := range clientIDs {
			client, err := s.store.Client(id)
			if err != nil {
				return DomainAccess{}, err
			}
			if client.DomainID == targetID {
				return DomainAccess{}, fmt.Errorf("client %s already belongs to this domain", id)
			}
		}
	}
	return access, nil
}

func (s *RootStore) RemoveDomainAccessReferences(clientID, groupID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	previous := make(map[string]Domain)
	for id, domain := range s.state.Domains {
		access := domain.Access
		if !containsID(access.ClientIDs, clientID) && !containsID(access.GroupIDs, groupID) {
			continue
		}
		previous[id] = domain
		domain.Access.ClientIDs = removeID(access.ClientIDs, clientID)
		domain.Access.GroupIDs = removeID(access.GroupIDs, groupID)
		domain.UpdatedAt = s.nowUTC()
		s.state.Domains[id] = domain
	}
	if len(previous) == 0 {
		return nil
	}
	if err := s.saveLocked(); err != nil {
		for id, domain := range previous {
			s.state.Domains[id] = domain
		}
		return err
	}
	return nil
}

func allowedIPsWithDomainAccess(base string, domains []Domain, clients []Client, client Client) string {
	if client.Disabled || client.DomainID == "" {
		return base
	}

	routedDomains := make(map[string]bool)
	for _, domain := range domains {
		if domain.sharedWith(client) {
			routedDomains[domain.ID] = true
		}
		if domain.ID == client.DomainID {
			if effectiveOutboundVPN(client, domain) != "" {
				// Capture both families, even if the exit can carry only one.
				// Brücke drops unsupported Internet traffic instead of letting
				// clients send it outside the VPN.
				base = "0.0.0.0/0, ::/0"
			}
			// The receiving peer needs routes to the source pools too: WireGuard
			// checks the source of incoming packets against its AllowedIPs.
			for _, sourceID := range domain.Access.DomainIDs {
				routedDomains[sourceID] = true
			}
			for _, source := range clients {
				if domain.sharedWith(source) {
					routedDomains[source.DomainID] = true
				}
			}
		}
	}

	var extra []string
	for _, domain := range domains {
		if !routedDomains[domain.ID] {
			continue
		}
		for _, cidr := range []string{domain.WGCIDR, domain.WGIPv6CIDR} {
			prefix, err := netip.ParsePrefix(cidr)
			if err != nil {
				continue
			}
			covered := false
			for route := range strings.SplitSeq(base, ",") {
				allowed, err := netip.ParsePrefix(strings.TrimSpace(route))
				if err == nil && allowed.Bits() <= prefix.Bits() && allowed.Contains(prefix.Addr()) {
					covered = true
					break
				}
			}
			if !covered {
				extra = append(extra, prefix.Masked().String())
			}
		}
	}
	if len(extra) == 0 {
		return base
	}
	if strings.TrimSpace(base) != "" {
		extra = append([]string{base}, extra...)
	}
	return strings.Join(extra, ", ")
}

func withDNSGatewayRoute(routes, gateway string) string {
	addr, err := netip.ParseAddr(gateway)
	if err != nil {
		return routes
	}
	for route := range strings.SplitSeq(routes, ",") {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(route))
		if err == nil && prefix.Contains(addr) {
			return routes
		}
	}

	host := netip.PrefixFrom(addr, addr.BitLen()).String()
	if strings.TrimSpace(routes) == "" {
		return host
	}
	return routes + ", " + host
}
