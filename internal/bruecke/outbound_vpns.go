package bruecke

import (
	"errors"
	"fmt"
	"sort"
	"strings"
)

var ErrOutboundVPNNotFound = errors.New("outbound VPN not found")
var ErrOutboundVPNInUse = errors.New("outbound VPN is still assigned to a domain or device")

// OutboundVPN is stored only in the private root store. Admin responses use
// outboundVPNInfo so the WireGuard private and preshared keys never leave it.
type OutboundVPN struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Config string `json:"config"`
}

type outboundVPNInfo struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	IPv4 bool   `json:"ipv4"`
	IPv6 bool   `json:"ipv6"`
}

func (vpn OutboundVPN) info() outboundVPNInfo {
	config, _ := parseEgressConfig(vpn.Config)
	return outboundVPNInfo{ID: vpn.ID, Name: vpn.Name, IPv4: config.default4, IPv6: config.default6}
}

func sortedOutboundVPNs(profiles map[string]OutboundVPN) []outboundVPNInfo {
	result := make([]outboundVPNInfo, 0, len(profiles))
	for _, profile := range profiles {
		result = append(result, profile.info())
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Name == result[j].Name {
			return result[i].ID < result[j].ID
		}
		return result[i].Name < result[j].Name
	})
	return result
}

func (vpn *OutboundVPN) validate() error {
	vpn.Name = strings.TrimSpace(vpn.Name)
	vpn.Config = strings.TrimSpace(vpn.Config)
	if vpn.Name == "" {
		return fmt.Errorf("outbound VPN name is required")
	}
	if vpn.Config == "" {
		return fmt.Errorf("outbound WireGuard configuration is required")
	}
	return validateOutboundVPN(vpn.Config)
}

func (s *RootStore) putOutboundVPNLocked(profile OutboundVPN) {
	if s.state.OutboundVPNs == nil {
		s.state.OutboundVPNs = make(map[string]OutboundVPN)
	}
	s.state.OutboundVPNs[profile.ID] = profile
}

func (s *RootStore) resolveOutboundVPNLocked(domain Domain) Domain {
	domain.outboundVPN = s.state.OutboundVPNs[domain.OutboundVPNID].Config
	domain.OutboundVPNEnabled = domain.OutboundVPNID != ""
	return copyDomain(domain)
}

func (domain Domain) outboundVPNIdentity() string {
	if domain.OutboundVPNID != "" {
		return domain.OutboundVPNID
	}
	return domain.ID
}

// effectiveOutboundVPN selects an exit for both client configs and public DNS.
func effectiveOutboundVPN(client Client, home Domain) string {
	if client.Type == "ssh" {
		return ""
	}
	if client.OutboundVPNID != "" {
		return client.OutboundVPNID
	}
	if home.OutboundVPNEnabled {
		return home.outboundVPNIdentity()
	}
	return ""
}

func (s *RootStore) hasOutboundVPN(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, exists := s.state.OutboundVPNs[id]
	return exists
}

// ResolveClientOutboundVPNs enriches the policy snapshot with private tunnel
// configs. The state store and the admin API only carry the profile IDs.
func (s *RootStore) ResolveClientOutboundVPNs(clients []Client) []Client {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range clients {
		clients[i].outboundVPN = s.state.OutboundVPNs[clients[i].OutboundVPNID].Config
	}
	return clients
}

func (s *RootStore) migrateOutboundVPNsLocked() {
	for id, config := range s.state.LegacyOutboundVPN {
		domain, exists := s.state.Domains[id]
		if !exists || config == "" {
			continue
		}

		// Reuse the old ID so existing interfaces and routing marks survive.
		s.putOutboundVPNLocked(OutboundVPN{ID: id, Name: domain.Name, Config: config})
		domain.OutboundVPNID = id
		s.state.Domains[id] = domain
	}
	s.state.LegacyOutboundVPN = nil
}

func (s *RootStore) OutboundVPNs() []outboundVPNInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	return sortedOutboundVPNs(s.state.OutboundVPNs)
}

func (s *RootStore) AddOutboundVPN(name, config string) (outboundVPNInfo, error) {
	profile := OutboundVPN{ID: randomID("exit"), Name: name, Config: config}
	if err := profile.validate(); err != nil {
		return outboundVPNInfo{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.putOutboundVPNLocked(profile)
	if err := s.saveLocked(); err != nil {
		delete(s.state.OutboundVPNs, profile.ID)
		return outboundVPNInfo{}, err
	}
	return profile.info(), nil
}

func (s *RootStore) UpdateOutboundVPN(id string, name, config *string) (outboundVPNInfo, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	previous, exists := s.state.OutboundVPNs[id]
	if !exists {
		return outboundVPNInfo{}, false, ErrOutboundVPNNotFound
	}
	profile := previous
	if name != nil {
		profile.Name = *name
	}
	if config != nil {
		profile.Config = *config
	}
	if err := profile.validate(); err != nil {
		return outboundVPNInfo{}, false, err
	}

	s.putOutboundVPNLocked(profile)
	if err := s.saveLocked(); err != nil {
		s.putOutboundVPNLocked(previous)
		return outboundVPNInfo{}, false, err
	}
	return profile.info(), config != nil && s.outboundVPNInUseLocked(id), nil
}

func (s *RootStore) DeleteOutboundVPN(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	profile, exists := s.state.OutboundVPNs[id]
	if !exists {
		return ErrOutboundVPNNotFound
	}
	if s.outboundVPNInUseLocked(id) {
		return ErrOutboundVPNInUse
	}

	delete(s.state.OutboundVPNs, id)
	if err := s.saveLocked(); err != nil {
		s.putOutboundVPNLocked(profile)
		return err
	}
	return nil
}

func (s *RootStore) outboundVPNInUseLocked(id string) bool {
	for _, domain := range s.state.Domains {
		if domain.OutboundVPNID == id {
			return true
		}
	}
	return false
}
