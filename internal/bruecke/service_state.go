package bruecke

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sync"
)

// ServiceState opens the same stores in both modes. Only management (or the
// standalone process) may persist migrations and configuration changes.
type ServiceState struct {
	Clients  *Store
	Roots    *RootStore
	Settings *SettingsStore
	Remote   *RemoteSubnetStore
}

func OpenServiceState(cfg Config) (ServiceState, error) {
	return openServiceState(cfg, false)
}

func openServiceState(cfg Config, readOnly bool) (ServiceState, error) {
	settings, err := openSettingsStore(cfg.SettingsPath, SeedVPNSettings(cfg), readOnly)
	if err != nil {
		return ServiceState{}, fmt.Errorf("settings: %w", err)
	}
	seed := settings.Get()
	net4, ip4, net6, ip6, err := seed.Pools()
	if err != nil {
		return ServiceState{}, fmt.Errorf("settings pool: %w", err)
	}
	clients, err := openStore(cfg.DatabasePath, net4, ip4, net6, ip6, readOnly)
	if err != nil {
		return ServiceState{}, fmt.Errorf("client store: %w", err)
	}
	roots, err := openRootStore(cfg.RootStorePath, cfg.DomainCAFiles, seed, readOnly)
	if err != nil {
		return ServiceState{}, fmt.Errorf("domain store: %w", err)
	}
	remote, err := openRemoteSubnetStore(cfg.RemoteSubnetStorePath, readOnly)
	if err != nil {
		return ServiceState{}, fmt.Errorf("remote subnet store: %w", err)
	}
	return ServiceState{Clients: clients, Roots: roots, Settings: settings, Remote: remote}, nil
}

// NetworkState keeps DNS and SSH authorization usable even if management is
// stopped. Stores replace files atomically, so a change of inode invalidates
// the cache. Read errors fail closed instead of reusing outdated grants.
type NetworkState struct {
	cfg    Config
	logger Logger
	mu     sync.Mutex
	files  [4]os.FileInfo
	state  ServiceState
	last   string
}

func NewNetworkState(cfg Config, logger Logger) *NetworkState {
	return &NetworkState{cfg: cfg, logger: logger}
}

func (s *NetworkState) Snapshot() (ServiceState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	paths := [...]string{s.cfg.DatabasePath, s.cfg.RootStorePath, s.cfg.SettingsPath, s.cfg.RemoteSubnetStorePath}
	var files [len(paths)]os.FileInfo
	changed := s.state.Clients == nil
	for i, path := range paths {
		info, err := os.Stat(path)
		if err != nil && !(errors.Is(err, os.ErrNotExist) && s.files[i] == nil) {
			return ServiceState{}, s.readError(err)
		}
		files[i] = info
		previous := s.files[i]
		if info == nil || previous == nil {
			changed = changed || info != previous
		} else if !os.SameFile(info, previous) || info.Size() != previous.Size() || !info.ModTime().Equal(previous.ModTime()) {
			changed = true
		}
	}
	if changed {
		next, err := openServiceState(s.cfg, true)
		if err != nil {
			return ServiceState{}, s.readError(err)
		}
		s.state, s.files = next, files
	}
	s.last = ""
	return s.state, nil
}

func (s *NetworkState) readError(err error) error {
	if s.logger != nil && s.last != err.Error() {
		s.logger.Printf("reload network authorization: %v", err)
	}
	s.last = err.Error()
	return err
}

func (s *NetworkState) Clients() []Client {
	state, err := s.Snapshot()
	if err != nil {
		return nil
	}
	return state.Clients.Clients()
}

func (s *NetworkState) Client(id string) (Client, error) {
	state, err := s.Snapshot()
	if err != nil {
		return Client{}, err
	}
	return state.Clients.Client(id)
}

func (s *NetworkState) Domains() []Domain {
	state, err := s.Snapshot()
	if err != nil {
		return nil
	}
	return state.Roots.Domains()
}

func (s *NetworkState) Domain(id string) (Domain, error) {
	state, err := s.Snapshot()
	if err != nil {
		return Domain{}, err
	}
	return state.Roots.Domain(id)
}

func (s *NetworkState) Specs() []RemoteSubnetSpec {
	state, err := s.Snapshot()
	if err != nil {
		return nil
	}
	return state.Remote.Specs()
}

func (s *NetworkState) dnsPolicy(ip netip.Addr) (Client, []Domain, bool) {
	state, err := s.Snapshot()
	if err != nil {
		return Client{}, nil, false
	}
	client, ok := state.Clients.wireGuardClientByIP(ip)
	if !ok {
		return Client{}, nil, false
	}
	return client, state.Roots.Domains(), true
}
