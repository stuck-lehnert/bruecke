package bruecke

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

const controlPath = "/v1/runtime"

// Use a private wire format for fields omitted from stored and public data.
type networkSettings struct {
	VPNSettings
	Addresses, IPv4, IPv6 []string
}

func encodeNetworkSettings(s VPNSettings) *networkSettings {
	return &networkSettings{s, s.AddressCIDRs, s.ClientIPv4CIDRs, s.ClientIPv6CIDRs}
}

func (s networkSettings) decode() VPNSettings {
	settings := s.VPNSettings
	settings.AddressCIDRs, settings.ClientIPv4CIDRs, settings.ClientIPv6CIDRs = s.Addresses, s.IPv4, s.IPv6
	return settings
}

type controlRequest struct {
	Operation   string
	Previous    *networkSettings   `json:",omitempty"`
	Next        *networkSettings   `json:",omitempty"`
	Clients     []Client           `json:",omitempty"`
	Domains     []Domain           `json:",omitempty"`
	ClientExits map[string]string  `json:",omitempty"`
	DomainExits map[string]string  `json:",omitempty"`
	Subnets     []RemoteSubnetSpec `json:",omitempty"`
	OldKey      string             `json:",omitempty"`
	Key         string             `json:",omitempty"`
	AllowedIP   string             `json:",omitempty"`
	Enabled     bool               `json:",omitempty"`
	ClientID    string             `json:",omitempty"`
}

type controlResponse struct {
	Peers     map[string]PeerStatus `json:",omitempty"`
	Connected bool                  `json:",omitempty"`
	LastSeen  *time.Time            `json:",omitempty"`
}

func domainControlRequest(op string, settings VPNSettings, domains []Domain, clients []Client) controlRequest {
	req := controlRequest{
		Operation: op, Next: encodeNetworkSettings(settings), Domains: domains, Clients: clients,
		DomainExits: make(map[string]string), ClientExits: make(map[string]string),
	}
	for _, domain := range domains {
		if domain.outboundVPN != "" {
			req.DomainExits[domain.ID] = domain.outboundVPN
		}
	}
	for _, client := range clients {
		if client.outboundVPN != "" {
			req.ClientExits[client.ID] = client.outboundVPN
		}
	}
	return req
}

type NetworkControlClient struct {
	client *http.Client
	logger Logger
}

func NewNetworkControlClient(socket string, logger Logger) *NetworkControlClient {
	dialer := &net.Dialer{Timeout: 2 * time.Second}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", socket)
		},
		IdleConnTimeout: 30 * time.Second,
	}
	return &NetworkControlClient{client: &http.Client{Transport: transport, Timeout: 60 * time.Second}, logger: logger}
}

func (c *NetworkControlClient) call(ctx context.Context, request controlRequest) (controlResponse, error) {
	var response controlResponse
	body, err := json.Marshal(request)
	if err != nil {
		return response, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://bruecke-network"+controlPath, bytes.NewReader(body))
	if err != nil {
		return response, err
	}
	res, err := c.client.Do(req)
	if err != nil {
		return response, fmt.Errorf("network runtime: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return response, fmt.Errorf("network runtime %s: %s (see wireguard logs)", request.Operation, res.Status)
	}
	return response, json.NewDecoder(res.Body).Decode(&response)
}

func (c *NetworkControlClient) Ready(ctx context.Context) error {
	_, err := c.call(ctx, controlRequest{Operation: "ready"})
	return err
}

func (c *NetworkControlClient) Configure(ctx context.Context, settings VPNSettings, domains []Domain, clients []Client) error {
	_, err := c.call(ctx, domainControlRequest("configure", settings, domains, clients))
	return err
}

func (c *NetworkControlClient) Reconfigure(ctx context.Context, previous, next VPNSettings, domains []Domain, clients []Client) error {
	req := domainControlRequest("reconfigure", next, domains, clients)
	req.Previous = encodeNetworkSettings(previous)
	_, err := c.call(ctx, req)
	return err
}

func (c *NetworkControlClient) ApplyDomainAccess(ctx context.Context, settings VPNSettings, domains []Domain, clients []Client) error {
	_, err := c.call(ctx, domainControlRequest("domain-access", settings, domains, clients))
	return err
}

func (c *NetworkControlClient) RotatePeer(ctx context.Context, oldKey, key, allowedIP string, enabled bool) error {
	_, err := c.call(ctx, controlRequest{Operation: "rotate-peer", OldKey: oldKey, Key: key, AllowedIP: allowedIP, Enabled: enabled})
	return err
}

func (c *NetworkControlClient) SetPeer(ctx context.Context, key, allowedIP string, enabled bool) error {
	_, err := c.call(ctx, controlRequest{Operation: "set-peer", Key: key, AllowedIP: allowedIP, Enabled: enabled})
	return err
}

func (c *NetworkControlClient) Sync(ctx context.Context, clients []Client) error {
	_, err := c.call(ctx, controlRequest{Operation: "sync-peers", Clients: clients})
	return err
}

func (c *NetworkControlClient) PeerStatuses(ctx context.Context) (map[string]PeerStatus, error) {
	res, err := c.call(ctx, controlRequest{Operation: "peer-statuses"})
	return res.Peers, err
}

func (c *NetworkControlClient) Disconnect(id string) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := c.call(ctx, controlRequest{Operation: "disconnect-ssh", ClientID: id}); err != nil && c.logger != nil {
		c.logger.Printf("disconnect SSH: %v", err)
	}
}

func (c *NetworkControlClient) Status(id string) (bool, *time.Time) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	res, _ := c.call(ctx, controlRequest{Operation: "ssh-status", ClientID: id})
	return res.Connected, res.LastSeen
}

type RemoteNetworkControl struct{ Client *NetworkControlClient }

func (r RemoteNetworkControl) Sync(ctx context.Context, specs []RemoteSubnetSpec, clients []Client) error {
	_, err := r.Client.call(ctx, controlRequest{Operation: "sync-remote", Clients: clients, Subnets: specs})
	return err
}

// The volume is shared only by the two services; the control API never listens on TCP.
func ListenNetworkControl(socket string) (net.Listener, error) {
	if err := os.MkdirAll(filepath.Dir(socket), 0o700); err != nil {
		return nil, err
	}
	if info, err := os.Lstat(socket); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("network control path %s is not a socket", socket)
		}
		conn, err := net.DialTimeout("unix", socket, time.Second)
		if err == nil {
			_ = conn.Close()
			return nil, fmt.Errorf("network control socket %s is already in use", socket)
		}
		if !errors.Is(err, os.ErrNotExist) && !errors.Is(err, syscall.ECONNREFUSED) {
			return nil, err
		}
		if err := os.Remove(socket); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	listener, err := net.Listen("unix", socket)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(socket, 0o600); err != nil {
		_ = listener.Close()
		return nil, err
	}
	return listener, nil
}

func NewNetworkControlHandler(wg WireGuard, remote RemoteSubnetSyncer, ssh SSHSessions, logger Logger) http.Handler {
	mux := http.NewServeMux()
	var mutations sync.Mutex
	mux.HandleFunc("POST "+controlPath, func(w http.ResponseWriter, r *http.Request) {
		var req controlRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<20)).Decode(&req); err != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}

		switch req.Operation {
		case "ready", "ssh-status", "peer-statuses":
		default:
			mutations.Lock()
			defer mutations.Unlock()
		}
		res, err := applyControlRequest(r.Context(), req, wg, remote, ssh)
		if err != nil {
			if logger != nil {
				logger.Printf("network runtime %s: %v", req.Operation, err)
			}
			http.Error(w, "network operation failed", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(res)
	})
	return mux
}

func applyControlRequest(ctx context.Context, req controlRequest, wg WireGuard, remote RemoteSubnetSyncer, ssh SSHSessions) (res controlResponse, err error) {
	for i := range req.Clients {
		req.Clients[i].outboundVPN = req.ClientExits[req.Clients[i].ID]
	}
	for i := range req.Domains {
		req.Domains[i].outboundVPN = req.DomainExits[req.Domains[i].ID]
	}

	switch req.Operation {
	case "ready":
	case "configure", "reconfigure", "domain-access":
		if req.Next == nil || (req.Operation == "reconfigure" && req.Previous == nil) {
			return res, errors.New("network settings are missing")
		}
		next := req.Next.decode()
		switch req.Operation {
		case "configure":
			err = wg.Configure(ctx, next, req.Domains, req.Clients)
		case "reconfigure":
			err = wg.Reconfigure(ctx, req.Previous.decode(), next, req.Domains, req.Clients)
		case "domain-access":
			err = wg.ApplyDomainAccess(ctx, next, req.Domains, req.Clients)
		}
	case "rotate-peer":
		err = wg.RotatePeer(ctx, req.OldKey, req.Key, req.AllowedIP, req.Enabled)
	case "set-peer":
		err = wg.SetPeer(ctx, req.Key, req.AllowedIP, req.Enabled)
	case "sync-peers":
		err = wg.Sync(ctx, req.Clients)
	case "peer-statuses":
		res.Peers, err = wg.PeerStatuses(ctx)
	case "sync-remote":
		err = remote.Sync(ctx, req.Subnets, req.Clients)
	case "disconnect-ssh":
		if ssh != nil {
			ssh.Disconnect(req.ClientID)
		}
	case "ssh-status":
		if ssh != nil {
			res.Connected, res.LastSeen = ssh.Status(req.ClientID)
		}
	default:
		err = errors.New("unknown network operation")
	}
	return res, err
}
