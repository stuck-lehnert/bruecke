package bruecke

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestNetworkStateReloadsPeerAuthorizationWithoutManagement(t *testing.T) {
	setConfigTestEnv(t)
	t.Setenv("BRUECKE_DATA_DIR", t.TempDir())
	t.Setenv("BRUECKE_WG_ENDPOINT", "vpn.example.com:51820")
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	shared := NewNetworkState(cfg, nil)
	if _, err := shared.Snapshot(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(cfg.DatabasePath); !os.IsNotExist(err) {
		t.Fatalf("network service must not create the management database: %v", err)
	}

	state, err := OpenServiceState(cfg)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	domain, err := state.Roots.AddDomain("Office", "", []string{"192.0.2.53"}, "office.example", nil, nil, false, now)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	client, err := state.Clients.Rotate(ctx, Enrollment{
		ID: "laptop", Hostname: "laptop", PublicKey: "test-key", DomainID: domain.ID,
		DomainName: domain.Name, Settings: domain.VPNSettings(), IssuedAt: now,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr(client.IP)
	if peer, domains, ok := shared.dnsPolicy(ip); !ok || peer.ID != client.ID || len(domains) != 1 || domains[0].ID != domain.ID {
		t.Fatal("network service did not pick up persisted authorization")
	}

	// An interrupted or unreadable state update must not leave the old grant usable.
	backup := filepath.Join(cfg.DataDir, "client-backup.json")
	if err := os.Rename(cfg.DatabasePath, backup); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := shared.dnsPolicy(ip); ok {
		t.Fatal("network service reused stale authorization")
	}
	if err := os.Rename(backup, cfg.DatabasePath); err != nil {
		t.Fatal(err)
	}
	if _, err := state.Clients.DeleteClient(ctx, client.ID, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := shared.dnsPolicy(ip); ok {
		t.Fatal("deleted peer still has DNS access")
	}
}
