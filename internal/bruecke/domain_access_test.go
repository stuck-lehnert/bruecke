package bruecke

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

type recordingDomainWireGuard struct {
	testWireGuard
	grants []wireGuardDomainGrant
}

func (w *recordingDomainWireGuard) ApplyDomainAccess(_ context.Context, _ VPNSettings, domains []Domain, clients []Client) error {
	grants, err := wireGuardDomainGrants(domains, clients)
	w.grants = grants
	return err
}

func TestAdminDomainAccessLifecycle(t *testing.T) {
	dir := t.TempDir()
	settings := testVPNSettings()
	rootPath := filepath.Join(dir, "roots.json")
	roots, err := OpenRootStore(rootPath, nil, settings)
	if err != nil {
		t.Fatal(err)
	}
	addDomain := func(name string) Domain {
		t.Helper()
		domain, err := roots.AddDomain(name, "", nil, "", nil, nil, false, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return domain
	}
	source, target, other := addDomain("Source"), addDomain("Target"), addDomain("Other")

	v4, gw4, v6, gw6 := testPools()
	store, err := OpenStore(filepath.Join(dir, "clients.json"), v4, gw4, v6, gw6)
	if err != nil {
		t.Fatal(err)
	}
	addClient := func(domain Domain, name string) Client {
		t.Helper()
		client, err := store.Rotate(context.Background(), Enrollment{
			Hostname: name, DomainID: domain.ID, Settings: domain.VPNSettings(), PublicKey: name + "-key",
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return client
	}
	member := addClient(source, "member")
	neighbor := addClient(source, "neighbor")
	foreign := addClient(other, "foreign")
	destination := addClient(target, "destination")
	group, err := store.AddGroup("Shared access", time.Now())
	if err != nil {
		t.Fatal(err)
	}

	wg := &recordingDomainWireGuard{}
	app := NewServer(Config{}, ServerDependencies{Clients: store, Roots: roots, WireGuard: wg})
	app.sessions["test-token"] = adminSession{ExpiresAt: time.Now().Add(time.Hour)}
	handler := app.Routes()
	request := func(method, path, body string, status int) {
		t.Helper()
		req := httptest.NewRequest(method, "/api/admin/"+path, strings.NewReader(body))
		req.AddCookie(&http.Cookie{Name: adminCookieName, Value: "test-token"})
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != status {
			t.Fatalf("%s %s: got %d, want %d: %s", method, path, rec.Code, status, rec.Body)
		}
	}
	setAccess := func(access string, status int) {
		t.Helper()
		request(http.MethodPatch, "domains/"+target.ID, `{"access":`+access+`}`, status)
	}
	assertGrants := func(sources ...Client) {
		t.Helper()
		if len(wg.grants) != len(sources)*2 {
			t.Fatalf("got grants %v for sources %v", wg.grants, sources)
		}
		for _, device := range sources {
			for ip, cidr := range map[string]string{device.IP: target.WGCIDR, device.IPv6: target.WGIPv6CIDR} {
				grant := wireGuardDomainGrant{source: netip.MustParseAddr(ip), target: netip.MustParsePrefix(cidr)}
				if !slices.Contains(wg.grants, grant) {
					t.Errorf("missing grant %+v", grant)
				}
			}
		}
	}

	setAccess(`{"domain_ids":["missing"]}`, http.StatusBadRequest)
	setAccess(`{"client_ids":["`+destination.ID+`"]}`, http.StatusBadRequest)
	setAccess(`{"group_ids":["`+AllGroupID+`"]}`, http.StatusBadRequest)
	assertGrants()

	setAccess(`{"client_ids":["`+member.ID+`"]}`, http.StatusOK)
	assertGrants(member)
	reopened, err := OpenRootStore(rootPath, nil, settings)
	if err != nil {
		t.Fatal(err)
	}
	saved, err := reopened.Domain(target.ID)
	if err != nil || !slices.Equal(saved.Access.ClientIDs, []string{member.ID}) {
		t.Fatalf("grant not persisted: %+v, %v", saved.Access, err)
	}

	request(http.MethodDelete, "clients/"+member.ID, "", http.StatusNoContent)
	assertGrants()
	saved, err = roots.Domain(target.ID)
	if err != nil || len(saved.Access.ClientIDs) != 0 {
		t.Fatalf("stale client grant: %+v, %v", saved.Access, err)
	}
	member = addClient(source, "member")

	setAccess(`{"group_ids":["`+group.ID+`"]}`, http.StatusOK)
	assertGrants()
	request(http.MethodPatch, "groups/"+group.ID, `{"client_ids":["`+neighbor.ID+`","`+foreign.ID+`"]}`, http.StatusOK)
	assertGrants(neighbor, foreign)
	request(http.MethodDelete, "groups/"+group.ID, "", http.StatusNoContent)
	assertGrants()
	saved, err = roots.Domain(target.ID)
	if err != nil || len(saved.Access.GroupIDs) != 0 {
		t.Fatalf("stale group grant: %+v, %v", saved.Access, err)
	}

	setAccess(`{"domain_ids":["`+source.ID+`"]}`, http.StatusOK)
	assertGrants(member, neighbor)
	request(http.MethodPatch, "clients/"+neighbor.ID, `{"enabled":false}`, http.StatusOK)
	assertGrants(member)
	setAccess(`{}`, http.StatusOK)
	assertGrants()
}

func TestDomainAccessAddsSplitTunnelRoutes(t *testing.T) {
	source := Domain{ID: "source", WGCIDR: "10.77.0.0/24", WGIPv6CIDR: "fd77::/64"}
	target := Domain{ID: "target", WGCIDR: "10.77.1.0/24", WGIPv6CIDR: "fd77:1::/64", Access: DomainAccess{DomainIDs: []string{source.ID}}}
	domains := []Domain{source, target}
	base := "192.0.2.0/24"

	for _, tc := range []struct {
		name   string
		client Client
		want   string
	}{
		{"initiator", Client{DomainID: source.ID}, base + ", 10.77.1.0/24, fd77:1::/64"},
		{"receiver before any source enrolls", Client{DomainID: target.ID}, base + ", 10.77.0.0/24, fd77::/64"},
		{"unrelated peer", Client{DomainID: "other"}, base},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := allowedIPsWithDomainAccess(base, domains, nil, tc.client); got != tc.want {
				t.Errorf("AllowedIPs = %q, want %q", got, tc.want)
			}
		})
	}

	full := "0.0.0.0/0, ::/0"
	if got := allowedIPsWithDomainAccess(full, domains, nil, Client{DomainID: source.ID}); got != full {
		t.Errorf("full-tunnel routes were changed: %q", got)
	}
}
