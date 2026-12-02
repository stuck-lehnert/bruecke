package bruecke

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRemoteSubnetStopWaitsForOpenVPNCleanup(t *testing.T) {
	dir := t.TempDir()
	openVPNPath := filepath.Join(dir, "openvpn")
	script := `#!/bin/sh
trap 'sleep 0.1; rm tun.active; exit 0' TERM
touch tun.active
while :; do sleep 0.05; done
`
	if err := os.WriteFile(openVPNPath, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	runtime := NewRemoteSubnetRuntime(Config{
		OpenVPNPath:            openVPNPath,
		RemoteSubnetRuntimeDir: dir,
	}, nil)
	spec := RemoteSubnetSpec{ID: "test-remote", Name: "Test remote"}
	marker := filepath.Join(dir, spec.ID, "tun.active")

	runtime.mu.Lock()
	defer runtime.mu.Unlock()
	if err := runtime.startLocked(t.Context(), spec, "test-config"); err != nil {
		t.Fatal(err)
	}
	defer runtime.stopLocked(spec.ID)

	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(marker); err == nil {
			break
		} else if !os.IsNotExist(err) || time.Now().After(deadline) {
			t.Fatalf("OpenVPN did not create its interface marker: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}

	runtime.stopLocked(spec.ID)
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("OpenVPN cleanup did not finish before stop returned: %v", err)
	}
}
