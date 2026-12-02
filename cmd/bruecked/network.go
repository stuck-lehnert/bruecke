package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"bruecke/internal/bruecke"
)

func waitForNetwork(control *bruecke.NetworkControlClient) error {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()

	for {
		if err := control.Ready(ctx); err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("waiting for wireguard service: %w", ctx.Err())
		case <-ticker.C:
		}
	}
}

// Test the HTTP listener without triggering ACME for installations using TLS.
func probeManagement(address string) error {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	if host == "" || host == "0.0.0.0" {
		host = "127.0.0.1"
	} else if host == "::" {
		host = "::1"
	}
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, port), time.Second)
	if err != nil {
		return err
	}
	return conn.Close()
}

type networkRuntime struct {
	wg     *bruecke.ScriptWireGuard
	dns    *bruecke.DNSProxy
	remote *bruecke.RemoteSubnetRuntime
	ssh    *bruecke.SSHServer
	sshErr chan error
}

func (r *networkRuntime) close() {
	if r.ssh != nil {
		_ = r.ssh.Close()
	}
	if r.dns != nil {
		r.dns.Close()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	r.remote.StopAll(ctx)
}

func startNetwork(cfg bruecke.Config, state bruecke.ServiceState, shared *bruecke.NetworkState, logger *log.Logger) (_ *networkRuntime, err error) {
	runtime := &networkRuntime{
		wg:     bruecke.NewScriptWireGuard(cfg, logger),
		remote: bruecke.NewRemoteSubnetRuntime(cfg, logger),
		sshErr: make(chan error, 1),
	}
	defer func() {
		if err != nil {
			runtime.close()
		}
	}()

	if cfg.ApplyWireGuard {
		if shared == nil {
			runtime.dns, err = bruecke.NewDNSProxy(cfg, state.Clients, state.Roots, logger)
		} else {
			runtime.dns, err = bruecke.NewNetworkDNSProxy(cfg, shared, logger)
		}
		if err != nil {
			return nil, fmt.Errorf("dns proxy: %w", err)
		}
		runtime.wg.SetDNSProxy(runtime.dns)

		domains := state.Roots.Domains()
		clients := state.Roots.ResolveClientOutboundVPNs(state.Clients.Clients())
		settings, err := bruecke.DomainInterfaceSettings(domains, state.Settings.Get())
		if err != nil {
			return nil, fmt.Errorf("wireguard domain settings: %w", err)
		}
		if err := bruecke.ValidateClientDomainAddresses(domains, clients); err != nil {
			return nil, fmt.Errorf("wireguard domain isolation: %w", err)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := runtime.wg.Configure(ctx, settings, domains, clients); err != nil {
			return nil, fmt.Errorf("wireguard configure: %w", err)
		}
		if err := runtime.wg.ApplyDomainAccess(ctx, settings, domains, clients); err != nil {
			return nil, fmt.Errorf("wireguard domain access: %w", err)
		}
		if err := runtime.wg.Sync(ctx, clients); err != nil {
			return nil, fmt.Errorf("wireguard sync: %w", err)
		}
	}

	if cfg.ApplyRemoteSubnets {
		ctx, cancel := bruecke.RemoteRuntimeSyncContext()
		defer cancel()
		if err := runtime.remote.Sync(ctx, state.Remote.Specs(), state.Clients.Clients()); err != nil {
			return nil, fmt.Errorf("remote subnet sync: %w", err)
		}
	}
	if cfg.SSHEnabled {
		// Bind first so a duplicate process cannot disturb the SSH interface.
		listener, err := net.Listen("tcp", cfg.SSHAddr)
		if err != nil {
			return nil, fmt.Errorf("ssh listen: %w", err)
		}
		if shared == nil {
			runtime.ssh, err = bruecke.NewSSHServer(cfg, state.Clients, state.Roots, state.Remote, logger)
		} else {
			runtime.ssh, err = bruecke.NewSSHServer(cfg, shared, shared, shared, logger)
		}
		if err != nil {
			_ = listener.Close()
			return nil, fmt.Errorf("ssh: %w", err)
		}
		go func() {
			defer listener.Close()
			logger.Printf("bruecke SSH jump host listening on %s", cfg.SSHAddr)
			if err := runtime.ssh.Serve(listener); err != nil && !errors.Is(err, net.ErrClosed) {
				runtime.sshErr <- fmt.Errorf("ssh server: %w", err)
			}
		}()
	}
	return runtime, nil
}

func runNetwork(cfg bruecke.Config, socket string, logger *log.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	listener, err := bruecke.ListenNetworkControl(socket)
	if err != nil {
		return err
	}
	defer listener.Close()

	shared := bruecke.NewNetworkState(cfg, logger)
	state, err := shared.Snapshot()
	if err != nil {
		return err
	}
	runtime, err := startNetwork(cfg, state, shared, logger)
	if err != nil {
		return err
	}
	defer runtime.close()

	var ssh bruecke.SSHSessions
	if runtime.ssh != nil {
		ssh = runtime.ssh
	}
	server := &http.Server{
		Handler:           bruecke.NewNetworkControlHandler(runtime.wg, runtime.remote, ssh, logger),
		ReadHeaderTimeout: 5 * time.Second,
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- server.Serve(listener) }()
	logger.Printf("wireguard service ready on %s", socket)

	select {
	case <-ctx.Done():
	case err = <-runtime.sshErr:
	case err = <-serveErr:
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return errors.Join(err, server.Shutdown(shutdownCtx))
}
