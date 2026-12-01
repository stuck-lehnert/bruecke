package main

import (
	"context"
	"crypto/tls"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"bruecke/internal/bruecke"
	"golang.org/x/crypto/acme/autocert"
)

func main() {
	logger := log.New(os.Stdout, "", log.LstdFlags|log.LUTC)

	cfg, err := bruecke.LoadConfig()
	if err != nil {
		logger.Fatalf("config: %v", err)
	}

	seedSettings := bruecke.SeedVPNSettings(cfg)
	settings, err := bruecke.OpenSettingsStore(cfg.SettingsPath, seedSettings)
	if err != nil {
		logger.Fatalf("settings: %v", err)
	}
	seedSettings = settings.Get()
	network, serverIP, ipv6Network, ipv6ServerIP, err := seedSettings.Pools()
	if err != nil {
		logger.Fatalf("settings pool: %v", err)
	}
	store, err := bruecke.OpenStore(cfg.DatabasePath, network, serverIP, ipv6Network, ipv6ServerIP)
	if err != nil {
		logger.Fatalf("store: %v", err)
	}
	roots, err := bruecke.OpenRootStore(cfg.RootStorePath, cfg.DomainCAFiles, seedSettings)
	if err != nil {
		logger.Fatalf("domain store: %v", err)
	}

	wg := bruecke.NewScriptWireGuard(cfg, logger)
	if cfg.ApplyWireGuard {
		dnsProxy, err := bruecke.NewDNSProxy(cfg, store, roots, logger)
		if err != nil {
			logger.Fatalf("dns proxy: %v", err)
		}
		defer dnsProxy.Close()
		wg.SetDNSProxy(dnsProxy)

		domains := roots.Domains()
		clients := store.Clients()
		interfaceSettings, err := bruecke.DomainInterfaceSettings(domains, seedSettings)
		if err != nil {
			logger.Fatalf("wireguard domain settings: %v", err)
		}
		if err := bruecke.ValidateClientDomainAddresses(domains, clients); err != nil {
			logger.Fatalf("wireguard domain isolation: %v", err)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		if err := wg.Configure(ctx, interfaceSettings, domains...); err != nil {
			cancel()
			logger.Fatalf("wireguard configure: %v", err)
		}
		if err := wg.ApplyDomainAccess(ctx, interfaceSettings, domains, clients); err != nil {
			cancel()
			logger.Fatalf("wireguard domain access: %v", err)
		}
		if err := wg.Sync(ctx, clients); err != nil {
			cancel()
			logger.Fatalf("wireguard sync: %v", err)
		}
		cancel()
	}

	remoteSubnets, err := bruecke.OpenRemoteSubnetStore(cfg.RemoteSubnetStorePath)
	if err != nil {
		logger.Fatalf("remote subnet store: %v", err)
	}
	remoteRuntime := bruecke.NewRemoteSubnetRuntime(cfg, logger)
	if cfg.ApplyRemoteSubnets {
		ctx, cancel := bruecke.RemoteRuntimeSyncContext()
		if err := remoteRuntime.Sync(ctx, remoteSubnets.Specs(), store.Clients()); err != nil {
			cancel()
			logger.Fatalf("remote subnet sync: %v", err)
		}
		cancel()
	}

	var sshServer *bruecke.SSHServer
	var sshListener net.Listener
	if cfg.SSHEnabled {
		// Bind before touching the shared source-IP interface, so a duplicate
		// daemon cannot disturb existing SSH connections.
		sshListener, err = net.Listen("tcp", cfg.SSHAddr)
		if err != nil {
			logger.Fatalf("ssh listen: %v", err)
		}
		defer sshListener.Close()
		sshServer, err = bruecke.NewSSHServer(cfg, store, roots, remoteSubnets, logger)
		if err != nil {
			logger.Fatalf("ssh: %v", err)
		}
		defer sshServer.Close()
	}
	app := bruecke.NewServer(cfg, bruecke.ServerDependencies{
		SSH:           sshServer,
		Clients:       store,
		WireGuard:     wg,
		Roots:         roots,
		Settings:      settings,
		RemoteSubnets: remoteSubnets,
		RemoteRuntime: remoteRuntime,
		Logger:        logger,
	})
	httpServer := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           app.Routes(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	var acmeHTTPServer *http.Server
	if cfg.TLSTerminate {
		if err := os.MkdirAll(cfg.TLSCacheDir, 0o700); err != nil {
			logger.Fatalf("tls cache dir: %v", err)
		}
		logger.Printf("bruecke ACME hostname %s", cfg.TLSHostname)
		manager := &autocert.Manager{
			Prompt:     autocert.AcceptTOS,
			Cache:      autocert.DirCache(cfg.TLSCacheDir),
			HostPolicy: autocert.HostWhitelist(cfg.TLSHostname),
		}
		tlsConfig := manager.TLSConfig()
		tlsConfig.MinVersion = tls.VersionTLS12
		getCertificate := tlsConfig.GetCertificate
		tlsConfig.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if hello.ServerName == "" {
				copy := *hello
				copy.ServerName = cfg.TLSHostname
				hello = &copy
			}
			return getCertificate(hello)
		}
		httpServer.TLSConfig = tlsConfig
		acmeHTTPServer = &http.Server{
			Addr: cfg.ACMEHTTPAddr,
			Handler: manager.HTTPHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, "https://"+r.Host+r.URL.RequestURI(), http.StatusMovedPermanently)
			})),
			ReadHeaderTimeout: 10 * time.Second,
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if sshServer != nil {
		go func() {
			logger.Printf("bruecke SSH jump host listening on %s", cfg.SSHAddr)
			if err := sshServer.Serve(sshListener); err != nil && !errors.Is(err, net.ErrClosed) {
				logger.Printf("ssh server: %v", err)
				stop()
			}
		}()
	}

	go func() {
		<-ctx.Done()
		if sshServer != nil {
			_ = sshServer.Close()
		}
		remoteShutdownCtx, remoteCancel := context.WithTimeout(context.Background(), 10*time.Second)
		remoteRuntime.StopAll(remoteShutdownCtx)
		remoteCancel()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutdownCtx)
		if acmeHTTPServer != nil {
			_ = acmeHTTPServer.Shutdown(shutdownCtx)
		}
	}()
	if acmeHTTPServer != nil {
		go func() {
			logger.Printf("bruecke ACME HTTP listening on %s", cfg.ACMEHTTPAddr)
			err := acmeHTTPServer.ListenAndServe()
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				logger.Printf("acme http server: %v", err)
			}
		}()
	}

	logger.Printf("bruecke listening on %s", cfg.HTTPAddr)
	if cfg.TLSTerminate {
		listener, err := tls.Listen("tcp", cfg.HTTPAddr, httpServer.TLSConfig)
		if err != nil {
			logger.Fatalf("tls listen: %v", err)
		}
		defer listener.Close()
		err = httpServer.Serve(listener)
	} else {
		err = httpServer.ListenAndServe()
	}
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Fatalf("server: %v", err)
	}
}
