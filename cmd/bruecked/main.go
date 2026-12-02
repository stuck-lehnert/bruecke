package main

import (
	"context"
	"crypto/tls"
	"errors"
	"log"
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

	socket := os.Getenv("BRUECKE_NETWORK_SOCKET")
	if socket == "" {
		socket = "/run/bruecke/control.sock"
	}
	if len(os.Args) > 2 {
		logger.Fatal("usage: bruecked [standalone|management|wireguard|network-ready|management-ready]")
	}
	mode := "standalone"
	if len(os.Args) == 2 {
		mode = os.Args[1]
	}
	switch mode {
	case "wireguard":
		if err := runNetwork(cfg, socket, logger); err != nil {
			logger.Fatal(err)
		}
		return
	case "network-ready":
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := bruecke.NewNetworkControlClient(socket, logger).Ready(ctx); err != nil {
			logger.Fatal(err)
		}
		return
	case "management-ready":
		if err := probeManagement(cfg.HTTPAddr); err != nil {
			logger.Fatal(err)
		}
		return
	case "management", "standalone":
	default:
		logger.Fatalf("unknown mode %q", mode)
	}

	var control *bruecke.NetworkControlClient
	if mode == "management" {
		control = bruecke.NewNetworkControlClient(socket, logger)
		if err := waitForNetwork(control); err != nil {
			logger.Fatal(err)
		}
	}
	state, err := bruecke.OpenServiceState(cfg)
	if err != nil {
		logger.Fatal(err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var wg bruecke.WireGuard
	var remote bruecke.RemoteSubnetSyncer
	var ssh bruecke.SSHSessions
	if control != nil {
		wg, remote = control, bruecke.RemoteNetworkControl{Client: control}
		if cfg.SSHEnabled {
			ssh = control
		}
	} else {
		runtime, err := startNetwork(cfg, state, nil, logger)
		if err != nil {
			logger.Fatal(err)
		}
		defer runtime.close()
		wg, remote = runtime.wg, runtime.remote
		if runtime.ssh != nil {
			ssh = runtime.ssh
			go func() {
				select {
				case err := <-runtime.sshErr:
					logger.Print(err)
					stop()
				case <-ctx.Done():
				}
			}()
		}
	}

	app := bruecke.NewServer(cfg, bruecke.ServerDependencies{
		SSH:           ssh,
		Clients:       state.Clients,
		WireGuard:     wg,
		Roots:         state.Roots,
		Settings:      state.Settings,
		RemoteSubnets: state.Remote,
		RemoteRuntime: remote,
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

	go func() {
		<-ctx.Done()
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
