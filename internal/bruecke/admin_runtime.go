package bruecke

import (
	"context"
	"net/http"
)

func (s *Server) syncDomainAccess(ctx context.Context) error {
	if s.wg == nil || s.roots == nil {
		return nil
	}

	domains := s.domains()
	settings, err := domainInterfaceSettings(domains, s.baseVPNSettings())
	if err != nil {
		return err
	}
	return s.wg.ApplyDomainAccess(ctx, settings, domains, s.domainPolicyClients())
}

func (s *Server) domainPolicyClients() []Client {
	if s.store == nil {
		return nil
	}
	clients := s.store.Clients()
	if s.roots != nil {
		return s.roots.ResolveClientOutboundVPNs(clients)
	}
	return clients
}

func (s *Server) applyDomainAccess(w http.ResponseWriter, r *http.Request) bool {
	if err := s.syncDomainAccess(r.Context()); err != nil {
		if s.logger != nil {
			s.logger.Printf("domain access sync failed: %v", err)
		}
		http.Error(w, "domain access apply failed", http.StatusInternalServerError)
		return false
	}
	return true
}

func (s *Server) syncRemoteRuntime(ctx context.Context) error {
	if s.remoteRuntime == nil || s.remote == nil || s.store == nil {
		return nil
	}
	return s.remoteRuntime.Sync(ctx, s.remote.Specs(), s.store.Clients())
}

func (s *Server) applyRemoteRuntime(w http.ResponseWriter, r *http.Request) bool {
	if err := s.syncRemoteRuntime(r.Context()); err != nil {
		if s.logger != nil {
			s.logger.Printf("remote subnet sync failed: %v", err)
		}
		http.Error(w, "remote subnet apply failed", http.StatusInternalServerError)
		return false
	}
	return true
}
