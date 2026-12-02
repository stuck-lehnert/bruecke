package bruecke

import (
	"errors"
	"net/http"
)

func (s *Server) handleAdminOutboundVPNs(w http.ResponseWriter, r *http.Request) {
	if s.roots == nil {
		http.Error(w, "domain store is not configured", http.StatusServiceUnavailable)
		return
	}

	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string][]outboundVPNInfo{"outbound_vpns": s.roots.OutboundVPNs()})
	case http.MethodPost:
		var req struct {
			Name   string `json:"name"`
			Config string `json:"config"`
		}
		if err := decodeJSON(w, r, &req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		vpn, err := s.roots.AddOutboundVPN(req.Name, req.Config)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeJSON(w, http.StatusCreated, vpn)
	default:
		methodNotAllowed(w, http.MethodGet+", "+http.MethodPost)
	}
}

func (s *Server) handleAdminOutboundVPN(w http.ResponseWriter, r *http.Request) {
	if s.roots == nil {
		http.Error(w, "domain store is not configured", http.StatusServiceUnavailable)
		return
	}

	s.domainPolicyMu.Lock()
	defer s.domainPolicyMu.Unlock()

	id := r.PathValue("id")
	usedByClient := false
	if s.store != nil {
		for _, client := range s.store.Clients() {
			if id == client.OutboundVPNID {
				usedByClient = true
				break
			}
		}
	}

	switch r.Method {
	case http.MethodPatch:
		var req struct {
			Name   *string `json:"name"`
			Config *string `json:"config"`
		}
		if err := decodeJSON(w, r, &req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		vpn, apply, err := s.roots.UpdateOutboundVPN(id, req.Name, req.Config)
		if err != nil {
			writeOutboundVPNError(w, err)
			return
		}
		if apply || (usedByClient && req.Config != nil) {
			if err := s.syncDomainAccess(r.Context()); err != nil {
				http.Error(w, "outbound VPN saved, but applying routing failed", http.StatusInternalServerError)
				return
			}
		}
		writeJSON(w, http.StatusOK, vpn)
	case http.MethodDelete:
		if usedByClient {
			writeOutboundVPNError(w, ErrOutboundVPNInUse)
			return
		}
		if err := s.roots.DeleteOutboundVPN(id); err != nil {
			writeOutboundVPNError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		methodNotAllowed(w, http.MethodPatch+", "+http.MethodDelete)
	}
}

func writeOutboundVPNError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrOutboundVPNNotFound):
		http.Error(w, err.Error(), http.StatusNotFound)
	case errors.Is(err, ErrOutboundVPNInUse):
		http.Error(w, err.Error(), http.StatusConflict)
	default:
		http.Error(w, err.Error(), http.StatusBadRequest)
	}
}
