package authorize

import (
	"fmt"
	"net/http"
	"net/http/httptest"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/statecas"
)

// RouteInspectStatus describes the expected and last observed Envoy route
// generation for one configured route (no secrets or user identities).
type RouteInspectStatus struct {
	RouteID          string `json:"route_id"`
	From             string `json:"from"`
	ExpectedRouteGen uint64 `json:"expected_route_gen"`
	ObservedRouteGen uint64 `json:"observed_route_gen,omitempty"`
	Drifted          bool   `json:"drifted"`
}

// InspectStatus is the non-secret diagnostic payload served over the local
// 0600 Unix socket for `pomerium inspect -o json`.
type InspectStatus struct {
	ConfigHash    string                      `json:"config_hash"`
	Blocked       bool                        `json:"blocked"`
	BlockedReason string                      `json:"blocked_reason,omitempty"`
	Routes        []RouteInspectStatus        `json:"routes,omitempty"`
	Revocations   *statecas.RevocationStatus  `json:"revocations,omitempty"`
	SessionCache  *statecas.SessionCacheStats `json:"session_cache,omitempty"`
}

func (a *Authorize) recordObservedRouteGen(routeID string, gen uint64) {
	if routeID == "" || gen == 0 {
		return
	}
	a.routeObsMu.Lock()
	if a.lastRouteGen == nil {
		a.lastRouteGen = map[string]uint64{}
	}
	a.lastRouteGen[routeID] = gen
	a.routeObsMu.Unlock()
}

// Inspect returns non-secret operational diagnostics for `pomerium inspect -o json`.
func (a *Authorize) Inspect() InspectStatus {
	st := a.state.Load()
	out := InspectStatus{}
	if st != nil && st.cfg != nil && st.cfg.Options != nil {
		out.ConfigHash = fmt.Sprintf("%x", st.cfg.Checksum())
		a.routeObsMu.RLock()
		for p := range st.cfg.Options.GetAllPolicies() {
			id, _ := p.RouteID()
			expected := p.Checksum()
			obs := a.lastRouteGen[id]
			out.Routes = append(out.Routes, RouteInspectStatus{
				RouteID:          id,
				From:             p.From,
				ExpectedRouteGen: expected,
				ObservedRouteGen: obs,
				Drifted:          obs != 0 && obs != expected,
			})
		}
		a.routeObsMu.RUnlock()
	}
	if a.revocations != nil {
		rs := a.revocations.Status()
		out.Revocations = &rs
		if !rs.Initialized {
			out.Blocked = true
			out.BlockedReason = "revocation list initial sync incomplete"
		} else if rs.ContainmentLatched {
			out.Blocked = true
			out.BlockedReason = rs.ContainmentReason
		} else if rs.Stale {
			out.Blocked = true
			out.BlockedReason = rs.StaleReason
		}
	}
	if a.sessions != nil {
		cs := a.sessions.Stats()
		out.SessionCache = &cs
	}
	return out
}

// clearHandleHeaders produces Set-Cookie headers that clear the session handle
// cookie when a session is confirmed invalid, expired, or revoked.
func clearHandleHeaders(store *config.SessionStore) http.Header {
	if store == nil {
		return nil
	}
	rec := httptest.NewRecorder()
	store.ClearSessionHandle(rec)
	if len(rec.Header()) == 0 {
		return nil
	}
	return rec.Header()
}
