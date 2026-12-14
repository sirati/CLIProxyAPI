package auth

import (
	"context"
	"maps"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	// AuthKindPeer marks a virtual credential backed by a linked peer CLIProxyAPI instance.
	AuthKindPeer = "peer"

	// PeerExecutorIdentifier is the ProviderExecutor.Identifier() used to dispatch peer auths.
	PeerExecutorIdentifier = "peer"

	AttributePeerID             = "peer_id"
	AttributePeerName           = "peer_name"
	AttributePeerURL            = "peer_url"
	AttributePeerToken          = "peer_token"
	AttributePeerCanonicalID    = "peer_canonical_id"
	AttributePeerOriginServerID = "peer_origin_server_id"
	AttributePeerRouteID        = "peer_route_id"
	AttributePeerHops           = "peer_hops"
	AttributePeerPath           = "peer_path"
	AttributePeerMode           = "peer_mode"
	AttributePeerProxyURL       = "peer_proxy_url"
	AttributePeerRoutingStopped = "peer_routing_stopped"
)

// IsPeer reports whether a represents a virtual account backed by a linked peer proxy.
func (a *Auth) IsPeer() bool {
	if a == nil {
		return false
	}
	if strings.EqualFold(authAttribute(a, AttributeAuthKind), AuthKindPeer) {
		return true
	}
	return authAttribute(a, AttributePeerID) != "" && authAttribute(a, AttributePeerURL) != ""
}

// PeerID returns the direct outbound peer identifier for a peer-backed auth.
func (a *Auth) PeerID() string {
	return authAttribute(a, AttributePeerID)
}

// PeerName returns the human-readable peer display name.
func (a *Auth) PeerName() string {
	if name := authAttribute(a, AttributePeerName); name != "" {
		return name
	}
	return a.PeerID()
}

// PeerURL returns the base URL of the direct peer serving this auth.
func (a *Auth) PeerURL() string {
	return authAttribute(a, AttributePeerURL)
}

// PeerToken returns the peer bearer token used to call the direct peer.
func (a *Auth) PeerToken() string {
	return authAttribute(a, AttributePeerToken)
}

// PeerCanonicalID returns the origin-scoped canonical account identifier.
func (a *Auth) PeerCanonicalID() string {
	return authAttribute(a, AttributePeerCanonicalID)
}

// PeerOriginServerID returns the server UUID of the final egress proxy owning this credential.
func (a *Auth) PeerOriginServerID() string {
	return authAttribute(a, AttributePeerOriginServerID)
}

// PeerRouteID returns the opaque route handle passed to the direct peer in X-CPA-Peer-Target.
func (a *Auth) PeerRouteID() string {
	return authAttribute(a, AttributePeerRouteID)
}

// PeerHops returns the hop count to the origin proxy (0 for local auths).
func (a *Auth) PeerHops() int {
	if !a.IsPeer() {
		return 0
	}
	hops, err := strconv.Atoi(authAttribute(a, AttributePeerHops))
	if err != nil || hops <= 0 {
		return 1
	}
	return hops
}

// PeerPath returns the ordered hop path of server IDs from origin to direct peer.
func (a *Auth) PeerPath() []string {
	raw := authAttribute(a, AttributePeerPath)
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

// PeerMode returns the active peer coordination mode ("side-channel", "side-channel-poll", or "native-fallback").
func (a *Auth) PeerMode() string {
	return authAttribute(a, AttributePeerMode)
}

// PeerRoutingStopped reports whether the origin peer marked this account as routing-stopped
// (for example use-once retired or Claude subscription lapsed).
func PeerRoutingStopped(a *Auth) bool {
	return a != nil && a.IsPeer() && strings.EqualFold(authAttribute(a, AttributePeerRoutingStopped), "true")
}

// PeerScope restricts request selection on inbound peer calls to the accounts
// explicitly exposed to that peer, and enforces data-plane loop prevention.
type PeerScope struct {
	PeerID         string
	AllowedAuthIDs map[string]struct{}
	TraversedPath  []string
	HopLimit       int
}

type peerScopeContextKey struct{}

// WithPeerScope attaches an inbound peer authorization and loop-guard scope to ctx.
func WithPeerScope(ctx context.Context, scope *PeerScope) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if scope == nil {
		return ctx
	}
	return context.WithValue(ctx, peerScopeContextKey{}, scope)
}

// PeerScopeFromContext returns the inbound peer scope attached to ctx, if any.
func PeerScopeFromContext(ctx context.Context) *PeerScope {
	if ctx == nil {
		return nil
	}
	scope, _ := ctx.Value(peerScopeContextKey{}).(*PeerScope)
	return scope
}

func hasPeerScope(ctx context.Context) bool {
	return PeerScopeFromContext(ctx) != nil
}

// AllowsAuth reports whether candidate may serve a request carrying this peer scope.
func (s *PeerScope) AllowsAuth(candidate *Auth) bool {
	if s == nil {
		return true
	}
	if candidate == nil {
		return false
	}
	if s.AllowedAuthIDs != nil {
		if _, ok := s.AllowedAuthIDs[candidate.ID]; !ok {
			return false
		}
	}
	if candidate.IsPeer() {
		if s.HopLimit <= 0 {
			return false
		}
		if len(s.TraversedPath) > 0 {
			traversed := make(map[string]struct{}, len(s.TraversedPath))
			for _, id := range s.TraversedPath {
				if trimmed := strings.TrimSpace(id); trimmed != "" {
					traversed[trimmed] = struct{}{}
				}
			}
			if origin := candidate.PeerOriginServerID(); origin != "" {
				if _, seen := traversed[origin]; seen {
					return false
				}
			}
			for _, hop := range candidate.PeerPath() {
				if _, seen := traversed[hop]; seen {
					return false
				}
			}
		}
	}
	return true
}

// PeerModelBackoffSnapshot captures per-model cooldown state for side-channel propagation.
type PeerModelBackoffSnapshot struct {
	Until         time.Time
	QuotaExceeded bool
	Reason        string
	StatusCode    int
}

// PeerBackoffSnapshot captures authoritative backoff state for an auth record.
type PeerBackoffSnapshot struct {
	AuthCooldownUntil time.Time
	QuotaExceeded     bool
	Reason            string
	StatusCode        int
	OutageUntil       time.Time
	CodexPausedUntil  time.Time
	Models            map[string]PeerModelBackoffSnapshot
}

// SnapshotAuthBackoff extracts active cooldown, outage, and Codex pacing backoff state for authID.
func (m *Manager) SnapshotAuthBackoff(authID string, now time.Time) PeerBackoffSnapshot {
	var snap PeerBackoffSnapshot
	if m == nil || strings.TrimSpace(authID) == "" {
		return snap
	}
	if now.IsZero() {
		now = time.Now()
	}

	m.mu.RLock()
	a := m.auths[authID]
	if a != nil {
		if a.Quota.Exceeded && a.Quota.NextRecoverAt.After(now) {
			snap.QuotaExceeded = true
			snap.AuthCooldownUntil = a.Quota.NextRecoverAt
			snap.Reason = a.Quota.Reason
		}
		if a.NextRetryAfter.After(now) && a.NextRetryAfter.After(snap.AuthCooldownUntil) {
			snap.AuthCooldownUntil = a.NextRetryAfter
		}
		if a.LastError != nil {
			snap.StatusCode = a.LastError.HTTPStatus
			if snap.Reason == "" {
				snap.Reason = a.LastError.Code
			}
		}
		if len(a.ModelStates) > 0 {
			for model, st := range a.ModelStates {
				if st == nil {
					continue
				}
				var until time.Time
				if st.Quota.Exceeded && st.Quota.NextRecoverAt.After(now) {
					until = st.Quota.NextRecoverAt
				}
				if st.NextRetryAfter.After(now) && st.NextRetryAfter.After(until) {
					until = st.NextRetryAfter
				}
				if until.IsZero() {
					continue
				}
				if snap.Models == nil {
					snap.Models = make(map[string]PeerModelBackoffSnapshot)
				}
				ms := PeerModelBackoffSnapshot{
					Until:         until,
					QuotaExceeded: st.Quota.Exceeded,
					Reason:        st.Quota.Reason,
				}
				if st.LastError != nil {
					ms.StatusCode = st.LastError.HTTPStatus
					if ms.Reason == "" {
						ms.Reason = st.LastError.Code
					}
				}
				snap.Models[model] = ms
			}
		}
	}
	m.mu.RUnlock()

	// Include active outage gate deadlines for this auth.
	gates := m.outageGates()
	gates.mu.Lock()
	for key, g := range gates.gates {
		if g == nil || g.interval <= 0 || !g.nextAt.After(now) {
			continue
		}
		gateAuthID, gateModel, _ := strings.Cut(key, "\x00")
		if gateAuthID != authID {
			continue
		}
		if g.nextAt.After(snap.OutageUntil) {
			snap.OutageUntil = g.nextAt
		}
		if gateModel != "" {
			if snap.Models == nil {
				snap.Models = make(map[string]PeerModelBackoffSnapshot)
			}
			existing := snap.Models[gateModel]
			if g.nextAt.After(existing.Until) {
				existing.Until = g.nextAt
				if existing.Reason == "" {
					existing.Reason = "outage"
				}
				snap.Models[gateModel] = existing
			}
		}
	}
	gates.mu.Unlock()

	// Include active Codex burst-throttle pause deadline for this auth.
	ct := m.codexThrottle()
	ct.mu.Lock()
	if p := ct.paces[authID]; p != nil && p.pausedUntil.After(now) {
		snap.CodexPausedUntil = p.pausedUntil
	}
	ct.mu.Unlock()

	return snap
}

// PeerQuotaUpdate carries synced quota metadata from a peer side-channel.
type PeerQuotaUpdate struct {
	Signals        map[string]string
	Exhausted      bool
	RoutingStopped bool
}

// PeerBackoffUpdate carries synced egress backoff state from a peer side-channel.
type PeerBackoffUpdate struct {
	AuthCooldownUntil time.Time
	QuotaExceeded     bool
	Reason            string
	StatusCode        int
	Models            map[string]PeerModelBackoffSnapshot
}

// ApplyPeerState synchronizes egress quota and backoff state onto a virtual peer auth.
// It updates in-memory runtime state without disk persistence and refreshes the scheduler.
func (m *Manager) ApplyPeerState(authID string, quota *PeerQuotaUpdate, backoff *PeerBackoffUpdate, now time.Time) bool {
	if m == nil || strings.TrimSpace(authID) == "" {
		return false
	}
	if now.IsZero() {
		now = time.Now()
	}

	changed := false
	var updatedSnapshot *Auth

	m.mu.Lock()
	a := m.auths[authID]
	if a == nil || !a.IsPeer() {
		m.mu.Unlock()
		return false
	}

	if quota != nil {
		if len(quota.Signals) > 0 {
			if a.Quota.Signals == nil {
				a.Quota.Signals = make(map[string]string, len(quota.Signals))
			}
			for k, v := range quota.Signals {
				if a.Quota.Signals[k] != v {
					a.Quota.Signals[k] = v
					changed = true
				}
			}
		}
		if a.Attributes == nil {
			a.Attributes = make(map[string]string)
		}
		prevStopped := strings.EqualFold(a.Attributes[AttributePeerRoutingStopped], "true")
		if prevStopped != quota.RoutingStopped {
			if quota.RoutingStopped {
				a.Attributes[AttributePeerRoutingStopped] = "true"
			} else {
				delete(a.Attributes, AttributePeerRoutingStopped)
			}
			changed = true
		}
	}

	if backoff != nil {
		// Apply authoritative auth-level cooldown/backoff from egress.
		if backoff.AuthCooldownUntil.After(now) {
			if !a.NextRetryAfter.Equal(backoff.AuthCooldownUntil) || a.Quota.Exceeded != backoff.QuotaExceeded || !a.Unavailable {
				a.NextRetryAfter = backoff.AuthCooldownUntil
				a.Unavailable = true
				a.Quota.Exceeded = backoff.QuotaExceeded
				a.Quota.NextRecoverAt = backoff.AuthCooldownUntil
				if backoff.Reason != "" {
					a.Quota.Reason = backoff.Reason
					a.StatusMessage = backoff.Reason
				}
				if backoff.StatusCode > 0 {
					a.LastError = &Error{
						Code:       backoff.Reason,
						Message:    backoff.Reason,
						HTTPStatus: backoff.StatusCode,
					}
				}
				changed = true
			}
		} else {
			// Clear expired or lifted egress auth-level cooldown.
			if a.Quota.Exceeded || !a.NextRetryAfter.IsZero() || a.Unavailable {
				a.Quota.Exceeded = false
				a.Quota.NextRecoverAt = time.Time{}
				a.Quota.Reason = ""
				a.NextRetryAfter = time.Time{}
				a.Unavailable = false
				a.Status = StatusActive
				a.StatusMessage = ""
				changed = true
			}
		}

		// Reconcile per-model cooldowns from egress.
		activeModels := make(map[string]struct{}, len(backoff.Models))
		for model, mb := range backoff.Models {
			if !mb.Until.After(now) {
				continue
			}
			modelKey := canonicalModelKey(model)
			if modelKey == "" {
				continue
			}
			activeModels[modelKey] = struct{}{}
			st := ensureModelState(a, modelKey)
			if !st.NextRetryAfter.Equal(mb.Until) || st.Quota.Exceeded != mb.QuotaExceeded || !st.Unavailable {
				st.Unavailable = true
				st.Status = StatusError
				st.NextRetryAfter = mb.Until
				st.Quota.Exceeded = mb.QuotaExceeded
				st.Quota.NextRecoverAt = mb.Until
				st.Quota.Reason = mb.Reason
				st.StatusMessage = mb.Reason
				if mb.StatusCode > 0 {
					st.LastError = &Error{
						Code:       mb.Reason,
						Message:    mb.Reason,
						HTTPStatus: mb.StatusCode,
					}
				}
				st.UpdatedAt = now
				changed = true
			}
		}
		for modelKey, st := range a.ModelStates {
			if st == nil {
				continue
			}
			if _, stillActive := activeModels[modelKey]; !stillActive && (st.Unavailable || st.Quota.Exceeded || !st.NextRetryAfter.IsZero()) {
				resetModelState(st, now)
				changed = true
			}
		}
	}

	if changed {
		a.Generation++
		a.UpdatedAt = now
		updatedSnapshot = a.Clone()
	}
	m.mu.Unlock()

	if changed {
		m.syncScheduler()
		if updatedSnapshot != nil && m.hook != nil {
			m.hook.OnAuthUpdated(context.Background(), updatedSnapshot)
		}
	}
	return changed
}

// PeerSessionBinding captures a session-to-auth affinity entry for peer side-channel sharing.
type PeerSessionBinding struct {
	SessionKey string
	AuthID     string
	Provider   string
	ExpiresAt  time.Time
}

// ExportPeerSessionBindings returns active explicit session bindings for auth IDs in allowedAuthIDs.
func (m *Manager) ExportPeerSessionBindings(allowedAuthIDs map[string]struct{}, limit int, now time.Time) []PeerSessionBinding {
	if m == nil || len(allowedAuthIDs) == 0 {
		return nil
	}
	if limit <= 0 {
		limit = 256
	}
	if now.IsZero() {
		now = time.Now()
	}

	m.mu.RLock()
	affinity, _ := m.selector.(*SessionAffinitySelector)
	m.mu.RUnlock()
	if affinity == nil || affinity.cache == nil {
		return nil
	}

	cache := affinity.cache
	cache.mu.RLock()
	defer cache.mu.RUnlock()

	out := make([]PeerSessionBinding, 0, min(len(cache.entries), limit))
	for key, entry := range cache.entries {
		if len(out) >= limit {
			break
		}
		if entry.authID == "" || !entry.expiresAt.After(now) {
			continue
		}
		if _, allowed := allowedAuthIDs[entry.authID]; !allowed {
			continue
		}
		out = append(out, PeerSessionBinding{
			SessionKey: key,
			AuthID:     entry.authID,
			Provider:   entry.binding.provider,
			ExpiresAt:  entry.expiresAt,
		})
	}
	return out
}

// ImportPeerSessionBinding installs a remote session-affinity hint into the local SessionCache
// when that session key is not already bound to an active local entry.
func (m *Manager) ImportPeerSessionBinding(sessionKey, targetAuthID string, expiresAt time.Time, now time.Time) bool {
	if m == nil || strings.TrimSpace(sessionKey) == "" || strings.TrimSpace(targetAuthID) == "" {
		return false
	}
	if now.IsZero() {
		now = time.Now()
	}
	if !expiresAt.IsZero() && !expiresAt.After(now) {
		return false
	}

	m.mu.RLock()
	affinity, _ := m.selector.(*SessionAffinitySelector)
	_, authExists := m.auths[targetAuthID]
	m.mu.RUnlock()
	if !authExists || affinity == nil || affinity.cache == nil {
		return false
	}

	cache := affinity.cache
	cache.mu.Lock()
	defer cache.mu.Unlock()
	cache.ensureInitializedLocked()

	if existing, ok := cache.entries[sessionKey]; ok && existing.expiresAt.After(now) {
		// Preserve an existing live binding unless it already points at the same auth.
		if existing.authID != targetAuthID {
			return false
		}
		if expiresAt.After(existing.expiresAt) {
			existing.expiresAt = expiresAt
			cache.entries[sessionKey] = existing
			return true
		}
		return false
	}

	exp := expiresAt
	if exp.IsZero() {
		exp = now.Add(cache.ttl)
	}
	cache.entries[sessionKey] = sessionEntry{
		authID:    targetAuthID,
		expiresAt: exp,
	}
	return true
}

// executorForAuthLocked resolves the ProviderExecutor that executes requests for auth.
// Peer-backed auths always dispatch to the registered "peer" executor while preserving
// their logical provider for scheduling, quota comparison, and model registration.
func (m *Manager) executorForAuthLocked(a *Auth, fallbackProvider string) (ProviderExecutor, bool) {
	if a != nil && a.IsPeer() {
		return m.executorLocked(PeerExecutorIdentifier)
	}
	return m.executorLocked(fallbackProvider)
}

func (m *Manager) executorForAuth(a *Auth, fallbackProvider string) (ProviderExecutor, bool) {
	if m == nil {
		return nil, false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.executorForAuthLocked(a, fallbackProvider)
}

// hasExecutorForProviderOrPeerLocked reports whether provider has either a registered
// native executor or a peer executor serving at least one auth for that provider.
func (m *Manager) hasExecutorForProviderOrPeerLocked(provider string) bool {
	if _, ok := m.executorLocked(provider); ok {
		return true
	}
	if _, okPeer := m.executorLocked(PeerExecutorIdentifier); !okPeer {
		return false
	}
	target := canonicalSchedulingProvider(provider)
	for _, a := range m.auths {
		if a != nil && a.IsPeer() && !isAuthDisabled(a) && canonicalSchedulingProvider(executorKeyFromAuth(a)) == target {
			return true
		}
	}
	return false
}

// ClonePeerQuotaSignals returns a copy of auth's quota signals map.
func ClonePeerQuotaSignals(a *Auth) map[string]string {
	if a == nil || len(a.Quota.Signals) == 0 {
		return nil
	}
	return maps.Clone(a.Quota.Signals)
}

// PeerResponseStatusCode extracts HTTP status code from a Manager error for peer propagation.
func PeerResponseStatusCode(err error) int {
	return statusCodeFromResult(&Error{Message: err.Error()})
}

// PeerLoopDetectedError returns an HTTP 508 Loop Detected error when a peer forwarding cycle is detected.
func PeerLoopDetectedError(msg string) *Error {
	if strings.TrimSpace(msg) == "" {
		msg = "peer routing loop detected"
	}
	return &Error{
		Code:       "peer_loop_detected",
		Message:    msg,
		HTTPStatus: http.StatusLoopDetected,
	}
}
