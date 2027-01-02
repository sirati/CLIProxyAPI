package auth

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/antigravityrelay"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	cliproxysession "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/session"
)

// A passthrough request (Options.Passthrough) is a raw client request that the
// selected executor forwards unchanged. It runs through Execute or
// ExecuteStream like any other request: credential selection with the
// configured strategy and weights, session affinity, cooldowns and
// MarkResult, retry rounds and failover, the outage gate, refresh after a
// 401, and usage records. The differences are few and all follow from the
// client speaking the upstream protocol itself:
//
//   - the requested model is not checked against the model registry, because
//     the client, not the proxy's catalog, decides which models exist;
//   - model aliases, model pools and the credits fallback, which would change
//     the request, do not apply;
//   - the session-affinity binding is kept per session, not per session and
//     model, so every call of one client session (including calls that name no
//     model) stays on one credential and moves together on failover;
//   - a terminal account error (TOS_VIOLATION, VALIDATION_REQUIRED) does not
//     move the session: its binding stays on the suspended credential and its
//     later calls are refused locally (refuseSuspendedPassthroughSession);
//   - a quota 429 (QUOTA_EXHAUSTED) fails the call over to another credential
//     and moves the session, as often as quota runs out. For translated
//     Antigravity requests the proxy stops the request on such a 429 and
//     refuses a second move of a session, because it ties thought signatures
//     to one account; the client keeps its own conversation state, so neither
//     applies to its calls (isRelayedQuotaAnswer and the session-affinity
//     selector's bound-credential branch).

type passthroughContextKey struct{}

// isRelayedQuotaAnswer reports whether err is a genuine quota 429 answer of a
// passthrough call, which fails over to another credential instead of stopping
// the request like a translated Antigravity request. Fingerprint-like bare 429s,
// local limits, network quarantines and explicit request stops never fail over.
func isRelayedQuotaAnswer(err error) bool {
	var relayed cliproxyexecutor.UpstreamResponseError
	if !errors.As(err, &relayed) || statusCodeFromError(err) != http.StatusTooManyRequests {
		return false
	}
	if IsRequestStopError(err) {
		return false
	}
	var classified interface{ RiskClass() string }
	if errors.As(err, &classified) {
		switch classified.RiskClass() {
		case "fingerprint_429", "local_limit", "network_quarantine", "network_location":
			return false
		}
	}
	return true
}

func withPassthrough(ctx context.Context, opts cliproxyexecutor.Options) context.Context {
	if opts.Passthrough == nil {
		return ctx
	}
	return context.WithValue(ctx, passthroughContextKey{}, true)
}

// isPassthroughRequest reports whether ctx belongs to a passthrough request.
func isPassthroughRequest(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	passthrough, _ := ctx.Value(passthroughContextKey{}).(bool)
	return passthrough
}

// authServesRouteModel is authSupportsRouteModel for a request: a passthrough
// request may name any model, except Antigravity credentials whose observed
// fetchAvailableModels catalog explicitly omits routeModel (for example, free-
// tier accounts when a paid-only model is requested).
func (m *Manager) authServesRouteModel(ctx context.Context, registryRef *registry.ModelRegistry, auth *Auth, routeModel string) bool {
	if isPassthroughRequest(ctx) {
		if auth != nil && strings.TrimSpace(routeModel) != "" &&
			strings.EqualFold(strings.TrimSpace(auth.Provider), antigravityRelayProvider) {
			if supported, known := antigravityrelay.SupportsModel(auth.ID, routeModel); known && !supported {
				return false
			}
		}
		return true
	}
	return m.authSupportsRouteModel(registryRef, auth, routeModel)
}

// passthroughExecutionModels is the single execution model of a passthrough
// attempt: the routed model as the client named it, without aliases or pools.
func passthroughExecutionModels(routeModel string) ([]string, bool, OAuthModelAliasResult) {
	return []string{routeModel}, false, OAuthModelAliasResult{}
}

// sessionAffinityModelKey is the model part of a session-affinity binding
// key. A passthrough session binds once for all of its calls, whatever model
// they name; availability still honors model-level cooldowns of the model.
func sessionAffinityModelKey(model string, opts cliproxyexecutor.Options) string {
	if opts.Passthrough != nil {
		return ""
	}
	return canonicalModelKey(model)
}

// passthroughSuspendedSessionError refuses a call of a passthrough session
// whose credential a terminal account error (TOS_VIOLATION or
// VALIDATION_REQUIRED) disabled. Moving the session to another account would
// spread the traffic pattern that got the first one suspended across the pool
// (issue #7768), so the session stays bound to its credential and its calls
// stop here, without an upstream call, until an operator re-enables the
// credential or the binding lapses.
type passthroughSuspendedSessionError struct{ message string }

func (e *passthroughSuspendedSessionError) Error() string            { return e.message }
func (e *passthroughSuspendedSessionError) StatusCode() int          { return http.StatusForbidden }
func (e *passthroughSuspendedSessionError) IsRequestStop() bool      { return true }
func (e *passthroughSuspendedSessionError) IsRequestScoped() bool    { return true }
func (e *passthroughSuspendedSessionError) IsCredentialScoped() bool { return false }
func (e *passthroughSuspendedSessionError) ErrorCode() string {
	return "session_credential_suspended"
}

// passthroughSessionKey returns the bounded explicit session identity of a
// passthrough request, or "".
func passthroughSessionKey(opts cliproxyexecutor.Options) string {
	primaryID, _, _ := extractExplicitSessionIDsWithAliases(opts.Headers, nil, nil)
	if primaryID == "" {
		return ""
	}
	return cliproxysession.BoundSessionIdentity(primaryID)
}

func passthroughConversationIDs(pt *cliproxyexecutor.PassthroughRequest) (cascadeID, rootCascadeID, sessionID string) {
	if pt == nil {
		return "", "", ""
	}
	if pt.CascadeID != "" || pt.RootCascadeID != "" || pt.SessionID != "" {
		return pt.CascadeID, pt.RootCascadeID, pt.SessionID
	}
	if len(pt.Body) == 0 {
		return "", "", ""
	}
	return antigravityrelay.ExtractConversationIDs(pt.Body)
}

// recordPassthroughSessionState persists active passthrough session bindings
// and terminal-ban tombstones in KV so proxy restarts and restarted agy
// processes keep active sessions sticky and never move a suspended session or
// conversation onto a healthy account.
func (m *Manager) recordPassthroughSessionState(res Result) {
	if res.Options.Passthrough == nil || strings.TrimSpace(res.AuthID) == "" {
		return
	}
	sessionKey := passthroughSessionKey(res.Options)
	cascadeID, rootCascadeID, sessionID := passthroughConversationIDs(res.Options.Passthrough)
	isGenerate := res.Options.Passthrough.API != antigravityrelay.APIUserinfo &&
		antigravityrelay.GenerateMethod(res.Options.Passthrough.Call)
	if res.Success {
		if sessionKey != "" {
			antigravityrelay.RecordSessionBinding(sessionKey, res.AuthID)
		}
		antigravityrelay.RecordConversationBindingIDs(cascadeID, rootCascadeID, sessionID, res.AuthID)
		if isGenerate {
			antigravityrelay.RecordGenerateBindingIDs(sessionKey, cascadeID, rootCascadeID, sessionID, res.AuthID, passthroughNow())
			antigravityrelay.ClearSwitchoverGateIDs(sessionKey, cascadeID, sessionID)
		}
		return
	}
	if keepsPassthroughBinding(res) {
		if sessionKey != "" {
			antigravityrelay.RecordSessionBinding(sessionKey, res.AuthID)
		}
		antigravityrelay.RecordSuspendedSessionIDs(sessionKey, cascadeID, rootCascadeID, sessionID, res.AuthID)
	}
}

var passthroughNow = time.Now

// SetPassthroughNowForTest overrides the clock used by passthrough switchover
// cooldown checks and returns a cleanup callback restoring time.Now.
func SetPassthroughNowForTest(fn func() time.Time) func() {
	prev := passthroughNow
	if fn == nil {
		passthroughNow = time.Now
	} else {
		passthroughNow = fn
	}
	return func() { passthroughNow = prev }
}

// passthroughSwitchoverCooldownError pauses a bound Antigravity relay session
// during its configured switchover cooldown after the bound account exhausts
// quota, reporting the exact switchover/recovery timestamp to the client.
type passthroughSwitchoverCooldownError struct {
	fromAuthID string
	model      string
	readyAt    time.Time
	retryAfter time.Duration
	switching  bool
}

func (e *passthroughSwitchoverCooldownError) Error() string {
	if e.switching {
		return "Antigravity account quota exhausted; switching to another account after cooldown."
	}
	return "Every Antigravity credential of the proxy has exhausted its quota for this call."
}

func (e *passthroughSwitchoverCooldownError) StatusCode() int          { return http.StatusTooManyRequests }
func (e *passthroughSwitchoverCooldownError) IsRequestStop() bool      { return true }
func (e *passthroughSwitchoverCooldownError) IsRequestScoped() bool    { return true }
func (e *passthroughSwitchoverCooldownError) IsCredentialScoped() bool { return false }
func (e *passthroughSwitchoverCooldownError) ErrorCode() string {
	return "antigravity_switchover_cooldown"
}
func (e *passthroughSwitchoverCooldownError) RetryAfter() *time.Duration {
	d := e.retryAfter
	if d <= 0 {
		d = time.Second
	}
	return &d
}
func (e *passthroughSwitchoverCooldownError) RetryAt() time.Time           { return e.readyAt }
func (e *passthroughSwitchoverCooldownError) RecoveryNotBefore() time.Time { return e.readyAt }
func (e *passthroughSwitchoverCooldownError) RecoverySourceAuthID() string { return e.fromAuthID }
func (e *passthroughSwitchoverCooldownError) SwitchoverSwitching() bool    { return e.switching }

// passthroughSwitchoverCooldown enforces relay.switchover-cooldown before a
// bound Antigravity relay session moves from a quota-exhausted credential onto
// another credential. When the cooldown is active (or all alternates are also
// cooling), it returns a 429 error carrying the exact switchover/recovery time
// instead of failing over immediately or exposing the exhausted account's
// longer reset window.
func (m *Manager) passthroughSwitchoverCooldown(ctx context.Context, providers []string, model string, opts cliproxyexecutor.Options, tried map[string]struct{}) error {
	if m == nil || !isPassthroughRequest(ctx) || opts.Passthrough == nil {
		return nil
	}
	if pinnedAuthIDFromMetadata(opts.Metadata) != "" {
		return nil
	}
	cooldown := antigravityrelay.SwitchoverCooldown()
	if cooldown <= 0 {
		return nil
	}
	sessionKey := passthroughSessionKey(opts)
	body := opts.Passthrough.Body
	boundID := ""
	if affinity, ok := m.Selector().(*SessionAffinitySelector); ok && affinity != nil {
		if id, found := affinity.passthroughBoundAuth(providers, opts); found {
			boundID = id
		}
	}
	if boundID == "" && sessionKey != "" {
		boundID = antigravityrelay.LookupSessionBinding(sessionKey)
	}
	if boundID == "" && len(body) > 0 {
		boundID = antigravityrelay.LookupConversationBinding(body)
	}
	boundID = strings.TrimSpace(boundID)
	if boundID == "" {
		return nil
	}

	providerSet := make(map[string]struct{}, len(providers))
	for _, p := range providers {
		if key := canonicalSchedulingProvider(p); key != "" {
			providerSet[key] = struct{}{}
		}
	}

	now := passthroughNow()
	m.mu.RLock()
	defer m.mu.RUnlock()

	boundAuth := m.auths[boundID]
	if boundAuth == nil || boundAuth.Disabled || boundAuth.Status == StatusDisabled || hasTerminalAccountSuspension(boundAuth) {
		return nil
	}
	if _, okProv := providerSet[canonicalSchedulingProvider(executorKeyFromAuth(boundAuth))]; !okProv {
		return nil
	}
	_, triedBound := tried[boundID]
	boundBlocked, _, boundRetry := isAuthBlockedForModelForRequest(ctx, boundAuth, model, now, opts.Headers)
	if !triedBound && !boundBlocked {
		return nil
	}

	isGenerate := opts.Passthrough.API != antigravityrelay.APIUserinfo && antigravityrelay.GenerateMethod(opts.Passthrough.Call)
	if !isGenerate {
		existing, ok := antigravityrelay.LookupSwitchoverGate(sessionKey, body, boundID)
		if !ok || !existing.After(now) {
			return nil
		}
		resumeAt := existing
		switching := true
		if !boundRetry.IsZero() && boundRetry.After(now) && boundRetry.Before(resumeAt) {
			resumeAt = boundRetry
			switching = false
		}
		resumeAt = antigravityrelay.CeilTimeToSecond(resumeAt)
		wait := resumeAt.Sub(now)
		if wait < time.Second {
			wait = time.Second
		}
		return &passthroughSwitchoverCooldownError{
			fromAuthID: boundID,
			model:      model,
			readyAt:    resumeAt,
			retryAfter: wait,
			switching:  switching,
		}
	}

	// Only apply switchover cooldown to sessions that have actually generated on
	// boundID; a brand-new session that only ran startup control-plane calls
	// (userinfo/loadCodeAssist) on an exhausted account fails over immediately.
	lastGenerateAt, hasGenerated := antigravityrelay.LookupGenerateBinding(sessionKey, body, boundID)
	if !hasGenerated {
		return nil
	}
	if isAntigravityGeminiModel(model) && !lastGenerateAt.IsZero() && now.Sub(lastGenerateAt) >= antigravityGeminiIdleAffinityTTL {
		return nil
	}

	// Only apply switchover cooldown to quota exhaustion, not transient errors.
	if !hasLiveQuotaCooldown(boundAuth, model, now) && !isQuotaCooldownBlock(boundAuth, model, now) {
		return nil
	}

	var (
		hasAlternate bool
		altReadyNow  bool
		earliestAlt  time.Time
	)
	for _, cand := range m.auths {
		if cand == nil || cand.ID == boundID || cand.Disabled || cand.Status == StatusDisabled || hasTerminalAccountSuspension(cand) {
			continue
		}
		if _, okProv := providerSet[canonicalSchedulingProvider(executorKeyFromAuth(cand))]; !okProv {
			continue
		}
		candBlocked, candReason, candRetry := isAuthBlockedForModelForRequest(ctx, cand, model, now, opts.Headers)
		if candBlocked && (candReason == blockReasonDisabled || candRetry.IsZero()) {
			continue
		}
		hasAlternate = true
		if !candBlocked {
			if _, candTried := tried[cand.ID]; !candTried {
				altReadyNow = true
			}
			continue
		}
		if candRetry.After(now) && (earliestAlt.IsZero() || candRetry.Before(earliestAlt)) {
			earliestAlt = candRetry
		}
	}
	if !hasAlternate {
		return nil
	}

	// Anchor the switchover cooldown on when this session last touched boundID
	// (now if boundID was just attempted upstream in this request, otherwise
	// the session's last generate call on boundID, falling back to when boundID
	// exhausted for legacy records without a timestamp). Sessions that have
	// already been idle for at least cooldown switch immediately.
	anchor := now
	if !triedBound {
		if !lastGenerateAt.IsZero() {
			anchor = lastGenerateAt
		} else if recordedAt, okRec := antigravityrelay.ModelQuotaExhaustedRecordedAt(boundID, model, now); okRec {
			anchor = recordedAt
		} else if state := existingModelState(boundAuth, model); state != nil && !state.UpdatedAt.IsZero() {
			anchor = state.UpdatedAt
		}
	}
	gateReadyAt := antigravityrelay.EnsureSwitchoverGate(sessionKey, body, boundID, now, anchor, cooldown)
	if !gateReadyAt.After(now) {
		if altReadyNow {
			return nil
		}
		// Cooldown already elapsed, but all alternate credentials are also cooling.
		if earliestAlt.IsZero() {
			return nil
		}
		resumeAt := earliestAlt
		switching := true
		if !boundRetry.IsZero() && boundRetry.After(now) && boundRetry.Before(resumeAt) {
			resumeAt = boundRetry
			switching = false
		}
		resumeAt = antigravityrelay.CeilTimeToSecond(resumeAt)
		wait := resumeAt.Sub(now)
		if wait < time.Second {
			wait = time.Second
		}
		return &passthroughSwitchoverCooldownError{
			fromAuthID: boundID,
			model:      model,
			readyAt:    resumeAt,
			retryAfter: wait,
			switching:  switching,
		}
	}

	switchAt := gateReadyAt
	if !altReadyNow && !earliestAlt.IsZero() && earliestAlt.After(switchAt) {
		switchAt = earliestAlt
	}
	resumeAt := switchAt
	switching := true
	if !boundRetry.IsZero() && boundRetry.After(now) && boundRetry.Before(resumeAt) {
		resumeAt = boundRetry
		switching = false
	}
	resumeAt = antigravityrelay.CeilTimeToSecond(resumeAt)
	wait := resumeAt.Sub(now)
	if wait < time.Second {
		wait = time.Second
	}
	return &passthroughSwitchoverCooldownError{
		fromAuthID: boundID,
		model:      model,
		readyAt:    resumeAt,
		retryAfter: wait,
		switching:  switching,
	}
}

// refuseSuspendedPassthroughSession returns a passthroughSuspendedSessionError
// when the credential of this passthrough request's session, its pinned
// credential, or a persisted ban tombstone for its session or conversation IDs
// is terminally suspended. Other requests are never refused here.
func (m *Manager) refuseSuspendedPassthroughSession(ctx context.Context, providers []string, opts cliproxyexecutor.Options) error {
	if m == nil || !isPassthroughRequest(ctx) {
		return nil
	}
	candidates := make([]string, 0, 4)
	addCandidate := func(id string) {
		id = strings.TrimSpace(id)
		if id == "" || slices.Contains(candidates, id) {
			return
		}
		candidates = append(candidates, id)
	}
	if pinned := pinnedAuthIDFromMetadata(opts.Metadata); pinned != "" {
		addCandidate(pinned)
	} else {
		if affinity, ok := m.Selector().(*SessionAffinitySelector); ok && affinity != nil {
			if boundID, found := affinity.passthroughBoundAuth(providers, opts); found {
				addCandidate(boundID)
			}
		}
		sessionKey := passthroughSessionKey(opts)
		if sessionKey != "" {
			addCandidate(antigravityrelay.LookupSessionBinding(sessionKey))
		}
		var body []byte
		if opts.Passthrough != nil {
			body = opts.Passthrough.Body
		}
		for _, tombstoned := range antigravityrelay.LookupSuspendedAuths(sessionKey, body) {
			addCandidate(tombstoned)
		}
	}
	if len(candidates) == 0 {
		return nil
	}
	m.mu.RLock()
	message := ""
	for _, authID := range candidates {
		auth := m.auths[authID]
		if auth != nil && hasTerminalAccountSuspension(auth) {
			message = suspendedSessionMessage(auth)
			break
		}
	}
	m.mu.RUnlock()
	if message == "" {
		return nil
	}
	return &passthroughSuspendedSessionError{message: message}
}

// suspendedSessionMessage tells the client why its account no longer serves
// it: the reason Google gave and the appeal or validation link it sent.
func suspendedSessionMessage(auth *Auth) string {
	account := "this session's Antigravity account"
	if email := authMetadataString(auth, "email"); email != "" {
		account += " " + email
	}
	reason := strings.ToLower(authMetadataString(auth, TerminalReasonMetadataKey))
	if reason == "" {
		reason = strings.ToLower(strings.TrimSpace(auth.StatusMessage))
	}
	var b strings.Builder
	if reason == "validation_required" {
		b.WriteString("Google requires validation of " + account + ": VALIDATION_REQUIRED.")
		if link := authMetadataString(auth, "validation_url"); link != "" {
			b.WriteString(" Validate the account at " + link + ".")
		}
	} else {
		b.WriteString("Google suspended " + account + ": TOS_VIOLATION.")
		if link := authMetadataString(auth, antigravityTOSAppealURLMetaKey); link != "" {
			b.WriteString(" Appeal at " + link + ".")
		}
	}
	if message := authMetadataString(auth, terminalMessageMetadataKey); message != "" {
		b.WriteString(" Google said: \"" + message + "\".")
	}
	b.WriteString(" The proxy does not move this session to another account; re-enable the credential in the proxy once the account is cleared.")
	return b.String()
}

// passthroughBoundAuth returns the credential the session of a passthrough
// request is bound to and refreshes the binding, so a refused session keeps
// its binding while it is in use. Passthrough bindings carry no model.
func (s *SessionAffinitySelector) passthroughBoundAuth(providers []string, opts cliproxyexecutor.Options) (string, bool) {
	if s == nil || s.cache == nil {
		return "", false
	}
	primaryID, _, _ := extractExplicitSessionIDsWithAliases(opts.Headers, nil, nil)
	if primaryID == "" {
		return "", false
	}
	primaryID = cliproxysession.BoundSessionIdentity(primaryID)
	for _, provider := range append([]string{"mixed"}, providers...) {
		if authID, ok := s.cache.GetAndRefresh(provider + "::" + primaryID + "::"); ok && authID != "" {
			return authID, true
		}
	}
	return "", false
}

// keepsPassthroughBinding reports whether a failed passthrough result leaves
// its session bound to the credential: a terminal account suspension does, so
// the session's next calls are refused instead of moving to another account.
// A first-strike VALIDATION_REQUIRED cooldown does not tombstone the session.
func keepsPassthroughBinding(res Result) bool {
	return res.Options.Passthrough != nil && !res.Success && (isTOSViolationResultError(res.Error) || res.terminalSuspension)
}

const antigravityRelayProvider = "antigravity"

// antigravityRelayOnlyError refuses a request that is not from the Antigravity
// relay but would need an Antigravity credential while the relay reserves them
// for the official Antigravity CLI. It stops the request: no rotation,
// cooldown or retry.
type antigravityRelayOnlyError struct{ message string }

func (e *antigravityRelayOnlyError) Error() string            { return e.message }
func (e *antigravityRelayOnlyError) StatusCode() int          { return http.StatusForbidden }
func (e *antigravityRelayOnlyError) IsRequestStop() bool      { return true }
func (e *antigravityRelayOnlyError) IsRequestScoped() bool    { return true }
func (e *antigravityRelayOnlyError) ErrorCode() string        { return "antigravity_relay_only" }
func (e *antigravityRelayOnlyError) IsCredentialScoped() bool { return false }

func newAntigravityRelayOnlyError() error {
	return &antigravityRelayOnlyError{message: antigravityrelay.CurrentRejectMessage()}
}

// withoutRelayReservedProviders drops Antigravity from the providers of a
// request that is not a relay passthrough while the relay reserves Antigravity
// credentials for the official CLI. A model that another provider also serves
// keeps that provider; one that only Antigravity serves fails at once.
func withoutRelayReservedProviders(providers []string, opts cliproxyexecutor.Options) ([]string, error) {
	if opts.Passthrough != nil || !antigravityrelay.BlocksOtherClients() || !slices.Contains(providers, antigravityRelayProvider) {
		return providers, nil
	}
	filtered := slices.DeleteFunc(slices.Clone(providers), func(p string) bool { return p == antigravityRelayProvider })
	if len(filtered) == 0 {
		return nil, newAntigravityRelayOnlyError()
	}
	return filtered, nil
}

// passthroughProviders applies the relay reservation to the providers of a
// request and refuses a passthrough request where it cannot run: Home
// dispatch selects remotely and has no passthrough contract.
func (m *Manager) passthroughProviders(providers []string, opts cliproxyexecutor.Options) ([]string, error) {
	if opts.Passthrough != nil && m.HomeEnabled() {
		return nil, &Error{Code: "not_supported", Message: "passthrough requests need local credential selection; Home dispatch is enabled", HTTPStatus: http.StatusServiceUnavailable}
	}
	return withoutRelayReservedProviders(providers, opts)
}

// antigravityReservedForRelay reports whether a direct HTTP request on auth
// (management API calls, plugins) must be refused: while the relay is on, only
// the official Antigravity CLI calls Google with Antigravity credentials.
func antigravityReservedForRelay(auth *Auth) bool {
	return auth != nil && antigravityrelay.Enabled() && strings.EqualFold(strings.TrimSpace(auth.Provider), antigravityRelayProvider)
}

// antigravityRelayOwnsRefresh reports whether the proactive refresh loop must
// leave auth alone: while the relay is on, Antigravity tokens are refreshed
// only on demand, when a relayed call needs one.
func antigravityRelayOwnsRefresh(auth *Auth) bool {
	return antigravityReservedForRelay(auth)
}

// antigravityRelayRefreshesTokenOnDemand reports whether auth's access token is
// refreshed on demand during a relayed call, so ordinary access-token expiry
// while idle does not block selection, session affinity, or recovery checks.
// Credentials without a refresh token, requiring sign-in, or whose active
// access token was explicitly rejected remain blocked.
func antigravityRelayRefreshesTokenOnDemand(auth *Auth) bool {
	if !antigravityRelayOwnsRefresh(auth) || auth.RequiresSignIn || !authHasRefreshCredential(auth) {
		return false
	}
	if tokenStr := authAccessToken(auth); tokenStr != "" && auth.RejectedAccessToken == tokenStr {
		return false
	}
	return true
}

// RescheduleAutoRefresh re-evaluates the refresh schedule of every
// credential, for example after the relay was switched on or off.
func (m *Manager) RescheduleAutoRefresh() {
	if m == nil {
		return
	}
	m.mu.RLock()
	ids := make([]string, 0, len(m.auths))
	for id := range m.auths {
		ids = append(ids, id)
	}
	m.mu.RUnlock()
	for _, id := range ids {
		m.queueRefreshReschedule(id)
	}
}

// SessionAffinityBinding is one live session-affinity binding.
type SessionAffinityBinding struct {
	// SessionID is the bound session identity, for example
	// "header:agy-relay:<scope>:<instance>".
	SessionID string
	// AuthID is the credential the session is bound to.
	AuthID string
	// LastUsedAt is when the binding was last selected or refreshed by a
	// successful result.
	LastUsedAt time.Time
	// ExpiresAt is when the binding lapses unless it is used again.
	ExpiresAt time.Time
}

// SessionAffinityBindings lists the live bindings whose session identity
// starts with prefix, one per session (its newest binding). It returns nil
// when session affinity is off.
func (m *Manager) SessionAffinityBindings(prefix string) []SessionAffinityBinding {
	if m == nil {
		return nil
	}
	affinity, ok := m.Selector().(*SessionAffinitySelector)
	if !ok || affinity == nil || affinity.cache == nil {
		return nil
	}
	return affinity.cache.liveBindings(prefix)
}

// LookupSessionAffinityBinding returns the newest live binding for sessionID
// without refreshing or creating a binding.
func (m *Manager) LookupSessionAffinityBinding(sessionID string) (SessionAffinityBinding, bool) {
	if m == nil || strings.TrimSpace(sessionID) == "" {
		return SessionAffinityBinding{}, false
	}
	affinity, ok := m.Selector().(*SessionAffinitySelector)
	if !ok || affinity == nil || affinity.cache == nil {
		return SessionAffinityBinding{}, false
	}
	return affinity.cache.liveBindingForSession(cliproxysession.BoundSessionIdentity(strings.TrimSpace(sessionID)))
}

func antigravityModelQuotaExhaustedUntil(auth *Auth, model string, now time.Time) (time.Time, bool) {
	if auth == nil || strings.TrimSpace(model) == "" || !strings.EqualFold(strings.TrimSpace(auth.Provider), antigravityRelayProvider) {
		return time.Time{}, false
	}
	return antigravityrelay.ModelQuotaExhaustedUntil(auth.ID, model, now)
}

func recordAntigravityPassthroughQuotaExhausted(authID, model string, resetAt time.Time) {
	antigravityrelay.RecordQuotaExhausted(authID, model, resetAt)
}

func clearAntigravityPassthroughQuotaExhausted(authID, model string) {
	antigravityrelay.ClearModelQuotaExhausted(authID, model)
}

func clearAntigravityAuthQuotaExhausted(authID string) {
	antigravityrelay.ClearAuthQuotaExhausted(authID)
}

func activeModelQuotaCooldownCount(auth *Auth, now time.Time) int {
	if auth == nil {
		return 0
	}
	count := 0
	for _, state := range auth.ModelStates {
		if state == nil {
			continue
		}
		if state.Quota.Exceeded && (state.Quota.NextRecoverAt.IsZero() || state.Quota.NextRecoverAt.After(now)) {
			count++
		}
	}
	return count
}

func hasAnyActiveModelQuotaCooldown(auth *Auth, now time.Time) bool {
	if auth == nil {
		return false
	}
	if auth.Quota.Exceeded && (auth.Quota.NextRecoverAt.IsZero() || auth.Quota.NextRecoverAt.After(now)) {
		return true
	}
	return activeModelQuotaCooldownCount(auth, now) > 0
}

func passthroughStartupModelHint(opts cliproxyexecutor.Options) string {
	if opts.Passthrough == nil || opts.Metadata == nil {
		return ""
	}
	raw, ok := opts.Metadata[cliproxyexecutor.AntigravityStartupModelHintMetadataKey].(string)
	if !ok {
		return ""
	}
	return strings.TrimSpace(raw)
}

func isAuthBlockedForPassthroughStartupModelHint(ctx context.Context, auth *Auth, hintModel string, now time.Time) bool {
	if auth == nil || hintModel == "" {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(auth.Provider), antigravityRelayProvider) {
		if supported, known := antigravityrelay.SupportsModel(auth.ID, hintModel); known && !supported {
			return true
		}
	}
	for _, candidateModel := range antigravityrelay.EffortSiblingModels(hintModel) {
		if blocked, _, _ := isAuthBlockedForModelForRequest(ctx, auth, candidateModel, now); blocked {
			return true
		}
	}
	if strings.EqualFold(strings.TrimSpace(auth.Provider), antigravityRelayProvider) {
		if _, exhausted, _ := antigravityrelay.WeeklyBucketReset(auth.ID, hintModel, now); exhausted {
			return true
		}
	}
	return false
}

// preferFreeTierAntigravityCandidates narrows candidates to healthy free-tier
// Antigravity credentials when model is non-empty and at least one free-tier
// credential explicitly supports model and is not exhausted. This spends free
// budget on free-supported models first and preserves paid weekly quota for
// paid-only models, falling back to paid credentials when free accounts are
// exhausted or absent.
func preferFreeTierAntigravityCandidates(candidates []*Auth, model string, now time.Time) []*Auth {
	trimmedModel := strings.TrimSpace(model)
	if trimmedModel == "" || len(candidates) <= 1 {
		return candidates
	}
	free := make([]*Auth, 0, len(candidates))
	for _, auth := range candidates {
		if auth == nil || !strings.EqualFold(strings.TrimSpace(auth.Provider), antigravityRelayProvider) {
			continue
		}
		if isFree, knownTier := antigravityrelay.IsFreeTier(auth.ID); !knownTier || !isFree {
			continue
		}
		if supported, knownCatalog := antigravityrelay.SupportsModel(auth.ID, trimmedModel); !knownCatalog || !supported {
			continue
		}
		if _, exhausted, _ := antigravityrelay.WeeklyBucketReset(auth.ID, trimmedModel, now); exhausted {
			continue
		}
		free = append(free, auth)
	}
	if len(free) > 0 {
		return free
	}
	return candidates
}

// selectPassthroughControlPlaneAuths narrows unbound control-plane passthrough
// candidates (model == "", such as userinfo and loadCodeAssist). When the relay
// URL carries a startup target model (/agy/<instance>/model/<model>/...), it
// keeps credentials that can currently serve that model (even if another quota
// bucket on that account is exhausted), falling back to the generic fewest-
// exhausted-buckets preference only when no credential can serve the target.
func selectPassthroughControlPlaneAuths(ctx context.Context, candidates []*Auth, opts cliproxyexecutor.Options, now time.Time) []*Auth {
	if len(candidates) <= 1 {
		return candidates
	}
	if hintModel := passthroughStartupModelHint(opts); hintModel != "" {
		ready := make([]*Auth, 0, len(candidates))
		for _, auth := range candidates {
			if auth == nil {
				continue
			}
			if !isAuthBlockedForPassthroughStartupModelHint(ctx, auth, hintModel, now) {
				ready = append(ready, auth)
			}
		}
		if len(ready) > 0 {
			return ready
		}
	}
	return preferUnexhaustedPassthroughControlPlaneAuths(candidates, now)
}

// preferUnexhaustedPassthroughControlPlaneAuths filters unbound control-plane
// passthrough candidates (model == "", such as userinfo and loadCodeAssist) by
// quota health:
//  1. accounts with no active model quota cooldown or durable Antigravity quota
//     exhaustion;
//  2. otherwise, accounts with usable quota ranked by fewest exhausted buckets,
//     most usable buckets, and fewest active model cooldowns (for example
//     preferring accounts where only Claude is exhausted over accounts where
//     both Claude and Gemini Pro are exhausted and only Flash remains);
//  3. otherwise, all candidates so startup control-plane calls still succeed.
func preferUnexhaustedPassthroughControlPlaneAuths(candidates []*Auth, now time.Time) []*Auth {
	if len(candidates) <= 1 {
		return candidates
	}
	// For model-less startup control-plane calls (such as agy's initial
	// loadCodeAssist / fetchAvailableModels), prefer non-free Antigravity
	// accounts whenever any exist so a free-tier account never poisons agy's
	// advertised model catalog with a free-only list.
	nonFree := make([]*Auth, 0, len(candidates))
	hasFree := false
	for _, auth := range candidates {
		if auth == nil {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(auth.Provider), antigravityRelayProvider) {
			if isFree, known := antigravityrelay.IsFreeTier(auth.ID); known && isFree {
				hasFree = true
				continue
			}
		}
		nonFree = append(nonFree, auth)
	}
	if hasFree && len(nonFree) > 0 {
		candidates = nonFree
		if len(candidates) == 1 {
			return candidates
		}
	}
	type rankedCandidate struct {
		auth      *Auth
		tier      int // 0 = known usable buckets, 1 = unknown snapshot & not credential-quota exceeded
		exhausted int
		usable    int
		cooldowns int
	}
	clean := make([]*Auth, 0, len(candidates))
	ranked := make([]rankedCandidate, 0, len(candidates))
	for _, auth := range candidates {
		if auth == nil {
			continue
		}
		isAntigravity := strings.EqualFold(strings.TrimSpace(auth.Provider), antigravityRelayProvider)
		cooldowns := activeModelQuotaCooldownCount(auth, now)
		hasCooldown := cooldowns > 0 || (auth.Quota.Exceeded && (auth.Quota.NextRecoverAt.IsZero() || auth.Quota.NextRecoverAt.After(now)))
		hasExhaustion := isAntigravity && antigravityrelay.HasActiveQuotaExhaustion(auth.ID, now)
		if !hasCooldown && !hasExhaustion {
			clean = append(clean, auth)
			continue
		}
		if isAntigravity {
			usable, exhausted, known := antigravityrelay.QuotaBucketHealth(auth.ID, now)
			if known {
				if usable > 0 {
					ranked = append(ranked, rankedCandidate{
						auth:      auth,
						tier:      0,
						exhausted: exhausted,
						usable:    usable,
						cooldowns: cooldowns,
					})
				}
			} else if !auth.Quota.Exceeded {
				ranked = append(ranked, rankedCandidate{
					auth:      auth,
					tier:      1,
					exhausted: cooldowns,
					usable:    0,
					cooldowns: cooldowns,
				})
			}
		} else if !auth.Quota.Exceeded {
			ranked = append(ranked, rankedCandidate{
				auth:      auth,
				tier:      1,
				exhausted: cooldowns,
				usable:    0,
				cooldowns: cooldowns,
			})
		}
	}
	if len(clean) > 0 {
		return clean
	}
	if len(ranked) == 0 {
		return candidates
	}
	better := func(a, b rankedCandidate) bool {
		if a.tier != b.tier {
			return a.tier < b.tier
		}
		if a.exhausted != b.exhausted {
			return a.exhausted < b.exhausted
		}
		if a.usable != b.usable {
			return a.usable > b.usable
		}
		return a.cooldowns < b.cooldowns
	}
	best := ranked[0]
	for _, item := range ranked[1:] {
		if better(item, best) {
			best = item
		}
	}
	out := make([]*Auth, 0, len(ranked))
	for _, item := range ranked {
		if !better(best, item) && !better(item, best) {
			out = append(out, item.auth)
		}
	}
	if len(out) > 0 {
		return out
	}
	return candidates
}

// ClearAntigravityModelQuotaCooldowns clears in-memory quota-only model
// cooldowns for authID after a newer passive Antigravity quota snapshot shows
// the exhausted bucket's remaining fraction rose above the recovery threshold.
func (m *Manager) ClearAntigravityModelQuotaCooldowns(authID string, models []string) {
	if m == nil || strings.TrimSpace(authID) == "" || len(models) == 0 {
		return
	}
	lookup := make(map[string]struct{}, len(models))
	clearGeminiFamily := false
	clear3PFamily := false
	for _, model := range models {
		trimmed := strings.TrimSpace(model)
		switch trimmed {
		case "__family:gemini":
			clearGeminiFamily = true
			continue
		case "__family:3p":
			clear3PFamily = true
			continue
		}
		if key := canonicalModelLookupKey(trimmed); key != "" {
			lookup[key] = struct{}{}
		}
	}
	if len(lookup) == 0 && !clearGeminiFamily && !clear3PFamily {
		return
	}
	matchesCleared := func(auth *Auth, stateModel string) bool {
		if _, ok := lookup[modelStateLookupKey(auth, stateModel)]; ok {
			return true
		}
		if clearGeminiFamily || clear3PFamily {
			weeklyID, _ := antigravityrelay.WeeklyBucketIDForModel(stateModel)
			if clearGeminiFamily && weeklyID == "gemini-weekly" {
				return true
			}
			if clear3PFamily && weeklyID == "3p-weekly" {
				return true
			}
		}
		return false
	}
	now := time.Now()
	var (
		authSnapshot  *Auth
		clearedModels []string
	)
	m.mu.Lock()
	auth := m.auths[authID]
	if auth != nil && !auth.Disabled && auth.Status != StatusDisabled && !hasTerminalAccountSuspension(auth) {
		for stateModel, state := range auth.ModelStates {
			if state == nil || state.Status == StatusDisabled {
				continue
			}
			if !matchesCleared(auth, stateModel) {
				continue
			}
			if !state.Quota.Exceeded || state.nonQuotaCooldownUntil.After(now) {
				continue
			}
			resetModelState(state, now)
			clearedModels = append(clearedModels, stateModel)
		}
		clearedCredentialQuota := false
		if auth.Quota.Exceeded && auth.Quota.Reason == "credential_quota" && (clearGeminiFamily || clear3PFamily || len(clearedModels) > 0) {
			applyCooldownFields(&auth.Quota, QuotaState{})
			clearedCredentialQuota = true
		}
		if len(clearedModels) > 0 || clearedCredentialQuota {
			updateAggregatedAvailability(auth, now)
			if !hasModelError(auth, now) && !effectiveAuthForceUntil(auth).After(now) {
				auth.LastError = nil
				auth.StatusMessage = ""
				auth.Status = StatusActive
			}
			auth.Generation++
			auth.UpdatedAt = now
			authSnapshot = auth.Clone()
		}
	}
	m.mu.Unlock()
	if authSnapshot == nil {
		return
	}
	if m.scheduler != nil {
		m.scheduler.upsertAuthResult(authSnapshot, clearedModels, false)
	}
	antigravityrelay.ClearSwitchoverGatesForAuth(authID)
	m.persistCooldownStates(context.Background())
	m.NotifyAvailabilityChanged()
}
