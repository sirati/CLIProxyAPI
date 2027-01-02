package auth

import (
	"context"
	"sort"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/antigravityrelay"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	cliproxysession "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/session"
)

func preferredAuthIDFromMetadata(meta map[string]any) string {
	if len(meta) == 0 {
		return ""
	}
	raw, ok := meta[cliproxyexecutor.PreferredAuthMetadataKey]
	if !ok || raw == nil {
		return ""
	}
	if id, okStr := raw.(string); okStr {
		return strings.TrimSpace(id)
	}
	return ""
}

func selectorSupportsPreferredAuth(selector Selector) bool {
	switch selector.(type) {
	case *RoundRobinSelector, *WeightedRoundRobinSelector, *FillFirstSelector, *ClaudeWeeklyResetFirstSelector, *SessionAffinitySelector:
		return true
	default:
		return false
	}
}

func preferredAuthCheckModel(model string, opts cliproxyexecutor.Options) string {
	if trimmed := strings.TrimSpace(model); trimmed != "" {
		return trimmed
	}
	if opts.Passthrough != nil {
		if hint := passthroughStartupModelHint(opts); hint != "" {
			return hint
		}
	}
	if opts.Metadata != nil {
		if m, ok := opts.Metadata[cliproxyexecutor.SessionAffinityModelMetadataKey].(string); ok && strings.TrimSpace(m) != "" {
			return strings.TrimSpace(m)
		}
		if m, ok := opts.Metadata[cliproxyexecutor.RequestedModelMetadataKey].(string); ok && strings.TrimSpace(m) != "" {
			return strings.TrimSpace(m)
		}
	}
	return ""
}

// findHealthyPreferredAuth returns the credential matching preferredAuthID from
// available when it is eligible and has no observed exhausted/rejected quota
// window for model. When preferredAuthID is empty, missing from available
// (disabled, cooling down, out of quota, already tried, or unknown), or has an
// exhausted quota window, it returns nil so selection falls back normally.
func findHealthyPreferredAuth(ctx context.Context, available []*Auth, preferredAuthID, model string, opts cliproxyexecutor.Options, now time.Time) *Auth {
	preferredAuthID = strings.TrimSpace(preferredAuthID)
	if preferredAuthID == "" || len(available) == 0 {
		return nil
	}
	var match *Auth
	for _, auth := range available {
		if auth != nil && auth.ID == preferredAuthID {
			match = auth
			break
		}
	}
	if match == nil {
		return nil
	}
	checkModel := preferredAuthCheckModel(model, opts)
	if strings.EqualFold(strings.TrimSpace(match.Provider), antigravityRelayProvider) {
		if checkModel != "" {
			if isAuthBlockedForPassthroughStartupModelHint(ctx, match, checkModel, now) {
				return nil
			}
		} else if opts.Passthrough != nil {
			if match.Quota.Exceeded && (match.Quota.NextRecoverAt.IsZero() || match.Quota.NextRecoverAt.After(now)) {
				return nil
			}
			if usable, _, known := antigravityrelay.QuotaBucketHealth(match.ID, now); known && usable == 0 {
				return nil
			}
		}
	} else if strings.EqualFold(strings.TrimSpace(match.Provider), "claude") {
		if signals := claudeUnifiedSignals(match); signals != nil && claudeWindowsRejected(signals, checkModel, now) {
			return nil
		}
	}
	return match
}

func authSelectorEmail(a *Auth) string {
	if a == nil {
		return ""
	}
	if a.Metadata != nil {
		if v, ok := a.Metadata["email"].(string); ok {
			if trimmed := strings.TrimSpace(v); trimmed != "" {
				return trimmed
			}
		}
	}
	if a.Attributes != nil {
		if v := strings.TrimSpace(a.Attributes["email"]); v != "" {
			return v
		}
		if v := strings.TrimSpace(a.Attributes["account_email"]); v != "" {
			return v
		}
	}
	return ""
}

func authSelectorAccountID(a *Auth) string {
	if a == nil {
		return ""
	}
	if a.Metadata != nil {
		if v, ok := a.Metadata["account_id"].(string); ok {
			if trimmed := strings.TrimSpace(v); trimmed != "" {
				return trimmed
			}
		}
	}
	if a.Attributes != nil {
		if v := strings.TrimSpace(a.Attributes["account_id"]); v != "" {
			return v
		}
	}
	return ""
}

func (m *Manager) resolveAccountSelector(ctx context.Context, want string, skipDisabled bool, providers ...string) (*Auth, bool) {
	if m == nil {
		return nil, false
	}
	want = strings.TrimSpace(want)
	if want == "" {
		return nil, false
	}
	var providerSet map[string]struct{}
	if len(providers) > 0 {
		providerSet = make(map[string]struct{}, len(providers))
		for _, p := range providers {
			if norm := canonicalSchedulingProvider(p); norm != "" && norm != "mixed" {
				providerSet[norm] = struct{}{}
			}
		}
		if len(providerSet) == 0 {
			return nil, false
		}
	}
	peerScope := PeerScopeFromContext(ctx)

	all := m.List()
	eligible := make([]*Auth, 0, len(all))
	for _, candidate := range all {
		if candidate == nil {
			continue
		}
		if skipDisabled && isAuthDisabled(candidate) {
			continue
		}
		if peerScope != nil && !peerScope.AllowsAuth(candidate) {
			continue
		}
		if len(providerSet) > 0 {
			pKey := canonicalSchedulingProvider(executorKeyFromAuth(candidate))
			if pKey == "" {
				pKey = canonicalSchedulingProvider(candidate.Provider)
			}
			if _, ok := providerSet[pKey]; !ok {
				continue
			}
		}
		eligible = append(eligible, candidate)
	}
	if len(eligible) == 0 {
		return nil, false
	}
	// Sort deterministically: active/enabled credentials first, then by ID.
	sort.Slice(eligible, func(i, j int) bool {
		iDisabled := isAuthDisabled(eligible[i])
		jDisabled := isAuthDisabled(eligible[j])
		if iDisabled != jDisabled {
			return !iDisabled
		}
		return eligible[i].ID < eligible[j].ID
	})

	for _, candidate := range eligible {
		if strings.TrimSpace(candidate.ID) == want {
			return candidate, true
		}
	}
	for _, candidate := range eligible {
		if name := strings.TrimSpace(candidate.FileName); name != "" && name == want {
			return candidate, true
		}
	}
	for _, candidate := range eligible {
		if idx := strings.TrimSpace(candidate.EnsureIndex()); idx != "" && idx == want {
			return candidate, true
		}
	}
	for _, candidate := range eligible {
		if email := authSelectorEmail(candidate); email != "" && strings.EqualFold(email, want) {
			return candidate, true
		}
	}
	for _, candidate := range eligible {
		if accountID := authSelectorAccountID(candidate); accountID != "" && strings.EqualFold(accountID, want) {
			return candidate, true
		}
	}
	return nil, false
}

// ResolvePinnedAuth resolves a config-supplied account selector (auth ID, file
// name, auth index, case-insensitive email, or account_id) against the
// credentials registered in m. When providers is non-empty, only credentials
// belonging to one of those providers are considered. When ctx carries a
// PeerScope, only credentials exposed to that peer are considered.
func (m *Manager) ResolvePinnedAuth(ctx context.Context, want string, providers ...string) (*Auth, bool) {
	return m.resolveAccountSelector(ctx, want, false, providers...)
}

// ResolvePinnedAuthID resolves want to the matching credential's canonical auth ID.
func (m *Manager) ResolvePinnedAuthID(ctx context.Context, want string, providers ...string) (string, bool) {
	resolved, ok := m.ResolvePinnedAuth(ctx, want, providers...)
	if !ok || resolved == nil {
		return "", false
	}
	return strings.TrimSpace(resolved.ID), true
}

// ResolvePreferredAuth resolves a soft account-affinity hint against active,
// enabled credentials registered in m. Disabled or unknown accounts return
// (nil, false) so callers fall back to normal routing.
func (m *Manager) ResolvePreferredAuth(ctx context.Context, want string, providers ...string) (*Auth, bool) {
	return m.resolveAccountSelector(ctx, want, true, providers...)
}

// ResolvePreferredAuthID resolves a soft account-affinity hint to an active
// credential's canonical auth ID.
func (m *Manager) ResolvePreferredAuthID(ctx context.Context, want string, providers ...string) (string, bool) {
	resolved, ok := m.ResolvePreferredAuth(ctx, want, providers...)
	if !ok || resolved == nil {
		return "", false
	}
	return strings.TrimSpace(resolved.ID), true
}

// IsAuthHealthyHint reports whether authID is currently enabled and has no
// active credential- or model-level cooldown/quota block.
func (m *Manager) IsAuthHealthyHint(ctx context.Context, authID string) bool {
	if m == nil {
		return false
	}
	authID = strings.TrimSpace(authID)
	if authID == "" {
		return false
	}
	auth, ok := m.GetByID(authID)
	if !ok || auth == nil || isAuthDisabled(auth) {
		return false
	}
	if scope := PeerScopeFromContext(ctx); scope != nil && !scope.AllowsAuth(auth) {
		return false
	}
	now := time.Now()
	if auth.Unavailable || (auth.Quota.Exceeded && auth.Quota.NextRecoverAt.After(now)) {
		return false
	}
	if recovery := authRecovery(auth, now); recovery.After(now) {
		return false
	}
	return true
}

// LookupSessionAffinityByRawID resolves a raw harness session identifier (for
// example a Claude session UUID, Codex thread/session ID, Antigravity relay
// instance, Antigravity cascade/conversation ID, or an already-prefixed
// canonical session key) to its newest live session-affinity binding and Auth.
// When callerScope is non-empty, only bindings belonging to that caller scope
// are matched (tenant isolation for data-plane lookups). When providers is
// non-empty, only credentials matching one of those providers are considered.
func (m *Manager) LookupSessionAffinityByRawID(ctx context.Context, rawSessionID, callerScope string, skipDisabled bool, providers ...string) (SessionAffinityBinding, *Auth, bool) {
	if m == nil {
		return SessionAffinityBinding{}, nil, false
	}
	rawSessionID = strings.TrimSpace(rawSessionID)
	if rawSessionID == "" {
		return SessionAffinityBinding{}, nil, false
	}
	callerScope = strings.TrimSpace(callerScope)

	var providerSet map[string]struct{}
	if len(providers) > 0 {
		providerSet = make(map[string]struct{}, len(providers))
		for _, p := range providers {
			if norm := canonicalSchedulingProvider(p); norm != "" && norm != "mixed" {
				providerSet[norm] = struct{}{}
			}
		}
		if len(providerSet) == 0 {
			return SessionAffinityBinding{}, nil, false
		}
	}
	peerScope := PeerScopeFromContext(ctx)
	authAllowed := func(authID string) (*Auth, bool) {
		authID = strings.TrimSpace(authID)
		if authID == "" {
			return nil, false
		}
		auth, found := m.GetByID(authID)
		if !found || auth == nil {
			return nil, false
		}
		if skipDisabled && isAuthDisabled(auth) {
			return nil, false
		}
		if peerScope != nil && !peerScope.AllowsAuth(auth) {
			return nil, false
		}
		if len(providerSet) > 0 {
			pKey := canonicalSchedulingProvider(executorKeyFromAuth(auth))
			if pKey == "" {
				pKey = canonicalSchedulingProvider(auth.Provider)
			}
			if _, ok := providerSet[pKey]; !ok {
				return nil, false
			}
		}
		return auth, true
	}

	candidates := make(map[string]struct{}, 8)
	addCandidate := func(id string) {
		if bounded := cliproxysession.BoundSessionIdentity(strings.TrimSpace(id)); bounded != "" {
			candidates[bounded] = struct{}{}
		}
	}
	addCandidate(rawSessionID)
	if normalized := cliproxysession.NormalizeExplicitID(rawSessionID); normalized != "" {
		addCandidate(normalized)
		for _, prefix := range []string{"claude:", "header:", "session:", "pck:", "conv:", "codex:", "agy:"} {
			addCandidate(prefix + normalized)
		}
	}

	allowAntigravity := len(providerSet) == 0
	if !allowAntigravity {
		_, allowAntigravity = providerSet[antigravityRelayProvider]
	}

	if affinity, ok := m.Selector().(*SessionAffinitySelector); ok && affinity != nil && affinity.cache != nil {
		binding, found := affinity.cache.liveBindingMatching(func(group sessionEntry) bool {
			if callerScope != "" && group.binding.callerScope != callerScope {
				return false
			}
			matched := false
			if _, okID := candidates[group.binding.sessionID]; okID {
				matched = true
			}
			if !matched {
				for _, alias := range group.binding.aliasSessionIDs {
					if _, okAlias := candidates[alias]; okAlias {
						matched = true
						break
					}
				}
			}
			if !matched && allowAntigravity && strings.HasPrefix(group.binding.sessionID, antigravityrelay.SessionCachePrefix) {
				if inst, okInst := antigravityrelay.SessionInstance(group.binding.sessionID); okInst && inst == rawSessionID {
					matched = true
				}
			}
			if !matched {
				return false
			}
			_, okAuth := authAllowed(group.authID)
			return okAuth
		})
		if found {
			if auth, okAuth := authAllowed(binding.AuthID); okAuth {
				return binding, auth, true
			}
		}
	}

	// Persisted Antigravity conversation bindings are not keyed by callerScope,
	// so only consult them on management/unscoped lookups (callerScope == "").
	if callerScope == "" && allowAntigravity {
		if authID := strings.TrimSpace(antigravityrelay.LookupConversationBindingByID(rawSessionID)); authID != "" {
			if auth, okAuth := authAllowed(authID); okAuth {
				return SessionAffinityBinding{
					SessionID: "cascade:" + rawSessionID,
					AuthID:    auth.ID,
				}, auth, true
			}
		}
	}
	return SessionAffinityBinding{}, nil, false
}
