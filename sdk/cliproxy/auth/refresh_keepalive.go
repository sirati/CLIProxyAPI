package auth

import (
	"strings"
	"time"
)

const (
	// ClaudeMaxRefreshInterval caps how long a Claude credential may go without
	// rotating its refresh token even if the access-token expiry is far out.
	ClaudeMaxRefreshInterval = 6 * time.Hour

	// CodexOuterMaxRefreshInterval rotates Codex outer credentials well ahead
	// of OpenAI's ~7-day early access-token invalidation and ~8-day refresh
	// token expiry, even when the outer JWT exp exceeds 10 days.
	CodexOuterMaxRefreshInterval = 5 * 24 * time.Hour

	// CodexSIWCMaxRefreshInterval caps how long a Codex SIWC refresh token may
	// sit unrotated before proactive keepalive (still honoring earliest_refresh_at).
	CodexSIWCMaxRefreshInterval = 5 * 24 * time.Hour

	// AntigravityMaxRefreshInterval caps how long an Antigravity refresh token
	// may sit unrotated in lazy mode before proactive keepalive runs.
	AntigravityMaxRefreshInterval = 6 * 24 * time.Hour

	// DefaultRefreshTokenExpiryLead is the default lead time before a provider-
	// reported refresh_expires_at timestamp when no larger provider lead applies.
	DefaultRefreshTokenExpiryLead = 24 * time.Hour
)

// RefreshTokenExpirationTime extracts the optional refresh-token expiry time
// stored in top-level credential metadata.
func (a *Auth) RefreshTokenExpirationTime() (time.Time, bool) {
	if a == nil || a.Metadata == nil {
		return time.Time{}, false
	}
	return lookupMetadataTime(
		a.Metadata,
		"refresh_expires_at",
		"refreshExpiresAt",
		"refresh_token_expires_at",
		"refreshTokenExpiresAt",
	)
}

// SIWCRefreshTokenExpirationTime extracts the optional refresh-token expiry
// time stored in the nested "siwc" credential metadata section.
func (a *Auth) SIWCRefreshTokenExpirationTime() (time.Time, bool) {
	if a == nil || a.Metadata == nil {
		return time.Time{}, false
	}
	siwcMap, ok := a.Metadata["siwc"].(map[string]any)
	if !ok || len(siwcMap) == 0 {
		return time.Time{}, false
	}
	return lookupMetadataTime(
		siwcMap,
		"refresh_expires_at",
		"refreshExpiresAt",
		"refresh_token_expires_at",
		"refreshTokenExpiresAt",
	)
}

func providerMaxRefreshInterval(provider string) time.Duration {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "claude":
		return ClaudeMaxRefreshInterval
	case "codex":
		return CodexOuterMaxRefreshInterval
	case "antigravity":
		return AntigravityMaxRefreshInterval
	default:
		return 0
	}
}

func providerRefreshTokenExpiryLead(provider string, accessLead *time.Duration) time.Duration {
	lead := DefaultRefreshTokenExpiryLead
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "claude":
		lead = 4 * time.Hour
	case "codex":
		lead = CodexOuterRefreshLead
	case "antigravity":
		lead = 24 * time.Hour
	}
	if accessLead != nil && *accessLead > lead {
		lead = *accessLead
	}
	return lead
}

// refreshTokenKeepaliveDueAt returns the earliest proactive refresh deadline
// needed to keep a refresh token from expiring, considering both an explicit
// provider-reported refresh_expires_at timestamp and a per-provider maximum
// rotation interval since last_refresh.
func refreshTokenKeepaliveDueAt(provider string, last, refreshExpiry time.Time, accessLead *time.Duration) (time.Time, bool) {
	var due time.Time
	consider := func(candidate time.Time) {
		if candidate.IsZero() {
			return
		}
		if due.IsZero() || candidate.Before(due) {
			due = candidate
		}
	}

	if !refreshExpiry.IsZero() {
		rtLead := providerRefreshTokenExpiryLead(provider, accessLead)
		if !last.IsZero() && refreshExpiry.After(last) {
			if half := refreshExpiry.Sub(last) / 2; half > 0 && rtLead > half {
				rtLead = half
			}
		}
		consider(refreshExpiry.Add(-rtLead))
	}

	if !last.IsZero() {
		if maxInterval := providerMaxRefreshInterval(provider); maxInterval > 0 {
			consider(last.Add(maxInterval))
		}
	}

	if due.IsZero() {
		return time.Time{}, false
	}
	return due, true
}

func siwcRefreshTokenKeepaliveDueAt(last, refreshExpiry time.Time) (time.Time, bool) {
	var due time.Time
	consider := func(candidate time.Time) {
		if candidate.IsZero() {
			return
		}
		if due.IsZero() || candidate.Before(due) {
			due = candidate
		}
	}

	if !refreshExpiry.IsZero() {
		rtLead := DefaultRefreshTokenExpiryLead
		if !last.IsZero() && refreshExpiry.After(last) {
			if half := refreshExpiry.Sub(last) / 2; half > 0 && rtLead > half {
				rtLead = half
			}
		}
		consider(refreshExpiry.Add(-rtLead))
	}

	if !last.IsZero() {
		consider(last.Add(CodexSIWCMaxRefreshInterval))
	}

	if due.IsZero() {
		return time.Time{}, false
	}
	return due, true
}

func authEffectiveLastRefresh(a *Auth) time.Time {
	if a == nil {
		return time.Time{}
	}
	if ts, ok := authLastRefreshTimestamp(a); ok && !ts.IsZero() {
		return ts
	}
	if !a.LastRefreshedAt.IsZero() {
		return a.LastRefreshedAt
	}
	return time.Time{}
}

func refreshTokenKeepaliveDueAtForAuth(a *Auth, accessLead *time.Duration) (time.Time, bool) {
	if a == nil || !authHasRefreshCredential(a) || authHasUnchangedRejectedRefreshToken(a) {
		return time.Time{}, false
	}
	provider := strings.ToLower(strings.TrimSpace(a.Provider))
	if provider == "" {
		provider = strings.ToLower(authMetadataString(a, "type"))
	}
	last := authEffectiveLastRefresh(a)
	refreshExpiry, _ := a.RefreshTokenExpirationTime()
	return refreshTokenKeepaliveDueAt(provider, last, refreshExpiry, accessLead)
}

func (p RefreshPolicy) lazyRefreshKeepaliveDueAt(a *Auth) (time.Time, bool) {
	if a == nil {
		return time.Time{}, false
	}
	lead := p.Lead(a.Provider, ProviderRefreshLead(a.Provider, a.Runtime))
	return refreshTokenKeepaliveDueAtForAuth(a, lead)
}
