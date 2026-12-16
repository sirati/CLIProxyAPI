// Package riskguard holds provider-neutral credential risk guards: upstream
// failure classes, privacy-preserving identity fingerprints, a request-scoped
// attempt counter, per-credential admission limits, and a shared
// network-identity circuit breaker.
//
// Nothing in this package stores or logs raw prompts, tokens, proxy
// credentials or request bodies. Identities leave the package only as
// truncated, domain-separated SHA-256 hashes.
package riskguard

import (
	"strings"
	"sync/atomic"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

// Class labels an upstream failure for routing decisions and telemetry.
type Class string

const (
	// ClassNone means the failure carried no risk-relevant signal.
	ClassNone Class = ""
	// ClassQuota is a quota or rate limit that carries RetryInfo, a quota
	// ErrorInfo reason, quota wording, or a Retry-After hint.
	ClassQuota Class = "quota"
	// ClassCapacity is provider overload (MODEL_CAPACITY_EXHAUSTED and similar).
	ClassCapacity Class = "capacity"
	// ClassFingerprint is a detail-free RESOURCE_EXHAUSTED 429. Field reports
	// tie it to request content rather than quota, and rotating it spreads the
	// same payload across the pool.
	ClassFingerprint Class = "fingerprint_429"
	// ClassTOSViolation is a terminal 403 TOS_VIOLATION account suspension.
	ClassTOSViolation Class = "terminal_tos_violation"
	// ClassValidationRequired is a terminal 403 VALIDATION_REQUIRED challenge.
	ClassValidationRequired Class = "terminal_validation_required"
	// ClassPermissionDenied is a 403 PERMISSION_DENIED rejection other than a
	// per-account VALIDATION_REQUIRED challenge or a geo-location rejection.
	ClassPermissionDenied Class = "permission_denied_403"
	// ClassNetworkLocation is a proxy exit-IP geo-location rejection.
	ClassNetworkLocation Class = "network_location"
	// ClassLocalLimit is a local per-credential or per-request limit refusal.
	ClassLocalLimit Class = "local_limit"
	// ClassNetworkQuarantine is a local refusal while the network breaker is open.
	ClassNetworkQuarantine Class = "network_quarantine"
)

// Terminal reports whether the class is a terminal account state.
func (c Class) Terminal() bool {
	return c == ClassTOSViolation || c == ClassValidationRequired
}

// Settings is the parsed, ready-to-use form of AntigravityRiskGuardsConfig.
type Settings struct {
	StopOnFingerprint429  bool
	MaxAttemptsPerRequest int
	Limits                Limits
	WarmupMaxAge          time.Duration
	WarmupLimits          Limits
	Breaker               BreakerSettings
}

// SettingsFromConfig parses the Antigravity risk guard configuration. A nil
// config yields the all-off defaults.
func SettingsFromConfig(cfg *config.Config) Settings {
	if cfg == nil {
		return Settings{}
	}
	guards := cfg.Antigravity.RiskGuards
	s := Settings{
		StopOnFingerprint429:  guards.StopOnFingerprint429,
		MaxAttemptsPerRequest: guards.MaxAttemptsPerRequest,
		Limits:                LimitsFromConfig(guards.Limits),
		WarmupLimits:          LimitsFromConfig(guards.Warmup.Limits),
		Breaker:               BreakerSettingsFromConfig(guards.NetworkBreaker),
	}
	if s.MaxAttemptsPerRequest < 0 {
		s.MaxAttemptsPerRequest = 0
	}
	if age, ok := parsePositiveDuration(guards.Warmup.MaxAge); ok {
		s.WarmupMaxAge = age
	}
	return s
}

// LimitsFor returns the limits that apply to a credential first seen at
// firstSeen. Credentials of unknown age use the regular limits.
func (s Settings) LimitsFor(firstSeen time.Time, known bool, now time.Time) (Limits, bool) {
	if known && s.WarmupMaxAge > 0 && now.Sub(firstSeen) < s.WarmupMaxAge {
		return s.WarmupLimits, true
	}
	return s.Limits, false
}

func parsePositiveDuration(raw string) (time.Duration, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, false
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return 0, false
	}
	return d, true
}

// clockFunc is the package time source. Tests replace it through SetClock.
var clockFunc atomic.Pointer[func() time.Time]

func now() time.Time {
	if fn := clockFunc.Load(); fn != nil && *fn != nil {
		return (*fn)()
	}
	return time.Now()
}

// Now returns the package time source, so callers outside the package can
// share the clock that the guards use.
func Now() time.Time { return now() }

// SetClock replaces the package time source and returns a function that
// restores the previous one. It exists for deterministic tests.
func SetClock(fn func() time.Time) (restore func()) {
	previous := clockFunc.Load()
	if fn == nil {
		clockFunc.Store(nil)
	} else {
		clockFunc.Store(&fn)
	}
	return func() { clockFunc.Store(previous) }
}

// Reset clears all process-wide guard state. It exists for tests.
func Reset() {
	defaultLimiter.reset()
	defaultBreaker.reset()
	defaultEvents.reset()
}
