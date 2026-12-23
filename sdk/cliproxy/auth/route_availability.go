package auth

import (
	"context"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/antigravityrelay"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/riskguard"
)

// RouteAvailabilityQuery specifies a single-provider route to evaluate locally
// without issuing any upstream provider request.
type RouteAvailabilityQuery struct {
	Provider         string
	Model            string
	SessionID        string
	PreferredAccount string
}

// RouteAvailabilityStatus reports local scheduling availability and ETA for a
// (provider, model) route, accounting for separate provider quota buckets,
// free-tier model eligibility, cooldowns, network quarantine, outage backoff,
// and soft session affinity / switchover cooldowns.
type RouteAvailabilityStatus struct {
	Provider             string     `json:"provider"`
	Model                string     `json:"model"`
	State                string     `json:"state"`
	Available            bool       `json:"available"`
	RetryAt              *time.Time `json:"retry_at,omitempty"`
	RetryAfterSeconds    int64      `json:"retry_after_seconds,omitempty"`
	Reason               string     `json:"reason"`
	Bucket               string     `json:"bucket,omitempty"`
	Switchover           bool       `json:"switchover"`
	EligibleCredentials  int        `json:"eligible_credentials"`
	AvailableCredentials int        `json:"available_credentials"`
	BoundAuthID          string     `json:"bound_auth_id,omitempty"`
	BoundAvailable       *bool      `json:"bound_available,omitempty"`
	CheckedAt            time.Time  `json:"checked_at"`
}

func effectiveAuthProxyURL(auth *Auth, cfg *config.Config) string {
	if auth != nil {
		if proxyURL := strings.TrimSpace(auth.ProxyURL); proxyURL != "" {
			return proxyURL
		}
	}
	if cfg != nil {
		return strings.TrimSpace(cfg.ProxyURL)
	}
	return ""
}

func antigravityAuthQuarantineUntil(auth *Auth, cfg *config.Config, now time.Time) (time.Time, bool) {
	if auth == nil {
		return time.Time{}, false
	}
	networkHash := riskguard.NetworkHash(effectiveAuthProxyURL(auth, cfg))
	if q, ok := riskguard.DefaultBreaker().Quarantined(networkHash); ok && q.Until.After(now) {
		return q.Until.UTC(), true
	}
	return time.Time{}, false
}

// evaluateCredentialAvailabilityForModel evaluates whether a single enabled
// credential can serve model on normProvider at now, returning:
//   - blocked: true if the credential cannot serve model right now
//   - reason: machine-readable block reason
//   - next: earliest known timed recovery instant (zero if untimed)
func (m *Manager) evaluateCredentialAvailabilityForModel(
	ctx context.Context,
	cfg *config.Config,
	auth *Auth,
	normProvider string,
	model string,
	now time.Time,
) (blocked bool, reason string, next time.Time) {
	if auth == nil {
		return true, "all_disabled", time.Time{}
	}
	isAntigravity := normProvider == antigravityRelayProvider
	checkModel := model
	if !isAntigravity && m != nil {
		checkModel = m.selectionModelForAuth(auth, model)
	}

	if isAntigravity {
		if qUntil, quarantined := antigravityAuthQuarantineUntil(auth, cfg, now); quarantined {
			return true, "network_quarantine", qUntil
		}
	}

	if isBlocked, br, retry := isAuthBlockedForModelForRequest(ctx, auth, checkModel, now); isBlocked {
		mapped := mapBlockReason(auth, br, isAntigravity, checkModel, now)
		if isAntigravity && br == blockReasonCooldown {
			// Check effort siblings too so model-level 5h/weekly limits agree with
			// Antigravity startup and Turn-1 selection.
			for _, sibling := range antigravityrelay.EffortSiblingModels(checkModel) {
				if sibling == strings.ToLower(strings.TrimSpace(checkModel)) {
					continue
				}
				if sb, _, sNext := isAuthBlockedForModelForRequest(ctx, auth, sibling, now); sb && sNext.After(retry) {
					retry = sNext
				}
			}
		}
		return true, mapped, retry
	}

	if isAntigravity && strings.TrimSpace(checkModel) != "" {
		// Also check effort-tier sibling cooldowns and weekly bucket exhaustion
		// so availability matches passthrough startup and Turn-1 routing.
		for _, sibling := range antigravityrelay.EffortSiblingModels(checkModel) {
			if sibling == strings.ToLower(strings.TrimSpace(checkModel)) {
				continue
			}
			if sb, br, sNext := isAuthBlockedForModelForRequest(ctx, auth, sibling, now); sb {
				return true, mapBlockReason(auth, br, true, sibling, now), sNext
			}
		}
		if until, exhausted := antigravityrelay.ModelQuotaExhaustedUntil(auth.ID, checkModel, now); exhausted {
			return true, "quota_exhausted", until
		}
	}

	if normProvider == "claude" {
		if signals := claudeUnifiedSignals(auth); signals != nil && claudeWindowsRejected(signals, checkModel, now) {
			var earliest time.Time
			for _, window := range []string{"5h", "7d", "7d_sonnet", "7d_opus"} {
				if resetAt, ok := claudeWindowReset(signals, window, now); ok && resetAt.After(now) {
					statusKey := claudeUnifiedSignalPrefix + window + "-status"
					if strings.EqualFold(strings.TrimSpace(signals[statusKey]), "rejected") {
						if earliest.IsZero() || resetAt.Before(earliest) {
							earliest = resetAt
						}
					}
				}
			}
			return true, "quota_exhausted", earliest
		}
	}

	if m != nil && m.OutageHoldEnabledForProvider(normProvider) {
		if nextAt, closed := m.outageGates().nextRetryAt(auth.ID, checkModel, now); closed {
			return true, "outage_backoff", nextAt
		}
	}

	return false, "ready", time.Time{}
}

func mapBlockReason(auth *Auth, br blockReason, isAntigravity bool, model string, now time.Time) string {
	switch br {
	case blockReasonCooldown:
		if isAntigravity {
			if _, exhausted := antigravityrelay.ModelQuotaExhaustedUntil(auth.ID, model, now); exhausted {
				return "quota_exhausted"
			}
		}
		if auth != nil && (auth.Quota.Exceeded || hasModelQuotaCooldown(auth, model, now)) {
			return "quota_exhausted"
		}
		return "cooldown"
	case blockReasonDisabled:
		if auth != nil && RoutingStopped(auth) {
			return "routing_stopped"
		}
		if auth != nil && (auth.RequiresSignIn || hasUnauthorizedAuthFailure(auth)) {
			return "auth_error"
		}
		return "all_disabled"
	default:
		return "cooldown"
	}
}

func hasModelQuotaCooldown(auth *Auth, model string, now time.Time) bool {
	if auth == nil || len(auth.ModelStates) == 0 {
		return false
	}
	key := modelStateLookupKey(auth, model)
	for sm, state := range auth.ModelStates {
		if state == nil || !state.Quota.Exceeded {
			continue
		}
		if modelStateLookupKey(auth, sm) == key && (state.Quota.NextRecoverAt.IsZero() || state.Quota.NextRecoverAt.After(now)) {
			return true
		}
	}
	return false
}

func claudeOrCodexBucketHint(auth *Auth, normProvider string, model string, now time.Time) string {
	if auth == nil {
		return ""
	}
	if normProvider == "claude" {
		if signals := claudeUnifiedSignals(auth); signals != nil {
			for _, pair := range [][2]string{{"7d", "seven_day"}, {"5h", "five_hour"}} {
				if strings.EqualFold(strings.TrimSpace(signals[claudeUnifiedSignalPrefix+pair[0]+"-status"]), "rejected") {
					return pair[1]
				}
			}
		}
	}
	if auth.Quota.Exceeded && auth.Quota.Reason == "credential_quota" {
		return "account"
	}
	if hasModelQuotaCooldown(auth, model, now) {
		return "model"
	}
	return ""
}

// EvaluateRouteAvailability evaluates local scheduling availability and real
// next retry_at ETA for a single-provider route, honoring separate provider
// budgets, Antigravity free-tier catalog boundaries, cooldowns, outage backoff,
// risk-guard quarantine, and soft session affinity / switchover cooldowns.
// It never issues upstream requests and never crosses provider families.
func (m *Manager) EvaluateRouteAvailability(ctx context.Context, q RouteAvailabilityQuery, now time.Time) RouteAvailabilityStatus {
	normProvider := canonicalSchedulingProvider(q.Provider)
	trimmedModel := strings.TrimSpace(q.Model)
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	status := RouteAvailabilityStatus{
		Provider:  normProvider,
		Model:     trimmedModel,
		State:     "waiting",
		Available: false,
		Reason:    "no_eligible_credentials",
		CheckedAt: now,
	}
	if m == nil || normProvider == "" || trimmedModel == "" {
		return status
	}

	isAntigravity := normProvider == antigravityRelayProvider
	if isAntigravity {
		status.Bucket, _ = antigravityrelay.WeeklyBucketIDForModel(trimmedModel)
	}

	excludeZeroWeight := selectorExcludesZeroWeight(m.Selector())
	reg := registry.GetGlobalRegistry()
	cfg, _ := m.runtimeConfig.Load().(*config.Config)

	// Resolve bound / preferred credential within this provider strictly.
	var (
		boundAuthID     string
		boundSessionKey string
		fromSession     bool
	)
	rawSessionID := strings.TrimSpace(q.SessionID)
	if rawSessionID != "" {
		if binding, boundAuth, ok := m.LookupSessionAffinityByRawID(ctx, rawSessionID, "", false, normProvider); ok && boundAuth != nil {
			boundAuthID = strings.TrimSpace(boundAuth.ID)
			boundSessionKey = strings.TrimSpace(binding.SessionID)
			fromSession = true
		}
	}
	if boundAuthID == "" && strings.TrimSpace(q.PreferredAccount) != "" {
		if resolvedID, ok := m.ResolvePreferredAuthID(ctx, q.PreferredAccount, normProvider); ok && resolvedID != "" {
			boundAuthID = resolvedID
		}
	}
	status.BoundAuthID = boundAuthID

	// Check Antigravity terminal-ban tombstone on the session (never switches).
	if isAntigravity && (rawSessionID != "" || boundSessionKey != "") {
		for _, suspendedAuthID := range antigravityrelay.LookupSuspendedAuthIDsBySessionOrID(boundSessionKey, rawSessionID) {
			if suspendedAuth, ok := m.GetByID(suspendedAuthID); ok && suspendedAuth != nil {
				if hasTerminalAccountSuspension(suspendedAuth) || suspendedAuth.Disabled || suspendedAuth.Status == StatusDisabled {
					boundAvail := false
					status.BoundAuthID = suspendedAuth.ID
					status.BoundAvailable = &boundAvail
					status.Reason = "session_suspended"
					return status
				}
			}
		}
	}

	var (
		anyProviderAuth      bool
		allDisabledOrStopped bool = true
		boundEligible        bool
		boundAvail           bool
		boundRetry           time.Time
		boundReason          string
		earliestRetry        time.Time
		earliestReason       string
		earliestBucket       string
		otherAvailable       int
	)

	for _, auth := range m.List() {
		if auth == nil {
			continue
		}
		if canonicalSchedulingProvider(executorKeyFromAuth(auth)) != normProvider {
			continue
		}
		anyProviderAuth = true
		if isAuthDisabled(auth) {
			continue
		}
		if excludeZeroWeight && authWeight(auth) <= 0 {
			continue
		}
		allDisabledOrStopped = false

		// Per-account model eligibility (free-tier vs paid catalog boundaries).
		if isAntigravity {
			if supported, known := antigravityrelay.SupportsModel(auth.ID, trimmedModel); known && !supported {
				continue
			}
		} else {
			if !m.authSupportsRouteModel(reg, auth, trimmedModel) {
				continue
			}
		}

		status.EligibleCredentials++
		blocked, reason, next := m.evaluateCredentialAvailabilityForModel(ctx, cfg, auth, normProvider, trimmedModel, now)
		if !blocked {
			status.AvailableCredentials++
			if boundAuthID != "" && auth.ID == boundAuthID {
				boundEligible = true
				boundAvail = true
			} else {
				otherAvailable++
			}
			continue
		}

		if boundAuthID != "" && auth.ID == boundAuthID {
			boundEligible = true
			boundAvail = false
			boundRetry = next
			boundReason = reason
		}
		if !next.IsZero() && next.After(now) {
			if earliestRetry.IsZero() || next.Before(earliestRetry) {
				earliestRetry = next
				earliestReason = reason
				if isAntigravity {
					earliestBucket = antigravityrelay.ExhaustedBucketForModel(auth.ID, trimmedModel, now)
				} else {
					earliestBucket = claudeOrCodexBucketHint(auth, normProvider, trimmedModel, now)
				}
			}
		} else if earliestReason == "" {
			earliestReason = reason
		}
	}

	if boundAuthID != "" {
		b := boundAvail
		status.BoundAvailable = &b
	}

	// If session has rebind-on: never and is bound to an unavailable credential,
	// only the bound credential can satisfy it.
	rebindNever := false
	if fromSession {
		if affinity, ok := m.Selector().(*SessionAffinitySelector); ok && affinity != nil {
			rebindNever = affinity.rebindNeverForModel(trimmedModel)
		}
	}
	if rebindNever && boundAuthID != "" && !boundAvail {
		status.State = "waiting"
		status.Available = false
		if boundReason != "" {
			status.Reason = boundReason
		} else if !boundEligible {
			status.Reason = "no_eligible_credentials"
		}
		if !boundRetry.IsZero() && boundRetry.After(now) {
			r := antigravityrelay.CeilTimeToSecond(boundRetry)
			status.RetryAt = &r
			status.RetryAfterSeconds = max(int64(r.Sub(now)/time.Second), 1)
		}
		return status
	}

	// Antigravity switchover cooldown check when the bound session's account is
	// exhausted and another eligible account has budget.
	if isAntigravity && boundAuthID != "" && !boundAvail && otherAvailable > 0 && antigravityrelay.SwitchoverCooldown() > 0 {
		if readyAt, hasGate := antigravityrelay.LookupSwitchoverGateBySessionOrID(boundSessionKey, rawSessionID, boundAuthID); hasGate && readyAt.After(now) {
			waitUntil := readyAt
			if !boundRetry.IsZero() && boundRetry.After(now) && boundRetry.Before(waitUntil) {
				waitUntil = boundRetry
			}
			r := antigravityrelay.CeilTimeToSecond(waitUntil)
			status.State = "waiting"
			status.Available = false
			status.Switchover = true
			status.Reason = "switchover_cooldown"
			status.RetryAt = &r
			status.RetryAfterSeconds = max(int64(r.Sub(now)/time.Second), 1)
			return status
		}
	}

	if status.AvailableCredentials > 0 {
		status.State = "available"
		status.Available = true
		if boundAuthID != "" && !boundAvail {
			status.Switchover = true
			status.Reason = "switchover_available"
		} else {
			status.Reason = "ready"
		}
		return status
	}

	// No credential is currently available.
	status.State = "waiting"
	status.Available = false
	if !anyProviderAuth || status.EligibleCredentials == 0 {
		if anyProviderAuth && allDisabledOrStopped {
			status.Reason = "all_disabled"
		} else {
			status.Reason = "no_eligible_credentials"
		}
		return status
	}
	if earliestReason != "" {
		status.Reason = earliestReason
	} else {
		status.Reason = "cooldown"
	}
	if earliestBucket != "" {
		status.Bucket = earliestBucket
	}
	if !earliestRetry.IsZero() && earliestRetry.After(now) {
		r := antigravityrelay.CeilTimeToSecond(earliestRetry)
		status.RetryAt = &r
		secs := int64((r.Sub(now) + time.Second - 1) / time.Second)
		if secs < 1 {
			secs = 1
		}
		status.RetryAfterSeconds = secs
	}
	return status
}
