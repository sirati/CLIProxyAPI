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
// strict fail-closed budget verification, and soft session affinity /
// switchover cooldowns.
type RouteAvailabilityStatus struct {
	Provider                      string     `json:"provider"`
	Model                         string     `json:"model"`
	State                         string     `json:"state"`
	Available                     bool       `json:"available"`
	BudgetConfirmed               bool       `json:"budget_confirmed"`
	RetryAt                       *time.Time `json:"retry_at,omitempty"`
	RetryAfterSeconds             int64      `json:"retry_after_seconds,omitempty"`
	Reason                        string     `json:"reason"`
	Bucket                        string     `json:"bucket,omitempty"`
	Switchover                    bool       `json:"switchover"`
	EligibleCredentials           int        `json:"eligible_credentials"`
	AvailableCredentials          int        `json:"available_credentials"`
	ConfirmedAvailableCredentials int        `json:"confirmed_available_credentials"`
	BoundAuthID                   string     `json:"bound_auth_id,omitempty"`
	BoundAvailable                *bool      `json:"bound_available,omitempty"`
	CheckedAt                     time.Time  `json:"checked_at"`
}

const modelSupportExclusionTTL = 12 * time.Hour

// isAuthModelUnsupportedByPlan reports whether auth recently received an
// upstream model-support failure (for example model_not_found or "not available
// for your plan") for model. This remains active for up to 12 hours even when
// disable_cooling clears NextRetryAfter.
func isAuthModelUnsupportedByPlan(auth *Auth, model string, now time.Time) bool {
	if auth == nil || len(auth.ModelStates) == 0 || strings.TrimSpace(model) == "" {
		return false
	}
	key := modelStateLookupKey(auth, model)
	for sm, state := range auth.ModelStates {
		if state == nil || state.LastError == nil || !isModelSupportResultError(state.LastError) {
			continue
		}
		if modelStateLookupKey(auth, sm) != key {
			continue
		}
		if !state.NextRetryAfter.IsZero() {
			if state.NextRetryAfter.After(now) {
				return true
			}
			continue
		}
		if (state.Unavailable || state.Status == StatusError) && (state.UpdatedAt.IsZero() || now.Sub(state.UpdatedAt) < modelSupportExclusionTTL) {
			return true
		}
	}
	return false
}

func codexAuthPlanType(auth *Auth) string {
	if auth == nil {
		return ""
	}
	if plan := authAttribute(auth, "plan_type"); plan != "" {
		return plan
	}
	if plan := authMetadataString(auth, "plan_type"); plan != "" {
		return plan
	}
	if len(auth.Quota.Signals) > 0 {
		if plan := strings.TrimSpace(usageSignal(auth.Quota.Signals, "X-Codex-Plan-Type")); plan != "" {
			return plan
		}
	}
	return ""
}

func codexExhaustedRetryAtAndBucket(auth *Auth, now time.Time) (time.Time, string) {
	if auth == nil || len(auth.Quota.Signals) == 0 {
		return time.Time{}, ""
	}
	primary := parseCodexWindowSlot(auth.Quota.Signals, "x-codex-primary-", auth.Quota.ObservedAt, now)
	secondary := parseCodexWindowSlot(auth.Quota.Signals, "x-codex-secondary-", auth.Quota.ObservedAt, now)

	slotBucket := func(slot codexWindowSlot, isPrimary bool, otherPresent bool) string {
		if slot.hasWindow {
			if isCodexLongWindowMinutes(slot.windowMins) {
				return "seven_day"
			}
			if slot.windowMins == codexFiveHourWindowMinutes {
				return "five_hour"
			}
		}
		if !isPrimary {
			return "seven_day"
		}
		if !otherPresent && slot.hasReset {
			anchor := auth.Quota.ObservedAt
			if anchor.IsZero() {
				anchor = now
			}
			if slot.resetAt.Sub(anchor) > 6*time.Hour {
				return "seven_day"
			}
		}
		return "five_hour"
	}

	var latest time.Time
	bucket := ""
	checkSlot := func(slot codexWindowSlot, isPrimary bool, otherPresent bool) {
		if !slot.present || !slot.hasUsed || slot.used < 100 {
			return
		}
		if slot.hasReset && !slot.resetAt.After(now) {
			return
		}
		if slot.hasReset && slot.resetAt.After(latest) {
			latest = slot.resetAt
			bucket = slotBucket(slot, isPrimary, otherPresent)
		} else if bucket == "" {
			bucket = slotBucket(slot, isPrimary, otherPresent)
		}
	}
	checkSlot(primary, true, secondary.present)
	checkSlot(secondary, false, primary.present)

	if latest.IsZero() {
		allowedRaw := strings.TrimSpace(usageSignal(auth.Quota.Signals, "x-codex-allowed"))
		reachedRaw := strings.TrimSpace(usageSignal(auth.Quota.Signals, "x-codex-limit-reached"))
		if strings.EqualFold(allowedRaw, "false") || strings.EqualFold(reachedRaw, "true") {
			for _, item := range []struct {
				slot      codexWindowSlot
				isPrimary bool
				other     bool
			}{{primary, true, secondary.present}, {secondary, false, primary.present}} {
				if item.slot.present && item.slot.hasReset && item.slot.resetAt.After(now) {
					if item.slot.resetAt.After(latest) {
						latest = item.slot.resetAt
						bucket = slotBucket(item.slot, item.isPrimary, item.other)
					}
				}
			}
		}
	}
	return latest, bucket
}

func claudeWindowBucketName(window string) string {
	switch window {
	case "5h":
		return "five_hour"
	case "7d":
		return "seven_day"
	case "7d_sonnet":
		return "seven_day_sonnet"
	case "7d_opus":
		return "seven_day_opus"
	case "7d_oi":
		return "seven_day_overage_included"
	default:
		return window
	}
}

func claudeSignalsHaveObservedBudget(signals map[string]string) bool {
	if len(signals) == 0 {
		return false
	}
	for _, window := range []string{"5h", "7d"} {
		if strings.TrimSpace(signals[window+"-utilization"]) != "" ||
			strings.TrimSpace(signals[window+"-status"]) != "" ||
			strings.TrimSpace(signals[window+"-reset"]) != "" {
			return true
		}
	}
	return false
}

func claudeModelExhaustedInfo(signals map[string]string, model string, now time.Time) (exhausted bool, retryAt time.Time, bucket string) {
	if len(signals) == 0 {
		return false, time.Time{}, ""
	}
	for _, window := range claudeApplicableWindows(model) {
		ex, resetAt := claudeWindowExhausted(signals, window, now)
		if !ex {
			continue
		}
		exhausted = true
		if !resetAt.IsZero() && resetAt.After(now) {
			if resetAt.After(retryAt) {
				retryAt = resetAt
				bucket = claudeWindowBucketName(window)
			}
		} else if bucket == "" {
			bucket = claudeWindowBucketName(window)
		}
	}
	return exhausted, retryAt, bucket
}

type strictCredentialBudgetStatus int

const (
	credBudgetConfirmed strictCredentialBudgetStatus = iota
	credBudgetUnsupportedByPlan
	credBudgetUnverified
	credBudgetBlocked
)

type strictCredentialBudgetResult struct {
	status  strictCredentialBudgetStatus
	reason  string
	retryAt time.Time
	bucket  string
}

// evaluateStrictModelBudgetForCredential enforces fail-closed model support and
// budget confirmation for one enabled credential on normProvider at now.
func (m *Manager) evaluateStrictModelBudgetForCredential(
	ctx context.Context,
	cfg *config.Config,
	reg *registry.ModelRegistry,
	auth *Auth,
	normProvider string,
	model string,
	passthrough bool,
	now time.Time,
) strictCredentialBudgetResult {
	if auth == nil {
		return strictCredentialBudgetResult{status: credBudgetBlocked, reason: "all_disabled"}
	}
	isAntigravity := normProvider == antigravityRelayProvider
	checkModel := model
	if !isAntigravity && !passthrough && m != nil {
		checkModel = m.selectionModelForAuth(auth, model)
	}

	// 1. Model support and catalog/plan verification.
	unverifiedModelOrPlan := false
	if isAuthModelUnsupportedByPlan(auth, checkModel, now) || (checkModel != model && isAuthModelUnsupportedByPlan(auth, model, now)) {
		return strictCredentialBudgetResult{status: credBudgetUnsupportedByPlan, reason: "model_not_supported_by_plan"}
	}
	if isAntigravity {
		if strings.TrimSpace(model) == "" {
			return strictCredentialBudgetResult{status: credBudgetUnverified, reason: "unverified_credentials"}
		}
		supported, known := antigravityrelay.SupportsModel(auth.ID, model)
		if !known {
			unverifiedModelOrPlan = true
		} else if !supported {
			weeklyBucket, _ := antigravityrelay.WeeklyBucketIDForModel(model)
			return strictCredentialBudgetResult{status: credBudgetUnsupportedByPlan, reason: "model_not_supported_by_plan", bucket: weeklyBucket}
		}
	} else {
		if normProvider == "codex" && auth.AuthKind() != AuthKindAPIKey && codexAuthPlanType(auth) == "" {
			unverifiedModelOrPlan = true
		}
		if !passthrough && !m.authSupportsRouteModel(reg, auth, model) {
			return strictCredentialBudgetResult{status: credBudgetUnsupportedByPlan, reason: "model_not_supported_by_plan"}
		}
	}

	// 2. Runtime blocks (quarantine, cooldowns, exhausted quota, outage gate).
	// If an unprobed credential already incurred an active timed cooldown for
	// model (e.g. a 429 before its first catalog probe), keep reporting that
	// real cooldown ETA while cooling, but still fail closed as unverified once
	// the cooldown expires.
	if blocked, reason, next := m.evaluateCredentialAvailabilityForModel(ctx, cfg, auth, normProvider, model, now); blocked {
		if unverifiedModelOrPlan && (next.IsZero() || !next.After(now)) {
			weeklyBucket := ""
			if isAntigravity {
				weeklyBucket, _ = antigravityrelay.WeeklyBucketIDForModel(model)
			}
			return strictCredentialBudgetResult{status: credBudgetUnverified, reason: "unverified_credentials", bucket: weeklyBucket}
		}
		bucket := ""
		if isAntigravity {
			bucket = antigravityrelay.ExhaustedBucketForModel(auth.ID, model, now)
		} else {
			bucket = claudeOrCodexBucketHint(auth, normProvider, checkModel, now)
		}
		return strictCredentialBudgetResult{status: credBudgetBlocked, reason: reason, retryAt: next, bucket: bucket}
	}
	if unverifiedModelOrPlan {
		weeklyBucket := ""
		if isAntigravity {
			weeklyBucket, _ = antigravityrelay.WeeklyBucketIDForModel(model)
		}
		return strictCredentialBudgetResult{status: credBudgetUnverified, reason: "unverified_credentials", bucket: weeklyBucket}
	}

	// 3. Strict positive budget verification for quota-tracked OAuth providers.
	switch {
	case isAntigravity:
		confirmed, reason, retryAt, bucket := antigravityrelay.ModelBudgetConfirmed(auth.ID, model, now)
		if !confirmed {
			switch reason {
			case "model_not_supported_by_plan":
				return strictCredentialBudgetResult{status: credBudgetUnsupportedByPlan, reason: reason, bucket: bucket}
			case "unverified_credentials":
				return strictCredentialBudgetResult{status: credBudgetUnverified, reason: reason, bucket: bucket}
			default:
				return strictCredentialBudgetResult{status: credBudgetBlocked, reason: reason, retryAt: retryAt, bucket: bucket}
			}
		}
		return strictCredentialBudgetResult{status: credBudgetConfirmed, reason: "ready", bucket: bucket}

	case normProvider == "codex" && auth.AuthKind() != AuthKindAPIKey:
		snap, ok := codexBudgetWindowSnapshot(auth.Quota.Signals, auth.Quota.ObservedAt, now)
		if !ok {
			return strictCredentialBudgetResult{status: credBudgetUnverified, reason: "unverified_credentials"}
		}
		if snap.Exhausted {
			retryAt, bucket := codexExhaustedRetryAtAndBucket(auth, now)
			if bucket == "" {
				bucket = claudeOrCodexBucketHint(auth, normProvider, checkModel, now)
			}
			return strictCredentialBudgetResult{status: credBudgetBlocked, reason: "quota_exhausted", retryAt: retryAt, bucket: bucket}
		}
		return strictCredentialBudgetResult{status: credBudgetConfirmed, reason: "ready"}

	case normProvider == "claude" && auth.AuthKind() != AuthKindAPIKey:
		signals := claudeUnifiedSignals(auth)
		if !claudeSignalsHaveObservedBudget(signals) {
			return strictCredentialBudgetResult{status: credBudgetUnverified, reason: "unverified_credentials"}
		}
		if exhausted, retryAt, bucket := claudeModelExhaustedInfo(signals, checkModel, now); exhausted {
			return strictCredentialBudgetResult{status: credBudgetBlocked, reason: "quota_exhausted", retryAt: retryAt, bucket: bucket}
		}
		return strictCredentialBudgetResult{status: credBudgetConfirmed, reason: "ready"}

	default:
		return strictCredentialBudgetResult{status: credBudgetConfirmed, reason: "ready"}
	}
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
		if signals := claudeUnifiedSignals(auth); signals != nil {
			if exhausted, retryAt, _ := claudeModelExhaustedInfo(signals, checkModel, now); exhausted {
				return true, "quota_exhausted", retryAt
			}
		}
	}

	if normProvider == "codex" && auth.AuthKind() != AuthKindAPIKey {
		if snap, ok := codexBudgetWindowSnapshot(auth.Quota.Signals, auth.Quota.ObservedAt, now); ok && snap.Exhausted {
			retryAt, _ := codexExhaustedRetryAtAndBucket(auth, now)
			return true, "quota_exhausted", retryAt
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
			if exhausted, _, bucket := claudeModelExhaustedInfo(signals, model, now); exhausted && bucket != "" {
				return bucket
			}
		}
	}
	if normProvider == "codex" {
		if _, bucket := codexExhaustedRetryAtAndBucket(auth, now); bucket != "" {
			return bucket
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
		anyProviderAuth        bool
		allDisabledOrStopped   bool = true
		unverifiedCount        int
		unsupportedByPlanCount int
		boundEligible          bool
		boundAvail             bool
		boundRetry             time.Time
		boundReason            string
		earliestRetry          time.Time
		earliestReason         string
		earliestBucket         string
		otherAvailable         int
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

		eval := m.evaluateStrictModelBudgetForCredential(ctx, cfg, reg, auth, normProvider, trimmedModel, isAntigravity, now)
		switch eval.status {
		case credBudgetUnsupportedByPlan:
			unsupportedByPlanCount++
			if boundAuthID != "" && auth.ID == boundAuthID {
				boundReason = eval.reason
			}
			continue
		case credBudgetUnverified:
			unverifiedCount++
			if boundAuthID != "" && auth.ID == boundAuthID {
				boundReason = eval.reason
			}
			continue
		case credBudgetConfirmed:
			status.EligibleCredentials++
			status.AvailableCredentials++
			status.ConfirmedAvailableCredentials++
			if boundAuthID != "" && auth.ID == boundAuthID {
				boundEligible = true
				boundAvail = true
			} else {
				otherAvailable++
			}
			continue
		case credBudgetBlocked:
			status.EligibleCredentials++
			if boundAuthID != "" && auth.ID == boundAuthID {
				boundEligible = true
				boundAvail = false
				boundRetry = eval.retryAt
				boundReason = eval.reason
			}
			if !eval.retryAt.IsZero() && eval.retryAt.After(now) {
				if earliestRetry.IsZero() || eval.retryAt.Before(earliestRetry) {
					earliestRetry = eval.retryAt
					earliestReason = eval.reason
					earliestBucket = eval.bucket
				}
			} else if earliestReason == "" {
				earliestReason = eval.reason
				if earliestBucket == "" {
					earliestBucket = eval.bucket
				}
			}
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
		status.BudgetConfirmed = false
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
	// exhausted and another eligible account has confirmed budget.
	if isAntigravity && boundAuthID != "" && !boundAvail && otherAvailable > 0 && antigravityrelay.SwitchoverCooldown() > 0 {
		if readyAt, hasGate := antigravityrelay.LookupSwitchoverGateBySessionOrID(boundSessionKey, rawSessionID, boundAuthID); hasGate && readyAt.After(now) {
			waitUntil := readyAt
			if !boundRetry.IsZero() && boundRetry.After(now) && boundRetry.Before(waitUntil) {
				waitUntil = boundRetry
			}
			r := antigravityrelay.CeilTimeToSecond(waitUntil)
			status.State = "waiting"
			status.Available = false
			status.BudgetConfirmed = false
			status.Switchover = true
			status.Reason = "switchover_cooldown"
			status.RetryAt = &r
			status.RetryAfterSeconds = max(int64(r.Sub(now)/time.Second), 1)
			return status
		}
	}

	if status.ConfirmedAvailableCredentials > 0 {
		status.State = "available"
		status.Available = true
		status.BudgetConfirmed = true
		if boundAuthID != "" && !boundAvail {
			status.Switchover = true
			status.Reason = "switchover_available"
		} else {
			status.Reason = "ready"
		}
		return status
	}

	// No credential has positively confirmed available budget right now.
	status.State = "waiting"
	status.Available = false
	status.BudgetConfirmed = false
	if !anyProviderAuth {
		status.Reason = "no_eligible_credentials"
		return status
	}
	if allDisabledOrStopped {
		status.Reason = "all_disabled"
		return status
	}
	if status.EligibleCredentials == 0 {
		switch {
		case unverifiedCount > 0:
			status.Reason = "unverified_credentials"
		case unsupportedByPlanCount > 0:
			status.Reason = "model_not_supported_by_plan"
		default:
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
