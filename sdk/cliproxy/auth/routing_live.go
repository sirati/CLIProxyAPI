package auth

import (
	"context"
	"fmt"
	"math"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/antigravityrelay"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
)

// LiveRoutingSnapshot captures the proxy's live scheduling state without
// mutating selector trackers, session TTLs, or making any upstream calls.
type LiveRoutingSnapshot struct {
	ObservedAt         time.Time                       `json:"observed_at"`
	Policy             LiveRoutingPolicy               `json:"policy"`
	SessionAffinity    LiveSessionAffinitySummary      `json:"session_affinity"`
	OutageBackoffs     []OutageBackoffView             `json:"outage_backoffs"`
	CredentialsByIndex map[string]LiveCredentialStatus `json:"credentials_by_index"`
	Pools              []LiveRoutingPool               `json:"pools"`
	ModelRoute         *LiveRoutingPool                `json:"model_route,omitempty"`
}

// LiveRoutingPolicy reflects the active routing stack running on the proxy.
type LiveRoutingPolicy struct {
	Strategy                     string            `json:"strategy"`
	ClaudeWeeklyResetFirst       bool              `json:"claude_weekly_reset_first"`
	WeeklyCohortMaxSpreadHours   float64           `json:"weekly_cohort_max_spread_hours"`
	SessionAffinity              bool              `json:"session_affinity"`
	SessionAffinityTTL           string            `json:"session_affinity_ttl,omitempty"`
	SessionAffinitySubagents     bool              `json:"session_affinity_subagents"`
	SessionAffinityRebindOn      string            `json:"session_affinity_rebind_on,omitempty"`
	SessionAffinityRebindOnModel []string          `json:"session_affinity_rebind_on_models,omitempty"`
	OutageHoldEnabled            bool              `json:"outage_hold_enabled"`
	OutageHoldDisabledProviders  []string          `json:"outage_hold_disabled_providers,omitempty"`
	OutageHoldMaxBackoff         string            `json:"outage_hold_max_backoff,omitempty"`
	RequestRetry                 int               `json:"request_retry"`
	MaxRetryCredentials          int               `json:"max_retry_credentials"`
	WeeklyStarters               map[string]string `json:"weekly_starters,omitempty"`
	AgyUsagePolling              bool              `json:"agy_usage_polling"`
}

// LiveSessionAffinitySummary aggregates active sticky session bindings.
type LiveSessionAffinitySummary struct {
	TotalActive int                                `json:"total_active"`
	ByAuthIndex map[string]LiveAuthSessionBindings `json:"by_auth_index"`
}

// LiveAuthSessionBindings lists active sticky sessions pinned to one credential.
type LiveAuthSessionBindings struct {
	AuthID     string                   `json:"auth_id"`
	AuthIndex  string                   `json:"auth_index"`
	AuthName   string                   `json:"auth_name"`
	Count      int                      `json:"count"`
	LastUsedAt *time.Time               `json:"last_used_at,omitempty"`
	Sessions   []LiveSessionBindingItem `json:"sessions,omitempty"`
}

// LiveSessionBindingItem describes one active sticky session binding.
type LiveSessionBindingItem struct {
	SessionID  string    `json:"session_id"`
	DisplayID  string    `json:"display_id"`
	LastUsedAt time.Time `json:"last_used_at"`
	ExpiresAt  time.Time `json:"expires_at"`
}

// LiveCredentialStatus summarizes live runtime status for one credential so
// the priority board can annotate cards even when no specific model is selected.
type LiveCredentialStatus struct {
	AuthID             string     `json:"auth_id"`
	AuthIndex          string     `json:"auth_index"`
	AuthName           string     `json:"auth_name"`
	Provider           string     `json:"provider"`
	ActiveSessions     int        `json:"active_sessions"`
	FreeTier           bool       `json:"free_tier,omitempty"`
	CreditGateHeld     bool       `json:"credit_gate_held,omitempty"`
	RoutingStopped     bool       `json:"routing_stopped,omitempty"`
	SubscriptionLapsed bool       `json:"subscription_lapsed,omitempty"`
	QuarantinedUntil   *time.Time `json:"quarantined_until,omitempty"`
	OutageBackoffCount int        `json:"outage_backoff_count,omitempty"`
	OutageBackoffUntil *time.Time `json:"outage_backoff_until,omitempty"`
}

// LiveRoutingPool describes how one provider/bucket (or specific model) is
// currently routing requests right now.
type LiveRoutingPool struct {
	ID                  string              `json:"id"`
	Provider            string              `json:"provider"`
	Providers           []string            `json:"providers,omitempty"`
	Bucket              string              `json:"bucket,omitempty"`
	Label               string              `json:"label"`
	Model               string              `json:"model,omitempty"`
	SampleModel         string              `json:"sample_model,omitempty"`
	SchedulerMode       string              `json:"scheduler_mode"` // "weekly_5h_paced" | "strategy_fallback"
	FallbackStrategy    string              `json:"fallback_strategy"`
	ActivePriority      *int                `json:"active_priority,omitempty"`
	MinWeeklyResetAt    *time.Time          `json:"min_weekly_reset_at,omitempty"`
	CohortCutoffAt      *time.Time          `json:"cohort_cutoff_at,omitempty"`
	FreeTierPreferred   bool                `json:"free_tier_preferred,omitempty"`
	NextAuthID          string              `json:"next_auth_id,omitempty"`
	NextAuthIndex       string              `json:"next_auth_index,omitempty"`
	NextAuthName        string              `json:"next_auth_name,omitempty"`
	TotalActiveSessions int                 `json:"total_active_sessions"`
	Members             []LiveRoutingMember `json:"members"`
}

// LiveRoutingMember captures one credential's exact live scheduling status in a pool.
type LiveRoutingMember struct {
	AuthID                   string                `json:"auth_id"`
	AuthIndex                string                `json:"auth_index"`
	AuthName                 string                `json:"auth_name"`
	Email                    string                `json:"email,omitempty"`
	Provider                 string                `json:"provider"`
	Priority                 int                   `json:"priority"`
	Weight                   int64                 `json:"weight"`
	State                    string                `json:"state"`
	Rank                     int                   `json:"rank,omitempty"`
	Reason                   string                `json:"reason,omitempty"`
	RetryAt                  *time.Time            `json:"retry_at,omitempty"`
	RetryAfterSeconds        int64                 `json:"retry_after_seconds,omitempty"`
	ActiveSessions           int                   `json:"active_sessions"`
	SharePercent             *float64              `json:"share_percent,omitempty"`
	PendingFiveHourStarterAt *time.Time            `json:"pending_five_hour_starter_at,omitempty"`
	Quota                    *LiveMemberQuotaState `json:"quota,omitempty"`
}

// LiveMemberQuotaState exposes the exact dual-window weekly + 5h inputs and
// scoring breakdown used by ClaudeWeeklyResetFirstSelector.
type LiveMemberQuotaState struct {
	Bucket                   string     `json:"bucket"`
	ObservedAt               *time.Time `json:"observed_at,omitempty"`
	Exhausted                bool       `json:"exhausted,omitempty"`
	WeeklyRunning            bool       `json:"weekly_running"`
	WeeklyResetAt            *time.Time `json:"weekly_reset_at,omitempty"`
	WeeklyRemaining          *float64   `json:"weekly_remaining,omitempty"`
	WeeklyDeltaHours         *float64   `json:"weekly_delta_hours,omitempty"`
	InWeeklyCohort           bool       `json:"in_weekly_cohort"`
	HasFiveHour              bool       `json:"has_five_hour"`
	FiveHourRunning          bool       `json:"five_hour_running"`
	FiveHourResetAt          *time.Time `json:"five_hour_reset_at,omitempty"`
	FiveHourRemaining        *float64   `json:"five_hour_remaining,omitempty"`
	EffectiveFiveHourRem     *float64   `json:"effective_five_hour_remaining,omitempty"`
	BurnRatePerHour          *float64   `json:"burn_rate_per_hour,omitempty"`
	ObservedBurnRatePerHour  *float64   `json:"observed_burn_rate_per_hour,omitempty"`
	CommittedBurnRatePerHour *float64   `json:"committed_burn_rate_per_hour,omitempty"`
	EffectiveActiveSessions  *float64   `json:"effective_active_sessions,omitempty"`
	TargetRatePerHour        *float64   `json:"target_rate_per_hour,omitempty"`
	PacingRho                *float64   `json:"pacing_rho,omitempty"`
	PendingStart             bool       `json:"pending_start,omitempty"`
	UnstartedFiveHour        bool       `json:"unstarted_five_hour,omitempty"`
	TinyHeadroomScaled       bool       `json:"tiny_headroom_scaled,omitempty"`
	FinishingSoonBoosted     bool       `json:"finishing_soon_boosted,omitempty"`
	UDeadline                *float64   `json:"u_deadline,omitempty"`
	M5h                      *float64   `json:"m_5h,omitempty"`
	Score                    *float64   `json:"score,omitempty"`
	FableReserved            bool       `json:"fable_reserved,omitempty"`
	FreeTier                 bool       `json:"free_tier,omitempty"`
}

const maxSessionsPerAuthInLiveSnapshot = 32

// LiveRoutingSnapshot evaluates the proxy's exact live scheduling state for
// every active provider/bucket pool and (when model is non-empty) for model.
// It is strictly read-only and never records synthetic picks or refreshes TTLs.
func (m *Manager) LiveRoutingSnapshot(ctx context.Context, model string, now time.Time) LiveRoutingSnapshot {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	if ctx == nil {
		ctx = context.Background()
	}

	snap := LiveRoutingSnapshot{
		ObservedAt: now,
		SessionAffinity: LiveSessionAffinitySummary{
			ByAuthIndex: make(map[string]LiveAuthSessionBindings),
		},
		OutageBackoffs:     make([]OutageBackoffView, 0),
		CredentialsByIndex: make(map[string]LiveCredentialStatus),
		Pools:              make([]LiveRoutingPool, 0),
	}
	if m == nil {
		return snap
	}

	cfg, _ := m.runtimeConfig.Load().(*config.Config)
	selector := m.Selector()
	cwSelector := UnwrapClaudeWeeklyResetFirstSelector(selector)
	var tracker *quotaBurnTracker
	if cwSelector != nil {
		tracker = cwSelector.ensureTracker()
	}

	policy := buildLiveRoutingPolicy(cfg, selector)
	snap.Policy = policy

	auths := m.List()
	authByID := make(map[string]*Auth, len(auths))
	for _, a := range auths {
		if a != nil {
			authByID[a.ID] = a
		}
	}

	// Collect active session affinity bindings grouped by auth ID/index.
	sessionsByAuthID := make(map[string][]SessionAffinityBinding)
	if bindings := m.SessionAffinityBindings(""); len(bindings) > 0 {
		for _, b := range bindings {
			if strings.TrimSpace(b.AuthID) == "" {
				continue
			}
			sessionsByAuthID[b.AuthID] = append(sessionsByAuthID[b.AuthID], b)
		}
	}
	for authID, list := range sessionsByAuthID {
		sort.Slice(list, func(i, j int) bool {
			if !list[i].LastUsedAt.Equal(list[j].LastUsedAt) {
				return list[i].LastUsedAt.After(list[j].LastUsedAt)
			}
			return list[i].SessionID < list[j].SessionID
		})
		sessionsByAuthID[authID] = list
		auth := authByID[authID]
		authIndex := ""
		authName := authID
		if auth != nil {
			authIndex = auth.EnsureIndex()
			authName = liveAuthDisplayName(auth)
		}
		key := authIndex
		if key == "" {
			key = authID
		}
		items := make([]LiveSessionBindingItem, 0, min(len(list), maxSessionsPerAuthInLiveSnapshot))
		for i := 0; i < len(list) && i < maxSessionsPerAuthInLiveSnapshot; i++ {
			b := list[i]
			items = append(items, LiveSessionBindingItem{
				SessionID:  b.SessionID,
				DisplayID:  formatLiveSessionDisplayID(b.SessionID),
				LastUsedAt: b.LastUsedAt.UTC(),
				ExpiresAt:  b.ExpiresAt.UTC(),
			})
		}
		var latest *time.Time
		if len(list) > 0 && !list[0].LastUsedAt.IsZero() {
			t := list[0].LastUsedAt.UTC()
			latest = &t
		}
		snap.SessionAffinity.TotalActive += len(list)
		snap.SessionAffinity.ByAuthIndex[key] = LiveAuthSessionBindings{
			AuthID:     authID,
			AuthIndex:  authIndex,
			AuthName:   authName,
			Count:      len(list),
			LastUsedAt: latest,
			Sessions:   items,
		}
	}

	// Outage backoffs per auth index.
	backoffs := m.OutageBackoffs(now)
	snap.OutageBackoffs = backoffs
	outageCountByIndex := make(map[string]int)
	outageUntilByIndex := make(map[string]time.Time)
	for _, b := range backoffs {
		if b.AuthIndex == "" {
			continue
		}
		outageCountByIndex[b.AuthIndex]++
		if b.NextRetryInMs > 0 {
			until := now.Add(time.Duration(b.NextRetryInMs) * time.Millisecond)
			if prev, ok := outageUntilByIndex[b.AuthIndex]; !ok || until.After(prev) {
				outageUntilByIndex[b.AuthIndex] = until
			}
		}
	}

	// Build per-credential status map and group by canonical provider.
	byProvider := make(map[string][]*Auth)
	for _, a := range auths {
		if a == nil {
			continue
		}
		prov := canonicalSchedulingProvider(executorKeyFromAuth(a))
		if prov == "" {
			prov = strings.ToLower(strings.TrimSpace(a.Provider))
		}
		byProvider[prov] = append(byProvider[prov], a)

		idx := a.EnsureIndex()
		st := LiveCredentialStatus{
			AuthID:             a.ID,
			AuthIndex:          idx,
			AuthName:           liveAuthDisplayName(a),
			Provider:           prov,
			ActiveSessions:     len(sessionsByAuthID[a.ID]),
			CreditGateHeld:     CodexCreditGateHolding(a, now),
			RoutingStopped:     RoutingStopped(a),
			SubscriptionLapsed: ClaudeSubscriptionLapsed(a),
			OutageBackoffCount: outageCountByIndex[idx],
		}
		if prov == antigravityRelayProvider {
			if isFree, known := antigravityrelay.IsFreeTier(a.ID); known && isFree {
				st.FreeTier = true
			}
			if qUntil, quarantined := antigravityAuthQuarantineUntil(a, cfg, now); quarantined {
				st.QuarantinedUntil = &qUntil
			}
		}
		if until, ok := outageUntilByIndex[idx]; ok && until.After(now) {
			u := until.UTC()
			st.OutageBackoffUntil = &u
		}
		snap.CredentialsByIndex[idx] = st
	}

	reg := registry.GetGlobalRegistry()

	// Build canonical provider/bucket overview pools.
	poolOrder := make([]string, 0, len(byProvider))
	for prov := range byProvider {
		poolOrder = append(poolOrder, prov)
	}
	sort.Slice(poolOrder, func(i, j int) bool {
		ri, rj := liveProviderSortRank(poolOrder[i]), liveProviderSortRank(poolOrder[j])
		if ri != rj {
			return ri < rj
		}
		return poolOrder[i] < poolOrder[j]
	})

	for _, prov := range poolOrder {
		provAuths := byProvider[prov]
		if len(provAuths) == 0 {
			continue
		}
		if prov == antigravityRelayProvider {
			geminiSample := pickSampleAntigravityModel(reg, provAuths, "gemini")
			pGemini := m.evaluateLivePool(ctx, cfg, reg, selector, cwSelector, tracker, livePoolSpec{
				id:          "antigravity:gemini",
				provider:    antigravityRelayProvider,
				bucket:      "gemini",
				label:       "Antigravity · Gemini",
				sampleModel: geminiSample,
			}, provAuths, sessionsByAuthID, now)
			snap.Pools = append(snap.Pools, pGemini)

			thirdPartySample := pickSampleAntigravityModel(reg, provAuths, "3p")
			p3P := m.evaluateLivePool(ctx, cfg, reg, selector, cwSelector, tracker, livePoolSpec{
				id:          "antigravity:3p",
				provider:    antigravityRelayProvider,
				bucket:      "3p",
				label:       "Antigravity · 3P (Claude)",
				sampleModel: thirdPartySample,
			}, provAuths, sessionsByAuthID, now)
			snap.Pools = append(snap.Pools, p3P)
			continue
		}

		sampleModel := pickSampleProviderModel(reg, provAuths, prov)
		pool := m.evaluateLivePool(ctx, cfg, reg, selector, cwSelector, tracker, livePoolSpec{
			id:          prov,
			provider:    prov,
			bucket:      "default",
			label:       liveProviderLabel(prov),
			sampleModel: sampleModel,
		}, provAuths, sessionsByAuthID, now)
		snap.Pools = append(snap.Pools, pool)
	}

	// If a concrete model is requested, evaluate the exact live route for that model.
	trimmedModel := strings.TrimSpace(model)
	if trimmedModel != "" {
		mr := m.evaluateLiveModelRoute(ctx, cfg, reg, selector, cwSelector, tracker, trimmedModel, auths, sessionsByAuthID, now)
		snap.ModelRoute = &mr
	}

	return snap
}

func buildLiveRoutingPolicy(cfg *config.Config, selector Selector) LiveRoutingPolicy {
	policy := LiveRoutingPolicy{
		Strategy:                   "round-robin",
		WeeklyCohortMaxSpreadHours: weeklyCohortMaxSpread.Hours(),
		SessionAffinitySubagents:   true,
		SessionAffinityRebindOn:    SessionAffinityRebindOnAny,
		OutageHoldEnabled:          true,
		OutageHoldMaxBackoff:       "5m",
	}
	if cfg != nil {
		switch strings.ToLower(strings.TrimSpace(cfg.Routing.Strategy)) {
		case "weighted-round-robin", "weightedroundrobin", "wrr":
			policy.Strategy = "weighted-round-robin"
		case "fill-first", "fillfirst", "ff":
			policy.Strategy = "fill-first"
		default:
			policy.Strategy = "round-robin"
		}
		policy.ClaudeWeeklyResetFirst = cfg.Routing.ClaudeWeeklyResetFirst
		policy.SessionAffinity = cfg.Routing.SessionAffinity
		policy.SessionAffinityTTL = strings.TrimSpace(cfg.Routing.SessionAffinityTTL)
		if policy.SessionAffinityTTL == "" {
			policy.SessionAffinityTTL = "1h"
		}
		if cfg.Routing.SessionAffinitySubagents != nil {
			policy.SessionAffinitySubagents = *cfg.Routing.SessionAffinitySubagents
		}
		if r := strings.ToLower(strings.TrimSpace(cfg.Routing.SessionAffinityRebindOn)); r != "" {
			policy.SessionAffinityRebindOn = r
		}
		if len(cfg.Routing.SessionAffinityRebindOnModels) > 0 {
			policy.SessionAffinityRebindOnModel = append([]string(nil), cfg.Routing.SessionAffinityRebindOnModels...)
		}
		policy.OutageHoldEnabled = cfg.Routing.OutageHold.IsEnabled()
		if len(cfg.Routing.OutageHold.DisabledProviders) > 0 {
			policy.OutageHoldDisabledProviders = append([]string(nil), cfg.Routing.OutageHold.DisabledProviders...)
		}
		if mb := strings.TrimSpace(cfg.Routing.OutageHold.MaxBackoff); mb != "" {
			policy.OutageHoldMaxBackoff = mb
		}
		policy.RequestRetry = max(0, cfg.RequestRetry)
		policy.MaxRetryCredentials = max(0, cfg.MaxRetryCredentials)
		starters := make(map[string]string)
		if v := strings.TrimSpace(cfg.Routing.CodexWeeklyStarter); v != "" {
			starters["codex"] = v
		}
		if v := strings.TrimSpace(cfg.Routing.GeminiWeeklyStarter); v != "" {
			starters["gemini"] = v
		}
		if v := strings.TrimSpace(cfg.Routing.Agy3PWeeklyStarter); v != "" {
			starters["agy_3p"] = v
		}
		if v := strings.TrimSpace(cfg.Routing.ClaudeWeeklyStarter); v != "" {
			starters["claude"] = v
		}
		if len(starters) > 0 {
			policy.WeeklyStarters = starters
		}
		policy.AgyUsagePolling = cfg.Routing.AgyUsagePolling
	}

	// Cross-check the live instantiated selector so tests without runtimeConfig
	// still report the real active stack.
	if selector != nil {
		if affinity, ok := selector.(*SessionAffinitySelector); ok && affinity != nil {
			policy.SessionAffinity = true
		}
		if cw := UnwrapClaudeWeeklyResetFirstSelector(selector); cw != nil {
			policy.ClaudeWeeklyResetFirst = true
		}
		if UnwrapWeightedRoundRobinSelector(selector) != nil {
			policy.Strategy = "weighted-round-robin"
		} else if unwrapFillFirstSelector(selector) {
			policy.Strategy = "fill-first"
		}
	}
	return policy
}

func unwrapFillFirstSelector(selector Selector) bool {
	switch typed := selector.(type) {
	case *FillFirstSelector:
		return true
	case *SessionAffinitySelector:
		return typed != nil && unwrapFillFirstSelector(typed.fallback)
	case *ClaudeWeeklyResetFirstSelector:
		return typed != nil && unwrapFillFirstSelector(typed.Fallback)
	default:
		return false
	}
}

type livePoolSpec struct {
	id          string
	provider    string
	bucket      string // "gemini" | "3p" | "default"
	label       string
	model       string // non-empty only for exact model_route evaluation
	sampleModel string
}

type liveCandEval struct {
	auth          *Auth
	provider      string
	priority      int
	weight        int64
	available     bool
	blockState    string
	blockReason   string
	retryAt       time.Time
	snap          budgetWindowSnapshot
	hasSnap       bool
	fableReserved bool
	freeTier      bool
}

type liveMemberOutcome struct {
	state     string
	rank      int
	reason    string
	share     *float64
	inCohort  bool
	breakdown *weeklyScoreBreakdown
}

func (m *Manager) evaluateLivePool(
	ctx context.Context,
	cfg *config.Config,
	reg *registry.ModelRegistry,
	selector Selector,
	cwSelector *ClaudeWeeklyResetFirstSelector,
	tracker *quotaBurnTracker,
	spec livePoolSpec,
	candidates []*Auth,
	sessionsByAuthID map[string][]SessionAffinityBinding,
	now time.Time,
) LiveRoutingPool {
	fallbackStrategy := liveFallbackStrategyName(selector)
	excludeZeroWeight := selectorExcludesZeroWeight(selector)

	pool := LiveRoutingPool{
		ID:               spec.id,
		Provider:         spec.provider,
		Bucket:           spec.bucket,
		Label:            spec.label,
		Model:            spec.model,
		SampleModel:      spec.sampleModel,
		SchedulerMode:    "strategy_fallback",
		FallbackStrategy: fallbackStrategy,
		Members:          make([]LiveRoutingMember, 0, len(candidates)),
	}
	if len(candidates) == 0 {
		return pool
	}

	evals := make([]liveCandEval, 0, len(candidates))
	evalModel := spec.model

	for _, auth := range candidates {
		if auth == nil {
			continue
		}
		prov := canonicalSchedulingProvider(executorKeyFromAuth(auth))
		if prov == "" {
			prov = spec.provider
		}
		ev := liveCandEval{
			auth:     auth,
			provider: prov,
			priority: authPriority(auth),
			weight:   authWeight(auth),
		}
		if prov == antigravityRelayProvider {
			if isFree, known := antigravityrelay.IsFreeTier(auth.ID); known && isFree {
				ev.freeTier = true
			}
		}

		// Snapshot dual-window quota state (read-only).
		ev.snap, ev.fableReserved, ev.hasSnap = liveQuotaSnapshotForPool(auth, prov, spec.bucket, spec.model, now)

		switch {
		case auth.Disabled || auth.Status == StatusDisabled:
			ev.blockState = "disabled"
			ev.blockReason = "Disabled"
		case ClaudeSubscriptionLapsed(auth):
			ev.blockState = "subscription_lapsed"
			ev.blockReason = "Subscription lapsed"
		case RoutingStopped(auth):
			ev.blockState = "routing_stopped"
			ev.blockReason = "Routing stopped"
		case excludeZeroWeight && ev.weight <= 0:
			ev.blockState = "weight_zero"
			ev.blockReason = "Weight 0"
		case spec.model != "" && !m.liveAuthSupportsModel(reg, auth, prov, spec.model):
			ev.blockState = "ineligible"
			ev.blockReason = "Does not offer model"
		case spec.model == "" && prov == antigravityRelayProvider && spec.bucket == "3p" && ev.freeTier && !ev.hasSnap:
			ev.blockState = "ineligible"
			ev.blockReason = "Free tier does not offer 3P models"
		case CodexCreditGateHolding(auth, now):
			ev.blockState = "credit_gate"
			ev.blockReason = strings.TrimPrefix(auth.StatusMessage, creditGateStatusPrefix)
			ev.retryAt = auth.Quota.NextRecoverAt
		default:
			blocked, reason, retryAt := m.evaluateCredentialAvailabilityForModel(ctx, cfg, auth, prov, evalModel, now)
			if blocked {
				ev.blockState = mapLiveBlockState(reason)
				ev.blockReason = humanizeBlockReason(reason)
				ev.retryAt = retryAt
			} else if ev.hasSnap && ev.snap.Exhausted {
				ev.blockState = "exhausted"
				ev.blockReason = "Quota exhausted"
				ev.retryAt = liveExhaustedResetAt(ev.snap, now)
			} else {
				ev.available = true
			}
		}
		evals = append(evals, ev)
	}

	// Determine highest available priority tier.
	hasActivePriority := false
	activePriority := 0
	for _, ev := range evals {
		if !ev.available {
			continue
		}
		if !hasActivePriority || ev.priority > activePriority {
			hasActivePriority = true
			activePriority = ev.priority
		}
	}
	if hasActivePriority {
		p := activePriority
		pool.ActivePriority = &p
	}

	// Collect active-tier candidates.
	activeIndices := make([]int, 0, len(evals))
	for i, ev := range evals {
		if ev.available && ev.priority == activePriority {
			activeIndices = append(activeIndices, i)
		}
	}

	// Apply Antigravity free-tier preference when a concrete model is evaluated.
	freeDeferred := make(map[int]bool)
	if spec.model != "" && len(activeIndices) > 1 {
		activeAuths := make([]*Auth, len(activeIndices))
		for k, idx := range activeIndices {
			activeAuths[k] = evals[idx].auth
		}
		narrowed := preferFreeTierAntigravityCandidates(activeAuths, spec.model, now)
		if len(narrowed) < len(activeAuths) {
			pool.FreeTierPreferred = true
			kept := make(map[string]bool, len(narrowed))
			for _, a := range narrowed {
				kept[a.ID] = true
			}
			filtered := make([]int, 0, len(narrowed))
			for _, idx := range activeIndices {
				if kept[evals[idx].auth.ID] {
					filtered = append(filtered, idx)
				} else {
					freeDeferred[idx] = true
				}
			}
			activeIndices = filtered
		}
	}

	// Evaluate weekly + 5h cohort scheduling when ClaudeWeeklyResetFirstSelector is active.
	outcomes := make(map[int]liveMemberOutcome, len(evals))

	if cwSelector != nil && len(activeIndices) > 0 {
		var rankedIdx, reservedIdx, openIdx []int
		for _, idx := range activeIndices {
			ev := evals[idx]
			if !ev.hasSnap || !ev.snap.WeeklyRunning {
				openIdx = append(openIdx, idx)
				continue
			}
			if ev.fableReserved {
				reservedIdx = append(reservedIdx, idx)
				continue
			}
			rankedIdx = append(rankedIdx, idx)
		}

		// Mirror ClaudeWeeklyResetFirstSelector.evaluateWeeklyCohort precedence:
		// unreserved running windows first, then open (via fallback), then Fable-reserved.
		usingReserved := false
		if len(rankedIdx) == 0 && len(openIdx) == 0 && len(reservedIdx) > 0 {
			rankedIdx = reservedIdx
			reservedIdx = nil
			usingReserved = true
		}

		if len(rankedIdx) > 0 {
			pool.SchedulerMode = "weekly_5h_paced"
			evalIdxByAuthID := make(map[string]int, len(activeIndices))
			activeAuths := make([]*Auth, 0, len(activeIndices))
			for _, idx := range activeIndices {
				evalIdxByAuthID[evals[idx].auth.ID] = idx
				activeAuths = append(activeAuths, evals[idx].auth)
			}

			var (
				cohortCands      []scoredWeeklyCandidate
				cohortBreakdowns []weeklyScoreBreakdown
				allCohorts       [][]scoredWeeklyCandidate
				activeCohortIdx  int
			)
			if spec.model != "" {
				cohortCands, cohortBreakdowns, allCohorts, activeCohortIdx, _ = cwSelector.selectActiveWeeklyCohortForSession(activeAuths, spec.model, "", now)
			} else {
				rankedCands := make([]scoredWeeklyCandidate, 0, len(rankedIdx))
				for _, idx := range rankedIdx {
					ev := evals[idx]
					rankedCands = append(rankedCands, scoredWeeklyCandidate{auth: ev.auth, snap: ev.snap})
				}
				cohortCands, cohortBreakdowns, allCohorts, activeCohortIdx = cwSelector.selectActiveWeeklyCohortFromRanked(rankedCands, "", now)
			}

			if len(cohortCands) > 0 && len(allCohorts) > 0 {
				allRanked := make([]scoredWeeklyCandidate, 0, len(rankedIdx))
				for _, coh := range allCohorts {
					allRanked = append(allRanked, coh...)
				}
				earliestReset := allCohorts[0][0].snap.WeeklyResetAt
				activeMinReset := cohortCands[0].snap.WeeklyResetAt
				minResetUTC := activeMinReset.UTC()
				cutoffUTC := activeMinReset.Add(weeklyCohortMaxSpread).UTC()
				pool.MinWeeklyResetAt = &minResetUTC
				pool.CohortCutoffAt = &cutoffUTC

				type scoredItem struct {
					idx       int
					breakdown weeklyScoreBreakdown
				}
				cohortEvalIdxs := make([]int, len(cohortCands))
				cohortItems := make([]scoredItem, len(cohortCands))
				for pos, c := range cohortCands {
					evIdx := evalIdxByAuthID[c.auth.ID]
					cohortEvalIdxs[pos] = evIdx
					cohortItems[pos] = scoredItem{idx: evIdx, breakdown: cohortBreakdowns[pos]}
				}

				for ci, coh := range allCohorts {
					if ci == activeCohortIdx {
						continue
					}
					if ci < activeCohortIdx {
						satBds := evaluateOneCohortBreakdowns(tracker, coh, allRanked, "", now)
						for pos, c := range coh {
							evIdx := evalIdxByAuthID[c.auth.ID]
							bdCopy := satBds[pos]
							outcomes[evIdx] = liveMemberOutcome{
								state:     "deferred_cohort",
								reason:    fmt.Sprintf("5h saturated (rho %.2f); overflowed to next cohort", bdCopy.PacingRho),
								inCohort:  false,
								breakdown: &bdCopy,
							}
						}
						continue
					}
					cal := tracker.CalibrateStickyPool(coh, allRanked, now)
					for _, c := range coh {
						evIdx := evalIdxByAuthID[c.auth.ID]
						bd := evaluateWeeklyCohortScoreWithCalibration(tracker, c.auth.ID, c.snap, earliestReset, cal, now)
						bdCopy := bd
						outcomes[evIdx] = liveMemberOutcome{
							state:     "deferred_cohort",
							reason:    fmt.Sprintf("Resets +%.1fh after earliest (>%.0fh cohort)", bd.WeeklyDeltaHours, weeklyCohortMaxSpread.Hours()),
							inCohort:  false,
							breakdown: &bdCopy,
						}
					}
				}

				// Determine exact next new-session winner (read-only peek of gated deficit
				// state) and compute expected new-session share across competitive peers.
				winnerPos := selectCohortCandidateIndex(tracker, cohortCands, cohortBreakdowns, false, now)
				winnerEvalIdx := cohortEvalIdxs[winnerPos]
				_, activePos := competitiveDeficitIndices(cohortCands, cohortBreakdowns)
				shareByEvalIdx := make(map[int]float64, len(activePos))
				if len(activePos) > 1 {
					totW := 0.0
					for _, p := range activePos {
						sc := max(1e-9, cohortBreakdowns[p].Score)
						totW += sc * sc
					}
					if totW > 0 {
						for _, p := range activePos {
							sc := max(1e-9, cohortBreakdowns[p].Score)
							shareByEvalIdx[cohortEvalIdxs[p]] = math.Round((sc*sc)/totW*1000) / 10
						}
					}
				}

				// Sort cohort with the predicted next winner first, then remaining by score,
				// earliest weekly reset, and ID.
				sort.Slice(cohortItems, func(i, j int) bool {
					iWin, jWin := cohortItems[i].idx == winnerEvalIdx, cohortItems[j].idx == winnerEvalIdx
					if iWin != jWin {
						return iWin
					}
					si, sj := cohortItems[i].breakdown.Score, cohortItems[j].breakdown.Score
					if si != sj {
						return si > sj
					}
					ri, rj := evals[cohortItems[i].idx].snap.WeeklyResetAt, evals[cohortItems[j].idx].snap.WeeklyResetAt
					if !ri.Equal(rj) {
						return ri.Before(rj)
					}
					return evals[cohortItems[i].idx].auth.ID < evals[cohortItems[j].idx].auth.ID
				})

				for pos, item := range cohortItems {
					bdCopy := item.breakdown
					st := "cohort"
					reason := fmt.Sprintf("In 12h cohort (score %.2f)", bdCopy.Score)
					if activeCohortIdx > 0 {
						reason = fmt.Sprintf("In overflow 12h cohort (score %.2f)", bdCopy.Score)
					}
					var sharePtr *float64
					if pct, okShare := shareByEvalIdx[item.idx]; okShare {
						p := pct
						sharePtr = &p
					}
					if pos == 0 {
						st = "next"
						if usingReserved {
							reason = fmt.Sprintf("Next (Fable reserve fallback, score %.2f)", bdCopy.Score)
						} else if activeCohortIdx > 0 {
							reason = fmt.Sprintf("Next new session (5h overflow cohort, score %.2f)", bdCopy.Score)
						} else {
							reason = fmt.Sprintf("Next new session (score %.2f)", bdCopy.Score)
						}
						winner := evals[item.idx].auth
						pool.NextAuthID = winner.ID
						pool.NextAuthIndex = winner.EnsureIndex()
						pool.NextAuthName = liveAuthDisplayName(winner)
					}
					outcomes[item.idx] = liveMemberOutcome{
						state:     st,
						rank:      pos + 1,
						reason:    reason,
						share:     sharePtr,
						inCohort:  true,
						breakdown: &bdCopy,
					}
				}
			}

			for _, idx := range openIdx {
				outcomes[idx] = liveMemberOutcome{
					state:  "open_weekly",
					reason: "Weekly window not started; waits behind running weekly accounts",
				}
			}
			for _, idx := range reservedIdx {
				outcomes[idx] = liveMemberOutcome{
					state:  "fable_reserved",
					reason: "Reserved for Fable models",
				}
			}
		} else if len(openIdx) > 0 {
			// No running weekly window among active-tier peers -> strategy fallback.
			for _, idx := range reservedIdx {
				outcomes[idx] = liveMemberOutcome{
					state:  "fable_reserved",
					reason: "Reserved for Fable models",
				}
			}
			assignStrategyOutcomes(openIdx, evals, fallbackStrategy, &pool, outcomes)
		}
	} else if len(activeIndices) > 0 {
		// Base strategy only (round-robin / weighted-round-robin / fill-first).
		assignStrategyOutcomes(activeIndices, evals, fallbackStrategy, &pool, outcomes)
	}

	// Build LiveRoutingMember entries for every candidate.
	for i, ev := range evals {
		auth := ev.auth
		sessCount := len(sessionsByAuthID[auth.ID])
		pool.TotalActiveSessions += sessCount

		member := LiveRoutingMember{
			AuthID:         auth.ID,
			AuthIndex:      auth.EnsureIndex(),
			AuthName:       liveAuthDisplayName(auth),
			Email:          liveAuthEmail(auth),
			Provider:       ev.provider,
			Priority:       ev.priority,
			Weight:         ev.weight,
			ActiveSessions: sessCount,
		}

		// Attach pending 5h starter schedule if armed.
		if ch := liveFiveHourStarterChannel(ev.provider, spec.bucket); ch != "" && m.usageGuard != nil {
			if fireAt, pending := m.usageGuard.pendingFiveHourStarterAt(auth.ID, ch, now); pending {
				member.PendingFiveHourStarterAt = &fireAt
			}
		}

		var bd *weeklyScoreBreakdown
		if out, ok := outcomes[i]; ok {
			member.State = out.state
			member.Rank = out.rank
			member.Reason = out.reason
			member.SharePercent = out.share
			bd = out.breakdown
		} else if freeDeferred[i] {
			member.State = "free_tier_deferred"
			member.Reason = "Paid account deferred while free-tier serves model"
		} else if ev.available {
			member.State = "standby_tier"
			member.Reason = fmt.Sprintf("Standby priority %d (tier %d active)", ev.priority, activePriority)
		} else {
			member.State = ev.blockState
			member.Reason = ev.blockReason
			if !ev.retryAt.IsZero() && ev.retryAt.After(now) {
				r := ev.retryAt.UTC()
				member.RetryAt = &r
				member.RetryAfterSeconds = max(int64(math.Ceil(r.Sub(now).Seconds())), 1)
			}
		}

		// Attach quota state whenever observed or provider tracks dual windows.
		if ev.hasSnap {
			qs := buildLiveMemberQuotaState(ev.snap, ev.fableReserved, ev.freeTier, outcomes[i].inCohort, bd, tracker, auth.ID, now)
			member.Quota = &qs
		} else if ev.freeTier {
			member.Quota = &LiveMemberQuotaState{
				Bucket:   spec.bucket,
				FreeTier: true,
			}
		}

		pool.Members = append(pool.Members, member)
	}

	// Sort members in intuitive live scheduling order:
	// next -> cohort (by rank) -> serving_strategy (by rank) -> deferred_cohort (by delta) ->
	// open_weekly -> fable_reserved -> free_tier_deferred -> standby_tier -> unavailable states.
	sort.Slice(pool.Members, func(i, j int) bool {
		a, b := pool.Members[i], pool.Members[j]
		ra, rb := liveMemberStateSortRank(a.State), liveMemberStateSortRank(b.State)
		if ra != rb {
			return ra < rb
		}
		if a.Rank != b.Rank && a.Rank > 0 && b.Rank > 0 {
			return a.Rank < b.Rank
		}
		if a.State == "deferred_cohort" && b.State == "deferred_cohort" && a.Quota != nil && b.Quota != nil && a.Quota.WeeklyDeltaHours != nil && b.Quota.WeeklyDeltaHours != nil {
			if *a.Quota.WeeklyDeltaHours != *b.Quota.WeeklyDeltaHours {
				return *a.Quota.WeeklyDeltaHours < *b.Quota.WeeklyDeltaHours
			}
		}
		if a.Priority != b.Priority {
			return a.Priority > b.Priority
		}
		if a.ActiveSessions != b.ActiveSessions {
			return a.ActiveSessions > b.ActiveSessions
		}
		return a.AuthName < b.AuthName
	})

	return pool
}

func (m *Manager) evaluateLiveModelRoute(
	ctx context.Context,
	cfg *config.Config,
	reg *registry.ModelRegistry,
	selector Selector,
	cwSelector *ClaudeWeeklyResetFirstSelector,
	tracker *quotaBurnTracker,
	model string,
	allAuths []*Auth,
	sessionsByAuthID map[string][]SessionAffinityBinding,
	now time.Time,
) LiveRoutingPool {
	// Include credentials belonging to any provider that has at least one credential supporting model.
	supportingProviders := make(map[string]bool)
	for _, a := range allAuths {
		if a == nil {
			continue
		}
		prov := canonicalSchedulingProvider(executorKeyFromAuth(a))
		if m.liveAuthSupportsModel(reg, a, prov, model) {
			supportingProviders[prov] = true
		}
	}

	relevant := make([]*Auth, 0)
	providers := make([]string, 0, len(supportingProviders))
	for p := range supportingProviders {
		providers = append(providers, p)
	}
	sort.Strings(providers)

	for _, a := range allAuths {
		if a == nil {
			continue
		}
		prov := canonicalSchedulingProvider(executorKeyFromAuth(a))
		if supportingProviders[prov] {
			relevant = append(relevant, a)
		}
	}

	primaryProvider := ""
	bucket := ""
	if len(providers) == 1 {
		primaryProvider = providers[0]
		if primaryProvider == antigravityRelayProvider {
			weeklyID, _ := antigravityrelay.WeeklyBucketIDForModel(model)
			if weeklyID == agy3PWeeklyChannel {
				bucket = "3p"
			} else if weeklyID != "" {
				bucket = "gemini"
			}
		}
	}

	pool := m.evaluateLivePool(ctx, cfg, reg, selector, cwSelector, tracker, livePoolSpec{
		id:       "model:" + model,
		provider: primaryProvider,
		bucket:   bucket,
		label:    model,
		model:    model,
	}, relevant, sessionsByAuthID, now)
	pool.Providers = providers
	return pool
}

func assignStrategyOutcomes(indices []int, evals []liveCandEval, strategy string, pool *LiveRoutingPool, outcomes map[int]liveMemberOutcome) {
	if len(indices) == 0 {
		return
	}
	// Deterministic order matching FillFirstSelector (by ID) for fill-first display.
	ordered := append([]int(nil), indices...)
	sort.Slice(ordered, func(i, j int) bool {
		return evals[ordered[i]].auth.ID < evals[ordered[j]].auth.ID
	})

	if strategy == "fill-first" {
		for pos, idx := range ordered {
			st := "cohort"
			reason := "Fill-first standby"
			if pos == 0 {
				st = "next"
				reason = "Fill-first primary"
				winner := evals[idx].auth
				pool.NextAuthID = winner.ID
				pool.NextAuthIndex = winner.EnsureIndex()
				pool.NextAuthName = liveAuthDisplayName(winner)
			}
			outcomes[idx] = liveMemberOutcome{
				state:  st,
				rank:   pos + 1,
				reason: reason,
			}
		}
		return
	}

	var totalWeight int64
	weightByIdx := make(map[int]int64, len(indices))
	for _, idx := range indices {
		w := int64(1)
		if strategy == "weighted-round-robin" {
			w = max(int64(0), evals[idx].weight)
		}
		weightByIdx[idx] = w
		totalWeight += w
	}

	for pos, idx := range ordered {
		var sharePtr *float64
		if totalWeight > 0 {
			pct := math.Round(float64(weightByIdx[idx])/float64(totalWeight)*1000) / 10
			sharePtr = &pct
		}
		reason := "Round-robin"
		if strategy == "weighted-round-robin" {
			reason = fmt.Sprintf("Weighted round-robin (weight %d)", weightByIdx[idx])
		}
		outcomes[idx] = liveMemberOutcome{
			state:  "serving_strategy",
			rank:   pos + 1,
			reason: reason,
			share:  sharePtr,
		}
	}
}

func liveQuotaSnapshotForPool(auth *Auth, prov, bucket, model string, now time.Time) (budgetWindowSnapshot, bool, bool) {
	if auth == nil {
		return budgetWindowSnapshot{}, false, false
	}
	if strings.TrimSpace(model) != "" {
		return budgetWindowSnapshotForAuth(auth, model, now)
	}
	switch prov {
	case antigravityRelayProvider:
		weeklyID, fiveID := "gemini-weekly", "gemini-5h"
		bucketKey := "gemini"
		if bucket == "3p" {
			weeklyID, fiveID = agy3PWeeklyChannel, "3p-5h"
			bucketKey = "3p"
		}
		dq := antigravityrelay.BucketDualWindowQuota(auth.ID, weeklyID, fiveID, now)
		if !dq.WeeklyRunning && !dq.HasFiveHour && !dq.Exhausted {
			return budgetWindowSnapshot{}, false, false
		}
		return budgetWindowSnapshot{
			Provider:          antigravityRelayProvider,
			BucketKey:         bucketKey,
			ObservedAt:        dq.ObservedAt,
			Exhausted:         dq.Exhausted,
			WeeklyRunning:     dq.WeeklyRunning,
			WeeklyResetAt:     dq.WeeklyResetAt,
			WeeklyRemaining:   dq.WeeklyRemaining,
			HasFiveHour:       dq.HasFiveHour,
			FiveHourRunning:   dq.FiveHourRunning,
			FiveHourResetAt:   dq.FiveHourResetAt,
			FiveHourRemaining: dq.FiveHourRemaining,
			FiveHourExpiredAt: dq.FiveHourExpiredAt,
		}, false, true
	case "claude":
		return budgetWindowSnapshotForAuth(auth, "", now)
	case "codex":
		return budgetWindowSnapshotForAuth(auth, "", now)
	default:
		return budgetWindowSnapshot{}, false, false
	}
}

func buildLiveMemberQuotaState(
	snap budgetWindowSnapshot,
	fableReserved bool,
	freeTier bool,
	inCohort bool,
	bd *weeklyScoreBreakdown,
	tracker *quotaBurnTracker,
	authID string,
	now time.Time,
) LiveMemberQuotaState {
	qs := LiveMemberQuotaState{
		Bucket:          snap.BucketKey,
		Exhausted:       snap.Exhausted,
		WeeklyRunning:   snap.WeeklyRunning,
		InWeeklyCohort:  inCohort,
		HasFiveHour:     snap.HasFiveHour,
		FiveHourRunning: snap.FiveHourRunning,
		FableReserved:   fableReserved,
		FreeTier:        freeTier,
	}
	if !snap.ObservedAt.IsZero() {
		t := snap.ObservedAt.UTC()
		qs.ObservedAt = &t
	}
	if snap.WeeklyRunning && !snap.WeeklyResetAt.IsZero() {
		t := snap.WeeklyResetAt.UTC()
		qs.WeeklyResetAt = &t
		rem := roundFloat(clamp01(snap.WeeklyRemaining), 4)
		qs.WeeklyRemaining = &rem
	}
	if snap.HasFiveHour {
		if snap.FiveHourRunning && !snap.FiveHourResetAt.IsZero() {
			t := snap.FiveHourResetAt.UTC()
			qs.FiveHourResetAt = &t
			rem := roundFloat(clamp01(snap.FiveHourRemaining), 4)
			qs.FiveHourRemaining = &rem
		}
	}
	if bd != nil {
		delta := roundFloat(bd.WeeklyDeltaHours, 2)
		ud := roundFloat(bd.UDeadline, 4)
		m5 := roundFloat(bd.M5h, 4)
		sc := roundFloat(bd.Score, 4)
		qs.WeeklyDeltaHours = &delta
		qs.UDeadline = &ud
		qs.M5h = &m5
		qs.Score = &sc
		qs.PendingStart = bd.PendingStart
		qs.UnstartedFiveHour = bd.UnstartedFiveHour
		qs.TinyHeadroomScaled = bd.TinyHeadroomScaled
		qs.FinishingSoonBoosted = bd.FinishingSoonBoosted
		if snap.HasFiveHour {
			burn := roundFloat(bd.BurnRatePerHour, 4)
			obsBurn := roundFloat(bd.ObservedBurnRatePerHour, 4)
			commitBurn := roundFloat(bd.CommittedBurnRatePerHour, 4)
			effSess := roundFloat(bd.EffectiveActiveSessions, 2)
			target := roundFloat(bd.TargetRatePerHour, 4)
			rho := roundFloat(bd.PacingRho, 3)
			qs.BurnRatePerHour = &burn
			qs.ObservedBurnRatePerHour = &obsBurn
			qs.CommittedBurnRatePerHour = &commitBurn
			qs.EffectiveActiveSessions = &effSess
			qs.TargetRatePerHour = &target
			qs.PacingRho = &rho
			if snap.FiveHourRunning && !snap.FiveHourResetAt.IsZero() {
				effRem := roundFloat(clamp01(bd.EffectiveFiveHourRem), 4)
				qs.EffectiveFiveHourRem = &effRem
			}
		}
	} else if snap.HasFiveHour && tracker != nil {
		burn := roundFloat(tracker.EstimateBurnRatePerHour(authID, snap, now), 4)
		qs.BurnRatePerHour = &burn
		qs.PendingStart = tracker.IsPendingStart(authID, snap, now)
		qs.UnstartedFiveHour = (!snap.FiveHourRunning || !snap.FiveHourResetAt.After(now)) && !qs.PendingStart
	}
	return qs
}

func (m *Manager) liveAuthSupportsModel(reg *registry.ModelRegistry, auth *Auth, prov, model string) bool {
	if auth == nil || strings.TrimSpace(model) == "" {
		return true
	}
	if prov == antigravityRelayProvider {
		if supported, known := antigravityrelay.SupportsModel(auth.ID, model); known {
			return supported
		}
	}
	return m.authSupportsRouteModel(reg, auth, model)
}

func liveFallbackStrategyName(selector Selector) string {
	if UnwrapWeightedRoundRobinSelector(selector) != nil {
		return "weighted-round-robin"
	}
	if unwrapFillFirstSelector(selector) {
		return "fill-first"
	}
	return "round-robin"
}

func liveAuthDisplayName(auth *Auth) string {
	if auth == nil {
		return ""
	}
	if email := liveAuthEmail(auth); email != "" {
		return email
	}
	if name := strings.TrimSpace(auth.FileName); name != "" {
		return strings.TrimSuffix(name, ".json")
	}
	return auth.ID
}

func liveAuthEmail(auth *Auth) string {
	if auth == nil {
		return ""
	}
	if auth.Metadata != nil {
		if email, ok := auth.Metadata["email"].(string); ok && strings.TrimSpace(email) != "" {
			return strings.TrimSpace(email)
		}
	}
	if auth.Attributes != nil {
		if email := strings.TrimSpace(auth.Attributes["email"]); email != "" {
			return email
		}
		if email := strings.TrimSpace(auth.Attributes["account_email"]); email != "" {
			return email
		}
	}
	return ""
}

func formatLiveSessionDisplayID(sessionID string) string {
	if instance, ok := antigravityrelay.SessionInstance(sessionID); ok && instance != "" {
		return "agy:" + instance
	}
	trimmed := strings.TrimPrefix(sessionID, "header:")
	if len(trimmed) > 36 {
		return trimmed[:16] + "..." + trimmed[len(trimmed)-12:]
	}
	return trimmed
}

func liveFiveHourStarterChannel(provider, bucket string) string {
	switch provider {
	case antigravityRelayProvider:
		if bucket == "3p" {
			return agy3PWeeklyChannel
		}
		return "gemini-weekly"
	case "claude":
		return "claude"
	case "codex":
		return "codex"
	default:
		return ""
	}
}

func liveExhaustedResetAt(snap budgetWindowSnapshot, now time.Time) time.Time {
	var best time.Time
	if snap.FiveHourRunning && snap.FiveHourResetAt.After(now) && snap.FiveHourRemaining <= 0 {
		best = snap.FiveHourResetAt
	}
	if snap.WeeklyRunning && snap.WeeklyResetAt.After(now) && snap.WeeklyRemaining <= 0 {
		if best.IsZero() || snap.WeeklyResetAt.After(best) {
			best = snap.WeeklyResetAt
		}
	}
	return best
}

func mapLiveBlockState(reason string) string {
	switch reason {
	case "network_quarantine":
		return "quarantined"
	case "outage_backoff":
		return "outage_backoff"
	case "quota_exhausted":
		return "exhausted"
	case "cooldown":
		return "cooling"
	case "routing_stopped":
		return "routing_stopped"
	case "auth_error":
		return "unavailable"
	case "all_disabled":
		return "disabled"
	default:
		return "unavailable"
	}
}

func humanizeBlockReason(reason string) string {
	switch reason {
	case "network_quarantine":
		return "Network quarantined"
	case "outage_backoff":
		return "Outage backoff"
	case "quota_exhausted":
		return "Quota exhausted"
	case "cooldown":
		return "Cooling down"
	case "routing_stopped":
		return "Routing stopped"
	case "auth_error":
		return "Sign-in required"
	case "all_disabled":
		return "Disabled"
	default:
		return "Unavailable"
	}
}

func liveProviderSortRank(provider string) int {
	switch provider {
	case antigravityRelayProvider:
		return 0
	case "claude":
		return 1
	case "codex":
		return 2
	case "gemini":
		return 3
	default:
		return 10
	}
}

func liveProviderLabel(provider string) string {
	switch provider {
	case "claude":
		return "Claude"
	case "codex":
		return "Codex"
	case "gemini":
		return "Gemini"
	case "vertex":
		return "Vertex"
	case "copilot":
		return "Copilot"
	case "xai":
		return "xAI"
	case "meta":
		return "Meta"
	case "openai-compatibility":
		return "OpenAI Compatible"
	default:
		if provider == "" {
			return "Unknown"
		}
		return strings.ToUpper(provider[:1]) + provider[1:]
	}
}

func liveMemberStateSortRank(state string) int {
	switch state {
	case "next":
		return 0
	case "cohort":
		return 1
	case "serving_strategy":
		return 2
	case "deferred_cohort":
		return 3
	case "open_weekly":
		return 4
	case "fable_reserved":
		return 5
	case "free_tier_deferred":
		return 6
	case "standby_tier":
		return 7
	case "outage_backoff":
		return 8
	case "cooling":
		return 9
	case "exhausted":
		return 10
	case "credit_gate":
		return 11
	case "quarantined":
		return 12
	case "unavailable":
		return 13
	case "weight_zero":
		return 14
	case "routing_stopped":
		return 15
	case "subscription_lapsed":
		return 16
	case "ineligible":
		return 17
	case "disabled":
		return 18
	default:
		return 19
	}
}

func pickSampleAntigravityModel(reg *registry.ModelRegistry, auths []*Auth, bucket string) string {
	wantWeekly := "gemini-weekly"
	if bucket == "3p" {
		wantWeekly = agy3PWeeklyChannel
	}
	var models []string
	if reg != nil {
		seen := make(map[string]struct{})
		for _, a := range auths {
			if a == nil || a.Disabled || a.Status == StatusDisabled {
				continue
			}
			for _, mi := range reg.GetModelsForClient(a.ID) {
				if mi == nil || strings.TrimSpace(mi.ID) == "" {
					continue
				}
				weeklyID, _ := antigravityrelay.WeeklyBucketIDForModel(mi.ID)
				if weeklyID != wantWeekly {
					continue
				}
				if _, ok := seen[mi.ID]; !ok {
					seen[mi.ID] = struct{}{}
					models = append(models, mi.ID)
				}
			}
		}
	}
	slices.Sort(models)
	if len(models) > 0 {
		return models[0]
	}
	if bucket == "3p" {
		return "claude-sonnet-4-6"
	}
	return "gemini-3-pro"
}

func pickSampleProviderModel(reg *registry.ModelRegistry, auths []*Auth, provider string) string {
	if reg != nil {
		var models []string
		seen := make(map[string]struct{})
		for _, a := range auths {
			if a == nil || a.Disabled || a.Status == StatusDisabled {
				continue
			}
			for _, mi := range reg.GetModelsForClient(a.ID) {
				if mi == nil || strings.TrimSpace(mi.ID) == "" {
					continue
				}
				if provider == "claude" && isClaudeFableModel(mi.ID) {
					continue
				}
				if _, ok := seen[mi.ID]; !ok {
					seen[mi.ID] = struct{}{}
					models = append(models, mi.ID)
				}
			}
		}
		slices.Sort(models)
		if len(models) > 0 {
			return models[0]
		}
	}
	return ""
}

func roundFloat(v float64, decimals int) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	scale := math.Pow(10, float64(decimals))
	return math.Round(v*scale) / scale
}
