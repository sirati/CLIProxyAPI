package auth

import (
	"context"
	"math"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/antigravityrelay"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

const (
	claudeUnifiedSignalPrefix = "anthropic-ratelimit-unified-"

	// weeklyCohortMaxSpread caps co-prioritization to credentials whose weekly
	// resets fall within 12 hours of the earliest-resetting eligible candidate.
	// Credentials resetting >12h later only take traffic once the urgent cohort is
	// exhausted or unavailable.
	weeklyCohortMaxSpread = 12 * time.Hour

	// Deadline urgency parameters (validated via Monte Carlo simulations):
	//   uDeadline = ((minDw + 1) / (dw + 1))^1.5 * exp(-2 * delta / 12)
	// Depends strictly on absolute proximity and deadline delta, never on
	// remaining weekly fraction, preventing emptier-account oscillation.
	weeklyDeadlineProxFloorHrs = 1.0
	weeklyDeadlineProxExp      = 1.5
	weeklyDeadlineDeltaDecay   = 2.0

	// 5-hour pacing parameters:
	//   no5hNeutralFactor sits just above the rho=0.98 pacing knee (0.48) so
	//   equal-deadline 5h-limited peers drain their perishable 5h cycles first
	//   and spill smoothly onto no-5h peers once projected to crash into 5h=0.
	fiveHourNoLimitFactor         = 0.50
	fiveHourUnstartedStartBonus   = 1.30
	fiveHourFinishLeadHours       = 10.0 / 60.0 // aim to finish 5h ~10m before renewal
	fiveHourTinyHeadroomThreshold = 0.08
	fiveHourTinyHeadroomHorizon   = 0.35 // ~21m
	fiveHourFinishingSoonHorizon  = 2.0
	fiveHourFinishingSoonMaxBoost = 0.18

	// Sticky-aware gated deficit placement parameters:
	//   competitive peers with score >= gatedDeficitMinScoreRatio * bestScore
	//   and pacing rho < gatedDeficitHotRhoGate share new sticky sessions
	//   proportionally to score^2 via bounded smooth deficit round-robin.
	//   preGenKeepScoreRatio matches gatedDeficitMinScoreRatio so Turn 1 never
	//   steals back a session that startup Pick intentionally placed onto a
	//   competitive cohort peer.
	gatedDeficitMinScoreRatio = 0.35
	preGenKeepScoreRatio      = gatedDeficitMinScoreRatio
	gatedDeficitHotRhoGate    = 0.95

	// Weekly-urgency focus guard: keeps traffic locked onto accounts within 6h
	// of weekly reset or with insufficient 5h cycles remaining to drain weekly.
	weeklyFocusImminentHours = 6.0
	weeklyFocusSafetyMargin  = 1.25
	weeklyFocusSlackCycles   = 0.50

	// Cross-cohort 5h-saturation overflow thresholds.
	crossCohortOverflowRho  = 0.98
	crossCohortTargetMaxRho = 0.88

	// Balanced tiered preemptive sticky-session shedding thresholds (S5).
	shedColdMinIdle             = 15 * time.Minute
	shedWarmMinIdle             = 5 * time.Minute
	shedActiveMinIdle           = time.Minute
	shedColdRho                 = 1.00
	shedWarmRho                 = 1.10
	shedActiveRho               = 1.25
	shedHotRho                  = 1.38
	shedHotSevereRho            = 1.55
	shedHotMaxTurns5m           = 8
	shedTargetMaxRho            = 0.85
	shedTargetMaxRhoWarm        = 0.82
	shedTargetMaxRhoHot         = 0.78
	shedTargetSlackDelta        = 0.12
	shedMinSourceMargin         = 0.08
	shedDyingWeeklyFloor        = 0.06
	shedSessionCooldown         = 35 * time.Minute
	shedTargetAntiBounce        = 15 * time.Minute
	shedPaceCold                = 20 * time.Second
	shedPaceWarm                = 30 * time.Second
	shedPaceActive              = 45 * time.Second
	shedPaceHot                 = 90 * time.Second
	shedActiveMinFiveHourRemHrs = 0.35
)

// ClaudeWeeklyResetFirstSelector routes Claude, Codex, and Antigravity requests
// using a unified dual-window (weekly + 5-hour) quota-aware scheduler.
//
// Within the highest available priority tier:
//   - Only credentials whose weekly reset is within 12 hours of the earliest
//     eligible weekly reset are co-prioritized; later credentials wait until
//     the urgent cohort is exhausted or unavailable.
//   - Inside the urgent cohort, deadline urgency combines both absolute
//     proximity to renewal and deadline delta without deprioritizing an
//     account merely because intentional draining made its weekly share smaller.
//   - For credentials with a 5-hour window, observed 5-hour burn rate is
//     compared against the sustainable drain rate to the 5-hour reset (clamped
//     by the weekly reset), organically starting unstarted 5-hour windows,
//     steering new sessions away from accounts projected to hit 5h=0 early, and
//     aiming to finish active 5-hour windows just before renewal.
//   - Mixed pools containing credentials without a 5-hour limit (for example
//     trusted Anthropic accounts or weekly-only Codex accounts) are handled
//     smoothly alongside 5-hour-limited credentials.
//   - Antigravity gemini and 3p buckets are tracked and scheduled independently.
//   - Credentials without a running weekly window defer to Fallback.
type ClaudeWeeklyResetFirstSelector struct {
	Fallback Selector

	nowFunc   func() time.Time
	trackerMu sync.Mutex
	tracker   *quotaBurnTracker
}

// NewClaudeWeeklyResetFirstSelector wraps fallback, which picks whenever no
// credential has a running weekly window.
func NewClaudeWeeklyResetFirstSelector(fallback Selector) *ClaudeWeeklyResetFirstSelector {
	return &ClaudeWeeklyResetFirstSelector{
		Fallback: fallback,
		tracker:  newQuotaBurnTracker(),
	}
}

// NewClaudeWeeklyResetFirstSelectorWithExisting wraps fallback while preserving
// the thread-safe 5-hour burn-rate tracker from existing across config reloads.
func NewClaudeWeeklyResetFirstSelectorWithExisting(fallback, existing Selector) *ClaudeWeeklyResetFirstSelector {
	var tracker *quotaBurnTracker
	if prev := UnwrapClaudeWeeklyResetFirstSelector(existing); prev != nil {
		tracker = prev.ensureTracker()
	}
	if tracker == nil {
		tracker = newQuotaBurnTracker()
	}
	return &ClaudeWeeklyResetFirstSelector{
		Fallback: fallback,
		tracker:  tracker,
	}
}

// UnwrapClaudeWeeklyResetFirstSelector extracts the underlying
// *ClaudeWeeklyResetFirstSelector from a bare selector or a
// SessionAffinitySelector wrapper.
func UnwrapClaudeWeeklyResetFirstSelector(selector Selector) *ClaudeWeeklyResetFirstSelector {
	if cw, ok := selector.(*ClaudeWeeklyResetFirstSelector); ok {
		return cw
	}
	if affinity, ok := selector.(*SessionAffinitySelector); ok && affinity != nil {
		if cw, okFallback := affinity.fallback.(*ClaudeWeeklyResetFirstSelector); okFallback {
			return cw
		}
	}
	return nil
}

func (s *ClaudeWeeklyResetFirstSelector) fallback() Selector {
	if s == nil || s.Fallback == nil {
		return &RoundRobinSelector{}
	}
	return s.Fallback
}

func (s *ClaudeWeeklyResetFirstSelector) now() time.Time {
	if s != nil && s.nowFunc != nil {
		return s.nowFunc()
	}
	return time.Now()
}

func (s *ClaudeWeeklyResetFirstSelector) ensureTracker() *quotaBurnTracker {
	if s == nil {
		return nil
	}
	s.trackerMu.Lock()
	defer s.trackerMu.Unlock()
	if s.tracker == nil {
		s.tracker = newQuotaBurnTracker()
	}
	return s.tracker
}

// ObserveAuthQuota feeds a fresh credential quota observation (from response
// headers or usage polls) into the selector's 5-hour burn-rate tracker even
// when sticky session affinity bypasses Pick.
func (s *ClaudeWeeklyResetFirstSelector) ObserveAuthQuota(auth *Auth, model string, now time.Time) {
	if s == nil || auth == nil {
		return
	}
	if now.IsZero() {
		now = s.now()
	}
	snap, _, ok := budgetWindowSnapshotForAuth(auth, model, now)
	if !ok {
		return
	}
	s.ensureTracker().Observe(auth.ID, snap, now)
}

// ObserveTurn records a completed inference turn for (auth, model, sessionID)
// so sticky cache hits and preferred-account resumes continuously update the
// tracker's active sticky-session count and zero-lag turn-rate EWMA.
func (s *ClaudeWeeklyResetFirstSelector) ObserveTurn(auth *Auth, model, sessionID string, now time.Time) {
	if s == nil || auth == nil || strings.TrimSpace(model) == "" {
		return
	}
	if now.IsZero() {
		now = s.now()
	}
	provider, bucket, ok := schedulingBucketForAuthModel(auth, model)
	if !ok {
		return
	}
	s.ensureTracker().RecordTurn(provider, auth.ID, bucket, sessionID, now)
}

// RecordStickySessionBinding records that a session was bound (for example via
// preferred-account resume or startup hint) onto auth for model so its expected
// future load is counted immediately even when weekly Pick was bypassed.
func (s *ClaudeWeeklyResetFirstSelector) RecordStickySessionBinding(auth *Auth, model, sessionID string, now time.Time) {
	if s == nil || auth == nil {
		return
	}
	if now.IsZero() {
		now = s.now()
	}
	snap, _, ok := budgetWindowSnapshotForAuth(auth, model, now)
	if !ok || !snap.HasFiveHour {
		return
	}
	s.ensureTracker().RecordSessionPick(auth.ID, snap, sessionID, now)
}

// ReleaseSessionPickForModel removes sessionID's committed pick, active-session
// entry, and pending-start claim for (auth, model) when a session moves away.
func (s *ClaudeWeeklyResetFirstSelector) ReleaseSessionPickForModel(auth *Auth, model, sessionID string, now time.Time) {
	if s == nil || auth == nil || strings.TrimSpace(model) == "" || strings.TrimSpace(sessionID) == "" {
		return
	}
	if now.IsZero() {
		now = s.now()
	}
	snap, _, ok := budgetWindowSnapshotForAuth(auth, model, now)
	if !ok {
		provider, bucket, okBucket := schedulingBucketForAuthModel(auth, model)
		if !okBucket {
			return
		}
		snap = budgetWindowSnapshot{Provider: provider, BucketKey: bucket}
	}
	s.ensureTracker().ReleaseSessionPick(auth.ID, snap, strings.TrimSpace(sessionID))
}

// RecordSessionSwitch records a cross-account switch timestamp for sessionID so
// preemptive shedding enforces the 35-minute per-session anti-ping-pong cooldown
// after forced failovers and 1h idle drops.
func (s *ClaudeWeeklyResetFirstSelector) RecordSessionSwitch(sessionID string, now time.Time) {
	if s == nil || strings.TrimSpace(sessionID) == "" {
		return
	}
	if now.IsZero() {
		now = s.now()
	}
	s.ensureTracker().RecordSessionSwitch(strings.TrimSpace(sessionID), now)
}

func schedulingBucketForAuthModel(auth *Auth, model string) (provider, bucket string, ok bool) {
	if auth == nil {
		return "", "", false
	}
	provider = strings.ToLower(strings.TrimSpace(auth.Provider))
	switch provider {
	case antigravityRelayProvider:
		weeklyID, _ := antigravityrelay.WeeklyBucketIDForModel(strings.TrimSpace(model))
		switch weeklyID {
		case "gemini-weekly":
			return antigravityRelayProvider, "gemini", true
		case agy3PWeeklyChannel:
			return antigravityRelayProvider, "3p", true
		default:
			return "", "", false
		}
	case "claude", "codex":
		return provider, "default", true
	default:
		return "", "", false
	}
}

// ObserveAntigravitySummary feeds both Antigravity buckets ("gemini" and "3p")
// from the latest relay summary independently into the burn-rate tracker.
func (s *ClaudeWeeklyResetFirstSelector) ObserveAntigravitySummary(authID string, now time.Time) {
	if s == nil || strings.TrimSpace(authID) == "" {
		return
	}
	if now.IsZero() {
		now = s.now()
	}
	tracker := s.ensureTracker()
	for _, spec := range []struct {
		bucketKey string
		weeklyID  string
		fiveID    string
	}{
		{bucketKey: "gemini", weeklyID: "gemini-weekly", fiveID: "gemini-5h"},
		{bucketKey: "3p", weeklyID: agy3PWeeklyChannel, fiveID: "3p-5h"},
	} {
		dq := antigravityrelay.BucketDualWindowQuota(authID, spec.weeklyID, spec.fiveID, now)
		if !dq.WeeklyRunning && !dq.HasFiveHour && !dq.Exhausted {
			continue
		}
		tracker.Observe(authID, budgetWindowSnapshot{
			Provider:          antigravityRelayProvider,
			BucketKey:         spec.bucketKey,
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
		}, now)
	}
}

// Pick returns the best usable credential under weekly + 5-hour paced
// scheduling (for Claude, Codex, and Antigravity), or defers to Fallback when
// none has a running weekly window.
func (s *ClaudeWeeklyResetFirstSelector) Pick(ctx context.Context, provider, model string, opts cliproxyexecutor.Options, auths []*Auth) (*Auth, error) {
	fallback := s.fallback()
	candidates := auths
	if selectorUsesWeights(fallback) {
		candidates = positiveWeightAuths(auths)
	}
	now := s.now()
	available, err := getSelectorAvailableAuths(ctx, candidates, provider, model, now)
	if err != nil {
		return nil, err
	}

	rankModel := strings.TrimSpace(model)
	isControlPlaneStartup := opts.Passthrough != nil && rankModel == ""
	if isControlPlaneStartup {
		available = selectPassthroughControlPlaneAuths(ctx, available, opts, now)
		rankModel = passthroughStartupModelHint(opts)
	}
	sessionID := canonicalSessionIDForTracking(opts)
	if preferredID := preferredAuthIDFromMetadata(opts.Metadata); preferredID != "" {
		allAvailable, errAll := getSelectorAvailableAuthsAcrossPriorities(ctx, candidates, provider, model, now)
		if errAll == nil {
			if preferred := findHealthyPreferredAuth(ctx, allAvailable, preferredID, rankModel, opts, now); preferred != nil {
				if rankModel != "" &&
					pinnedAuthIDFromMetadata(opts.Metadata) == "" &&
					!isCountTokensOperationMetadata(opts.Metadata) &&
					!isAntigravityKeepaliveMarked(opts.Metadata) {
					shedCandidates := allAvailable
					if isControlPlaneStartup {
						filtered := make([]*Auth, 0, len(allAvailable))
						for _, cand := range allAvailable {
							if cand == nil {
								continue
							}
							if cand == preferred || !isAuthBlockedForPassthroughStartupModelHint(ctx, cand, rankModel, now) {
								filtered = append(filtered, cand)
							}
						}
						shedCandidates = filtered
					}
					if dec := s.TryPreemptiveShed(shedCandidates, preferred.ID, rankModel, sessionID, 0, true, now); dec.ShouldMove && dec.Target != nil {
						return dec.Target, nil
					}
				}
				if rankModel != "" {
					s.RecordStickySessionBinding(preferred, rankModel, sessionID, now)
				}
				return preferred, nil
			}
		}
		available = highestPriorityAuths(available)
	}

	if rankModel != "" {
		available = preferFreeTierAntigravityCandidates(available, rankModel, now)
	}

	// Track newly bound sessions on startup control-plane calls as well whenever
	// a target model hint identifies the bucket (e.g. /agy/<id>/model/gemini-4-neon/...).
	// Deduplicated by sessionID so Turn-1 pre-generation confirmation never double-counts.
	recordPick := rankModel != ""
	picked, open, resetAt := s.rankWeeklyCandidatesWithSession(available, rankModel, sessionID, now, recordPick)
	if picked != nil {
		selectorLogEntry(ctx).Debugf("claude-weekly-reset-first: picked %s, weekly window resets %s", picked.ID, resetAt.Format(time.RFC3339))
		return picked, nil
	}
	if len(open) == 0 {
		// Every candidate reported a rejected or exhausted window. Let Fallback
		// choose and the upstream answer decide.
		open = available
	}
	return fallback.Pick(ctx, provider, model, opts, open)
}

func canonicalSessionIDForTracking(opts cliproxyexecutor.Options) string {
	if opts.Metadata != nil {
		if cid, ok := opts.Metadata[cliproxyexecutor.CanonicalSessionIDMetadataKey].(string); ok && strings.TrimSpace(cid) != "" {
			return strings.TrimSpace(cid)
		}
	}
	if opts.Headers != nil || len(opts.OriginalRequest) > 0 || len(opts.Metadata) > 0 {
		if cid := CanonicalSessionID(opts.Headers, opts.OriginalRequest, opts.Metadata); cid != "" {
			return cid
		}
	}
	return ""
}

// preferredWeeklyAuth returns the preferred usable credential when at least one
// candidate has an observed running weekly window for model. It returns
// (nil, false) when selection would fall back to round-robin.
func (s *ClaudeWeeklyResetFirstSelector) preferredWeeklyAuth(auths []*Auth, model string, now time.Time) (*Auth, bool) {
	return s.preferredWeeklyAuthForPreGen(auths, "", model, now)
}

// preferredWeeklyAuthForPreGen evaluates pre-generation Turn-1 rebinding for a
// session initially bound on a model-less control-plane call. When cachedAuthID
// is already healthy inside the active 12-hour cohort with a competitive score
// and is not projected to overheat its 5-hour window, it keeps cachedAuthID to
// avoid needless cross-account rebinds.
func (s *ClaudeWeeklyResetFirstSelector) preferredWeeklyAuthForPreGen(auths []*Auth, cachedAuthID, model string, now time.Time) (*Auth, bool) {
	return s.preferredWeeklyAuthForPreGenWithSession(auths, cachedAuthID, model, "", now)
}

func (s *ClaudeWeeklyResetFirstSelector) preferredWeeklyAuthForPreGenWithSession(auths []*Auth, cachedAuthID, model, sessionID string, now time.Time) (*Auth, bool) {
	if s == nil || len(auths) == 0 || strings.TrimSpace(model) == "" {
		return nil, false
	}
	candidates := auths
	if selectorUsesWeights(s.fallback()) {
		candidates = positiveWeightAuths(auths)
	}
	s.observeWeeklyCandidates(candidates, model, now)
	cohort, breakdowns, _, activeCohortIdx, _ := s.selectActiveWeeklyCohortForSession(candidates, model, sessionID, now)
	if len(cohort) == 0 {
		return nil, false
	}
	bestIdx := bestBreakdownCandidateIndex(cohort, breakdowns)
	best := cohort[bestIdx]
	bestScore := breakdowns[bestIdx].Score

	var cachedSnap budgetWindowSnapshot
	var hasCachedSnap bool
	if cachedAuthID != "" {
		for i, c := range cohort {
			if c.auth.ID == cachedAuthID {
				cachedSnap = c.snap
				hasCachedSnap = true
				keep := c.auth.ID == best.auth.ID
				if !keep {
					cool := !c.snap.HasFiveHour || breakdowns[i].PacingRho < gatedDeficitHotRhoGate
					if activeCohortIdx > 0 {
						keep = cool
					} else {
						keep = breakdowns[i].Score >= preGenKeepScoreRatio*bestScore && cool
					}
				}
				if keep {
					s.ensureTracker().RecordSessionPick(c.auth.ID, c.snap, sessionID, now)
					return c.auth, true
				}
				break
			}
		}
		if !hasCachedSnap {
			for _, a := range candidates {
				if a != nil && a.ID == cachedAuthID {
					if snap, _, ok := budgetWindowSnapshotForAuth(a, model, now); ok {
						cachedSnap = snap
						hasCachedSnap = true
					}
					break
				}
			}
		}
	}
	winnerIdx := selectCohortCandidateIndex(s.ensureTracker(), cohort, breakdowns, true, now)
	winner := cohort[winnerIdx]
	if hasCachedSnap && cachedAuthID != "" && winner.auth.ID != cachedAuthID {
		s.ensureTracker().ReleaseSessionPick(cachedAuthID, cachedSnap, sessionID)
	}
	s.ensureTracker().RecordSessionPick(winner.auth.ID, winner.snap, sessionID, now)
	return winner.auth, true
}

type scoredWeeklyCandidate struct {
	auth *Auth
	snap budgetWindowSnapshot
}

type preemptiveShedDecision struct {
	ShouldMove        bool
	Target            *Auth
	Tier              string // "cold", "warm", "active", "hot"
	Reason            string
	SourceRho         float64
	TargetRho         float64
	SourceFiveHourRem float64
	TargetFiveHourRem float64
	SourceActiveSess  float64
	TargetActiveSess  float64
	SourceWeeklyRemHr float64
	TargetWeeklyRemHr float64
}

func isWeeklyFocusUrgent(snap budgetWindowSnapshot, alpha float64, now time.Time) bool {
	if !snap.WeeklyRunning || !snap.WeeklyResetAt.After(now) {
		return false
	}
	dw := snap.WeeklyResetAt.Sub(now).Hours()
	if dw <= weeklyFocusImminentHours {
		return true
	}
	if alpha <= 0 {
		alpha = defaultWeeklyPerFiveHourAlpha
	}
	cyclesAvail := dw / fiveHourWindowDuration.Hours()
	cyclesNeed := clamp01(snap.WeeklyRemaining) / max(alpha, 0.05)
	return cyclesAvail <= cyclesNeed*weeklyFocusSafetyMargin+weeklyFocusSlackCycles
}

func partitionWeeklyCohorts(ranked []scoredWeeklyCandidate) [][]scoredWeeklyCandidate {
	if len(ranked) == 0 {
		return nil
	}
	sorted := make([]scoredWeeklyCandidate, len(ranked))
	copy(sorted, ranked)
	sort.Slice(sorted, func(i, j int) bool {
		ri, rj := sorted[i].snap.WeeklyResetAt, sorted[j].snap.WeeklyResetAt
		if !ri.Equal(rj) {
			return ri.Before(rj)
		}
		return sorted[i].auth.ID < sorted[j].auth.ID
	})
	var cohorts [][]scoredWeeklyCandidate
	for len(sorted) > 0 {
		minReset := sorted[0].snap.WeeklyResetAt
		cut := 1
		for cut < len(sorted) && sorted[cut].snap.WeeklyResetAt.Sub(minReset) <= weeklyCohortMaxSpread {
			cut++
		}
		cohorts = append(cohorts, sorted[:cut])
		sorted = sorted[cut:]
	}
	return cohorts
}

func evaluateOneCohortBreakdowns(
	tracker *quotaBurnTracker,
	cohort []scoredWeeklyCandidate,
	allRanked []scoredWeeklyCandidate,
	sessionID string,
	now time.Time,
) []weeklyScoreBreakdown {
	if len(cohort) == 0 {
		return nil
	}
	minReset := cohort[0].snap.WeeklyResetAt
	for _, c := range cohort[1:] {
		if c.snap.WeeklyResetAt.Before(minReset) {
			minReset = c.snap.WeeklyResetAt
		}
	}
	cal := tracker.CalibrateStickyPool(cohort, allRanked, now)
	breakdowns := make([]weeklyScoreBreakdown, len(cohort))
	for i, c := range cohort {
		breakdowns[i] = evaluateWeeklyCohortScoreWithCalibrationForSession(tracker, c.auth.ID, c.snap, minReset, cal, sessionID, now)
	}
	if len(cohort) == 1 {
		breakdowns[0].Score = 1
	}
	return breakdowns
}

func cohortAllFiveHourSaturated(cohort []scoredWeeklyCandidate, breakdowns []weeklyScoreBreakdown) bool {
	if len(cohort) == 0 || len(cohort) != len(breakdowns) {
		return false
	}
	for i, c := range cohort {
		if !c.snap.HasFiveHour || breakdowns[i].UnstartedFiveHour || breakdowns[i].WeeklyUrgent || breakdowns[i].PacingRho < crossCohortOverflowRho {
			return false
		}
	}
	return true
}

func (s *ClaudeWeeklyResetFirstSelector) observeWeeklyCandidates(available []*Auth, model string, now time.Time) {
	if s == nil {
		return
	}
	tracker := s.ensureTracker()
	for _, auth := range available {
		if auth == nil {
			continue
		}
		snap, _, ok := budgetWindowSnapshotForAuth(auth, model, now)
		if !ok {
			continue
		}
		tracker.Observe(auth.ID, snap, now)
	}
}

func (s *ClaudeWeeklyResetFirstSelector) selectActiveWeeklyCohortFromRanked(
	ranked []scoredWeeklyCandidate,
	sessionID string,
	now time.Time,
) (activeCohort []scoredWeeklyCandidate, activeBreakdowns []weeklyScoreBreakdown, allCohorts [][]scoredWeeklyCandidate, activeCohortIdx int) {
	if len(ranked) == 0 {
		return nil, nil, nil, 0
	}
	tracker := s.ensureTracker()
	allCohorts = partitionWeeklyCohorts(ranked)
	activeCohortIdx = 0
	activeCohort = allCohorts[0]
	activeBreakdowns = evaluateOneCohortBreakdowns(tracker, activeCohort, ranked, sessionID, now)

	for j := 0; j < len(allCohorts)-1; j++ {
		if !cohortAllFiveHourSaturated(activeCohort, activeBreakdowns) {
			break
		}
		nextCohort := allCohorts[j+1]
		nextBreakdowns := evaluateOneCohortBreakdowns(tracker, nextCohort, ranked, sessionID, now)
		hasCooler := false
		for i, c := range nextCohort {
			if !c.snap.HasFiveHour || nextBreakdowns[i].PacingRho < crossCohortTargetMaxRho {
				hasCooler = true
				break
			}
		}
		if !hasCooler {
			break
		}
		activeCohortIdx = j + 1
		activeCohort = nextCohort
		activeBreakdowns = nextBreakdowns
	}
	return activeCohort, activeBreakdowns, allCohorts, activeCohortIdx
}

// selectActiveWeeklyCohortForSession is a strictly read-only multi-cohort
// selector shared by Pick, Turn-1 pre-gen rebind, and LiveRoutingSnapshot.
// It partitions running weekly accounts into sequential 12h cohorts and
// advances to the next cohort only when every member of the current cohort is
// 5h-saturated (non-urgent, running, pacingRho >= 0.98) and the next cohort has
// at least one cool member (no 5h limit or pacingRho < 0.88).
func (s *ClaudeWeeklyResetFirstSelector) selectActiveWeeklyCohortForSession(
	available []*Auth, model, sessionID string, now time.Time,
) (activeCohort []scoredWeeklyCandidate, activeBreakdowns []weeklyScoreBreakdown, allCohorts [][]scoredWeeklyCandidate, activeCohortIdx int, open []*Auth) {
	var ranked, reserved []scoredWeeklyCandidate
	for _, auth := range available {
		if auth == nil {
			continue
		}
		snap, fableReserved, ok := budgetWindowSnapshotForAuth(auth, model, now)
		if !ok {
			open = append(open, auth)
			continue
		}
		if snap.Exhausted {
			continue
		}
		if !snap.WeeklyRunning {
			open = append(open, auth)
			continue
		}
		cand := scoredWeeklyCandidate{auth: auth, snap: snap}
		if fableReserved {
			reserved = append(reserved, cand)
			continue
		}
		ranked = append(ranked, cand)
	}

	// Order: unreserved running windows first, then credentials without a
	// running window (through Fallback), then Fable-reserved ones.
	if len(ranked) == 0 && len(open) == 0 {
		ranked = reserved
	}
	if len(ranked) == 0 {
		return nil, nil, nil, 0, open
	}
	activeCohort, activeBreakdowns, allCohorts, activeCohortIdx = s.selectActiveWeeklyCohortFromRanked(ranked, sessionID, now)
	return activeCohort, activeBreakdowns, allCohorts, activeCohortIdx, open
}

func (s *ClaudeWeeklyResetFirstSelector) evaluateWeeklyCohort(available []*Auth, model string, now time.Time) (cohort []scoredWeeklyCandidate, scores []float64, open []*Auth) {
	cohort, breakdowns, open := s.evaluateWeeklyCohortBreakdowns(available, model, now)
	if len(cohort) == 0 {
		return nil, nil, open
	}
	scores = make([]float64, len(cohort))
	for i := range breakdowns {
		scores[i] = breakdowns[i].Score
	}
	return cohort, scores, open
}

func (s *ClaudeWeeklyResetFirstSelector) evaluateWeeklyCohortBreakdowns(available []*Auth, model string, now time.Time) (cohort []scoredWeeklyCandidate, breakdowns []weeklyScoreBreakdown, open []*Auth) {
	return s.evaluateWeeklyCohortBreakdownsForSession(available, model, "", now)
}

func (s *ClaudeWeeklyResetFirstSelector) evaluateWeeklyCohortBreakdownsForSession(available []*Auth, model, sessionID string, now time.Time) (cohort []scoredWeeklyCandidate, breakdowns []weeklyScoreBreakdown, open []*Auth) {
	s.observeWeeklyCandidates(available, model, now)
	cohort, breakdowns, _, _, open = s.selectActiveWeeklyCohortForSession(available, model, sessionID, now)
	return cohort, breakdowns, open
}

func (s *ClaudeWeeklyResetFirstSelector) rankWeeklyCandidates(available []*Auth, model string, now time.Time, recordPick bool) (picked *Auth, open []*Auth, resetAt time.Time) {
	return s.rankWeeklyCandidatesWithSession(available, model, "", now, recordPick)
}

func (s *ClaudeWeeklyResetFirstSelector) rankWeeklyCandidatesWithSession(available []*Auth, model, sessionID string, now time.Time, recordPick bool) (picked *Auth, open []*Auth, resetAt time.Time) {
	s.observeWeeklyCandidates(available, model, now)
	cohort, breakdowns, _, _, open := s.selectActiveWeeklyCohortForSession(available, model, sessionID, now)
	if len(cohort) == 0 {
		return nil, open, time.Time{}
	}
	winnerIdx := selectCohortCandidateIndex(s.ensureTracker(), cohort, breakdowns, recordPick, now)
	winner := cohort[winnerIdx]
	if recordPick {
		s.ensureTracker().RecordSessionPick(winner.auth.ID, winner.snap, sessionID, now)
	}
	return winner.auth, open, winner.snap.WeeklyResetAt
}

// TryPreemptiveShed evaluates whether a sticky session or cold preferred
// account bound to currentAuthID should preemptively move onto a cooler
// eligible credential to prevent a 5-hour exhaustion cascade.
func (s *ClaudeWeeklyResetFirstSelector) TryPreemptiveShed(
	available []*Auth,
	currentAuthID, model, sessionID string,
	idle time.Duration,
	isColdPreferred bool,
	now time.Time,
) preemptiveShedDecision {
	if s == nil || currentAuthID == "" || strings.TrimSpace(model) == "" || len(available) <= 1 {
		return preemptiveShedDecision{}
	}
	if now.IsZero() {
		now = s.now()
	}
	tracker := s.ensureTracker()
	if sessionID != "" && tracker.SessionSwitchCooldownActive(sessionID, shedSessionCooldown, now) {
		return preemptiveShedDecision{}
	}

	var currentAuth *Auth
	for _, a := range available {
		if a != nil && a.ID == currentAuthID {
			currentAuth = a
			break
		}
	}
	if currentAuth == nil {
		return preemptiveShedDecision{}
	}

	srcSnap, _, okSrc := budgetWindowSnapshotForAuth(currentAuth, model, now)
	if !okSrc || srcSnap.Exhausted || !srcSnap.HasFiveHour || !srcSnap.WeeklyRunning || !srcSnap.WeeklyResetAt.After(now) {
		return preemptiveShedDecision{}
	}
	tracker.Observe(currentAuth.ID, srcSnap, now)

	var (
		tier         string
		rhoThresh    float64
		targetMaxRho float64
		paceDur      time.Duration
	)
	if isColdPreferred {
		tier = "cold"
		rhoThresh = shedColdRho
		targetMaxRho = shedTargetMaxRho
		paceDur = 0
	} else {
		switch {
		case idle >= shedColdMinIdle:
			tier = "cold"
			rhoThresh = shedColdRho
			targetMaxRho = shedTargetMaxRho
			paceDur = shedPaceCold
		case idle >= shedWarmMinIdle:
			tier = "warm"
			rhoThresh = shedWarmRho
			targetMaxRho = shedTargetMaxRhoWarm
			paceDur = shedPaceWarm
		case idle >= shedActiveMinIdle:
			tier = "active"
			rhoThresh = shedActiveRho
			targetMaxRho = shedTargetMaxRhoHot
			paceDur = shedPaceActive
		default:
			tier = "hot"
			rhoThresh = shedHotRho
			targetMaxRho = shedTargetMaxRhoHot
			paceDur = shedPaceHot
		}
		if !tracker.canShedFromSource(currentAuth.ID, srcSnap, tier, paceDur, now) {
			return preemptiveShedDecision{}
		}
		if (tier == "active" || tier == "hot") && srcSnap.FiveHourRunning && srcSnap.FiveHourResetAt.After(now) {
			if srcSnap.FiveHourResetAt.Sub(now).Hours() < shedActiveMinFiveHourRemHrs {
				return preemptiveShedDecision{}
			}
		}
	}

	// Filter eligible targets by weight, priority tier, and Antigravity free-tier
	// preference WITHOUT removing currentAuthID from the evaluation pool.
	targetPool := available
	if selectorUsesWeights(s.fallback()) {
		targetPool = positiveWeightAuths(targetPool)
	}
	targetPool = highestPriorityAuths(targetPool)
	targetPool = preferFreeTierAntigravityCandidates(targetPool, model, now)

	eligibleTargetIDs := make(map[string]bool, len(targetPool))
	for _, a := range targetPool {
		if a != nil && a.ID != currentAuthID {
			eligibleTargetIDs[a.ID] = true
		}
	}
	if len(eligibleTargetIDs) == 0 {
		return preemptiveShedDecision{}
	}

	evalAuths := make([]*Auth, 0, len(targetPool)+1)
	seenAuth := make(map[string]struct{}, len(targetPool)+1)
	evalAuths = append(evalAuths, currentAuth)
	seenAuth[currentAuth.ID] = struct{}{}
	for _, a := range targetPool {
		if a == nil {
			continue
		}
		if _, dup := seenAuth[a.ID]; dup {
			continue
		}
		seenAuth[a.ID] = struct{}{}
		evalAuths = append(evalAuths, a)
	}

	var ranked, reserved []scoredWeeklyCandidate
	hasOpen := false
	for _, a := range evalAuths {
		snap, fableReserved, ok := budgetWindowSnapshotForAuth(a, model, now)
		if !ok {
			hasOpen = true
			continue
		}
		if a.ID != currentAuth.ID {
			tracker.Observe(a.ID, snap, now)
		}
		if snap.Exhausted {
			continue
		}
		if !snap.WeeklyRunning || !snap.WeeklyResetAt.After(now) {
			hasOpen = true
			continue
		}
		cand := scoredWeeklyCandidate{auth: a, snap: snap}
		if fableReserved {
			reserved = append(reserved, cand)
			continue
		}
		ranked = append(ranked, cand)
	}
	if len(ranked) == 0 && !hasOpen {
		ranked = reserved
	}
	if len(ranked) <= 1 {
		return preemptiveShedDecision{}
	}

	cohorts := partitionWeeklyCohorts(ranked)
	boundCi := -1
	for ci, cList := range cohorts {
		for _, c := range cList {
			if c.auth.ID == currentAuthID {
				boundCi = ci
				break
			}
		}
		if boundCi >= 0 {
			break
		}
	}
	if boundCi < 0 {
		return preemptiveShedDecision{}
	}

	calSrc := tracker.CalibrateStickyPool([]scoredWeeklyCandidate{{auth: currentAuth, snap: srcSnap}}, ranked, now)
	minResetBound := cohorts[boundCi][0].snap.WeeklyResetAt
	bdSrc := evaluateWeeklyCohortScoreWithCalibrationForSession(tracker, currentAuth.ID, srcSnap, minResetBound, calSrc, "", now)

	// Weekly-focus guard: never shed off an urgent weekly account.
	if bdSrc.WeeklyUrgent {
		return preemptiveShedDecision{}
	}
	// Cold-start guard: require empirical burn calibration or observed burn > 0.01/h
	// so fresh 0%-used windows after restart/handoff never falsely trigger hot shedding.
	if calSrc.burnPerTurn <= 0 && bdSrc.ObservedBurnRatePerHour <= 0.01 {
		return preemptiveShedDecision{}
	}
	if !isColdPreferred && tier == "hot" && bdSrc.ShedRho < shedHotSevereRho && sessionID != "" {
		if tracker.RecentSessionTurns(sessionID, burnSessionRecentTurnsWindow, now) > shedHotMaxTurns5m {
			return preemptiveShedDecision{}
		}
	}

	bps := calSrc.burnPerSession
	if bps <= 0 {
		bps = stickyDefaultBurnPerSession
	}
	estSessionBurn := bps
	if !isColdPreferred {
		estSessionBurn = max(bps, bdSrc.LiveTurnBurnRatePerHour/max(1.0, bdSrc.EffectiveActiveSessions))
	}

	targetEligible := func(cand scoredWeeklyCandidate, bdCand weeklyScoreBreakdown) (float64, bool) {
		if cand.auth == nil || cand.auth.ID == currentAuthID || !eligibleTargetIDs[cand.auth.ID] {
			return 0, false
		}
		if cand.snap.WeeklyRunning && cand.snap.WeeklyResetAt.After(now) {
			dwTarget := cand.snap.WeeklyResetAt.Sub(now).Hours()
			if dwTarget > fiveHourWindowDuration.Hours() && clamp01(cand.snap.WeeklyRemaining) <= shedDyingWeeklyFloor {
				return 0, false
			}
		}
		if tracker.IsRecentShedder(cand.auth.ID, cand.snap, shedTargetAntiBounce, now) {
			return 0, false
		}
		if !cand.snap.HasFiveHour {
			return 0, true
		}
		postRho := bdCand.PacingRho
		if extra := estSessionBurn - stickyMarginalSessionCoeff*bps; extra > 0 {
			rTarget := max(0.01, bdCand.TargetRatePerHour)
			postRho = (bdCand.PacingRho*rTarget + extra) / rTarget
		}
		maxAllowed := min(targetMaxRho, bdSrc.ShedRho-shedTargetSlackDelta)
		if postRho >= maxAllowed {
			return postRho, false
		}
		return postRho, true
	}

	tryCandidateGroup := func(group []scoredWeeklyCandidate, isEarlier bool, reason string) (preemptiveShedDecision, bool) {
		effThresh := rhoThresh
		if !isColdPreferred && isEarlier && (tier == "cold" || tier == "warm") {
			effThresh = rhoThresh - shedMinSourceMargin
		}
		if bdSrc.ShedRho < effThresh {
			return preemptiveShedDecision{}, false
		}
		filteredGroup := make([]scoredWeeklyCandidate, 0, len(group))
		for _, c := range group {
			if c.auth != nil && c.auth.ID != currentAuthID && eligibleTargetIDs[c.auth.ID] {
				filteredGroup = append(filteredGroup, c)
			}
		}
		if len(filteredGroup) == 0 {
			return preemptiveShedDecision{}, false
		}
		bds := evaluateOneCohortBreakdowns(tracker, filteredGroup, ranked, "", now)
		elCands := make([]scoredWeeklyCandidate, 0, len(filteredGroup))
		elBds := make([]weeklyScoreBreakdown, 0, len(filteredGroup))
		elPostRho := make([]float64, 0, len(filteredGroup))
		for i, c := range filteredGroup {
			if postRho, ok := targetEligible(c, bds[i]); ok {
				elCands = append(elCands, c)
				elBds = append(elBds, bds[i])
				elPostRho = append(elPostRho, postRho)
			}
		}
		if len(elCands) == 0 {
			return preemptiveShedDecision{}, false
		}
		winIdx := selectCohortCandidateIndex(tracker, elCands, elBds, false, now)
		target := elCands[winIdx]
		targetBd := elBds[winIdx]
		targetRho := elPostRho[winIdx]

		committed := tracker.CommitPreemptiveShed(
			currentAuth.ID,
			target.auth.ID,
			srcSnap,
			target.snap,
			sessionID,
			tier,
			idle,
			estSessionBurn,
			paceDur,
			shedSessionCooldown,
			shedTargetAntiBounce,
			isColdPreferred,
			now,
		)
		if !committed {
			return preemptiveShedDecision{}, true
		}
		if isColdPreferred {
			reason = "cold_preferred_" + reason
		}
		return preemptiveShedDecision{
			ShouldMove:        true,
			Target:            target.auth,
			Tier:              tier,
			Reason:            reason,
			SourceRho:         bdSrc.ShedRho,
			TargetRho:         targetRho,
			SourceFiveHourRem: bdSrc.EffectiveFiveHourRem,
			TargetFiveHourRem: targetBd.EffectiveFiveHourRem,
			SourceActiveSess:  bdSrc.EffectiveActiveSessions,
			TargetActiveSess:  targetBd.EffectiveActiveSessions,
			SourceWeeklyRemHr: max(0.0, srcSnap.WeeklyResetAt.Sub(now).Hours()),
			TargetWeeklyRemHr: max(0.0, target.snap.WeeklyResetAt.Sub(now).Hours()),
		}, true
	}

	// Priority 1: Earlier weekly cohorts (returns trapped failover pileups back
	// to reset urgent cohorts).
	for ci := 0; ci < boundCi; ci++ {
		if dec, done := tryCandidateGroup(cohorts[ci], true, "return_earlier_cohort"); done {
			return dec
		}
	}

	// Priority 2: Cooler peers inside the same 12h cohort.
	samePeers := make([]scoredWeeklyCandidate, 0, len(cohorts[boundCi]))
	for _, c := range cohorts[boundCi] {
		if c.auth.ID != currentAuthID {
			samePeers = append(samePeers, c)
		}
	}
	if len(samePeers) > 0 {
		if dec, done := tryCandidateGroup(samePeers, false, "same_cohort_rebalance"); done {
			return dec
		}
	}

	// Priority 3: Later cohorts, allowed only when every member of the source
	// cohort is 5h-saturated (running, non-urgent, pacingRho >= 0.98).
	if bdSrc.ShedRho >= rhoThresh && boundCi+1 < len(cohorts) {
		boundBds := evaluateOneCohortBreakdowns(tracker, cohorts[boundCi], ranked, "", now)
		if cohortAllFiveHourSaturated(cohorts[boundCi], boundBds) {
			for ci := boundCi + 1; ci < len(cohorts); ci++ {
				if dec, done := tryCandidateGroup(cohorts[ci], false, "cross_cohort_overflow"); done {
					return dec
				}
			}
		}
	}

	return preemptiveShedDecision{}
}

func bestScoredCandidateIndex(cohort []scoredWeeklyCandidate, scores []float64) int {
	bestIdx := 0
	for i := 1; i < len(cohort); i++ {
		if scores[i] > scores[bestIdx] {
			bestIdx = i
			continue
		}
		if scores[i] == scores[bestIdx] {
			ri, rBest := cohort[i].snap.WeeklyResetAt, cohort[bestIdx].snap.WeeklyResetAt
			if ri.Before(rBest) || (ri.Equal(rBest) && cohort[i].auth.ID < cohort[bestIdx].auth.ID) {
				bestIdx = i
			}
		}
	}
	return bestIdx
}

func bestBreakdownCandidateIndex(cohort []scoredWeeklyCandidate, breakdowns []weeklyScoreBreakdown) int {
	bestIdx := 0
	for i := 1; i < len(cohort); i++ {
		if breakdowns[i].Score > breakdowns[bestIdx].Score {
			bestIdx = i
			continue
		}
		if breakdowns[i].Score == breakdowns[bestIdx].Score {
			ri, rBest := cohort[i].snap.WeeklyResetAt, cohort[bestIdx].snap.WeeklyResetAt
			if ri.Before(rBest) || (ri.Equal(rBest) && cohort[i].auth.ID < cohort[bestIdx].auth.ID) {
				bestIdx = i
			}
		}
	}
	return bestIdx
}

// competitiveDeficitIndices returns the subset of cohort indices eligible to
// share new sticky sessions via gated smooth weighted deficit selection.
// Unstarted 5h windows winning argmax take priority immediately so organic
// window starts never wait behind a deficit turn.
func competitiveDeficitIndices(cohort []scoredWeeklyCandidate, breakdowns []weeklyScoreBreakdown) (bestIdx int, active []int) {
	bestIdx = bestBreakdownCandidateIndex(cohort, breakdowns)
	if len(cohort) <= 1 || breakdowns[bestIdx].UnstartedFiveHour {
		return bestIdx, []int{bestIdx}
	}
	bestScore := breakdowns[bestIdx].Score
	hasCool := false
	for i, c := range cohort {
		if !c.snap.HasFiveHour || breakdowns[i].PacingRho < gatedDeficitHotRhoGate {
			hasCool = true
			break
		}
	}
	active = make([]int, 0, len(cohort))
	for i, c := range cohort {
		if breakdowns[i].Score < gatedDeficitMinScoreRatio*bestScore {
			continue
		}
		if hasCool && c.snap.HasFiveHour && breakdowns[i].PacingRho >= gatedDeficitHotRhoGate && i != bestIdx {
			continue
		}
		active = append(active, i)
	}
	if len(active) == 0 {
		active = []int{bestIdx}
	}
	return bestIdx, active
}

func selectCohortCandidateIndex(tracker *quotaBurnTracker, cohort []scoredWeeklyCandidate, breakdowns []weeklyScoreBreakdown, mutate bool, now time.Time) int {
	bestIdx, active := competitiveDeficitIndices(cohort, breakdowns)
	if len(active) <= 1 {
		if mutate && tracker != nil {
			tracker.resetDeficits(cohort, nil)
		}
		return bestIdx
	}
	if mutate {
		return tracker.SelectGatedDeficitCandidate(cohort, breakdowns, active, now)
	}
	return tracker.PeekGatedDeficitWinner(cohort, breakdowns, active)
}

type weeklyScoreBreakdown struct {
	WeeklyDeltaHours         float64
	UDeadline                float64
	M5h                      float64
	Score                    float64
	BurnRatePerHour          float64
	ShedBurnRatePerHour      float64
	ObservedBurnRatePerHour  float64
	LiveTurnBurnRatePerHour  float64
	CommittedBurnRatePerHour float64
	EffectiveActiveSessions  float64
	EffectiveFiveHourRem     float64
	TargetRatePerHour        float64
	PacingRho                float64
	ShedRho                  float64
	WeeklyUrgent             bool
	PendingStart             bool
	UnstartedFiveHour        bool
	TinyHeadroomScaled       bool
	FinishingSoonBoosted     bool
}

func evaluateWeeklyCohortScore(tracker *quotaBurnTracker, authID string, snap budgetWindowSnapshot, minReset, now time.Time) weeklyScoreBreakdown {
	return evaluateWeeklyCohortScoreWithCalibration(tracker, authID, snap, minReset, stickyPoolCalibration{burnPerSession: stickyDefaultBurnPerSession}, now)
}

func evaluateWeeklyCohortScoreWithCalibration(tracker *quotaBurnTracker, authID string, snap budgetWindowSnapshot, minReset time.Time, cal stickyPoolCalibration, now time.Time) weeklyScoreBreakdown {
	return evaluateWeeklyCohortScoreWithCalibrationForSession(tracker, authID, snap, minReset, cal, "", now)
}

func evaluateWeeklyCohortScoreWithCalibrationForSession(tracker *quotaBurnTracker, authID string, snap budgetWindowSnapshot, minReset time.Time, cal stickyPoolCalibration, sessionID string, now time.Time) weeklyScoreBreakdown {
	minDw := max(0.25, minReset.Sub(now).Hours())
	dw := max(0.25, snap.WeeklyResetAt.Sub(now).Hours())
	delta := max(0.0, snap.WeeklyResetAt.Sub(minReset).Hours())

	// Anti-oscillation deadline urgency: combines absolute proximity and
	// deadline delta relative to the earliest cohort reset without penalizing
	// lower remaining weekly share.
	uDeadline := math.Pow((minDw+weeklyDeadlineProxFloorHrs)/(dw+weeklyDeadlineProxFloorHrs), weeklyDeadlineProxExp) *
		math.Exp(-weeklyDeadlineDeltaDecay*delta/weeklyCohortMaxSpread.Hours())

	alpha := defaultWeeklyPerFiveHourAlpha
	if tracker != nil {
		alpha = tracker.EstimatedAlpha(snap.Provider, authID, snap.BucketKey)
	}
	out := weeklyScoreBreakdown{
		WeeklyDeltaHours: delta,
		UDeadline:        uDeadline,
		M5h:              fiveHourNoLimitFactor,
		WeeklyUrgent:     isWeeklyFocusUrgent(snap, alpha, now),
	}
	if snap.HasFiveHour {
		est := tracker.EstimateStickyBurnForSession(authID, snap, cal, sessionID, now)
		pendingStart := tracker.IsPendingStartForSession(authID, snap, sessionID, now)
		unstarted := (!snap.FiveHourRunning || !snap.FiveHourResetAt.After(now)) && !pendingStart

		// Taper heavy-tail variance and marginal new-session safety buffers down
		// as the weekly deadline approaches its final 5-hour cycle, so urgent
		// accounts empty completely while multi-cycle accounts avoid 5h crashes.
		tailScale := min(1.0, max(0.0, (dw-fiveHourWindowDuration.Hours())/(stickyUrgentTailTaperStartHours-fiveHourWindowDuration.Hours())))
		tailBuf := tailScale * stickyTailVarianceCoeff * math.Sqrt(max(0.0, est.EffectiveActiveSessions)) * est.BurnPerSessionPerHour
		margBuf := (0.35 + 0.65*tailScale) * stickyMarginalSessionCoeff * est.BurnPerSessionPerHour
		totalProjBurn := est.ProjectedBurnRatePerHour + tailBuf + margBuf

		out.BurnRatePerHour = est.ProjectedBurnRatePerHour
		out.ShedBurnRatePerHour = est.ShedBurnRatePerHour
		out.ObservedBurnRatePerHour = est.ObservedBurnRatePerHour
		out.LiveTurnBurnRatePerHour = est.LiveTurnBurnRatePerHour
		out.CommittedBurnRatePerHour = est.CommittedExtraBurnPerHour
		out.EffectiveActiveSessions = est.EffectiveActiveSessions
		out.EffectiveFiveHourRem = est.EffectiveFiveHourRem
		out.PendingStart = pendingStart
		out.UnstartedFiveHour = unstarted
		if unstarted {
			dhEff := min(fiveHourWindowDuration.Hours(), dw)
			rTarget := 1.0 / max(0.25, dhEff)
			rho := totalProjBurn / max(0.01, rTarget)
			out.TargetRatePerHour = rTarget
			out.PacingRho = rho
			out.ShedRho = est.ShedBurnRatePerHour / max(0.01, rTarget)
			out.M5h = fiveHourUnstartedStartBonus * fiveHourPacingFactor(rho)
		} else {
			dh := fiveHourWindowDuration.Hours()
			hRem := 1.0
			if snap.FiveHourRunning && snap.FiveHourResetAt.After(now) {
				dh = max(0.1, snap.FiveHourResetAt.Sub(now).Hours())
				hRem = est.EffectiveFiveHourRem
			}
			dhEff := min(dh, dw)
			targetHorizon := max(0.25, dhEff-fiveHourFinishLeadHours)
			rTarget := hRem / targetHorizon
			rho := totalProjBurn / max(0.01, rTarget)
			m5h := fiveHourPacingFactor(rho)

			// Protect brand-new sticky sessions from landing on an account with
			// tiny 5h headroom while substantial time remains before 5h reset.
			if hRem < fiveHourTinyHeadroomThreshold && dhEff > fiveHourTinyHeadroomHorizon {
				m5h *= max(0.05, hRem/fiveHourTinyHeadroomThreshold)
				out.TinyHeadroomScaled = true
			}

			// Gently prefer finishing an under-paced 5h window that resets soon
			// so its usage approaches 0 right before 5h renewal.
			if rho < 0.80 && hRem >= fiveHourTinyHeadroomThreshold && dhEff < fiveHourFinishingSoonHorizon {
				m5h *= 1.0 + fiveHourFinishingSoonMaxBoost*(1.0-dhEff/fiveHourFinishingSoonHorizon)*(1.0-rho)
				out.FinishingSoonBoosted = true
			}
			out.TargetRatePerHour = rTarget
			out.PacingRho = rho
			out.ShedRho = (est.ShedBurnRatePerHour + 0.35*tailBuf) / max(0.01, rTarget)
			out.M5h = m5h
		}
	}
	out.Score = out.UDeadline * out.M5h
	return out
}

func scoreWeeklyCohortCandidate(tracker *quotaBurnTracker, authID string, snap budgetWindowSnapshot, minReset, now time.Time) float64 {
	return evaluateWeeklyCohortScore(tracker, authID, snap, minReset, now).Score
}

// fiveHourPacingFactor smoothly maps rho = projectedBurnRate / targetSustainableRate
// into (0, 1]. Mildly loaded accounts (rho <= 0.65) gently slope to spread
// equal-deadline peers before overshoot, while approaching/exceeding sustainable
// pace (rho > 0.65..0.98+) decays steeply so new sticky sessions shift cleanly
// to cohort peers before hitting 5h=0.
func fiveHourPacingFactor(rho float64) float64 {
	if math.IsNaN(rho) || rho <= 0 {
		return 1.0
	}
	if rho <= 0.65 {
		return 1.0 - 0.12*(rho/0.65)
	}
	if rho <= 0.98 {
		t := (rho - 0.65) / 0.33
		return 0.88 - 0.40*t*t
	}
	excess := rho - 0.98
	return 0.48 / (1.0 + 8.0*excess + 22.0*excess*excess)
}

// claudeFableReserveMargin is how close (as a share of the weekly window) the
// weekly share left may come to half the Fable share left before non-Fable
// requests stop using the credential.
const claudeFableReserveMargin = 0.05

// claudeWeeklyReservedForFable reports whether the credential's weekly window
// should be kept for Fable: half of its Fable weekly share left is reserved,
// and the weekly share left is within claudeFableReserveMargin of that reserve.
// Fable traffic also counts toward the weekly window, so spending the weekly
// window on other models below this point would strand the Fable quota.
// A credential that never reported a Fable window has nothing to reserve.
func claudeWeeklyReservedForFable(signals map[string]string, now time.Time) bool {
	fableLeft, ok := claudeWindowShareLeft(signals, "7d_oi", now)
	if !ok {
		return false
	}
	weeklyLeft, ok := claudeWindowShareLeft(signals, "7d", now)
	if !ok {
		return false
	}
	return weeklyLeft <= fableLeft/2+claudeFableReserveMargin
}

// claudeWindowShareLeft returns the share (0-1) of the named window still
// left. A window whose reset has passed is full again.
func claudeWindowShareLeft(signals map[string]string, window string, now time.Time) (float64, bool) {
	raw, hasUtilization := signals[window+"-utilization"]
	_, hasReset := signals[window+"-reset"]
	if !hasUtilization && !hasReset {
		return 0, false
	}
	if _, running := claudeWindowReset(signals, window, now); hasReset && !running {
		return 1, true
	}
	if strings.EqualFold(signals[window+"-status"], "rejected") {
		return 0, true
	}
	used, errParse := strconv.ParseFloat(raw, 64)
	if errParse != nil {
		return 0, false
	}
	return min(max(1-used, 0), 1), true
}

func isClaudeFableModel(model string) bool {
	return strings.Contains(strings.ToLower(model), "fable")
}

// claudeUnifiedSignals returns the credential's last observed Claude unified
// rate-limit signals keyed by the lower-cased header suffix, or nil when the
// credential is not Claude or has none.
func claudeUnifiedSignals(auth *Auth) map[string]string {
	if auth == nil || !strings.EqualFold(strings.TrimSpace(auth.Provider), "claude") || len(auth.Quota.Signals) == 0 {
		return nil
	}
	var signals map[string]string
	for key, value := range auth.Quota.Signals {
		lower := strings.ToLower(strings.TrimSpace(key))
		if !strings.HasPrefix(lower, claudeUnifiedSignalPrefix) {
			continue
		}
		if signals == nil {
			signals = make(map[string]string)
		}
		signals[strings.TrimPrefix(lower, claudeUnifiedSignalPrefix)] = strings.TrimSpace(value)
	}
	return signals
}

// claudeWindowReset reports the reset time of the named window ("5h", "7d",
// "7d_oi") and whether that reset is still ahead.
func claudeWindowReset(signals map[string]string, window string, now time.Time) (time.Time, bool) {
	seconds, errParse := strconv.ParseInt(signals[window+"-reset"], 10, 64)
	if errParse != nil || seconds <= 0 {
		return time.Time{}, false
	}
	resetAt := time.Unix(seconds, 0)
	return resetAt, resetAt.After(now)
}

// claudeApplicableWindows returns the Claude unified rate-limit windows that
// govern model.
func claudeApplicableWindows(model string) []string {
	windows := []string{"5h", "7d"}
	lower := strings.ToLower(strings.TrimSpace(model))
	if strings.Contains(lower, "opus") {
		windows = append(windows, "7d_opus")
	}
	if strings.Contains(lower, "sonnet") {
		windows = append(windows, "7d_sonnet")
	}
	if isClaudeFableModel(lower) {
		windows = append(windows, "7d_oi")
	}
	return windows
}

// claudeWindowExhausted reports whether window is currently exhausted (rejected
// or >=100% utilized) and has not yet passed its reset timestamp. A missing
// reset timestamp fails closed as exhausted.
func claudeWindowExhausted(signals map[string]string, window string, now time.Time) (bool, time.Time) {
	if signals == nil {
		return false, time.Time{}
	}
	resetAt, running := claudeWindowReset(signals, window, now)
	hasReset := !resetAt.IsZero()
	if hasReset && !running {
		return false, time.Time{}
	}
	if strings.EqualFold(strings.TrimSpace(signals[window+"-status"]), "rejected") {
		return true, resetAt
	}
	if raw, ok := signals[window+"-utilization"]; ok {
		if used, errParse := strconv.ParseFloat(strings.TrimSpace(raw), 64); errParse == nil && used >= 1.0 {
			return true, resetAt
		}
	}
	return false, time.Time{}
}

// claudeWindowsRejected reports whether a window that applies to model was
// rejected or fully utilized in the last observation and has not reset since.
func claudeWindowsRejected(signals map[string]string, model string, now time.Time) bool {
	for _, window := range claudeApplicableWindows(model) {
		if exhausted, _ := claudeWindowExhausted(signals, window, now); exhausted {
			return true
		}
	}
	return false
}

// selectorUsesWeights reports whether selector, or the selector it wraps,
// distributes by credential weight, so weight-0 credentials must be excluded.
func selectorUsesWeights(selector Selector) bool {
	switch typed := selector.(type) {
	case *WeightedRoundRobinSelector:
		return true
	case *ClaudeWeeklyResetFirstSelector:
		return selectorUsesWeights(typed.fallback())
	default:
		return false
	}
}
