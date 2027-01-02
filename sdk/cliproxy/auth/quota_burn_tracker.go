package auth

import (
	"math"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/antigravityrelay"
)

const (
	fiveHourWindowDuration = 5 * time.Hour

	burnSampleRetention     = 60 * time.Minute
	burnSampleMaxPoints     = 64
	burnSampleMinGap        = 30 * time.Second
	burnSlopeMinSpan        = 4 * time.Minute
	burnSlopeTargetSpan     = 20 * time.Minute
	burnIdleHalfLife        = 20 * time.Minute
	burnCumMinElapsed       = 15 * time.Minute
	burnWindowResetJitter   = 5 * time.Minute
	burnUnseenPickWeight    = 0.10 // fallback 5h fraction/hour virtual burn per unseen pick
	burnUnseenPickDecay     = 20 * time.Minute
	burnUnseenPickRetention = 60 * time.Minute
	burnPendingStartGrace   = 15 * time.Minute
	burnTrackerMaxKeys      = 4096

	// Sticky-session / committed-load tracking parameters (calibrated via
	// Monte Carlo simulations against empirical sticky-session distributions):
	stickySessionRetention          = 90 * time.Minute
	stickySessionHalfLife           = 21 * time.Minute // 0.35h
	stickySessionMaxTracked         = 512
	stickyTurnRateHalfLife          = 12 * time.Minute // 0.20h
	stickyCommittedPickRetention    = 90 * time.Minute
	stickyCommittedPickUnseenHL     = 27 * time.Minute // 0.45h
	stickyCommittedPickSeenWeight   = 0.35
	stickyCommittedPickSeenHL       = 15 * time.Minute // 0.25h
	stickyCommittedPickMaxTracked   = 64
	stickyDefaultBurnPerSession     = 0.04 // 4% of 5h window per hour per active session
	stickyMinBurnPerSession         = 0.003
	stickyMaxBurnPerSession         = 0.25
	stickyMinBurnPerTurn            = 1e-5
	stickyMaxBurnPerTurn            = 0.05
	stickyLearnBurnMinDelta5h       = 0.02
	stickyLearnBurnMinDeltaTurns    = 10
	stickyActiveSessionFloorFactor  = 0.70
	stickyPoolMinSessionsForEst     = 1.5
	stickyPoolMinBurnForEst         = 0.02
	stickyDeficitClamp              = 0.60
	stickyTailVarianceCoeff         = 0.25
	stickyMarginalSessionCoeff      = 0.75
	stickyUrgentTailTaperStartHours = 14.0

	burnSlopeAnchorMinDelta      = 0.02
	burnSlopeAnchorMinSpan       = 10 * time.Minute
	burnSlopeAnchorBurstDelta    = 0.15
	burnSlopeAnchorBurstSpan     = 4 * time.Minute
	burnStepExpectedMinHours     = 0.15
	burnStepExpectedMaxHours     = 2.0
	alphaMinCumFiveHourBurn      = 0.20
	burnSessionMetaRetention     = 90 * time.Minute
	burnSessionRecentTurnsWindow = 5 * time.Minute
	burnSessionRecentTurnsCap    = 32

	defaultWeeklyPerFiveHourAlpha = 0.20
	minLearnedAlpha               = 0.10
	maxLearnedAlpha               = 0.50
)

// budgetWindowSnapshot is the provider-agnostic view of an account/bucket's
// long (weekly/monthly) and optional short (5-hour) quota windows.
type budgetWindowSnapshot struct {
	Provider          string // "claude", "codex", "antigravity"
	BucketKey         string // "default", "gemini", "3p"
	ObservedAt        time.Time
	Exhausted         bool
	WeeklyRunning     bool
	WeeklyResetAt     time.Time
	WeeklyRemaining   float64 // 0..1
	HasFiveHour       bool
	FiveHourRunning   bool
	FiveHourResetAt   time.Time
	FiveHourRemaining float64 // 0..1
	FiveHourExpiredAt time.Time
}

type quotaBucketKey struct {
	provider string
	authID   string
	bucket   string
}

type burnSample struct {
	at        time.Time
	used5h    float64
	remWeekly float64
	cumTurns  uint64
}

type committedPick struct {
	at         time.Time
	sessionID  string
	weightBurn float64
}

type bucketBurnState struct {
	windowResetAt            time.Time
	samples                  []burnSample
	lastObservedAt           time.Time
	lastExpiredAnchor        time.Time
	lastStepUsed5h           float64
	lastStepCumTurns         uint64
	lastStepAt               time.Time
	prevStepAt               time.Time
	lastStepDu               float64
	hasLastStep              bool
	slopeAnchorUsed5h        float64
	slopeAnchorAt            time.Time
	hasSlopeAnchor           bool
	stepSlopePerHr           float64
	hasStepSlope             bool
	alphaAnchorWeeklyRem     float64
	hasAlphaAnchor           bool
	cum5hBurnSinceWeeklyStep float64
	alphaLastUsed5h          float64
	hasAlphaLastUsed5h       bool
	alphaWindowResetAt       time.Time
	alphaEWMA                float64
	hasAlpha                 bool
	pendingPicks             []time.Time
	committedPicks           []committedPick
	pendingStartUntil        time.Time
	pendingStartSessionID    string
	activeSessions           map[string]time.Time
	turnRateEWMA             float64
	turnRateAt               time.Time
	cumTurns                 uint64
	burnPerTurnEWMA          float64
	hasBurnPerTurn           bool
	deficit                  float64
	shedBurnOffset           float64
	shedBurnOffsetAt         time.Time
	lastShedColdAt           time.Time
	lastShedWarmAt           time.Time
	lastShedActiveAt         time.Time
	lastShedHotAt            time.Time
	lastShedAnyAt            time.Time
	lastTouched              time.Time
}

// stickyPoolCalibration captures pool-level empirical burn rates learned from
// cohort members so newly bound sticky sessions and active turn streams can be
// projected into 5-hour quota consumption without waiting for lagged polls.
type stickyPoolCalibration struct {
	burnPerTurn    float64
	burnPerSession float64
}

// stickyBurnEstimate captures the decomposed projected 5-hour burn rate and
// effective remaining 5-hour quota for one (provider, authID, bucket).
type stickyBurnEstimate struct {
	ObservedBurnRatePerHour   float64
	LiveTurnBurnRatePerHour   float64
	CommittedExtraBurnPerHour float64
	EffectiveActiveSessions   float64
	ProjectedBurnRatePerHour  float64
	ShedBurnRatePerHour       float64
	EffectiveFiveHourRem      float64
	BurnPerSessionPerHour     float64
}

// quotaBurnTracker tracks observed 5-hour burn rates, weekly-to-5h ratios,
// previous 5h expiration anchors, and short-lived unseen pick pressure
// independently per (provider, authID, bucket).
type quotaBurnTracker struct {
	mu                 sync.Mutex
	states             map[quotaBucketKey]*bucketBurnState
	sessionLastSwitch  map[string]time.Time
	sessionRecentTurns map[string][]time.Time
}

func newQuotaBurnTracker() *quotaBurnTracker {
	return &quotaBurnTracker{
		states:             make(map[quotaBucketKey]*bucketBurnState),
		sessionLastSwitch:  make(map[string]time.Time),
		sessionRecentTurns: make(map[string][]time.Time),
	}
}

func clamp01(v float64) float64 {
	if math.IsNaN(v) || v <= 0 {
		return 0
	}
	if v >= 1 {
		return 1
	}
	return v
}

func absDuration(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

func (t *quotaBurnTracker) stateLocked(key quotaBucketKey, now time.Time) *bucketBurnState {
	if t.states == nil {
		t.states = make(map[quotaBucketKey]*bucketBurnState)
	}
	st, ok := t.states[key]
	if !ok {
		if len(t.states) >= burnTrackerMaxKeys {
			t.evictOldestLocked()
		}
		st = &bucketBurnState{}
		t.states[key] = st
	}
	st.lastTouched = now
	return st
}

func (t *quotaBurnTracker) evictOldestLocked() {
	var oldestKey quotaBucketKey
	var oldestAt time.Time
	first := true
	for k, st := range t.states {
		if first || st.lastTouched.Before(oldestAt) {
			oldestKey = k
			oldestAt = st.lastTouched
			first = false
		}
	}
	if !first {
		delete(t.states, oldestKey)
	}
}

// Observe ingests a quota snapshot for (snap.Provider, authID, snap.BucketKey)
// without duplicating unchanged readings.
func (t *quotaBurnTracker) Observe(authID string, snap budgetWindowSnapshot, now time.Time) {
	if t == nil || authID == "" || snap.Provider == "" {
		return
	}
	bucket := snap.BucketKey
	if bucket == "" {
		bucket = "default"
	}
	obsAt := snap.ObservedAt
	if obsAt.IsZero() {
		obsAt = now
	}
	key := quotaBucketKey{provider: snap.Provider, authID: authID, bucket: bucket}

	t.mu.Lock()
	defer t.mu.Unlock()
	st := t.stateLocked(key, now)

	// Record expiration anchor whenever a previously tracked running 5h window
	// has passed or the upstream snapshot explicitly reports an expired timestamp.
	if !st.windowResetAt.IsZero() && !st.windowResetAt.After(now) {
		if st.windowResetAt.After(st.lastExpiredAnchor) {
			st.lastExpiredAnchor = st.windowResetAt
		}
	}
	if !snap.FiveHourExpiredAt.IsZero() && !snap.FiveHourExpiredAt.After(now) {
		if snap.FiveHourExpiredAt.After(st.lastExpiredAnchor) {
			st.lastExpiredAnchor = snap.FiveHourExpiredAt
		}
	}

	// Prune pending picks superseded by a newer real quota snapshot.
	if len(st.pendingPicks) > 0 {
		kept := st.pendingPicks[:0]
		for _, pt := range st.pendingPicks {
			if pt.After(obsAt) && now.Sub(pt) < burnUnseenPickRetention {
				kept = append(kept, pt)
			}
		}
		st.pendingPicks = kept
	}
	if obsAt.After(st.lastObservedAt) {
		st.lastObservedAt = obsAt
	}

	if !snap.HasFiveHour {
		return
	}
	if !snap.FiveHourRunning || !snap.FiveHourResetAt.After(now) {
		st.samples = st.samples[:0]
		st.windowResetAt = time.Time{}
		st.hasLastStep = false
		st.lastStepAt = time.Time{}
		st.prevStepAt = time.Time{}
		st.lastStepDu = 0
		st.hasSlopeAnchor = false
		st.slopeAnchorUsed5h = 0
		st.slopeAnchorAt = time.Time{}
		st.hasStepSlope = false
		st.stepSlopePerHr = 0
		st.shedBurnOffset = 0
		st.shedBurnOffsetAt = time.Time{}
		updateAlphaLearningLocked(st, snap, 0, false, false, now)
		return
	}

	// A running 5h window confirms any pending organic start completed.
	st.pendingStartUntil = time.Time{}
	st.pendingStartSessionID = ""

	used5h := clamp01(1 - snap.FiveHourRemaining)
	// Ignore out-of-order stale snapshots predating our latest sample before
	// checking for a new 5h window so older responses cannot trigger a false
	// window reset.
	if len(st.samples) > 0 && obsAt.Before(st.samples[len(st.samples)-1].at) {
		return
	}
	// Detect a new 5h window: reset timestamp shifted beyond rounding jitter,
	// or 5h utilization dropped meaningfully after a renewal.
	newWindow := st.windowResetAt.IsZero() || absDuration(snap.FiveHourResetAt.Sub(st.windowResetAt)) > burnWindowResetJitter
	if !newWindow && len(st.samples) > 0 && used5h+0.05 < st.samples[len(st.samples)-1].used5h {
		newWindow = true
	}
	if !newWindow && len(st.samples) > 0 {
		last := st.samples[len(st.samples)-1]
		// Deduplicate identical readings arriving within burnSampleMinGap.
		if obsAt.Sub(last.at) < burnSampleMinGap && math.Abs(used5h-last.used5h) < 0.005 && math.Abs(snap.WeeklyRemaining-last.remWeekly) < 0.005 {
			return
		}
	}
	if newWindow {
		if !st.windowResetAt.IsZero() && !st.windowResetAt.After(now) && st.windowResetAt.After(st.lastExpiredAnchor) {
			st.lastExpiredAnchor = st.windowResetAt
		}
		st.samples = st.samples[:0]
		st.windowResetAt = snap.FiveHourResetAt
		st.lastStepUsed5h = used5h
		st.lastStepCumTurns = st.cumTurns
		st.lastStepAt = obsAt
		st.prevStepAt = time.Time{}
		st.lastStepDu = 0
		st.hasLastStep = true
		st.slopeAnchorUsed5h = used5h
		st.slopeAnchorAt = obsAt
		st.hasSlopeAnchor = true
		st.stepSlopePerHr = 0
		st.hasStepSlope = false
		st.shedBurnOffset = 0
		st.shedBurnOffsetAt = time.Time{}
	}

	// Accumulate cumulative 5h burn within the current weekly window (across
	// both 5h ticks and 5h window resets) so coarse quantized weekly meters
	// learn accurate alpha = dWeekly / cum5hBurn instead of saturating to 0.50.
	updateAlphaLearningLocked(st, snap, used5h, true, newWindow, now)

	if len(st.samples) > 0 {
		// Advance the unclamped slope anchor separately from burn-per-turn step
		// anchors so fine-grained 1% bursts (Claude/Codex) divide by actual
		// unclamped dt while coarse 5%/20% meters avoid 20-minute sawtooth spikes.
		if !st.hasSlopeAnchor || used5h < st.slopeAnchorUsed5h {
			st.slopeAnchorUsed5h = used5h
			st.slopeAnchorAt = obsAt
			st.hasSlopeAnchor = true
		} else if obsAt.After(st.slopeAnchorAt) {
			duSlope := used5h - st.slopeAnchorUsed5h
			dtSlope := obsAt.Sub(st.slopeAnchorAt)
			if (duSlope >= burnSlopeAnchorMinDelta && dtSlope >= burnSlopeAnchorMinSpan) ||
				(duSlope >= burnSlopeAnchorBurstDelta && dtSlope >= burnSlopeAnchorBurstSpan) {
				rawSlope := duSlope / dtSlope.Hours()
				if !st.hasStepSlope {
					st.stepSlopePerHr = rawSlope
					st.hasStepSlope = true
				} else {
					st.stepSlopePerHr = 0.65*st.stepSlopePerHr + 0.35*rawSlope
				}
				st.lastStepDu = duSlope
				st.prevStepAt = st.lastStepAt
				st.lastStepAt = obsAt
				st.slopeAnchorUsed5h = used5h
				st.slopeAnchorAt = obsAt
			}
		}

		// Update learned 5h-fraction-per-turn across true step changes in the
		// same 5h window so coarse-quantized meters (e.g. 5%/20% steps polled
		// frequently) accumulate all turns since the prior step instead of
		// dividing a full step by just the turns since the last flat poll.
		if !st.hasLastStep {
			st.lastStepUsed5h = used5h
			st.lastStepCumTurns = st.cumTurns
			st.hasLastStep = true
		} else if used5h < st.lastStepUsed5h {
			// Meter ticked down within the same window; re-anchor cleanly.
			st.lastStepUsed5h = used5h
			st.lastStepCumTurns = st.cumTurns
		} else if du := used5h - st.lastStepUsed5h; du >= stickyLearnBurnMinDelta5h {
			if st.cumTurns <= st.lastStepCumTurns {
				// Usage jumped without local turns; re-anchor without distorting bpt.
				st.lastStepUsed5h = used5h
				st.lastStepCumTurns = st.cumTurns
			} else if dTurns := st.cumTurns - st.lastStepCumTurns; dTurns >= stickyLearnBurnMinDeltaTurns {
				bpt := min(max(du/float64(dTurns), stickyMinBurnPerTurn), stickyMaxBurnPerTurn)
				if !st.hasBurnPerTurn {
					st.burnPerTurnEWMA = bpt
					st.hasBurnPerTurn = true
				} else {
					st.burnPerTurnEWMA = 0.70*st.burnPerTurnEWMA + 0.30*bpt
				}
				st.lastStepUsed5h = used5h
				st.lastStepCumTurns = st.cumTurns
			}
		}
	}

	st.samples = append(st.samples, burnSample{
		at:        obsAt,
		used5h:    used5h,
		remWeekly: snap.WeeklyRemaining,
		cumTurns:  st.cumTurns,
	})
	cutoff := obsAt.Add(-burnSampleRetention)
	drop := 0
	for drop < len(st.samples)-2 && st.samples[drop].at.Before(cutoff) {
		drop++
	}
	if drop > 0 {
		st.samples = append(st.samples[:0], st.samples[drop:]...)
	}
	if len(st.samples) > burnSampleMaxPoints {
		st.samples = append(st.samples[:0], st.samples[len(st.samples)-burnSampleMaxPoints:]...)
	}
}

func updateAlphaLearningLocked(st *bucketBurnState, snap budgetWindowSnapshot, used5h float64, fiveRunning, newWindow bool, now time.Time) {
	if !snap.WeeklyRunning || !snap.WeeklyResetAt.After(now) {
		st.hasAlphaAnchor = false
		st.alphaWindowResetAt = time.Time{}
		st.cum5hBurnSinceWeeklyStep = 0
		st.alphaLastUsed5h = 0
		st.hasAlphaLastUsed5h = false
		return
	}
	curWeeklyRem := clamp01(snap.WeeklyRemaining)
	newWeekly := !st.hasAlphaAnchor ||
		st.alphaWindowResetAt.IsZero() ||
		absDuration(snap.WeeklyResetAt.Sub(st.alphaWindowResetAt)) > burnWindowResetJitter ||
		curWeeklyRem > st.alphaAnchorWeeklyRem+0.05
	if newWeekly {
		st.alphaWindowResetAt = snap.WeeklyResetAt
		st.alphaAnchorWeeklyRem = curWeeklyRem
		st.hasAlphaAnchor = true
		st.cum5hBurnSinceWeeklyStep = 0
		if fiveRunning {
			st.alphaLastUsed5h = used5h
			st.hasAlphaLastUsed5h = true
		} else {
			st.alphaLastUsed5h = 0
			st.hasAlphaLastUsed5h = false
		}
		return
	}

	if !fiveRunning {
		st.alphaLastUsed5h = 0
		st.hasAlphaLastUsed5h = false
	} else if newWindow {
		st.cum5hBurnSinceWeeklyStep += used5h
		st.alphaLastUsed5h = used5h
		st.hasAlphaLastUsed5h = true
	} else if !st.hasAlphaLastUsed5h {
		st.cum5hBurnSinceWeeklyStep += used5h
		st.alphaLastUsed5h = used5h
		st.hasAlphaLastUsed5h = true
	} else if used5h > st.alphaLastUsed5h {
		st.cum5hBurnSinceWeeklyStep += used5h - st.alphaLastUsed5h
		st.alphaLastUsed5h = used5h
	} else if used5h < st.alphaLastUsed5h {
		st.alphaLastUsed5h = used5h
	}

	dw := st.alphaAnchorWeeklyRem - curWeeklyRem
	if dw > 0 && st.cum5hBurnSinceWeeklyStep >= alphaMinCumFiveHourBurn {
		alphaSample := min(max(dw/st.cum5hBurnSinceWeeklyStep, minLearnedAlpha), maxLearnedAlpha)
		if !st.hasAlpha {
			st.alphaEWMA = alphaSample
			st.hasAlpha = true
		} else {
			st.alphaEWMA = 0.70*st.alphaEWMA + 0.30*alphaSample
		}
		st.alphaAnchorWeeklyRem = curWeeklyRem
		st.cum5hBurnSinceWeeklyStep = 0
	}
}

// RecordPick records that a new inference session/request was assigned to
// (snap.Provider, authID, snap.BucketKey) so rapid bursts or delayed polls
// account for in-flight load before the next quota observation arrives.
func (t *quotaBurnTracker) RecordPick(authID string, snap budgetWindowSnapshot, now time.Time) {
	t.RecordSessionPick(authID, snap, "", now)
}

// RecordSessionPick records that a new or rebound sticky session (optional
// sessionID) was assigned to (snap.Provider, authID, snap.BucketKey). Unlike
// legacy pendingPicks, committed picks survive a single intermediate quota poll
// with decayed ramp-up weight so heavy-tailed newly bound sessions remain
// visible during startup bursts.
func (t *quotaBurnTracker) RecordSessionPick(authID string, snap budgetWindowSnapshot, sessionID string, now time.Time) {
	if t == nil || authID == "" || snap.Provider == "" || !snap.HasFiveHour {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.recordSessionPickLocked(authID, snap, sessionID, 0, now)
}

func (t *quotaBurnTracker) recordSessionPickLocked(authID string, snap budgetWindowSnapshot, sessionID string, weightBurn float64, now time.Time) {
	if authID == "" || snap.Provider == "" || !snap.HasFiveHour {
		return
	}
	bucket := snap.BucketKey
	if bucket == "" {
		bucket = "default"
	}
	key := quotaBucketKey{provider: snap.Provider, authID: authID, bucket: bucket}
	st := t.stateLocked(key, now)

	// Prune old pending picks before appending.
	kept := st.pendingPicks[:0]
	for _, pt := range st.pendingPicks {
		if now.Sub(pt) < burnUnseenPickRetention && !pt.After(now) {
			kept = append(kept, pt)
		}
	}
	st.pendingPicks = append(kept, now)
	if len(st.pendingPicks) > 32 {
		st.pendingPicks = append(st.pendingPicks[:0], st.pendingPicks[len(st.pendingPicks)-32:]...)
	}

	// Track committed pick with session deduplication so a startup bind followed
	// closely by Turn 1 on the same session does not double-count commitment.
	keptCommitted := st.committedPicks[:0]
	updatedExisting := false
	for _, cp := range st.committedPicks {
		if now.Sub(cp.at) >= stickyCommittedPickRetention || cp.at.After(now) {
			continue
		}
		if sessionID != "" && cp.sessionID == sessionID {
			cp.at = now
			if weightBurn > 0 {
				cp.weightBurn = weightBurn
			}
			updatedExisting = true
		}
		keptCommitted = append(keptCommitted, cp)
	}
	if !updatedExisting {
		keptCommitted = append(keptCommitted, committedPick{at: now, sessionID: sessionID, weightBurn: weightBurn})
	}
	if len(keptCommitted) > stickyCommittedPickMaxTracked {
		keptCommitted = append(keptCommitted[:0], keptCommitted[len(keptCommitted)-stickyCommittedPickMaxTracked:]...)
	}
	st.committedPicks = keptCommitted

	if sessionID != "" {
		recordActiveSessionLocked(st, sessionID, now)
	}
	if !snap.FiveHourRunning || !snap.FiveHourResetAt.After(now) {
		if !now.Before(st.pendingStartUntil) || st.pendingStartSessionID == "" || st.pendingStartSessionID == sessionID {
			st.pendingStartUntil = now.Add(burnPendingStartGrace)
			st.pendingStartSessionID = sessionID
		}
	}
}

// RecordTurn records a completed inference turn on (provider, authID, bucket)
// for sessionID so the tracker maintains a zero-poll-lag turn-rate EWMA and
// active sticky-session activity map, even when sticky cache hits or preferred
// account hints bypass selector Pick.
func (t *quotaBurnTracker) RecordTurn(provider, authID, bucket, sessionID string, now time.Time) {
	if t == nil || authID == "" || provider == "" {
		return
	}
	if bucket == "" {
		bucket = "default"
	}
	key := quotaBucketKey{provider: provider, authID: authID, bucket: bucket}

	t.mu.Lock()
	defer t.mu.Unlock()
	st := t.stateLocked(key, now)
	st.cumTurns++

	hlHrs := stickyTurnRateHalfLife.Hours()
	if !st.turnRateAt.IsZero() && now.After(st.turnRateAt) {
		dtHrs := now.Sub(st.turnRateAt).Hours()
		st.turnRateEWMA *= math.Exp(-math.Ln2 * dtHrs / hlHrs)
	}
	st.turnRateEWMA += math.Ln2 / hlHrs
	if st.turnRateAt.IsZero() || now.After(st.turnRateAt) {
		st.turnRateAt = now
	}
	if sessionID != "" {
		recordActiveSessionLocked(st, sessionID, now)
		t.recordSessionRecentTurnLocked(sessionID, now)
	}
}

func (t *quotaBurnTracker) recordSessionSwitchLocked(sessionID string, now time.Time) {
	if sessionID == "" {
		return
	}
	if t.sessionLastSwitch == nil {
		t.sessionLastSwitch = make(map[string]time.Time)
	}
	if _, exists := t.sessionLastSwitch[sessionID]; !exists && len(t.sessionLastSwitch) >= burnTrackerMaxKeys {
		cutoff := now.Add(-burnSessionMetaRetention)
		for sid, ts := range t.sessionLastSwitch {
			if ts.Before(cutoff) {
				delete(t.sessionLastSwitch, sid)
			}
		}
		if len(t.sessionLastSwitch) >= burnTrackerMaxKeys {
			var oldestSID string
			var oldestAt time.Time
			first := true
			for sid, ts := range t.sessionLastSwitch {
				if first || ts.Before(oldestAt) {
					oldestSID = sid
					oldestAt = ts
					first = false
				}
			}
			if !first {
				delete(t.sessionLastSwitch, oldestSID)
			}
		}
	}
	t.sessionLastSwitch[sessionID] = now
}

// RecordSessionSwitch records a cross-account switch timestamp for sessionID so
// subsequent preemptive shedding enforces the per-session anti-ping-pong cooldown.
func (t *quotaBurnTracker) RecordSessionSwitch(sessionID string, now time.Time) {
	if t == nil || sessionID == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.recordSessionSwitchLocked(sessionID, now)
}

func (t *quotaBurnTracker) sessionSwitchCooldownActiveLocked(sessionID string, cooldown time.Duration, now time.Time) bool {
	if sessionID == "" || cooldown <= 0 {
		return false
	}
	lastAt, ok := t.sessionLastSwitch[sessionID]
	if !ok || lastAt.IsZero() {
		return false
	}
	age := now.Sub(lastAt)
	return age >= 0 && age < cooldown
}

func (t *quotaBurnTracker) SessionSwitchCooldownActive(sessionID string, cooldown time.Duration, now time.Time) bool {
	if t == nil || sessionID == "" || cooldown <= 0 {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.sessionSwitchCooldownActiveLocked(sessionID, cooldown, now)
}

func (t *quotaBurnTracker) recordSessionRecentTurnLocked(sessionID string, now time.Time) {
	if sessionID == "" {
		return
	}
	if t.sessionRecentTurns == nil {
		t.sessionRecentTurns = make(map[string][]time.Time)
	}
	if _, exists := t.sessionRecentTurns[sessionID]; !exists && len(t.sessionRecentTurns) >= burnTrackerMaxKeys {
		cutoffMeta := now.Add(-burnSessionMetaRetention)
		for sid, tsList := range t.sessionRecentTurns {
			if len(tsList) == 0 || tsList[len(tsList)-1].Before(cutoffMeta) {
				delete(t.sessionRecentTurns, sid)
			}
		}
		if len(t.sessionRecentTurns) >= burnTrackerMaxKeys {
			cutoffWin := now.Add(-burnSessionRecentTurnsWindow)
			for sid, tsList := range t.sessionRecentTurns {
				if len(tsList) == 0 || tsList[len(tsList)-1].Before(cutoffWin) {
					delete(t.sessionRecentTurns, sid)
				}
			}
		}
		if len(t.sessionRecentTurns) >= burnTrackerMaxKeys {
			var oldestSID string
			var oldestAt time.Time
			first := true
			for sid, tsList := range t.sessionRecentTurns {
				lastAt := time.Time{}
				if len(tsList) > 0 {
					lastAt = tsList[len(tsList)-1]
				}
				if first || lastAt.Before(oldestAt) {
					oldestSID = sid
					oldestAt = lastAt
					first = false
				}
			}
			if !first {
				delete(t.sessionRecentTurns, oldestSID)
			}
		}
	}

	existing := t.sessionRecentTurns[sessionID]
	kept := existing[:0]
	for _, ts := range existing {
		if now.Sub(ts) <= burnSessionRecentTurnsWindow {
			kept = append(kept, ts)
		}
	}
	kept = append(kept, now)
	if len(kept) > burnSessionRecentTurnsCap {
		kept = append(kept[:0], kept[len(kept)-burnSessionRecentTurnsCap:]...)
	}
	t.sessionRecentTurns[sessionID] = kept
}

// RecentSessionTurns returns how many turns sessionID recorded within window up
// to now (bounded by burnSessionRecentTurnsCap).
func (t *quotaBurnTracker) RecentSessionTurns(sessionID string, window time.Duration, now time.Time) int {
	if t == nil || sessionID == "" || window <= 0 {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	tsList := t.sessionRecentTurns[sessionID]
	count := 0
	for _, ts := range tsList {
		age := now.Sub(ts)
		if age >= 0 && age <= window {
			count++
		}
	}
	return count
}

func (st *bucketBurnState) lastShedAtForTier(tier string) time.Time {
	switch tier {
	case "cold":
		return st.lastShedColdAt
	case "warm":
		return st.lastShedWarmAt
	case "active":
		return st.lastShedActiveAt
	case "hot":
		return st.lastShedHotAt
	default:
		return st.lastShedAnyAt
	}
}

func (st *bucketBurnState) setLastShedAtForTier(tier string, now time.Time) {
	switch tier {
	case "cold":
		st.lastShedColdAt = now
	case "warm":
		st.lastShedWarmAt = now
	case "active":
		st.lastShedActiveAt = now
	case "hot":
		st.lastShedHotAt = now
	}
	st.lastShedAnyAt = now
}

func decayedShedOffset(offset float64, offsetAt, now time.Time) float64 {
	if offset <= 0 || offsetAt.IsZero() {
		return 0
	}
	dt := now.Sub(offsetAt)
	if dt < 0 {
		dt = 0
	}
	return offset * math.Exp(-math.Ln2*dt.Hours()/stickyTurnRateHalfLife.Hours())
}

// IsRecentShedder reports whether (snap.Provider, authID, snap.BucketKey) shed
// a session within cooldown up to now (anti-bounce guard for shed targets).
func (t *quotaBurnTracker) IsRecentShedder(authID string, snap budgetWindowSnapshot, cooldown time.Duration, now time.Time) bool {
	if t == nil || authID == "" || snap.Provider == "" || cooldown <= 0 {
		return false
	}
	bucket := snap.BucketKey
	if bucket == "" {
		bucket = "default"
	}
	key := quotaBucketKey{provider: snap.Provider, authID: authID, bucket: bucket}

	t.mu.Lock()
	defer t.mu.Unlock()
	st := t.states[key]
	if st == nil || st.lastShedAnyAt.IsZero() {
		return false
	}
	age := now.Sub(st.lastShedAnyAt)
	return age >= 0 && age < cooldown
}

func sourceShedPacingAllowedLocked(st *bucketBurnState, tier string, paceDur time.Duration, now time.Time) bool {
	if st == nil {
		return true
	}
	if paceDur > 0 {
		if lastTier := st.lastShedAtForTier(tier); !lastTier.IsZero() {
			age := now.Sub(lastTier)
			if age >= 0 && age < paceDur {
				return false
			}
		}
	}
	if tier == "active" || tier == "hot" {
		lastAH := st.lastShedActiveAt
		if st.lastShedHotAt.After(lastAH) {
			lastAH = st.lastShedHotAt
		}
		if !lastAH.IsZero() {
			age := now.Sub(lastAH)
			if age >= 0 && age < shedPaceActive {
				return false
			}
		}
	}
	return true
}

func (t *quotaBurnTracker) canShedFromSource(authID string, snap budgetWindowSnapshot, tier string, paceDur time.Duration, now time.Time) bool {
	if t == nil || authID == "" || snap.Provider == "" {
		return true
	}
	bucket := snap.BucketKey
	if bucket == "" {
		bucket = "default"
	}
	key := quotaBucketKey{provider: snap.Provider, authID: authID, bucket: bucket}

	t.mu.Lock()
	defer t.mu.Unlock()
	return sourceShedPacingAllowedLocked(t.states[key], tier, paceDur, now)
}

// CommitPreemptiveShed atomically re-verifies all per-session, target
// anti-bounce, and source pacing guards under t.mu and applies load transfer
// (removing sessionID from fromAuthID, adding idle-decayed shedBurnOffset, and
// recording target committed load) so concurrent goroutines never double-shed.
func (t *quotaBurnTracker) CommitPreemptiveShed(
	fromAuthID, toAuthID string,
	snapFrom, snapTo budgetWindowSnapshot,
	sessionID, tier string,
	idle time.Duration,
	estSessionBurn float64,
	paceDur, sessionCooldown, targetAntiBounce time.Duration,
	isColdPreferred bool,
	now time.Time,
) bool {
	if t == nil || fromAuthID == "" || toAuthID == "" || fromAuthID == toAuthID {
		return false
	}
	fromBucket := snapFrom.BucketKey
	if fromBucket == "" {
		fromBucket = "default"
	}
	toBucket := snapTo.BucketKey
	if toBucket == "" {
		toBucket = "default"
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	if t.sessionSwitchCooldownActiveLocked(sessionID, sessionCooldown, now) {
		return false
	}
	if snapTo.Provider != "" && targetAntiBounce > 0 {
		toKey := quotaBucketKey{provider: snapTo.Provider, authID: toAuthID, bucket: toBucket}
		if stTo := t.states[toKey]; stTo != nil && !stTo.lastShedAnyAt.IsZero() {
			age := now.Sub(stTo.lastShedAnyAt)
			if age >= 0 && age < targetAntiBounce {
				return false
			}
		}
	}
	if !isColdPreferred && snapFrom.Provider != "" {
		fromKey := quotaBucketKey{provider: snapFrom.Provider, authID: fromAuthID, bucket: fromBucket}
		if !sourceShedPacingAllowedLocked(t.states[fromKey], tier, paceDur, now) {
			return false
		}
	}

	t.recordSessionSwitchLocked(sessionID, now)

	if !isColdPreferred && snapFrom.Provider != "" {
		fromKey := quotaBucketKey{provider: snapFrom.Provider, authID: fromAuthID, bucket: fromBucket}
		stFrom := t.stateLocked(fromKey, now)
		stFrom.setLastShedAtForTier(tier, now)
		if sessionID != "" {
			if stFrom.pendingStartSessionID == sessionID {
				stFrom.pendingStartUntil = time.Time{}
				stFrom.pendingStartSessionID = ""
			}
			delete(stFrom.activeSessions, sessionID)
			if len(stFrom.committedPicks) > 0 {
				kept := stFrom.committedPicks[:0]
				for _, cp := range stFrom.committedPicks {
					if cp.sessionID == sessionID {
						continue
					}
					kept = append(kept, cp)
				}
				stFrom.committedPicks = kept
			}
		}
		if estSessionBurn > 0 {
			idleHrs := max(0.0, idle.Hours())
			scaledOff := estSessionBurn * math.Exp(-math.Ln2*idleHrs/stickyTurnRateHalfLife.Hours())
			curOff := decayedShedOffset(stFrom.shedBurnOffset, stFrom.shedBurnOffsetAt, now)
			stFrom.shedBurnOffset = curOff + scaledOff
			stFrom.shedBurnOffsetAt = now
		}
	}

	if snapTo.Provider != "" && snapTo.HasFiveHour {
		t.recordSessionPickLocked(toAuthID, snapTo, sessionID, estSessionBurn, now)
	}
	return true
}

func recordActiveSessionLocked(st *bucketBurnState, sessionID string, now time.Time) {
	if st.activeSessions == nil {
		st.activeSessions = make(map[string]time.Time)
	}
	if prev, ok := st.activeSessions[sessionID]; ok {
		if now.After(prev) {
			st.activeSessions[sessionID] = now
		}
		return
	}
	if len(st.activeSessions) >= stickySessionMaxTracked {
		cutoff := now.Add(-stickySessionRetention)
		for sid, lastAt := range st.activeSessions {
			if lastAt.Before(cutoff) {
				delete(st.activeSessions, sid)
			}
		}
		if len(st.activeSessions) >= stickySessionMaxTracked {
			var oldestSID string
			var oldestAt time.Time
			first := true
			for sid, lastAt := range st.activeSessions {
				if first || lastAt.Before(oldestAt) {
					oldestSID = sid
					oldestAt = lastAt
					first = false
				}
			}
			if !first {
				delete(st.activeSessions, oldestSID)
			}
		}
	}
	st.activeSessions[sessionID] = now
}

func effectiveActiveSessionsFromMap(sessions map[string]time.Time, now time.Time) float64 {
	return effectiveActiveSessionsFromMapExcluding(sessions, "", now)
}

func effectiveActiveSessionsFromMapExcluding(sessions map[string]time.Time, excludeSessionID string, now time.Time) float64 {
	if len(sessions) == 0 {
		return 0
	}
	hlHrs := stickySessionHalfLife.Hours()
	total := 0.0
	for sid, lastAt := range sessions {
		if excludeSessionID != "" && sid == excludeSessionID {
			continue
		}
		age := now.Sub(lastAt)
		if age < 0 || age > stickySessionRetention {
			continue
		}
		total += math.Exp(-math.Ln2 * age.Hours() / hlHrs)
	}
	return total
}

func decayedTurnRatePerHour(rateEWMA float64, rateAt, now time.Time) float64 {
	if rateEWMA <= 0 || rateAt.IsZero() {
		return 0
	}
	dt := now.Sub(rateAt)
	if dt < 0 {
		dt = 0
	}
	return rateEWMA * math.Exp(-math.Ln2*dt.Hours()/stickyTurnRateHalfLife.Hours())
}

// CalibrateStickyPool derives pool-level median burn-per-turn and empirical
// burn-per-active-session across the tier-filtered ranked candidate pool
// (allRanked, falling back to cohort) in a single read-only pass.
func (t *quotaBurnTracker) CalibrateStickyPool(cohort []scoredWeeklyCandidate, allRanked []scoredWeeklyCandidate, now time.Time) stickyPoolCalibration {
	cal := stickyPoolCalibration{burnPerSession: stickyDefaultBurnPerSession}
	pool := allRanked
	if len(pool) == 0 {
		pool = cohort
	}
	if t == nil || len(pool) == 0 {
		return cal
	}

	// Restrict calibration to (provider, bucket) and Antigravity tier present in
	// cohort so free-tier or cross-provider entries never pollute paid calibration.
	type provBucket struct {
		provider string
		bucket   string
	}
	allowedPB := make(map[provBucket]struct{}, len(cohort))
	hasAgyCohortTier := false
	cohortAgyFree := false
	for _, c := range cohort {
		if c.auth == nil || !c.snap.HasFiveHour {
			continue
		}
		b := c.snap.BucketKey
		if b == "" {
			b = "default"
		}
		allowedPB[provBucket{provider: c.snap.Provider, bucket: b}] = struct{}{}
		if c.snap.Provider == antigravityRelayProvider && !hasAgyCohortTier {
			isFree, known := antigravityrelay.IsFreeTier(c.auth.ID)
			hasAgyCohortTier = true
			cohortAgyFree = known && isFree
		}
	}

	bpts := make([]float64, 0, len(pool))
	type memberStats struct {
		effSess  float64
		turnRate float64
		obsBurn  float64
	}
	stats := make([]memberStats, 0, len(pool))
	seen := make(map[quotaBucketKey]struct{}, len(pool))

	t.mu.Lock()
	for _, c := range pool {
		if c.auth == nil || !c.snap.HasFiveHour {
			continue
		}
		bucket := c.snap.BucketKey
		if bucket == "" {
			bucket = "default"
		}
		if len(allowedPB) > 0 {
			if _, ok := allowedPB[provBucket{provider: c.snap.Provider, bucket: bucket}]; !ok {
				continue
			}
		}
		if hasAgyCohortTier && c.snap.Provider == antigravityRelayProvider {
			isFree, known := antigravityrelay.IsFreeTier(c.auth.ID)
			candFree := known && isFree
			if candFree != cohortAgyFree {
				continue
			}
		}
		key := quotaBucketKey{provider: c.snap.Provider, authID: c.auth.ID, bucket: bucket}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}

		st := t.states[key]
		ms := memberStats{}
		if st != nil {
			if st.hasBurnPerTurn && st.burnPerTurnEWMA > 0 {
				bpts = append(bpts, st.burnPerTurnEWMA)
			}
			ms.effSess = effectiveActiveSessionsFromMap(st.activeSessions, now)
			ms.turnRate = decayedTurnRatePerHour(st.turnRateEWMA, st.turnRateAt, now)
			ms.obsBurn = observedBurnRateLocked(st, c.snap, now)
		} else {
			ms.obsBurn = observedBurnRateLocked(nil, c.snap, now)
		}
		stats = append(stats, ms)
	}
	t.mu.Unlock()

	if len(bpts) > 0 {
		// Sort small slice (typically 2-6 accounts) to compute exact median.
		for i := 1; i < len(bpts); i++ {
			for j := i; j > 0 && bpts[j] < bpts[j-1]; j-- {
				bpts[j], bpts[j-1] = bpts[j-1], bpts[j]
			}
		}
		mid := len(bpts) / 2
		if len(bpts)%2 == 1 {
			cal.burnPerTurn = bpts[mid]
		} else {
			cal.burnPerTurn = 0.5 * (bpts[mid-1] + bpts[mid])
		}
	}

	totBurn := 0.0
	totSess := 0.0
	for _, ms := range stats {
		if ms.effSess < 0.5 {
			continue
		}
		turnBurn := ms.turnRate * cal.burnPerTurn
		b := max(ms.obsBurn, turnBurn)
		if b > 0.01 {
			totBurn += b
			totSess += ms.effSess
		}
	}
	if totSess >= stickyPoolMinSessionsForEst && totBurn > stickyPoolMinBurnForEst {
		cal.burnPerSession = min(max(totBurn/totSess, stickyMinBurnPerSession), stickyMaxBurnPerSession)
	}
	return cal
}

// EstimateStickyBurn computes the read-only sticky-aware burn projection and
// effective remaining 5-hour quota for (snap.Provider, authID, snap.BucketKey).
func (t *quotaBurnTracker) EstimateStickyBurn(authID string, snap budgetWindowSnapshot, cal stickyPoolCalibration, now time.Time) stickyBurnEstimate {
	return t.EstimateStickyBurnForSession(authID, snap, cal, "", now)
}

// EstimateStickyBurnForSession computes the sticky-aware burn projection while
// optionally excluding excludeSessionID's own prior startup pick/session entry,
// so Turn-1 evaluation adds marginalBurn for that session once instead of twice.
func (t *quotaBurnTracker) EstimateStickyBurnForSession(authID string, snap budgetWindowSnapshot, cal stickyPoolCalibration, excludeSessionID string, now time.Time) stickyBurnEstimate {
	est := stickyBurnEstimate{
		EffectiveFiveHourRem:  1.0,
		BurnPerSessionPerHour: cal.burnPerSession,
	}
	if est.BurnPerSessionPerHour <= 0 {
		est.BurnPerSessionPerHour = stickyDefaultBurnPerSession
	}
	if !snap.HasFiveHour {
		return est
	}
	bucket := snap.BucketKey
	if bucket == "" {
		bucket = "default"
	}
	obsAt := snap.ObservedAt
	if obsAt.IsZero() {
		obsAt = now
	}

	var (
		obsBurn          float64
		turnRate         float64
		effSess          float64
		commitExtra      float64
		shedOff          float64
		lastObs          = obsAt
		hasCommitted     bool
		unseenLegacy     float64
		hasLastStep      bool
		lastStepUsed5h   float64
		lastStepCumTurns uint64
		cumTurns         uint64
	)

	if t != nil && authID != "" && snap.Provider != "" {
		key := quotaBucketKey{provider: snap.Provider, authID: authID, bucket: bucket}
		t.mu.Lock()
		st := t.states[key]
		obsBurn = observedBurnRateLocked(st, snap, now)
		if st != nil {
			sameWindow := isSameFiveHourWindowLocked(st, snap)
			if st.lastObservedAt.After(lastObs) {
				lastObs = st.lastObservedAt
			}
			turnRate = decayedTurnRatePerHour(st.turnRateEWMA, st.turnRateAt, now)
			effSess = effectiveActiveSessionsFromMapExcluding(st.activeSessions, excludeSessionID, now)
			if sameWindow {
				shedOff = decayedShedOffset(st.shedBurnOffset, st.shedBurnOffsetAt, now)
				hasLastStep = st.hasLastStep
				lastStepUsed5h = st.lastStepUsed5h
				lastStepCumTurns = st.lastStepCumTurns
			}
			cumTurns = st.cumTurns
			if len(st.committedPicks) > 0 {
				hasCommitted = true
				unseenHL := stickyCommittedPickUnseenHL.Hours()
				seenHL := stickyCommittedPickSeenHL.Hours()
				for _, cp := range st.committedPicks {
					if excludeSessionID != "" && cp.sessionID == excludeSessionID {
						continue
					}
					age := now.Sub(cp.at)
					if age < 0 || age >= stickyCommittedPickRetention {
						continue
					}
					var w float64
					if cp.at.After(lastObs) {
						w = math.Exp(-math.Ln2 * age.Hours() / unseenHL)
					} else {
						w = stickyCommittedPickSeenWeight * math.Exp(-math.Ln2*age.Hours()/seenHL)
					}
					unit := cp.weightBurn
					if unit <= 0 {
						unit = est.BurnPerSessionPerHour
					}
					commitExtra += unit * w
				}
			} else if len(st.pendingPicks) > 0 {
				for _, pt := range st.pendingPicks {
					if !pt.After(obsAt) {
						continue
					}
					age := now.Sub(pt)
					if age >= 0 && age < burnUnseenPickRetention {
						unseenLegacy += burnUnseenPickWeight * math.Exp(-age.Minutes()/burnUnseenPickDecay.Minutes())
					}
				}
			}
		}
		t.mu.Unlock()
	} else {
		obsBurn = observedBurnRateLocked(nil, snap, now)
	}

	if !hasCommitted {
		commitExtra = unseenLegacy
	}
	liveTurnBurn := turnRate * cal.burnPerTurn
	obsForBase := obsBurn
	if cal.burnPerTurn > 0 && liveTurnBurn > 0 && snap.FiveHourRunning && snap.FiveHourResetAt.After(now) {
		used5h := clamp01(1 - snap.FiveHourRemaining)
		timeLeft := snap.FiveHourResetAt.Sub(now)
		if timeLeft < time.Minute {
			timeLeft = time.Minute
		}
		elapsed := fiveHourWindowDuration - timeLeft
		if elapsed < burnCumMinElapsed {
			elapsed = burnCumMinElapsed
		}
		cumRate := used5h / elapsed.Hours()
		obsAge := now.Sub(lastObs)
		if obsAge < 0 {
			obsAge = 0
		}
		idleDecay := math.Exp(-math.Ln2 * obsAge.Minutes() / burnIdleHalfLife.Minutes())
		obsForBase = min(obsForBase, max(1.15*liveTurnBurn, cumRate*idleDecay))
	}

	adjLiveTurnBurn := max(0.0, liveTurnBurn-shedOff)
	adjObsBurn := max(0.0, obsForBase-shedOff)
	sessFloorBurn := stickyActiveSessionFloorFactor * effSess * est.BurnPerSessionPerHour
	activeBase := max(adjObsBurn, max(adjLiveTurnBurn, sessFloorBurn))

	est.ObservedBurnRatePerHour = obsBurn
	est.LiveTurnBurnRatePerHour = liveTurnBurn
	est.CommittedExtraBurnPerHour = commitExtra
	est.EffectiveActiveSessions = effSess
	est.ProjectedBurnRatePerHour = activeBase + commitExtra
	est.ShedBurnRatePerHour = activeBase + 0.50*commitExtra

	if snap.FiveHourRunning && snap.FiveHourResetAt.After(now) {
		obsRem := clamp01(snap.FiveHourRemaining)
		remFromObs := obsRem
		if dtObs := now.Sub(lastObs); dtObs > 0 {
			liveRate := max(liveTurnBurn, obsBurn)
			remFromObs = max(0.0, obsRem-liveRate*dtObs.Hours())
		}
		effRem := remFromObs
		if hasLastStep && cal.burnPerTurn > 0 && cumTurns >= lastStepCumTurns {
			remFromStep := max(0.0, clamp01(1.0-lastStepUsed5h)-float64(cumTurns-lastStepCumTurns)*cal.burnPerTurn)
			effRem = min(remFromStep, remFromObs)
		}
		est.EffectiveFiveHourRem = effRem
	}
	return est
}

// SelectGatedDeficitCandidate performs bounded smooth weighted deficit
// selection over competitive cohort candidates while mutating deficit state
// atomically under the tracker mutex. Non-competitive or hot candidates have
// their deficit reset to 0 so stale credit never forces traffic onto an
// overheating account.
func (t *quotaBurnTracker) SelectGatedDeficitCandidate(cohort []scoredWeeklyCandidate, breakdowns []weeklyScoreBreakdown, activeIndices []int, now time.Time) int {
	if len(activeIndices) == 0 {
		return 0
	}
	if len(activeIndices) == 1 || t == nil {
		if t != nil && len(cohort) > 0 {
			t.resetDeficits(cohort, nil)
		}
		return activeIndices[0]
	}

	activeSet := make(map[int]struct{}, len(activeIndices))
	weights := make([]float64, len(activeIndices))
	totWeight := 0.0
	for k, idx := range activeIndices {
		activeSet[idx] = struct{}{}
		sc := max(1e-9, breakdowns[idx].Score)
		w := sc * sc // power = 2.0 (validated in Monte Carlo simulations)
		weights[k] = w
		totWeight += w
	}
	if totWeight <= 0 {
		return activeIndices[0]
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	for i, c := range cohort {
		if _, ok := activeSet[i]; ok || c.auth == nil {
			continue
		}
		bucket := c.snap.BucketKey
		if bucket == "" {
			bucket = "default"
		}
		key := quotaBucketKey{provider: c.snap.Provider, authID: c.auth.ID, bucket: bucket}
		if st, ok := t.states[key]; ok {
			st.deficit = 0
		}
	}

	bestIdx := activeIndices[0]
	bestDeficit := math.Inf(-1)
	var bestState *bucketBurnState

	for k, idx := range activeIndices {
		c := cohort[idx]
		bucket := c.snap.BucketKey
		if bucket == "" {
			bucket = "default"
		}
		key := quotaBucketKey{provider: c.snap.Provider, authID: c.auth.ID, bucket: bucket}
		st := t.stateLocked(key, now)
		clamped := min(max(st.deficit, -stickyDeficitClamp), stickyDeficitClamp)
		st.deficit = clamped + weights[k]/totWeight

		better := false
		if bestState == nil || st.deficit > bestDeficit+1e-12 {
			better = true
		} else if math.Abs(st.deficit-bestDeficit) <= 1e-12 {
			si, sb := breakdowns[idx].Score, breakdowns[bestIdx].Score
			if si > sb {
				better = true
			} else if si == sb {
				ri, rb := c.snap.WeeklyResetAt, cohort[bestIdx].snap.WeeklyResetAt
				if ri.Before(rb) || (ri.Equal(rb) && c.auth.ID < cohort[bestIdx].auth.ID) {
					better = true
				}
			}
		}
		if better {
			bestDeficit = st.deficit
			bestIdx = idx
			bestState = st
		}
	}
	if bestState != nil {
		bestState.deficit -= 1.0
	}
	return bestIdx
}

// PeekGatedDeficitWinner predicts which candidate SelectGatedDeficitCandidate
// would choose next without mutating any tracker deficit state.
func (t *quotaBurnTracker) PeekGatedDeficitWinner(cohort []scoredWeeklyCandidate, breakdowns []weeklyScoreBreakdown, activeIndices []int) int {
	if len(activeIndices) == 0 {
		return 0
	}
	if len(activeIndices) == 1 || t == nil {
		return activeIndices[0]
	}

	weights := make([]float64, len(activeIndices))
	totWeight := 0.0
	for k, idx := range activeIndices {
		sc := max(1e-9, breakdowns[idx].Score)
		w := sc * sc
		weights[k] = w
		totWeight += w
	}
	if totWeight <= 0 {
		return activeIndices[0]
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	bestIdx := activeIndices[0]
	bestDeficit := math.Inf(-1)
	first := true
	for k, idx := range activeIndices {
		c := cohort[idx]
		bucket := c.snap.BucketKey
		if bucket == "" {
			bucket = "default"
		}
		key := quotaBucketKey{provider: c.snap.Provider, authID: c.auth.ID, bucket: bucket}
		cur := 0.0
		if st, ok := t.states[key]; ok {
			cur = st.deficit
		}
		nextDef := min(max(cur, -stickyDeficitClamp), stickyDeficitClamp) + weights[k]/totWeight
		better := false
		if first || nextDef > bestDeficit+1e-12 {
			better = true
		} else if math.Abs(nextDef-bestDeficit) <= 1e-12 {
			si, sb := breakdowns[idx].Score, breakdowns[bestIdx].Score
			if si > sb {
				better = true
			} else if si == sb {
				ri, rb := c.snap.WeeklyResetAt, cohort[bestIdx].snap.WeeklyResetAt
				if ri.Before(rb) || (ri.Equal(rb) && c.auth.ID < cohort[bestIdx].auth.ID) {
					better = true
				}
			}
		}
		if better {
			first = false
			bestDeficit = nextDef
			bestIdx = idx
		}
	}
	return bestIdx
}

func (t *quotaBurnTracker) resetDeficits(cohort []scoredWeeklyCandidate, keepSet map[int]struct{}) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for i, c := range cohort {
		if _, keep := keepSet[i]; keep || c.auth == nil {
			continue
		}
		bucket := c.snap.BucketKey
		if bucket == "" {
			bucket = "default"
		}
		key := quotaBucketKey{provider: c.snap.Provider, authID: c.auth.ID, bucket: bucket}
		if st, ok := t.states[key]; ok {
			st.deficit = 0
		}
	}
}

// IsPendingStart reports whether an unstarted 5h window recently received an
// organic inference pick that has not yet been reflected in a running snapshot.
func (t *quotaBurnTracker) IsPendingStart(authID string, snap budgetWindowSnapshot, now time.Time) bool {
	return t.IsPendingStartForSession(authID, snap, "", now)
}

// IsPendingStartForSession reports whether an unstarted 5h window recently
// received a pick from a different session. Passing the current session's ID
// prevents a startup control-plane bind from suppressing its own unstarted
// bonus when Turn 1 arrives seconds later.
func (t *quotaBurnTracker) IsPendingStartForSession(authID string, snap budgetWindowSnapshot, sessionID string, now time.Time) bool {
	if t == nil || authID == "" || snap.Provider == "" || !snap.HasFiveHour {
		return false
	}
	bucket := snap.BucketKey
	if bucket == "" {
		bucket = "default"
	}
	key := quotaBucketKey{provider: snap.Provider, authID: authID, bucket: bucket}

	t.mu.Lock()
	defer t.mu.Unlock()
	st, ok := t.states[key]
	if !ok || !now.Before(st.pendingStartUntil) {
		return false
	}
	if sessionID != "" && st.pendingStartSessionID == sessionID {
		return false
	}
	return true
}

// ReleaseSessionPick removes a pre-generation session's startup commitment,
// active-session entry, and pending-start claim when the session rebinds away
// before generating on authID.
func (t *quotaBurnTracker) ReleaseSessionPick(authID string, snap budgetWindowSnapshot, sessionID string) {
	if t == nil || authID == "" || snap.Provider == "" || sessionID == "" {
		return
	}
	bucket := snap.BucketKey
	if bucket == "" {
		bucket = "default"
	}
	key := quotaBucketKey{provider: snap.Provider, authID: authID, bucket: bucket}

	t.mu.Lock()
	if st, ok := t.states[key]; ok {
		if st.pendingStartSessionID == sessionID {
			st.pendingStartUntil = time.Time{}
			st.pendingStartSessionID = ""
		}
		delete(st.activeSessions, sessionID)
		if len(st.committedPicks) > 0 {
			kept := st.committedPicks[:0]
			for _, cp := range st.committedPicks {
				if cp.sessionID == sessionID {
					continue
				}
				kept = append(kept, cp)
			}
			st.committedPicks = kept
		}
	}
	t.mu.Unlock()
}

// LastFiveHourExpiredAnchor returns the last observed expiration timestamp
// (T_reset) of the 5-hour window for (provider, authID, bucket), if known.
func (t *quotaBurnTracker) LastFiveHourExpiredAnchor(provider, authID, bucket string, now time.Time) time.Time {
	if t == nil || authID == "" || provider == "" {
		return time.Time{}
	}
	if bucket == "" {
		bucket = "default"
	}
	key := quotaBucketKey{provider: provider, authID: authID, bucket: bucket}

	t.mu.Lock()
	defer t.mu.Unlock()
	st, ok := t.states[key]
	if !ok {
		return time.Time{}
	}
	anchor := st.lastExpiredAnchor
	if !st.windowResetAt.IsZero() && !st.windowResetAt.After(now) && st.windowResetAt.After(anchor) {
		anchor = st.windowResetAt
		st.lastExpiredAnchor = anchor
	}
	return anchor
}

// EstimatedAlpha returns the learned weekly-budget-per-full-5h-window ratio
// for (provider, authID, bucket), falling back to defaultWeeklyPerFiveHourAlpha.
func (t *quotaBurnTracker) EstimatedAlpha(provider, authID, bucket string) float64 {
	if t == nil || authID == "" || provider == "" {
		return defaultWeeklyPerFiveHourAlpha
	}
	if bucket == "" {
		bucket = "default"
	}
	key := quotaBucketKey{provider: provider, authID: authID, bucket: bucket}

	t.mu.Lock()
	defer t.mu.Unlock()
	if st, ok := t.states[key]; ok && st.hasAlpha && st.alphaEWMA > 0 {
		return st.alphaEWMA
	}
	return defaultWeeklyPerFiveHourAlpha
}

// isSameFiveHourWindowLocked reports whether snap belongs to the same running
// 5-hour window currently stored in st. Caller must hold t.mu (or pass st == nil).
func isSameFiveHourWindowLocked(st *bucketBurnState, snap budgetWindowSnapshot) bool {
	if st == nil || st.windowResetAt.IsZero() || !snap.FiveHourRunning {
		return false
	}
	if absDuration(snap.FiveHourResetAt.Sub(st.windowResetAt)) > burnWindowResetJitter {
		return false
	}
	if len(st.samples) > 0 && clamp01(1-snap.FiveHourRemaining)+0.05 < st.samples[len(st.samples)-1].used5h {
		return false
	}
	return true
}

// observedBurnRateLocked computes the pure snapshot-derived 5-hour burn rate
// (without pending/committed virtual picks). Caller must hold t.mu (or pass st == nil).
func observedBurnRateLocked(st *bucketBurnState, snap budgetWindowSnapshot, now time.Time) float64 {
	if !snap.HasFiveHour || !snap.FiveHourRunning || !snap.FiveHourResetAt.After(now) {
		return 0
	}
	obsAt := snap.ObservedAt
	if obsAt.IsZero() {
		obsAt = now
	}
	sameWindow := isSameFiveHourWindowLocked(st, snap)
	lastObs := obsAt
	var samples []burnSample
	if st != nil {
		if st.lastObservedAt.After(lastObs) {
			lastObs = st.lastObservedAt
		}
		if sameWindow {
			samples = st.samples
		}
	}
	used5h := clamp01(1 - snap.FiveHourRemaining)
	timeLeft := snap.FiveHourResetAt.Sub(now)
	if timeLeft < time.Minute {
		timeLeft = time.Minute
	}
	elapsed := fiveHourWindowDuration - timeLeft
	if elapsed < burnCumMinElapsed {
		elapsed = burnCumMinElapsed
	}
	cumRatePerHr := used5h / elapsed.Hours()

	obsAge := now.Sub(lastObs)
	if obsAge < 0 {
		obsAge = 0
	}
	idleDecay := math.Exp(-math.Ln2 * obsAge.Minutes() / burnIdleHalfLife.Minutes())

	if sameWindow && st.hasStepSlope {
		stepAgeHrs := max(0.0, now.Sub(st.lastStepAt).Hours())
		expectedInt := min(max(st.lastStepDu/max(st.stepSlopePerHr, 0.02), burnStepExpectedMinHours), burnStepExpectedMaxHours)
		staleHrs := max(0.0, stepAgeHrs-expectedInt)
		stepDecay := math.Exp(-math.Ln2 * staleHrs / burnIdleHalfLife.Hours())
		stepRate := st.stepSlopePerHr * stepDecay
		cumDecayed := cumRatePerHr * stepDecay
		return (0.65*stepRate + 0.35*cumDecayed) * idleDecay
	}

	obsRatePerHr := cumRatePerHr * idleDecay
	if len(samples) >= 2 {
		last := samples[len(samples)-1]
		refIdx := -1
		bestDist := math.MaxFloat64
		for i := len(samples) - 2; i >= 0; i-- {
			span := last.at.Sub(samples[i].at)
			if span < burnSlopeMinSpan {
				continue
			}
			dist := math.Abs((span - burnSlopeTargetSpan).Minutes())
			if dist < bestDist {
				bestDist = dist
				refIdx = i
			}
		}
		if refIdx >= 0 {
			ref := samples[refIdx]
			spanHrs := last.at.Sub(ref.at).Hours()
			if spanHrs > 0 {
				du := max(0.0, last.used5h-ref.used5h)
				recentRate := du / spanHrs
				obsRatePerHr = (0.85*recentRate + 0.15*cumRatePerHr) * idleDecay
			}
		}
	}
	return obsRatePerHr
}

// EstimateBurnRatePerHour returns the estimated 5-hour quota consumption rate
// in 5h-window-fraction per hour (e.g. 0.20 = 20% of the 5h window per hour).
func (t *quotaBurnTracker) EstimateBurnRatePerHour(authID string, snap budgetWindowSnapshot, now time.Time) float64 {
	if !snap.HasFiveHour {
		return 0
	}
	est := t.EstimateStickyBurn(authID, snap, stickyPoolCalibration{burnPerSession: stickyDefaultBurnPerSession}, now)
	return est.ProjectedBurnRatePerHour
}

// budgetWindowSnapshotForAuth extracts the unified dual-window quota state for
// Claude, Codex, or Antigravity. ok is false for unsupported providers or when
// no relevant quota signals have been observed.
func budgetWindowSnapshotForAuth(auth *Auth, model string, now time.Time) (snap budgetWindowSnapshot, fableReserved bool, ok bool) {
	if auth == nil {
		return budgetWindowSnapshot{}, false, false
	}
	provider := strings.ToLower(strings.TrimSpace(auth.Provider))
	switch provider {
	case antigravityRelayProvider:
		trimmedModel := strings.TrimSpace(model)
		if trimmedModel == "" {
			return budgetWindowSnapshot{}, false, false
		}
		dq := antigravityrelay.ModelDualWindowQuota(auth.ID, trimmedModel, now)
		if dq.WeeklyBucketID == "" {
			return budgetWindowSnapshot{}, false, false
		}
		bucketKey := "gemini"
		if dq.WeeklyBucketID == agy3PWeeklyChannel {
			bucketKey = "3p"
		}
		snap = budgetWindowSnapshot{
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
		}
		return snap, false, true

	case "claude":
		signals := claudeUnifiedSignals(auth)
		if signals == nil {
			return budgetWindowSnapshot{}, false, false
		}
		snap = claudeBudgetWindowSnapshot(signals, model, auth.Quota.ObservedAt, now)
		if !snap.Exhausted && snap.WeeklyRunning && !isClaudeFableModel(model) && claudeWeeklyReservedForFable(signals, now) {
			fableReserved = true
		}
		return snap, fableReserved, true

	case "codex":
		if len(auth.Quota.Signals) == 0 {
			return budgetWindowSnapshot{}, false, false
		}
		snap, okCodex := codexBudgetWindowSnapshot(auth.Quota.Signals, auth.Quota.ObservedAt, now)
		if !okCodex {
			return budgetWindowSnapshot{}, false, false
		}
		return snap, false, true

	default:
		return budgetWindowSnapshot{}, false, false
	}
}

func claudeBudgetWindowSnapshot(signals map[string]string, model string, observedAt, now time.Time) budgetWindowSnapshot {
	snap := budgetWindowSnapshot{
		Provider:   "claude",
		BucketKey:  "default",
		ObservedAt: observedAt,
	}
	if claudeWindowsRejected(signals, model, now) {
		snap.Exhausted = true
		return snap
	}
	weeklyReset, weeklyRunning := claudeWindowReset(signals, "7d", now)
	if weeklyRunning {
		weeklyRem, hasRem := claudeWindowShareLeft(signals, "7d", now)
		if !hasRem {
			weeklyRem = 1
		}
		if weeklyRem <= 0 {
			snap.Exhausted = true
			return snap
		}
		snap.WeeklyRunning = true
		snap.WeeklyResetAt = weeklyReset
		snap.WeeklyRemaining = weeklyRem
	}

	// Detect whether this Claude account has a 5-hour limit. Trusted Anthropic
	// accounts omit 5h headers entirely -> HasFiveHour remains false.
	_, has5hStatus := signals["5h-status"]
	_, has5hUtil := signals["5h-utilization"]
	_, has5hReset := signals["5h-reset"]
	if has5hStatus || has5hUtil || has5hReset {
		snap.HasFiveHour = true
		fiveReset, fiveRunning := claudeWindowReset(signals, "5h", now)
		if fiveRunning {
			fiveRem, hasRem := claudeWindowShareLeft(signals, "5h", now)
			if !hasRem {
				fiveRem = 1
			}
			if fiveRem <= 0 {
				snap.Exhausted = true
				return snap
			}
			snap.FiveHourRunning = true
			snap.FiveHourResetAt = fiveReset
			snap.FiveHourRemaining = fiveRem
		} else {
			snap.FiveHourRunning = false
			snap.FiveHourRemaining = 1
			if !fiveReset.IsZero() {
				snap.FiveHourExpiredAt = fiveReset
			}
		}
	}
	return snap
}

const (
	codexFiveHourWindowMinutes = 300
	codexWeeklyWindowMinutes   = 10080
	codexMinMonthlyMinutes     = 28 * 24 * 60
	codexMaxMonthlyMinutes     = 31 * 24 * 60
)

type codexWindowSlot struct {
	present    bool
	used       float64
	hasUsed    bool
	resetAt    time.Time
	hasReset   bool
	windowMins int64
	hasWindow  bool
}

func parseCodexWindowSlot(signals map[string]string, prefix string, observedAt, now time.Time) codexWindowSlot {
	var slot codexWindowSlot
	if raw := usageSignal(signals, prefix+"used-percent"); raw != "" {
		slot.present = true
		if used, err := strconv.ParseFloat(strings.TrimSpace(raw), 64); err == nil && !math.IsNaN(used) {
			slot.used = min(max(used, 0), 100)
			slot.hasUsed = true
		}
	}
	if raw := usageSignal(signals, prefix+"window-minutes"); raw != "" {
		slot.present = true
		if mins, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64); err == nil && mins > 0 {
			slot.windowMins = mins
			slot.hasWindow = true
		}
	}
	if raw := usageSignal(signals, prefix+"reset-at"); raw != "" {
		slot.present = true
		if secs, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64); err == nil && secs > 0 {
			slot.resetAt = time.Unix(secs, 0).UTC()
			slot.hasReset = true
		}
	} else if raw := usageSignal(signals, prefix+"reset-after-seconds"); raw != "" {
		slot.present = true
		if after, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64); err == nil && after >= 0 {
			anchor := observedAt
			if anchor.IsZero() {
				anchor = now
			}
			slot.resetAt = anchor.Add(time.Duration(after) * time.Second).UTC()
			slot.hasReset = true
		}
	}
	return slot
}

func isCodexLongWindowMinutes(mins int64) bool {
	return mins == codexWeeklyWindowMinutes || (mins >= codexMinMonthlyMinutes && mins <= codexMaxMonthlyMinutes)
}

func codexBudgetWindowSnapshot(signals map[string]string, observedAt, now time.Time) (budgetWindowSnapshot, bool) {
	primary := parseCodexWindowSlot(signals, "x-codex-primary-", observedAt, now)
	secondary := parseCodexWindowSlot(signals, "x-codex-secondary-", observedAt, now)
	allowedRaw := strings.TrimSpace(usageSignal(signals, "x-codex-allowed"))
	reachedRaw := strings.TrimSpace(usageSignal(signals, "x-codex-limit-reached"))
	if !primary.present && !secondary.present && allowedRaw == "" && reachedRaw == "" {
		return budgetWindowSnapshot{}, false
	}

	snap := budgetWindowSnapshot{
		Provider:   "codex",
		BucketKey:  "default",
		ObservedAt: observedAt,
	}

	var weeklySlot, fiveHourSlot codexWindowSlot
	assignSlot := func(slot codexWindowSlot, isPrimary bool, otherPresent bool) {
		if !slot.present {
			return
		}
		if slot.hasWindow {
			switch {
			case isCodexLongWindowMinutes(slot.windowMins):
				weeklySlot = slot
			case slot.windowMins == codexFiveHourWindowMinutes:
				fiveHourSlot = slot
			}
			return
		}
		// Fallback when window-minutes is omitted: secondary is the long window;
		// primary is 5h unless it is the sole window with a reset > 6h ahead.
		if !isPrimary {
			if !weeklySlot.present {
				weeklySlot = slot
			}
			return
		}
		if !otherPresent && slot.hasReset {
			anchor := observedAt
			if anchor.IsZero() {
				anchor = now
			}
			if slot.resetAt.Sub(anchor) > 6*time.Hour {
				if !weeklySlot.present {
					weeklySlot = slot
				}
				return
			}
		}
		if !fiveHourSlot.present {
			fiveHourSlot = slot
		}
	}
	assignSlot(primary, true, secondary.present)
	assignSlot(secondary, false, primary.present)

	// Honor explicit upstream rejection flags while at least one tracked window
	// has not yet reset (or when no reset timestamp exists to prove expiry).
	explicitReject := strings.EqualFold(allowedRaw, "false") || strings.EqualFold(reachedRaw, "true")
	anyFutureReset := (weeklySlot.hasReset && weeklySlot.resetAt.After(now)) || (fiveHourSlot.hasReset && fiveHourSlot.resetAt.After(now))
	anyReset := weeklySlot.hasReset || fiveHourSlot.hasReset
	if explicitReject && (anyFutureReset || !anyReset) {
		snap.Exhausted = true
		return snap, true
	}

	if weeklySlot.present {
		if weeklySlot.hasUsed && weeklySlot.used >= 100 && (!weeklySlot.hasReset || weeklySlot.resetAt.After(now)) {
			snap.Exhausted = true
			return snap, true
		}
		if weeklySlot.hasReset && weeklySlot.resetAt.After(now) {
			rem := 1.0
			if weeklySlot.hasUsed {
				rem = clamp01((100 - weeklySlot.used) / 100)
			}
			if rem <= 0 {
				snap.Exhausted = true
				return snap, true
			}
			snap.WeeklyRunning = true
			snap.WeeklyResetAt = weeklySlot.resetAt
			snap.WeeklyRemaining = rem
		}
	}

	if fiveHourSlot.present {
		snap.HasFiveHour = true
		if fiveHourSlot.hasUsed && fiveHourSlot.used >= 100 && (!fiveHourSlot.hasReset || fiveHourSlot.resetAt.After(now)) {
			snap.Exhausted = true
			return snap, true
		}
		refAt := observedAt
		if refAt.IsZero() {
			refAt = now
		}
		if fiveHourSlot.hasReset && fiveHourSlot.resetAt.After(now) {
			rem := 1.0
			if fiveHourSlot.hasUsed {
				rem = clamp01((100 - fiveHourSlot.used) / 100)
			}
			if rem <= 0 {
				snap.Exhausted = true
				return snap, true
			}
			// Codex reports an unstarted 5-hour window with used_percent == 0
			// and a rolling reset_at == observedAt + 5h. Treat that as unstarted
			// instead of an active running window.
			if fiveHourSlot.hasUsed && fiveHourSlot.used <= 0 && fiveHourSlot.resetAt.Sub(refAt) >= fiveHourWindowDuration-90*time.Second {
				snap.FiveHourRunning = false
				snap.FiveHourRemaining = 1
			} else {
				snap.FiveHourRunning = true
				snap.FiveHourResetAt = fiveHourSlot.resetAt
				snap.FiveHourRemaining = rem
			}
		} else {
			snap.FiveHourRunning = false
			snap.FiveHourRemaining = 1
			if fiveHourSlot.hasReset {
				snap.FiveHourExpiredAt = fiveHourSlot.resetAt
			}
		}
	}

	return snap, true
}
