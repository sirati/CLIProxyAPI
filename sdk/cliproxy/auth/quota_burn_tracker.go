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
	burnUnseenPickWeight    = 0.10 // 5h fraction/hour virtual burn per unseen pick
	burnUnseenPickDecay     = 20 * time.Minute
	burnUnseenPickRetention = 60 * time.Minute
	burnPendingStartGrace   = 15 * time.Minute
	burnTrackerMaxKeys      = 4096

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
}

type bucketBurnState struct {
	windowResetAt     time.Time
	samples           []burnSample
	lastObservedAt    time.Time
	lastExpiredAnchor time.Time
	alphaEWMA         float64
	hasAlpha          bool
	pendingPicks      []time.Time
	pendingStartUntil time.Time
	lastTouched       time.Time
}

// quotaBurnTracker tracks observed 5-hour burn rates, weekly-to-5h ratios,
// previous 5h expiration anchors, and short-lived unseen pick pressure
// independently per (provider, authID, bucket).
type quotaBurnTracker struct {
	mu     sync.Mutex
	states map[quotaBucketKey]*bucketBurnState
}

func newQuotaBurnTracker() *quotaBurnTracker {
	return &quotaBurnTracker{
		states: make(map[quotaBucketKey]*bucketBurnState),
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
		return
	}

	// A running 5h window confirms any pending organic start completed.
	st.pendingStartUntil = time.Time{}

	used5h := clamp01(1 - snap.FiveHourRemaining)
	// Detect a new 5h window: reset timestamp shifted beyond rounding jitter,
	// or 5h utilization dropped meaningfully after a renewal.
	newWindow := st.windowResetAt.IsZero() || absDuration(snap.FiveHourResetAt.Sub(st.windowResetAt)) > burnWindowResetJitter
	if !newWindow && len(st.samples) > 0 && used5h+0.05 < st.samples[len(st.samples)-1].used5h {
		newWindow = true
	}
	if newWindow {
		if !st.windowResetAt.IsZero() && !st.windowResetAt.After(now) && st.windowResetAt.After(st.lastExpiredAnchor) {
			st.lastExpiredAnchor = st.windowResetAt
		}
		st.samples = st.samples[:0]
		st.windowResetAt = snap.FiveHourResetAt
	}

	// Ignore out-of-order stale snapshots predating our latest sample.
	if len(st.samples) > 0 {
		last := st.samples[len(st.samples)-1]
		if obsAt.Before(last.at) {
			return
		}
		// Deduplicate identical readings arriving within burnSampleMinGap.
		if obsAt.Sub(last.at) < burnSampleMinGap && math.Abs(used5h-last.used5h) < 0.005 {
			return
		}
		// Update learned weekly-to-5h ratio (alpha = dWeekly / d5h) when both
		// meters moved cleanly within the same 5h window.
		dh := used5h - last.used5h
		dw := last.remWeekly - snap.WeeklyRemaining
		if snap.WeeklyRunning && dh >= 0.05 && dw > 0 {
			alphaSample := min(max(dw/dh, minLearnedAlpha), maxLearnedAlpha)
			if !st.hasAlpha {
				st.alphaEWMA = alphaSample
				st.hasAlpha = true
			} else {
				st.alphaEWMA = 0.70*st.alphaEWMA + 0.30*alphaSample
			}
		}
	}

	st.samples = append(st.samples, burnSample{
		at:        obsAt,
		used5h:    used5h,
		remWeekly: snap.WeeklyRemaining,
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

// RecordPick records that a new inference session/request was assigned to
// (snap.Provider, authID, snap.BucketKey) so rapid bursts or delayed polls
// account for in-flight load before the next quota observation arrives.
func (t *quotaBurnTracker) RecordPick(authID string, snap budgetWindowSnapshot, now time.Time) {
	if t == nil || authID == "" || snap.Provider == "" || !snap.HasFiveHour {
		return
	}
	bucket := snap.BucketKey
	if bucket == "" {
		bucket = "default"
	}
	key := quotaBucketKey{provider: snap.Provider, authID: authID, bucket: bucket}

	t.mu.Lock()
	defer t.mu.Unlock()
	st := t.stateLocked(key, now)

	// Prune old picks before appending.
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
	if !snap.FiveHourRunning || !snap.FiveHourResetAt.After(now) {
		st.pendingStartUntil = now.Add(burnPendingStartGrace)
	}
}

// IsPendingStart reports whether an unstarted 5h window recently received an
// organic inference pick that has not yet been reflected in a running snapshot.
func (t *quotaBurnTracker) IsPendingStart(authID string, snap budgetWindowSnapshot, now time.Time) bool {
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
	if !ok {
		return false
	}
	return now.Before(st.pendingStartUntil)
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

// EstimateBurnRatePerHour returns the estimated 5-hour quota consumption rate
// in 5h-window-fraction per hour (e.g. 0.20 = 20% of the 5h window per hour).
func (t *quotaBurnTracker) EstimateBurnRatePerHour(authID string, snap budgetWindowSnapshot, now time.Time) float64 {
	if !snap.HasFiveHour {
		return 0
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
		unseenBurn float64
		samples    []burnSample
		lastObs    = obsAt
	)
	if t != nil && authID != "" && snap.Provider != "" {
		key := quotaBucketKey{provider: snap.Provider, authID: authID, bucket: bucket}
		t.mu.Lock()
		if st, ok := t.states[key]; ok {
			for _, pt := range st.pendingPicks {
				if !pt.After(obsAt) {
					continue
				}
				age := now.Sub(pt)
				if age >= 0 && age < burnUnseenPickRetention {
					unseenBurn += burnUnseenPickWeight * math.Exp(-age.Minutes()/burnUnseenPickDecay.Minutes())
				}
			}
			if st.lastObservedAt.After(lastObs) {
				lastObs = st.lastObservedAt
			}
			if len(st.samples) > 0 {
				samples = make([]burnSample, len(st.samples))
				copy(samples, st.samples)
			}
		}
		t.mu.Unlock()
	}

	if !snap.FiveHourRunning || !snap.FiveHourResetAt.After(now) {
		return unseenBurn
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
	return obsRatePerHr + unseenBurn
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
