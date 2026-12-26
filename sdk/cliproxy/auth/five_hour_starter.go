package auth

import (
	"context"
	cryptorand "crypto/rand"
	"math/big"
	"strings"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/antigravityrelay"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/kvstore"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	log "github.com/sirupsen/logrus"
)

const (
	// starterJitterGranularity sets sub-millisecond (100us) granularity for all
	// randomized weekly and 5-hour starter delays.
	starterJitterGranularity = 100 * time.Microsecond

	// fiveHourStarterAnchorWindow spans [T_reset, T_reset + 40m], i.e. ±20m
	// around T_reset + 20m anchored at the previous 5-hour window expiry.
	fiveHourStarterAnchorWindow = 40 * time.Minute

	// fiveHourStarterLateWindow spans [now, now + 5m] when T_reset + 40m has
	// already elapsed by the time the proxy decides a 5-hour start is needed.
	fiveHourStarterLateWindow = 5 * time.Minute

	// fiveHourStarterSlackCycles is the cycle buffer validated in Monte Carlo
	// simulations: trigger a last-resort 5h start only when available 5h cycles
	// before weekly renewal are within 1 cycle of the cycles required to drain
	// the remaining weekly budget.
	fiveHourStarterSlackCycles = 1.0

	// fiveHourStarterMinRepeatGap guards against duplicate synthetic starts
	// when no prior T_reset anchor was observed.
	fiveHourStarterMinRepeatGap = 4 * time.Hour
)

// cryptoRandDuration returns a cryptographically random duration uniformly
// distributed in [0, maxDur] at 100-microsecond (sub-millisecond) precision.
func cryptoRandDuration(maxDur time.Duration) time.Duration {
	if maxDur <= 0 {
		return 0
	}
	steps := int64(maxDur / starterJitterGranularity)
	if steps <= 0 {
		return 0
	}
	n, err := cryptorand.Int(cryptorand.Reader, big.NewInt(steps+1))
	if err != nil {
		return 0
	}
	return time.Duration(n.Int64()) * starterJitterGranularity
}

// computeFiveHourStarterFireAt computes the randomized start timestamp for a
// last-resort 5-hour window start:
//   - When anchor (T_reset, previous 5h window expiry) is known and
//     now < T_reset + 40m: draws uniformly in [max(now, T_reset), T_reset + 40m]
//     (i.e. [T_reset, T_reset + 40m] when scheduled at/before T_reset).
//   - Late-decision case (anchor unknown or T_reset + 40m already elapsed):
//     draws uniformly in [now, now + 5m].
//
// All draws use crypto/rand at 100-microsecond precision via randDur.
func computeFiveHourStarterFireAt(anchor, now time.Time, randDur func(time.Duration) time.Duration) time.Time {
	if randDur == nil {
		randDur = cryptoRandDuration
	}
	if !anchor.IsZero() {
		windowEnd := anchor.Add(fiveHourStarterAnchorWindow)
		if now.Before(windowEnd) {
			windowStart := anchor
			if now.After(windowStart) {
				windowStart = now
			}
			span := windowEnd.Sub(windowStart)
			return windowStart.Add(randDur(span))
		}
	}
	return now.Add(randDur(fiveHourStarterLateWindow))
}

// needsLastResortFiveHourStart reports whether an unstarted 5-hour window
// genuinely requires a last-resort synthetic start to avoid losing a 5-hour
// cycle needed to drain its running weekly budget before renewal.
func needsLastResortFiveHourStart(snap budgetWindowSnapshot, alpha float64, now time.Time) bool {
	if !snap.HasFiveHour || snap.Exhausted {
		return false
	}
	if !snap.WeeklyRunning || snap.WeeklyRemaining <= 0.01 || !snap.WeeklyResetAt.After(now) {
		return false
	}
	if snap.FiveHourRunning && snap.FiveHourResetAt.After(now) {
		return false
	}
	dw := snap.WeeklyResetAt.Sub(now)
	if dw <= fiveHourWindowDuration {
		// With <= 5h left before weekly reset, starting early unlocks zero extra
		// 5h refresh cycles.
		return false
	}
	if alpha <= 0 {
		alpha = defaultWeeklyPerFiveHourAlpha
	}
	if snap.WeeklyRemaining <= 0.9*alpha {
		// Entire remaining weekly budget fits inside a single 5h window.
		return false
	}
	cyclesAvail := dw.Hours() / fiveHourWindowDuration.Hours()
	cyclesNeed := snap.WeeklyRemaining / alpha
	return cyclesAvail <= cyclesNeed+fiveHourStarterSlackCycles
}

type fiveHourStarterKey struct {
	authID  string
	channel string
}

type pendingFiveHourStarter struct {
	cancel context.CancelFunc
	fireAt time.Time
	anchor time.Time
}

type fiveHourClaimRecord struct {
	AnchorUnix  int64 `json:"anchor_unix"`
	FiredAtUnix int64 `json:"fired_at_unix"`
}

func (u *usageGuard) now() time.Time {
	if u != nil && u.fiveHourNow != nil {
		return u.fiveHourNow()
	}
	return time.Now()
}

func (u *usageGuard) fiveHourRand() func(time.Duration) time.Duration {
	if u != nil && u.fiveHourRandDur != nil {
		return u.fiveHourRandDur
	}
	return cryptoRandDuration
}

func (u *usageGuard) recordFiveHourAnchor(key fiveHourStarterKey, snap budgetWindowSnapshot, now time.Time) {
	if u == nil || !snap.HasFiveHour {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.fiveHourAnchors == nil {
		u.fiveHourAnchors = make(map[fiveHourStarterKey]time.Time)
	}
	if snap.FiveHourRunning && snap.FiveHourResetAt.After(now) {
		u.fiveHourAnchors[key] = snap.FiveHourResetAt
		return
	}
	if !snap.FiveHourExpiredAt.IsZero() && !snap.FiveHourExpiredAt.After(now) {
		if prev := u.fiveHourAnchors[key]; prev.IsZero() || snap.FiveHourExpiredAt.After(prev) {
			u.fiveHourAnchors[key] = snap.FiveHourExpiredAt
		}
	}
}

func (u *usageGuard) fiveHourExpiredAnchor(key fiveHourStarterKey, snap budgetWindowSnapshot, now time.Time) time.Time {
	var anchor time.Time
	if !snap.FiveHourExpiredAt.IsZero() && !snap.FiveHourExpiredAt.After(now) {
		anchor = snap.FiveHourExpiredAt
	}
	if u != nil {
		u.mu.Lock()
		if recorded, ok := u.fiveHourAnchors[key]; ok && !recorded.IsZero() && !recorded.After(now) {
			if anchor.IsZero() || recorded.After(anchor) {
				anchor = recorded
			}
		}
		u.mu.Unlock()
	}
	return anchor
}

func (u *usageGuard) pendingFiveHourStarterAt(authID, channel string, now time.Time) (time.Time, bool) {
	if u == nil || strings.TrimSpace(authID) == "" || strings.TrimSpace(channel) == "" {
		return time.Time{}, false
	}
	key := fiveHourStarterKey{authID: authID, channel: channel}
	u.mu.Lock()
	defer u.mu.Unlock()
	pending, ok := u.fiveHourPending[key]
	if !ok || pending == nil || !pending.fireAt.After(now) {
		return time.Time{}, false
	}
	return pending.fireAt.UTC(), true
}

func (u *usageGuard) cancelPendingFiveHourStarter(key fiveHourStarterKey, reason string) bool {
	if u == nil {
		return false
	}
	u.mu.Lock()
	pending, ok := u.fiveHourPending[key]
	if ok {
		delete(u.fiveHourPending, key)
	}
	u.mu.Unlock()
	if !ok || pending == nil {
		return false
	}
	pending.cancel()
	log.WithFields(log.Fields{
		"auth_id": key.authID,
		"channel": key.channel,
		"reason":  reason,
	}).Debug("five-hour starter: cancelled pending synthetic start")
	return true
}

func (u *usageGuard) recordFiveHourOrganicStart(key fiveHourStarterKey, at time.Time) {
	if u == nil || at.IsZero() {
		return
	}
	u.mu.Lock()
	if u.fiveHourOrganicStart == nil {
		u.fiveHourOrganicStart = make(map[fiveHourStarterKey]time.Time)
	}
	if prev := u.fiveHourOrganicStart[key]; prev.IsZero() || at.After(prev) {
		u.fiveHourOrganicStart[key] = at
	}
	u.mu.Unlock()
}

// hasFreshOrganicFiveHourStart reports whether an organic inference turn
// already succeeded for key recently enough to have started the current 5-hour
// window before a newer quota poll has observed it.
func (u *usageGuard) hasFreshOrganicFiveHourStart(key fiveHourStarterKey, snap budgetWindowSnapshot, anchor, now time.Time) bool {
	if u == nil {
		return false
	}
	u.mu.Lock()
	organicAt := u.fiveHourOrganicStart[key]
	u.mu.Unlock()
	if organicAt.IsZero() {
		return false
	}
	age := now.Sub(organicAt)
	if age < 0 || age >= fiveHourWindowDuration {
		return false
	}
	// If a quota snapshot observed strictly after the organic turn still reports
	// no running 5-hour window, defer to the fresher upstream observation.
	if !snap.ObservedAt.IsZero() && snap.ObservedAt.After(organicAt) {
		return false
	}
	if !anchor.IsZero() && organicAt.Before(anchor) {
		return false
	}
	return true
}

func fiveHourChannelForProviderModel(provider, model string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case antigravityRelayProvider:
		weeklyID, _ := antigravityrelay.WeeklyBucketIDForModel(model)
		switch weeklyID {
		case "gemini-weekly":
			return "", true
		case agy3PWeeklyChannel:
			return agy3PWeeklyChannel, true
		default:
			return "", false
		}
	case "codex", "claude":
		return "", true
	default:
		return "", false
	}
}

func antigravityDualWindowSnapshotByChannel(authID, channel string, now time.Time) budgetWindowSnapshot {
	weeklyID, fiveID, bucketKey := "gemini-weekly", "gemini-5h", "gemini"
	if channel == agy3PWeeklyChannel {
		weeklyID, fiveID, bucketKey = agy3PWeeklyChannel, "3p-5h", "3p"
	}
	dq := antigravityrelay.BucketDualWindowQuota(authID, weeklyID, fiveID, now)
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
	}
}

// observeAuthQuotaForScheduler feeds a live credential quota snapshot into the
// active weekly+5h selector's burn-rate tracker (if configured).
func (m *Manager) observeAuthQuotaForScheduler(auth *Auth, model string, now time.Time) {
	if m == nil || auth == nil {
		return
	}
	if cw := UnwrapClaudeWeeklyResetFirstSelector(m.Selector()); cw != nil {
		cw.ObserveAuthQuota(auth, model, now)
	}
}

// observeTurnForScheduler feeds a completed inference turn (including sticky
// cache hits and preferred-account resumes) into the active weekly+5h
// selector's sticky load tracker so projected burn tracks real traffic with
// zero quota-poll lag.
func (m *Manager) observeTurnForScheduler(auth *Auth, model string, opts cliproxyexecutor.Options, now time.Time) {
	if m == nil || auth == nil || strings.TrimSpace(model) == "" {
		return
	}
	if opts.Passthrough != nil && (opts.Passthrough.API == antigravityrelay.APIUserinfo || !antigravityrelay.GenerateMethod(opts.Passthrough.Call)) {
		return
	}
	if cw := UnwrapClaudeWeeklyResetFirstSelector(m.Selector()); cw != nil {
		cw.ObserveTurn(auth, model, canonicalSessionIDForTracking(opts), now)
	}
}

// observeAntigravitySummaryForScheduler feeds both Antigravity buckets into
// the active weekly+5h selector's burn-rate tracker (if configured).
func (m *Manager) observeAntigravitySummaryForScheduler(authID string, now time.Time) {
	if m == nil || strings.TrimSpace(authID) == "" {
		return
	}
	if cw := UnwrapClaudeWeeklyResetFirstSelector(m.Selector()); cw != nil {
		cw.ObserveAntigravitySummary(authID, now)
	}
}

// RecordOrganicFiveHourStart records that a real inference turn succeeded on
// (authID, provider, model) and cancels any queued last-resort synthetic 5-hour
// starter for that bucket so subsequent poll-lag ticks do not re-schedule it.
func (m *Manager) RecordOrganicFiveHourStart(authID, provider, model string, at time.Time) bool {
	if m == nil || strings.TrimSpace(authID) == "" || strings.TrimSpace(model) == "" {
		return false
	}
	channel, ok := fiveHourChannelForProviderModel(provider, model)
	if !ok {
		return false
	}
	m.mu.RLock()
	guard := m.usageGuard
	m.mu.RUnlock()
	if guard == nil {
		return false
	}
	if at.IsZero() {
		at = guard.now()
	}
	key := fiveHourStarterKey{authID: authID, channel: channel}
	guard.recordFiveHourOrganicStart(key, at)
	return guard.cancelPendingFiveHourStarter(key, "organic_traffic")
}

// CancelPendingFiveHourStarter cancels any queued last-resort synthetic 5-hour
// starter for (authID, provider, model) when organic user traffic arrives.
func (m *Manager) CancelPendingFiveHourStarter(authID, provider, model, reason string) bool {
	if m == nil || strings.TrimSpace(authID) == "" {
		return false
	}
	channel, ok := fiveHourChannelForProviderModel(provider, model)
	if !ok {
		return false
	}
	m.mu.RLock()
	guard := m.usageGuard
	m.mu.RUnlock()
	if guard == nil {
		return false
	}
	return guard.cancelPendingFiveHourStarter(fiveHourStarterKey{authID: authID, channel: channel}, reason)
}

func (m *Manager) observeFiveHourStarterAfterResult(ctx context.Context, a *Auth, model string, now time.Time) {
	if m == nil || a == nil {
		return
	}
	m.mu.RLock()
	guard := m.usageGuard
	m.mu.RUnlock()
	if guard == nil || guard.ctx == nil {
		return
	}
	channel, ok := fiveHourChannelForProviderModel(a.Provider, model)
	if !ok {
		return
	}
	snap, _, okSnap := m.fiveHourSnapshotForAuth(a, channel, now)
	if !okSnap {
		return
	}
	guard.recordFiveHourAnchor(fiveHourStarterKey{authID: a.ID, channel: channel}, snap, now)
	if snap.FiveHourRunning && snap.FiveHourResetAt.After(now) {
		guard.cancelPendingFiveHourStarter(fiveHourStarterKey{authID: a.ID, channel: channel}, "organic_window_started")
	}
}

func (m *Manager) fiveHourSnapshotForAuth(a *Auth, channel string, now time.Time) (budgetWindowSnapshot, float64, bool) {
	if a == nil {
		return budgetWindowSnapshot{}, defaultWeeklyPerFiveHourAlpha, false
	}
	var snap budgetWindowSnapshot
	var ok bool
	switch strings.ToLower(strings.TrimSpace(a.Provider)) {
	case antigravityRelayProvider:
		snap = antigravityDualWindowSnapshotByChannel(a.ID, channel, now)
		ok = snap.WeeklyRunning || snap.HasFiveHour || snap.Exhausted
	case "codex", "claude":
		snap, _, ok = budgetWindowSnapshotForAuth(a, "", now)
	default:
		return budgetWindowSnapshot{}, defaultWeeklyPerFiveHourAlpha, false
	}
	if !ok {
		return budgetWindowSnapshot{}, defaultWeeklyPerFiveHourAlpha, false
	}
	alpha := defaultWeeklyPerFiveHourAlpha
	if cw := UnwrapClaudeWeeklyResetFirstSelector(m.Selector()); cw != nil {
		alpha = cw.ensureTracker().EstimatedAlpha(snap.Provider, a.ID, snap.BucketKey)
	}
	return snap, alpha, true
}

func (m *Manager) evaluateFiveHourStarters(ctx context.Context, guard *usageGuard, now time.Time) {
	if m == nil || guard == nil || ctx.Err() != nil {
		return
	}
	for _, a := range m.List() {
		if ctx.Err() != nil {
			return
		}
		if a == nil || a.IsPeer() || a.Disabled || a.Status == StatusDisabled || RoutingStopped(a) || a.RequiresSignIn {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(a.Provider)) {
		case antigravityRelayProvider:
			if !m.agyUsageEnabled(a) {
				continue
			}
			m.evaluateFiveHourStarterForChannel(ctx, guard, a, "", now)
			m.evaluateFiveHourStarterForChannel(ctx, guard, a, agy3PWeeklyChannel, now)
		case "codex", "claude":
			m.evaluateFiveHourStarterForChannel(ctx, guard, a, "", now)
		}
	}
}

func (m *Manager) evaluateFiveHourStarterForChannel(ctx context.Context, guard *usageGuard, a *Auth, channel string, now time.Time) {
	if m == nil || guard == nil || a == nil || ctx.Err() != nil {
		return
	}
	key := fiveHourStarterKey{authID: a.ID, channel: channel}
	snap, alpha, ok := m.fiveHourSnapshotForAuth(a, channel, now)
	if !ok {
		return
	}
	guard.recordFiveHourAnchor(key, snap, now)
	if snap.FiveHourRunning && snap.FiveHourResetAt.After(now) {
		guard.cancelPendingFiveHourStarter(key, "organic_window_started")
		return
	}
	if a.AuthKind() != AuthKindOAuth || a.Disabled || a.Status == StatusDisabled || RoutingStopped(a) || a.RequiresSignIn {
		guard.cancelPendingFiveHourStarter(key, "auth_unavailable")
		return
	}
	model := m.starterModelForChannel(a, channel)
	if model == "" || !needsLastResortFiveHourStart(snap, alpha, now) {
		guard.cancelPendingFiveHourStarter(key, "no_longer_needed")
		return
	}
	m.mu.RLock()
	run := m.weeklyHarness
	m.mu.RUnlock()
	if run == nil {
		return
	}
	if blocked, _, _ := isAuthBlockedForModel(a, model, now); blocked {
		return
	}

	// Resolve T_reset anchor from snapshot, usageGuard memory, or selector burn tracker.
	anchor := guard.fiveHourExpiredAnchor(key, snap, now)
	if cw := UnwrapClaudeWeeklyResetFirstSelector(m.Selector()); cw != nil {
		if tracked := cw.ensureTracker().LastFiveHourExpiredAnchor(snap.Provider, a.ID, snap.BucketKey, now); !tracked.IsZero() && (anchor.IsZero() || tracked.After(anchor)) {
			anchor = tracked
		}
	}
	if guard.hasFreshOrganicFiveHourStart(key, snap, anchor, now) {
		guard.cancelPendingFiveHourStarter(key, "organic_traffic")
		return
	}

	fireAt := computeFiveHourStarterFireAt(anchor, now, guard.fiveHourRand())

	guard.mu.Lock()
	if guard.fiveHourPending == nil {
		guard.fiveHourPending = make(map[fiveHourStarterKey]*pendingFiveHourStarter)
	}
	if _, exists := guard.fiveHourPending[key]; exists {
		guard.mu.Unlock()
		return
	}
	waitCtx, cancel := context.WithCancel(ctx)
	pending := &pendingFiveHourStarter{
		cancel: cancel,
		fireAt: fireAt,
		anchor: anchor,
	}
	guard.fiveHourPending[key] = pending
	guard.mu.Unlock()

	claim, claimRec, claimed := m.claimFiveHourStarter(ctx, guard, a, channel, anchor, fireAt, now)
	if !claimed {
		guard.mu.Lock()
		if guard.fiveHourPending[key] == pending {
			delete(guard.fiveHourPending, key)
		}
		guard.mu.Unlock()
		cancel()
		return
	}

	delay := fireAt.Sub(now)
	if delay < 0 {
		delay = 0
	}
	fields := log.Fields{
		"provider":   a.Provider,
		"auth_index": a.Index,
		"model":      model,
		"delay":      delay,
		"fire_at":    fireAt.UTC().Format(time.RFC3339Nano),
	}
	if channel != "" {
		fields["channel"] = channel
	}
	if !anchor.IsZero() {
		fields["anchor"] = anchor.UTC().Format(time.RFC3339)
	}
	entry := log.WithFields(fields)
	entry.Info("five-hour starter: scheduled last-resort start")

	go func() {
		defer cancel()
		completed := false
		defer func() {
			guard.mu.Lock()
			if guard.fiveHourPending[key] == pending {
				delete(guard.fiveHourPending, key)
			}
			guard.mu.Unlock()
			if !completed {
				m.rollbackFiveHourClaim(guard, key, claim, claimRec)
			}
		}()

		waitFn := guard.starterWait
		if waitFn == nil {
			waitFn = waitWeeklyStarterDelay
		}
		if delay > 0 || guard.starterWait != nil {
			if !waitFn(waitCtx, delay) {
				entry.WithField("reason", "cancelled_before_fire").Info("five-hour starter: cancelled")
				return
			}
		}
		if waitCtx.Err() != nil || ctx.Err() != nil {
			entry.WithField("reason", "context_cancelled").Info("five-hour starter: cancelled")
			return
		}

		fireNow := guard.now()
		current, okGet := m.GetByID(a.ID)
		if !okGet || current.RegistrationEpoch != a.RegistrationEpoch || current.Disabled || current.Status == StatusDisabled || RoutingStopped(current) || current.RequiresSignIn || handoffFrozen(ctx) != nil {
			entry.WithField("reason", "auth_unavailable").Warn("five-hour starter: skipped")
			return
		}
		if blocked, _, _ := isAuthBlockedForModel(current, model, fireNow); blocked || model != m.starterModelForChannel(current, channel) {
			entry.WithField("reason", "model_blocked").Warn("five-hour starter: skipped")
			return
		}

		// Final re-check: skip if any normal user thread already started (or is
		// in-flight starting) this 5-hour window, or if cycle slack is no longer tight.
		currentSnap, currentAlpha, okSnap := m.fiveHourSnapshotForAuth(current, channel, fireNow)
		if !okSnap || (currentSnap.FiveHourRunning && currentSnap.FiveHourResetAt.After(fireNow)) || !needsLastResortFiveHourStart(currentSnap, currentAlpha, fireNow) {
			entry.WithField("reason", "organic_or_not_needed").Info("five-hour starter: skipped")
			return
		}
		if guard.hasFreshOrganicFiveHourStart(key, currentSnap, anchor, fireNow) {
			entry.WithField("reason", "organic_traffic_recorded").Info("five-hour starter: skipped")
			return
		}
		if cw := UnwrapClaudeWeeklyResetFirstSelector(m.Selector()); cw != nil {
			if cw.ensureTracker().IsPendingStart(current.ID, currentSnap, fireNow) {
				entry.WithField("reason", "organic_start_in_flight").Info("five-hour starter: skipped")
				return
			}
		}

		jobKey := current.ID + "/" + model
		if _, busy := guard.jobs.LoadOrStore(jobKey, true); busy {
			entry.WithField("reason", "job_busy").Debug("five-hour starter: skipped")
			return
		}
		defer guard.jobs.Delete(jobKey)

		if err := run(ctx, current, model); err != nil {
			if ctx.Err() == nil {
				entry.WithError(err).Warn("five-hour starter: CLI failed")
			}
			return
		}
		completed = true
		entry.Info("five-hour starter: completed")
	}()
}

func (m *Manager) claimFiveHourStarter(ctx context.Context, guard *usageGuard, a *Auth, channel string, anchor, fireAt, now time.Time) (weeklyClaim, fiveHourClaimRecord, bool) {
	anchorUnix := int64(0)
	if !anchor.IsZero() {
		anchorUnix = anchor.Unix()
	}
	rec := fiveHourClaimRecord{
		AnchorUnix:  anchorUnix,
		FiredAtUnix: fireAt.Unix(),
	}
	key := fiveHourStarterKey{authID: a.ID, channel: channel}

	if client, ok := kvstore.LocalKVClient(); ok {
		identity := authMetadataString(a, "account_id")
		if a.Provider == antigravityRelayProvider {
			identity = authMetadataString(a, "email")
		}
		if identity == "" {
			identity = a.ID
		}
		keyPart := a.Provider + "/" + identity
		if channel != "" {
			keyPart = a.Provider + "/" + channel + "/" + identity
		}
		kvKey := "five-hour-starter:" + kvstore.HashKeyPart(keyPart)
		raw, found, err := client.KVGet(ctx, kvKey)
		if err != nil {
			return weeklyClaim{}, fiveHourClaimRecord{}, false
		}
		if found {
			var old fiveHourClaimRecord
			if json.Unmarshal(raw, &old) == nil {
				if !canClaimFiveHourRecord(old, anchorUnix, now) {
					return weeklyClaim{}, fiveHourClaimRecord{}, false
				}
			}
		}
		data, err := json.Marshal(rec)
		if err != nil {
			return weeklyClaim{}, fiveHourClaimRecord{}, false
		}
		saved, err := client.KVCompareAndSwap(ctx, kvKey, raw, found, data, 0)
		if err != nil || !saved {
			return weeklyClaim{}, fiveHourClaimRecord{}, false
		}
		return weeklyClaim{key: kvKey, prevRaw: raw, prevEx: found, savedRaw: data}, rec, true
	}

	// Fallback in-memory dedupe when local KV store is disabled.
	guard.mu.Lock()
	defer guard.mu.Unlock()
	if guard.fiveHourClaimed == nil {
		guard.fiveHourClaimed = make(map[fiveHourStarterKey]fiveHourClaimRecord)
	}
	if old, exists := guard.fiveHourClaimed[key]; exists && !canClaimFiveHourRecord(old, anchorUnix, now) {
		return weeklyClaim{}, fiveHourClaimRecord{}, false
	}
	guard.fiveHourClaimed[key] = rec
	return weeklyClaim{}, rec, true
}

func canClaimFiveHourRecord(old fiveHourClaimRecord, anchorUnix int64, now time.Time) bool {
	if anchorUnix > 0 {
		return anchorUnix > old.AnchorUnix
	}
	if old.FiredAtUnix <= 0 {
		return true
	}
	return now.Sub(time.Unix(old.FiredAtUnix, 0)) >= fiveHourStarterMinRepeatGap
}

func (m *Manager) rollbackFiveHourClaim(guard *usageGuard, key fiveHourStarterKey, claim weeklyClaim, expected fiveHourClaimRecord) {
	if claim.key != "" {
		rollbackWeeklyClaim(claim)
		return
	}
	if guard != nil {
		guard.mu.Lock()
		if cur, ok := guard.fiveHourClaimed[key]; ok && cur == expected {
			delete(guard.fiveHourClaimed, key)
		}
		guard.mu.Unlock()
	}
}
