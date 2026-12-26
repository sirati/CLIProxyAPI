package auth

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/antigravityrelay"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/harness"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/kvstore"
	log "github.com/sirupsen/logrus"
)

// WeeklyHarness runs an isolated CLI against the local server. An empty model
// requests only AGY usage. The relay captures its summary as for any other CLI.
type WeeklyHarness func(context.Context, *Auth, string) error

func (m *Manager) SetWeeklyHarness(run WeeklyHarness) {
	m.mu.Lock()
	m.weeklyHarness = run
	m.mu.Unlock()
}

const (
	agy3PWeeklyChannel       = "3p-weekly"
	weeklyStarterMaxJitterMS = 120_000
	weeklyStarterMaxJitter   = time.Duration(weeklyStarterMaxJitterMS) * time.Millisecond

	// weeklyUnstartedRetryInterval suppresses duplicate starts while waiting
	// for a completed starter to appear in later quota polls, while still
	// allowing automatic recovery if an Antigravity weekly bucket stays
	// unstarted across a later cycle.
	weeklyUnstartedRetryInterval = 6 * time.Hour
)

// weeklyStarterJitter returns a cryptographically random delay uniformly
// distributed across [0, 120s] at 100-microsecond (sub-millisecond) precision.
func weeklyStarterJitter() time.Duration {
	return cryptoRandDuration(weeklyStarterMaxJitter)
}

func waitWeeklyStarterDelay(ctx context.Context, delay time.Duration) bool {
	if delay <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func (m *Manager) agyUsageEnabled(a *Auth) bool {
	cfg := m.runtimeConfigSnapshot()
	if cfg == nil || !cfg.Antigravity.Relay.Enabled || (!cfg.Routing.AgyUsagePolling && strings.TrimSpace(cfg.Routing.GeminiWeeklyStarter) == "" && strings.TrimSpace(cfg.Routing.Agy3PWeeklyStarter) == "") {
		return false
	}
	if !harness.Runnable(cfg, harness.Agy) {
		return false
	}
	if a.Disabled || a.Status == StatusDisabled || a.AuthKind() != AuthKindOAuth || a.RequiresSignIn || hasAntigravityTOSViolation(a) || hasUnauthorizedAuthFailure(a) || hasTerminalAccountSuspension(a) {
		return false
	}
	pin := strings.TrimSpace(cfg.Antigravity.Relay.Credential)
	return pin == "" || pin == a.ID || pin == a.FileName || pin == a.Index || pin == authMetadataString(a, "email")
}

type weeklyReading struct {
	Used      float64
	Reset     int64
	StartedAt int64 `json:"StartedAt,omitempty"`
}

func isUnstartedAntigravityWeek(provider string, w weeklyReading) bool {
	return provider == antigravityRelayProvider && w.Used == 0 && w.Reset == 0
}

func antigravitySummaryWeek(s antigravityrelay.SummaryQuota, bucketID string, now time.Time) *weeklyReading {
	for _, group := range s.Groups {
		for _, b := range group.Buckets {
			if b.BucketID != bucketID || b.Disabled || b.RemainingFraction == nil {
				continue
			}
			used := 100 * (1 - *b.RemainingFraction)
			var resetUnix int64
			if b.ResetTime != nil {
				reset, err := time.Parse(time.RFC3339, *b.ResetTime)
				if err != nil {
					continue
				}
				resetUnix = reset.Unix()
				// A fresh full bucket may briefly echo the expired previous
				// window's resetTime before Google clears it to null; treat an
				// already-elapsed reset timestamp at 0% used as an unstarted window.
				if used == 0 && resetUnix <= now.Unix() {
					resetUnix = 0
				}
			}
			return &weeklyReading{Used: used, Reset: resetUnix}
		}
	}
	return nil
}

func (m *Manager) starterModel(a *Auth) string {
	return m.starterModelForChannel(a, "")
}

func (m *Manager) starterModelForChannel(a *Auth, channel string) string {
	cfg := m.runtimeConfigSnapshot()
	if cfg == nil || a == nil || RoutingStopped(a) {
		return ""
	}
	if a.Provider == "codex" && channel == "" {
		model := strings.TrimSpace(cfg.Routing.CodexWeeklyStarter)
		if model == "" || !harness.Runnable(cfg, harness.Codex) {
			return ""
		}
		return model
	}
	if a.Provider == "antigravity" && m.agyUsageEnabled(a) {
		var model string
		if channel == agy3PWeeklyChannel {
			model = strings.TrimSpace(cfg.Routing.Agy3PWeeklyStarter)
		} else if channel == "" {
			model = strings.TrimSpace(cfg.Routing.GeminiWeeklyStarter)
		}
		if model == "" {
			return ""
		}
		if supported, known := antigravityrelay.SupportsModel(a.ID, model); known && !supported {
			return ""
		}
		return model
	}
	if a.Provider == "claude" && channel == "" {
		return strings.TrimSpace(cfg.Routing.ClaudeWeeklyStarter)
	}
	return ""
}

func absInt64(v int64) int64 {
	if v < 0 {
		return -v
	}
	return v
}

// Do not start a conversation on initial discovery, an ordinary decrease in
// consumption, a mid-window quota refill that keeps the same running reset
// timestamp, or a changing reset timestamp without replenishment.
func weeklyReset(old, next weeklyReading, now time.Time) bool {
	if next.Used != 0 {
		return false
	}
	if next.Reset != 0 && next.Reset <= now.Unix() {
		return false
	}
	// A running weekly window that transitions to an unstarted full bucket
	// (Reset == 0) always needs a starter, even if old.Used was already 0
	// (for example after a mid-week quota refill or an unused started week).
	if old.Reset > 0 && next.Reset == 0 {
		return true
	}
	if old.Used <= 0 {
		return false
	}
	// A mid-window quota refill replenishes remaining quota to 100% without
	// moving the running weekly window's reset timestamp; the window is already
	// running, so starting a conversation is unnecessary.
	if old.Reset > 0 && next.Reset > 0 && absInt64(next.Reset-old.Reset) <= 60 {
		return false
	}
	return true
}

func (m *Manager) observeWeek(ctx context.Context, g *usageGuard, a *Auth, w weeklyReading) {
	m.observeWeekChannel(ctx, g, a, "", w)
}

type weeklyClaim struct {
	key      string
	prevRaw  []byte
	prevEx   bool
	savedRaw []byte
}

// rollbackWeeklyClaim restores the prior KV reading if a claimed weekly starter
// aborts during jitter, skips due to transient unavailability, or fails, so the
// next quota observation retries. CAS against savedRaw guarantees a concurrent
// real request that started the window is never overwritten.
func rollbackWeeklyClaim(claim weeklyClaim) {
	if claim.key == "" || len(claim.savedRaw) == 0 {
		return
	}
	client, ok := kvstore.LocalKVClient()
	if !ok {
		return
	}
	rbCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	restoreRaw := claim.prevRaw
	if !claim.prevEx && len(restoreRaw) == 0 {
		restoreRaw = []byte("{}")
	}
	if _, err := client.KVCompareAndSwap(rbCtx, claim.key, claim.savedRaw, true, restoreRaw, 0); err != nil {
		log.WithError(err).Debug("weekly starter: failed to roll back claim")
	}
}

func (m *Manager) observeWeekChannel(ctx context.Context, g *usageGuard, a *Auth, channel string, w weeklyReading) {
	if _, claiming := g.resetting.Load(resetKey(a)); claiming && a.Provider == "codex" {
		return
	}
	obsNow := time.Now()
	if g != nil {
		obsNow = g.now()
	}
	if claim, ok := m.recordWeekChannelClaimAt(ctx, a, channel, w, obsNow); ok {
		m.runWeeklyHarnessWithClaim(ctx, g, a, false, channel, claim)
	}
}

func (m *Manager) recordWeek(ctx context.Context, a *Auth, w weeklyReading) bool {
	return m.recordWeekChannel(ctx, a, "", w)
}

func (m *Manager) recordWeekChannel(ctx context.Context, a *Auth, channel string, w weeklyReading) bool {
	_, ok := m.recordWeekChannelClaim(ctx, a, channel, w)
	return ok
}

func (m *Manager) recordWeekChannelClaim(ctx context.Context, a *Auth, channel string, w weeklyReading) (weeklyClaim, bool) {
	return m.recordWeekChannelClaimAt(ctx, a, channel, w, time.Now())
}

func (m *Manager) recordWeekChannelClaimAt(ctx context.Context, a *Auth, channel string, w weeklyReading, now time.Time) (weeklyClaim, bool) {
	if a == nil || a.AuthKind() != AuthKindOAuth || w.Used < 0 || w.Used > 100 || w.Reset < 0 || ctx.Err() != nil || m.starterModelForChannel(a, channel) == "" {
		return weeklyClaim{}, false
	}
	client, ok := kvstore.LocalKVClient()
	if !ok {
		return weeklyClaim{}, false
	}
	identity := authMetadataString(a, "account_id")
	if a.Provider == "antigravity" {
		identity = authMetadataString(a, "email")
	}
	if identity == "" {
		return weeklyClaim{}, false
	}
	keyPart := a.Provider + "/" + identity
	if channel != "" {
		keyPart = a.Provider + "/" + channel + "/" + identity
	}
	key := "weekly-starter:" + kvstore.HashKeyPart(keyPart)
	raw, found, err := client.KVGet(ctx, key)
	if err != nil {
		return weeklyClaim{}, false
	}
	var old weeklyReading
	validOld := found && json.Unmarshal(raw, &old) == nil
	unstartedAGY := isUnstartedAntigravityWeek(a.Provider, w)

	var shouldStart bool
	if validOld {
		if weeklyReset(old, w, now) {
			shouldStart = true
		} else if unstartedAGY && old.Used == 0 && old.Reset == 0 {
			// Start an already-recorded unstarted Antigravity weekly bucket
			// (for example, added before starter support or discovered unstarted)
			// once, with bounded retry if it still reads unstarted hours later.
			shouldStart = old.StartedAt <= 0 || now.Sub(time.Unix(old.StartedAt, 0)) >= weeklyUnstartedRetryInterval
		}
	} else if unstartedAGY {
		// Antigravity explicitly represents an unstarted weekly bucket with
		// remainingFraction=1 and nil/elapsed resetTime (Used=0, Reset=0).
		// Start it on initial discovery so it cannot deadlock behind
		// running-first weekly routing.
		shouldStart = true
	}

	stored := w
	stored.StartedAt = 0
	if unstartedAGY {
		if shouldStart {
			stored.StartedAt = now.Unix()
			if stored.StartedAt <= 0 {
				stored.StartedAt = 1
			}
		} else if validOld && old.Used == 0 && old.Reset == 0 && old.StartedAt > 0 {
			stored.StartedAt = old.StartedAt
		}
	}
	if validOld && old == stored {
		return weeklyClaim{}, false
	}
	data, err := json.Marshal(stored)
	if err != nil {
		return weeklyClaim{}, false
	}
	// Claim the transition before launching, including across restart/handoff.
	saved, err := client.KVCompareAndSwap(ctx, key, raw, found, data, 0)
	if err != nil || !saved || !shouldStart {
		return weeklyClaim{}, false
	}
	prevRaw := raw
	prevEx := found
	if !validOld {
		prevRaw = []byte(`{"Used":0,"Reset":0}`)
		prevEx = true
	}
	return weeklyClaim{key: key, prevRaw: prevRaw, prevEx: prevEx, savedRaw: data}, true
}

func (m *Manager) runWeeklyHarness(ctx context.Context, g *usageGuard, a *Auth, usage bool) {
	m.runWeeklyHarnessWithClaim(ctx, g, a, usage, "", weeklyClaim{})
}

func (m *Manager) runWeeklyHarnessForChannel(ctx context.Context, g *usageGuard, a *Auth, usage bool, channel string) {
	m.runWeeklyHarnessWithClaim(ctx, g, a, usage, channel, weeklyClaim{})
}

func (m *Manager) runWeeklyHarnessWithClaim(ctx context.Context, g *usageGuard, a *Auth, usage bool, channel string, claim weeklyClaim) {
	m.mu.RLock()
	run := m.weeklyHarness
	m.mu.RUnlock()
	if run == nil || ctx.Err() != nil {
		rollbackWeeklyClaim(claim)
		return
	}
	model := ""
	if !usage {
		model = m.starterModelForChannel(a, channel)
		if model == "" {
			rollbackWeeklyClaim(claim)
			return
		}
	}
	key := a.ID + "/" + model
	if _, busy := g.jobs.LoadOrStore(key, true); busy {
		rollbackWeeklyClaim(claim)
		return
	}
	go func() {
		defer g.jobs.Delete(key)
		completed := false
		defer func() {
			if !completed {
				rollbackWeeklyClaim(claim)
			}
		}()
		fields := log.Fields{"provider": a.Provider, "auth_index": a.Index, "model": model}
		if channel != "" {
			fields["channel"] = channel
		}
		entry := log.WithFields(fields)
		if !usage {
			jitterFn := g.starterJitter
			if jitterFn == nil {
				jitterFn = weeklyStarterJitter
			}
			waitFn := g.starterWait
			if waitFn == nil {
				waitFn = waitWeeklyStarterDelay
			}
			if delay := jitterFn(); delay > 0 {
				entry.WithField("delay", delay).Info("weekly starter: scheduled")
				if !waitFn(ctx, delay) {
					entry.WithField("reason", "jitter_cancelled").Warn("weekly starter: skipped")
					return
				}
			}
		}
		if ctx.Err() != nil {
			if !usage {
				entry.WithField("reason", "context_cancelled").Warn("weekly starter: skipped")
			}
			return
		}
		current, ok := m.GetByID(a.ID)
		if !ok || current.RegistrationEpoch != a.RegistrationEpoch || current.Disabled || current.Status == StatusDisabled || RoutingStopped(current) || current.RequiresSignIn || handoffFrozen(ctx) != nil {
			if !usage {
				entry.WithField("reason", "auth_unavailable").Warn("weekly starter: skipped")
			}
			return
		}
		if usage {
			if !m.agyUsageEnabled(current) {
				return
			}
		} else {
			if blocked, _, _ := isAuthBlockedForModel(current, model, time.Now()); blocked || model != m.starterModelForChannel(current, channel) {
				entry.WithField("reason", "model_blocked").Warn("weekly starter: skipped")
				return
			}
		}
		if err := run(ctx, current, model); err != nil {
			if ctx.Err() == nil {
				entry.WithError(err).Warn("weekly starter: CLI failed")
			}
			return
		}
		completed = true
		if !usage {
			entry.Info("weekly starter: two turns completed")
		}
	}()
}

func codexHeaderWeek(h http.Header) *weeklyReading {
	for _, prefix := range []string{"X-Codex-Primary-", "X-Codex-Secondary-"} {
		if h.Get(prefix+"Window-Minutes") != "10080" {
			continue
		}
		used, err := strconv.ParseFloat(h.Get(prefix+"Used-Percent"), 64)
		reset, errReset := strconv.ParseInt(h.Get(prefix+"Reset-At"), 10, 64)
		if err == nil && errReset == nil {
			return &weeklyReading{Used: used, Reset: reset}
		}
	}
	return nil
}

// ObserveGeminiSummary runs after the relay has committed a fresh summary.
// Polls and ordinary clients therefore share the same transition detector.
func (m *Manager) ObserveGeminiSummary(id string) {
	m.mu.RLock()
	g := m.usageGuard
	m.mu.RUnlock()
	obsNow := time.Now()
	if g != nil {
		obsNow = g.now()
	}
	m.observeAntigravitySummaryForScheduler(id, obsNow)
	if g == nil || g.ctx == nil {
		return
	}
	a, ok := m.GetByID(id)
	if !ok || !m.agyUsageEnabled(a) {
		return
	}
	summary := antigravityrelay.Quota(id).Summary
	if w := antigravitySummaryWeek(summary, "gemini-weekly", obsNow); w != nil {
		m.observeWeekChannel(g.ctx, g, a, "", *w)
	}
	if w := antigravitySummaryWeek(summary, agy3PWeeklyChannel, obsNow); w != nil {
		m.observeWeekChannel(g.ctx, g, a, agy3PWeeklyChannel, *w)
	}
	m.evaluateFiveHourStarterForChannel(g.ctx, g, a, "", obsNow)
	m.evaluateFiveHourStarterForChannel(g.ctx, g, a, agy3PWeeklyChannel, obsNow)
}
