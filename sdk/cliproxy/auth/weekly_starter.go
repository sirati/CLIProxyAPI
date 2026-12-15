package auth

import (
	"context"
	cryptorand "crypto/rand"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/antigravityrelay"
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
)

// weeklyStarterJitter returns a cryptographically random delay uniformly
// distributed across [0, 120_000] milliseconds.
func weeklyStarterJitter() time.Duration {
	n, err := cryptorand.Int(cryptorand.Reader, big.NewInt(weeklyStarterMaxJitterMS+1))
	if err != nil {
		return 0
	}
	return time.Duration(n.Int64()) * time.Millisecond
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
	if a.Disabled || a.Status == StatusDisabled || a.AuthKind() != AuthKindOAuth || a.RequiresSignIn || hasAntigravityTOSViolation(a) || hasUnauthorizedAuthFailure(a) || isTerminalAccountResultError(a.LastError) {
		return false
	}
	pin := strings.TrimSpace(cfg.Antigravity.Relay.Credential)
	return pin == "" || pin == a.ID || pin == a.FileName || pin == a.Index || pin == authMetadataString(a, "email")
}

type weeklyReading struct {
	Used  float64
	Reset int64
}

func antigravitySummaryWeek(s antigravityrelay.SummaryQuota, bucketID string) *weeklyReading {
	for _, group := range s.Groups {
		for _, b := range group.Buckets {
			if b.BucketID != bucketID || b.Disabled || b.RemainingFraction == nil {
				continue
			}
			var resetUnix int64
			if b.ResetTime != nil {
				reset, err := time.Parse(time.RFC3339, *b.ResetTime)
				if err != nil {
					continue
				}
				resetUnix = reset.Unix()
			}
			return &weeklyReading{Used: 100 * (1 - *b.RemainingFraction), Reset: resetUnix}
		}
	}
	return nil
}

func (m *Manager) starterModel(a *Auth) string {
	return m.starterModelForChannel(a, "")
}

func (m *Manager) starterModelForChannel(a *Auth, channel string) string {
	cfg := m.runtimeConfigSnapshot()
	if cfg == nil {
		return ""
	}
	if a.Provider == "codex" && channel == "" {
		return strings.TrimSpace(cfg.Routing.CodexWeeklyStarter)
	}
	if a.Provider == "antigravity" && m.agyUsageEnabled(a) {
		if channel == agy3PWeeklyChannel {
			return strings.TrimSpace(cfg.Routing.Agy3PWeeklyStarter)
		}
		if channel == "" {
			return strings.TrimSpace(cfg.Routing.GeminiWeeklyStarter)
		}
	}
	return ""
}

// Do not start a conversation on initial discovery, an ordinary decrease in
// consumption, or a changing reset timestamp without replenishment.
func weeklyReset(old, next weeklyReading, now time.Time) bool {
	return old.Used > 0 && next.Used == 0 && (next.Reset == 0 || next.Reset > now.Unix())
}

func (m *Manager) observeWeek(ctx context.Context, g *usageGuard, a *Auth, w weeklyReading) {
	m.observeWeekChannel(ctx, g, a, "", w)
}

func (m *Manager) observeWeekChannel(ctx context.Context, g *usageGuard, a *Auth, channel string, w weeklyReading) {
	if _, claiming := g.resetting.Load(resetKey(a)); claiming && a.Provider == "codex" {
		return
	}
	if m.recordWeekChannel(ctx, a, channel, w) {
		m.runWeeklyHarnessForChannel(ctx, g, a, false, channel)
	}
}

func (m *Manager) recordWeek(ctx context.Context, a *Auth, w weeklyReading) bool {
	return m.recordWeekChannel(ctx, a, "", w)
}

func (m *Manager) recordWeekChannel(ctx context.Context, a *Auth, channel string, w weeklyReading) bool {
	if a == nil || a.AuthKind() != AuthKindOAuth || w.Used < 0 || w.Used > 100 || w.Reset < 0 || ctx.Err() != nil || m.starterModelForChannel(a, channel) == "" {
		return false
	}
	client, ok := kvstore.LocalKVClient()
	if !ok {
		return false
	}
	identity := authMetadataString(a, "account_id")
	if a.Provider == "antigravity" {
		identity = authMetadataString(a, "email")
	}
	if identity == "" {
		return false
	}
	keyPart := a.Provider + "/" + identity
	if channel != "" {
		keyPart = a.Provider + "/" + channel + "/" + identity
	}
	key := "weekly-starter:" + kvstore.HashKeyPart(keyPart)
	raw, found, err := client.KVGet(ctx, key)
	if err != nil {
		return false
	}
	var old weeklyReading
	if found && (json.Unmarshal(raw, &old) != nil || old == w) {
		return false
	}
	data, err := json.Marshal(w)
	if err != nil {
		return false
	}
	// Claim the transition before launching, including across restart/handoff.
	saved, err := client.KVCompareAndSwap(ctx, key, raw, found, data, 0)
	if err != nil || !saved || !found || !weeklyReset(old, w, time.Now()) {
		return false
	}
	return true
}

func (m *Manager) runWeeklyHarness(ctx context.Context, g *usageGuard, a *Auth, usage bool) {
	m.runWeeklyHarnessForChannel(ctx, g, a, usage, "")
}

func (m *Manager) runWeeklyHarnessForChannel(ctx context.Context, g *usageGuard, a *Auth, usage bool, channel string) {
	m.mu.RLock()
	run := m.weeklyHarness
	m.mu.RUnlock()
	if run == nil || ctx.Err() != nil {
		return
	}
	model := ""
	if !usage {
		model = m.starterModelForChannel(a, channel)
		if model == "" {
			return
		}
	}
	key := a.ID + "/" + model
	if _, busy := g.jobs.LoadOrStore(key, true); busy {
		return
	}
	go func() {
		defer g.jobs.Delete(key)
		if !usage {
			jitterFn := g.starterJitter
			if jitterFn == nil {
				jitterFn = weeklyStarterJitter
			}
			waitFn := g.starterWait
			if waitFn == nil {
				waitFn = waitWeeklyStarterDelay
			}
			if delay := jitterFn(); delay > 0 && !waitFn(ctx, delay) {
				return
			}
		}
		if ctx.Err() != nil {
			return
		}
		current, ok := m.GetByID(a.ID)
		if !ok || current.RegistrationEpoch != a.RegistrationEpoch || current.CredentialVersion != a.CredentialVersion || current.Disabled || current.Status == StatusDisabled || RoutingStopped(current) || current.RequiresSignIn || handoffFrozen(ctx) != nil {
			return
		}
		if usage {
			if !m.agyUsageEnabled(current) {
				return
			}
		} else {
			if blocked, _, _ := isAuthBlockedForModel(current, model, time.Now()); blocked || model != m.starterModelForChannel(current, channel) {
				return
			}
		}
		entry := log.WithFields(log.Fields{"provider": a.Provider, "auth_index": a.Index, "model": model})
		if err := run(ctx, current, model); err != nil {
			if ctx.Err() == nil {
				entry.Warn("weekly starter: CLI failed")
			}
			return
		}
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
	if g == nil || g.ctx == nil {
		return
	}
	a, ok := m.GetByID(id)
	if !ok || !m.agyUsageEnabled(a) {
		return
	}
	summary := antigravityrelay.Quota(id).Summary
	if w := antigravitySummaryWeek(summary, "gemini-weekly"); w != nil {
		m.observeWeekChannel(g.ctx, g, a, "", *w)
	}
	if w := antigravitySummaryWeek(summary, agy3PWeeklyChannel); w != nil {
		m.observeWeekChannel(g.ctx, g, a, agy3PWeeklyChannel, *w)
	}
}
