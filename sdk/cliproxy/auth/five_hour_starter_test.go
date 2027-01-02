package auth

import (
	"context"
	"net/http"
	"path/filepath"
	"runtime"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/antigravityrelay"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/kvstore"
)

func TestFiveHourStarter_SubMillisecondPrecisionAndScheduleBounds(t *testing.T) {
	t.Parallel()

	t.Run("cryptoRandDuration uses 100us sub-millisecond granularity", func(t *testing.T) {
		const maxDur = fiveHourStarterAnchorWindow
		seenLow, seenHigh, seenSubMs := false, false, false
		distinct := make(map[time.Duration]struct{})
		for range 2000 {
			d := cryptoRandDuration(maxDur)
			if d < 0 || d > maxDur {
				t.Fatalf("cryptoRandDuration(%v) = %v, out of bounds", maxDur, d)
			}
			if d%starterJitterGranularity != 0 {
				t.Fatalf("cryptoRandDuration() = %v, want %v granularity", d, starterJitterGranularity)
			}
			if d < maxDur/2 {
				seenLow = true
			} else {
				seenHigh = true
			}
			if d%time.Millisecond != 0 {
				seenSubMs = true
			}
			distinct[d] = struct{}{}
		}
		if !seenLow || !seenHigh || !seenSubMs || len(distinct) < 200 {
			t.Fatalf("unexpected sub-ms distribution: low=%v high=%v subMs=%v distinct=%d", seenLow, seenHigh, seenSubMs, len(distinct))
		}
	})

	t.Run("anchored schedule draws uniformly in [T_reset, T_reset+40m]", func(t *testing.T) {
		anchor := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
		end := anchor.Add(fiveHourStarterAnchorWindow)
		seenBelowMid, seenAboveMid, seenSubMs := false, false, false
		for range 1000 {
			fireAt := computeFiveHourStarterFireAt(anchor, anchor, nil)
			if fireAt.Before(anchor) || fireAt.After(end) {
				t.Fatalf("fireAt = %v, want within [%v, %v]", fireAt, anchor, end)
			}
			offset := fireAt.Sub(anchor)
			if offset%starterJitterGranularity != 0 {
				t.Fatalf("offset = %v, want %v granularity", offset, starterJitterGranularity)
			}
			if offset < 20*time.Minute {
				seenBelowMid = true
			} else {
				seenAboveMid = true
			}
			if offset%time.Millisecond != 0 {
				seenSubMs = true
			}
		}
		if !seenBelowMid || !seenAboveMid || !seenSubMs {
			t.Fatalf("unexpected anchored schedule spread: belowMid=%v aboveMid=%v subMs=%v", seenBelowMid, seenAboveMid, seenSubMs)
		}

		// Mid-window discovery: now = T_reset + 15m -> strictly inside [now, T_reset+40m].
		midNow := anchor.Add(15 * time.Minute)
		for range 200 {
			fireAt := computeFiveHourStarterFireAt(anchor, midNow, nil)
			if fireAt.Before(midNow) || fireAt.After(end) {
				t.Fatalf("mid-window fireAt = %v, want within [%v, %v]", fireAt, midNow, end)
			}
		}
	})

	t.Run("late decision after T_reset+40m or zero anchor draws in [now, now+5m]", func(t *testing.T) {
		anchor := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
		lateNow := anchor.Add(41 * time.Minute)
		lateEnd := lateNow.Add(fiveHourStarterLateWindow)
		seenSubMs := false
		for range 500 {
			for _, a := range []time.Time{anchor, {}} {
				fireAt := computeFiveHourStarterFireAt(a, lateNow, nil)
				if fireAt.Before(lateNow) || fireAt.After(lateEnd) {
					t.Fatalf("late fireAt (anchor=%v) = %v, want within [%v, %v]", a, fireAt, lateNow, lateEnd)
				}
				offset := fireAt.Sub(lateNow)
				if offset%starterJitterGranularity != 0 {
					t.Fatalf("late offset = %v, want %v granularity", offset, starterJitterGranularity)
				}
				if offset%time.Millisecond != 0 {
					seenSubMs = true
				}
			}
		}
		if !seenSubMs {
			t.Fatal("expected sub-millisecond offsets in late-decision draws")
		}
	})
}

func TestFiveHourStarter_LastResortTriggerPredicate(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)

	tests := []struct {
		name  string
		snap  budgetWindowSnapshot
		alpha float64
		want  bool
	}{
		{
			name: "fresh 6-day account does not trigger synthetic start",
			snap: budgetWindowSnapshot{
				WeeklyRunning: true, WeeklyResetAt: now.Add(144 * time.Hour), WeeklyRemaining: 1.0,
				HasFiveHour: true, FiveHourRunning: false, FiveHourRemaining: 1.0,
			},
			alpha: 0.20,
			want:  false,
		},
		{
			name: "tight expiring full account (28h left, 5.6 cycles <= 5+1) triggers",
			snap: budgetWindowSnapshot{
				WeeklyRunning: true, WeeklyResetAt: now.Add(28 * time.Hour), WeeklyRemaining: 1.0,
				HasFiveHour: true, FiveHourRunning: false, FiveHourRemaining: 1.0,
			},
			alpha: 0.20,
			want:  true,
		},
		{
			name: "learned smaller alpha (0.14) triggers at 37h left",
			snap: budgetWindowSnapshot{
				WeeklyRunning: true, WeeklyResetAt: now.Add(37 * time.Hour), WeeklyRemaining: 1.0,
				HasFiveHour: true, FiveHourRunning: false, FiveHourRemaining: 1.0,
			},
			alpha: 0.14,
			want:  true,
		},
		{
			name: "under 5h left buys zero extra cycles",
			snap: budgetWindowSnapshot{
				WeeklyRunning: true, WeeklyResetAt: now.Add(4 * time.Hour), WeeklyRemaining: 0.80,
				HasFiveHour: true, FiveHourRunning: false, FiveHourRemaining: 1.0,
			},
			alpha: 0.20,
			want:  false,
		},
		{
			name: "remaining weekly budget fits in one 5h cycle",
			snap: budgetWindowSnapshot{
				WeeklyRunning: true, WeeklyResetAt: now.Add(8 * time.Hour), WeeklyRemaining: 0.15,
				HasFiveHour: true, FiveHourRunning: false, FiveHourRemaining: 1.0,
			},
			alpha: 0.20,
			want:  false,
		},
		{
			name: "already running 5h window never triggers",
			snap: budgetWindowSnapshot{
				WeeklyRunning: true, WeeklyResetAt: now.Add(20 * time.Hour), WeeklyRemaining: 0.90,
				HasFiveHour: true, FiveHourRunning: true, FiveHourResetAt: now.Add(4 * time.Hour), FiveHourRemaining: 0.80,
			},
			alpha: 0.20,
			want:  false,
		},
		{
			name: "no-5h account never triggers",
			snap: budgetWindowSnapshot{
				WeeklyRunning: true, WeeklyResetAt: now.Add(20 * time.Hour), WeeklyRemaining: 0.90,
				HasFiveHour: false,
			},
			alpha: 0.20,
			want:  false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := needsLastResortFiveHourStart(tc.snap, tc.alpha, now); got != tc.want {
				t.Fatalf("needsLastResortFiveHourStart() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestFiveHourStarter_OrganicTrafficCancelsPendingSyntheticStart(t *testing.T) {
	if err := kvstore.ConfigureLocal(true, filepath.Join(t.TempDir(), "state.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := kvstore.ShutdownLocal(); err != nil {
			t.Error(err)
		}
	})
	antigravityrelay.ResetQuotaForTest()
	t.Cleanup(antigravityrelay.ResetQuotaForTest)

	baseNow := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	restoreClock := antigravityrelay.SetQuotaClockForTest(func() time.Time { return baseNow })
	t.Cleanup(restoreClock)

	cfg := &config.Config{}
	cfg.Antigravity.Relay.Enabled = true
	cfg.Routing.GeminiWeeklyStarter = "gemini-4-neon-high"

	a := &Auth{ID: "agy-organic-cancel", Provider: "antigravity", Metadata: map[string]any{"email": "organic@example.com"}}
	m, _, g := newUsageGuardManager(t, "antigravity", "gemini-4-neon-high", a)
	m.SetConfig(cfg)
	g.ctx = t.Context()
	g.fiveHourNow = func() time.Time { return baseNow }
	const wantDelay = 19*time.Minute + 432*time.Millisecond + 700*time.Microsecond
	g.fiveHourRandDur = func(span time.Duration) time.Duration {
		if span != fiveHourStarterAnchorWindow {
			t.Errorf("rand span = %v, want %v", span, fiveHourStarterAnchorWindow)
		}
		return wantDelay
	}
	waitStarted := make(chan time.Duration, 1)
	waitCancelled := make(chan bool, 1)
	g.starterWait = func(waitCtx context.Context, d time.Duration) bool {
		waitStarted <- d
		<-waitCtx.Done()
		waitCancelled <- true
		return false
	}
	m.usageGuard = g

	var harnessCalls atomic.Int32
	m.SetWeeklyHarness(func(_ context.Context, _ *Auth, _ string) error {
		harnessCalls.Add(1)
		return nil
	})

	// Tight weekly window (25h left, 100% weekly) with 5h window expired right at baseNow (T_reset = baseNow).
	antigravityrelay.CaptureQuota(a.ID, antigravityrelay.MethodRetrieveUserQuotaSummary, []byte(
		`{"groups":[{"displayName":"Gemini","buckets":[{"bucketId":"gemini-weekly","remainingFraction":1,"resetTime":"`+baseNow.Add(25*time.Hour).Format(time.RFC3339)+`"},{"bucketId":"gemini-5h","remainingFraction":1,"resetTime":"`+baseNow.Format(time.RFC3339)+`"}]}]}`,
	))
	m.ObserveGeminiSummary(a.ID)

	select {
	case gotDelay := <-waitStarted:
		if gotDelay != wantDelay {
			t.Fatalf("scheduled delay = %v, want %v", gotDelay, wantDelay)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("5h starter did not schedule wait")
	}

	// Normal incoming Gemini user turn completes organically -> must cancel the pending synthetic start!
	m.MarkResult(t.Context(), Result{
		AuthID:   a.ID,
		Provider: "antigravity",
		Model:    "gemini-4-neon-high",
		Success:  true,
	})

	select {
	case <-waitCancelled:
	case <-time.After(5 * time.Second):
		t.Fatal("organic user traffic did not cancel pending 5h starter")
	}
	if harnessCalls.Load() != 0 {
		t.Fatalf("synthetic harness ran %d times despite organic cancellation", harnessCalls.Load())
	}
}

func TestFiveHourStarter_AntigravityGeminiAnd3PIndependent(t *testing.T) {
	if err := kvstore.ConfigureLocal(true, filepath.Join(t.TempDir(), "state.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := kvstore.ShutdownLocal(); err != nil {
			t.Error(err)
		}
	})
	antigravityrelay.ResetQuotaForTest()
	t.Cleanup(antigravityrelay.ResetQuotaForTest)

	baseNow := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	restoreClock := antigravityrelay.SetQuotaClockForTest(func() time.Time { return baseNow })
	t.Cleanup(restoreClock)

	cfg := &config.Config{}
	cfg.Antigravity.Relay.Enabled = true
	cfg.Routing.GeminiWeeklyStarter = "gemini-4-neon-high"
	cfg.Routing.Agy3PWeeklyStarter = "claude-sonnet-5-5-low"

	a := &Auth{ID: "agy-dual-5h", Provider: "antigravity", Metadata: map[string]any{"email": "dual5h@example.com"}}
	m, _, g := newUsageGuardManager(t, "antigravity", "gemini-4-neon-high", a)
	m.SetConfig(cfg)
	g.ctx = t.Context()
	g.fiveHourNow = func() time.Time { return baseNow }
	// Use distinct deterministic delays for gemini vs 3p so we can cancel gemini and release 3p.
	var drawSeq atomic.Int32
	g.fiveHourRandDur = func(span time.Duration) time.Duration {
		if drawSeq.Add(1) == 1 {
			return 11*time.Minute + 300*time.Microsecond
		}
		return 22*time.Minute + 600*time.Microsecond
	}
	bothWaiting := make(chan time.Duration, 2)
	release3P := make(chan struct{})
	g.starterWait = func(waitCtx context.Context, d time.Duration) bool {
		bothWaiting <- d
		if d < 15*time.Minute {
			// Gemini wait: expect cancellation
			<-waitCtx.Done()
			return false
		}
		// 3P wait: wait until test releases
		select {
		case <-waitCtx.Done():
			return false
		case <-release3P:
			return true
		}
	}
	m.usageGuard = g

	fired := make(chan string, 2)
	m.SetWeeklyHarness(func(_ context.Context, authObj *Auth, model string) error {
		fired <- authObj.ID + "/" + model
		return nil
	})

	// Both gemini-5h and 3p-5h are unstarted with tight weekly budgets (24h left, 100%).
	antigravityrelay.CaptureQuota(a.ID, antigravityrelay.MethodRetrieveUserQuotaSummary, []byte(
		`{"groups":[`+
			`{"displayName":"Gemini","buckets":[{"bucketId":"gemini-weekly","remainingFraction":1,"resetTime":"`+baseNow.Add(24*time.Hour).Format(time.RFC3339)+`"},{"bucketId":"gemini-5h","remainingFraction":1,"resetTime":"`+baseNow.Format(time.RFC3339)+`"}]},`+
			`{"displayName":"3P","buckets":[{"bucketId":"3p-weekly","remainingFraction":1,"resetTime":"`+baseNow.Add(24*time.Hour).Format(time.RFC3339)+`"},{"bucketId":"3p-5h","remainingFraction":1,"resetTime":"`+baseNow.Format(time.RFC3339)+`"}]}`+
			`]}`,
	))
	m.ObserveGeminiSummary(a.ID)

	for range 2 {
		select {
		case <-bothWaiting:
		case <-time.After(5 * time.Second):
			t.Fatal("expected both gemini-5h and 3p-5h starters to schedule independently")
		}
	}

	// Organic Gemini traffic cancels ONLY gemini-5h, leaving 3p-5h intact!
	if !m.CancelPendingFiveHourStarter(a.ID, "antigravity", "gemini-4-neon-high", "organic_traffic") {
		t.Fatal("expected CancelPendingFiveHourStarter to cancel gemini-5h")
	}
	close(release3P)

	select {
	case got := <-fired:
		if got != "agy-dual-5h/claude-sonnet-5-5-low" {
			t.Fatalf("fired = %q, want agy-dual-5h/claude-sonnet-5-5-low", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("3p-5h starter did not fire after gemini-5h was cancelled")
	}
}

func TestFiveHourStarter_CodexLateWindowAndExtensibleClaude(t *testing.T) {
	if err := kvstore.ConfigureLocal(true, filepath.Join(t.TempDir(), "state.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := kvstore.ShutdownLocal(); err != nil {
			t.Error(err)
		}
	})

	baseNow := time.Date(2026, 12, 25, 14, 0, 0, 0, time.UTC)

	t.Run("codex late decision uses [now, now+5m] window while weekly-only skips", func(t *testing.T) {
		codex5h := &Auth{
			ID:       "codex-5h-late",
			Provider: "codex",
			Metadata: map[string]any{"account_id": "codex-5h-late"},
			Quota: QuotaState{
				ObservedAt: baseNow,
				// 5h window expired 50m ago (> 40m anchor window -> late decision -> [now, now+5m])
				Signals: codexDualSignals(baseNow.Add(24*time.Hour), 0, 10080, baseNow.Add(-50*time.Minute), 0, true),
			},
		}
		codexWeeklyOnly := &Auth{
			ID:       "codex-weekly-only",
			Provider: "codex",
			Metadata: map[string]any{"account_id": "codex-weekly-only"},
			Quota: QuotaState{
				ObservedAt: baseNow,
				Signals:    codexDualSignals(baseNow.Add(24*time.Hour), 0, 10080, time.Time{}, 0, false),
			},
		}
		m, _, g := newUsageGuardManager(t, "codex", "gpt-6.3-astra", codex5h, codexWeeklyOnly)
		cfg := &config.Config{}
		cfg.Routing.CodexWeeklyStarter = "gpt-6.3-astra"
		m.SetConfig(cfg)
		g.ctx = t.Context()
		g.fiveHourNow = func() time.Time { return baseNow }
		var seenSpan time.Duration
		const lateDelay = 2*time.Minute + 123*time.Millisecond + 400*time.Microsecond
		g.fiveHourRandDur = func(span time.Duration) time.Duration {
			seenSpan = span
			return lateDelay
		}
		var waitedDelay time.Duration
		g.starterWait = func(_ context.Context, d time.Duration) bool {
			waitedDelay = d
			return true
		}
		m.usageGuard = g

		fired := make(chan string, 2)
		m.SetWeeklyHarness(func(_ context.Context, authObj *Auth, model string) error {
			fired <- authObj.ID + "/" + model
			return nil
		})

		m.evaluateFiveHourStarters(t.Context(), g, baseNow)

		select {
		case got := <-fired:
			if got != "codex-5h-late/gpt-6.3-astra" {
				t.Fatalf("fired = %q, want codex-5h-late/gpt-6.3-astra", got)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("codex 5h starter did not fire")
		}
		if seenSpan != fiveHourStarterLateWindow {
			t.Fatalf("late decision span = %v, want %v", seenSpan, fiveHourStarterLateWindow)
		}
		if waitedDelay != lateDelay {
			t.Fatalf("waited delay = %v, want %v", waitedDelay, lateDelay)
		}
		// Ensure weekly-only account never fired.
		select {
		case extra := <-fired:
			t.Fatalf("weekly-only codex account unexpectedly triggered 5h starter: %s", extra)
		default:
		}
	})

	t.Run("claude starter fires when configured and skips trusted no-5h account", func(t *testing.T) {
		claude5h := &Auth{
			ID:       "claude-5h-tight",
			Provider: "claude",
			Metadata: map[string]any{"account_id": "claude-5h-tight"},
			Quota: QuotaState{
				ObservedAt: baseNow,
				Signals:    claudeDualSignals(baseNow.Add(22*time.Hour), 0.10, baseNow.Add(-5*time.Minute), 0, true),
			},
		}
		claudeTrusted := &Auth{
			ID:       "claude-trusted-no5h",
			Provider: "claude",
			Metadata: map[string]any{"account_id": "claude-trusted-no5h"},
			Quota: QuotaState{
				ObservedAt: baseNow,
				Signals:    claudeDualSignals(baseNow.Add(22*time.Hour), 0.10, time.Time{}, 0, false),
			},
		}
		m, _, g := newUsageGuardManager(t, "claude", "claude-sonnet-5-5", claude5h, claudeTrusted)
		cfg := &config.Config{}
		cfg.Routing.ClaudeWeeklyStarter = "claude-sonnet-5-5"
		m.SetConfig(cfg)
		g.ctx = t.Context()
		g.fiveHourNow = func() time.Time { return baseNow }
		g.fiveHourRandDur = func(span time.Duration) time.Duration {
			if span != 35*time.Minute {
				t.Errorf("mid-window span = %v, want 35m", span)
			}
			return 5*time.Minute + 200*time.Microsecond
		}
		g.starterWait = func(_ context.Context, _ time.Duration) bool { return true }
		m.usageGuard = g

		fired := make(chan string, 2)
		m.SetWeeklyHarness(func(_ context.Context, authObj *Auth, model string) error {
			fired <- authObj.ID + "/" + model
			return nil
		})

		m.evaluateFiveHourStarters(t.Context(), g, baseNow)

		select {
		case got := <-fired:
			if got != "claude-5h-tight/claude-sonnet-5-5" {
				t.Fatalf("fired = %q, want claude-5h-tight/claude-sonnet-5-5", got)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("claude 5h starter did not fire")
		}
		select {
		case extra := <-fired:
			t.Fatalf("trusted no-5h claude account unexpectedly fired: %s", extra)
		default:
		}
	})
}

func TestFiveHourStarter_SkipsIfWindowStartedOrganicallyBeforeFire(t *testing.T) {
	if err := kvstore.ConfigureLocal(true, filepath.Join(t.TempDir(), "state.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := kvstore.ShutdownLocal(); err != nil {
			t.Error(err)
		}
	})

	baseNow := time.Date(2026, 12, 25, 14, 0, 0, 0, time.UTC)
	codexAuth := &Auth{
		ID:       "codex-race-organic",
		Provider: "codex",
		Metadata: map[string]any{"account_id": "codex-race-organic"},
		Quota: QuotaState{
			ObservedAt: baseNow,
			Signals:    codexDualSignals(baseNow.Add(24*time.Hour), 0, 10080, baseNow, 0, true),
		},
	}
	m, _, g := newUsageGuardManager(t, "codex", "gpt-6.3-astra", codexAuth)
	cfg := &config.Config{}
	cfg.Routing.CodexWeeklyStarter = "gpt-6.3-astra"
	m.SetConfig(cfg)
	g.ctx = t.Context()
	g.fiveHourNow = func() time.Time { return baseNow }
	g.fiveHourRandDur = func(time.Duration) time.Duration { return 10 * time.Minute }

	waitEntered := make(chan struct{})
	releaseWait := make(chan struct{})
	g.starterWait = func(waitCtx context.Context, _ time.Duration) bool {
		close(waitEntered)
		select {
		case <-waitCtx.Done():
			return false
		case <-releaseWait:
			return true
		}
	}
	m.usageGuard = g

	var ran atomic.Int32
	m.SetWeeklyHarness(func(_ context.Context, _ *Auth, _ string) error {
		ran.Add(1)
		return nil
	})

	m.evaluateFiveHourStarters(t.Context(), g, baseNow)
	<-waitEntered

	// Simulate an organic 5h start observed via headers without calling Cancel directly:
	// the pre-fire re-check must detect the running 5h window and skip the harness.
	if err := m.mutateAuthAvailability(t.Context(), codexAuth.ID, func(auth *Auth, _ time.Time) bool {
		auth.Quota.ObserveResponseHeadersForProvider("codex", http.Header{
			"X-Codex-Allowed":                  []string{"true"},
			"X-Codex-Primary-Used-Percent":     []string{"2"},
			"X-Codex-Primary-Window-Minutes":   []string{"300"},
			"X-Codex-Primary-Reset-At":         []string{strconv.FormatInt(baseNow.Add(5*time.Hour).Unix(), 10)},
			"X-Codex-Secondary-Used-Percent":   []string{"1"},
			"X-Codex-Secondary-Window-Minutes": []string{"10080"},
			"X-Codex-Secondary-Reset-At":       []string{strconv.FormatInt(baseNow.Add(24*time.Hour).Unix(), 10)},
		}, baseNow.Add(2*time.Minute))
		return true
	}); err != nil {
		t.Fatal(err)
	}
	close(releaseWait)

	// Wait deterministically for the pending slot to clear.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		g.mu.Lock()
		_, stillPending := g.fiveHourPending[fiveHourStarterKey{authID: codexAuth.ID, channel: ""}]
		g.mu.Unlock()
		if !stillPending {
			break
		}
		runtime.Gosched()
	}
	if ran.Load() != 0 {
		t.Fatalf("expected pre-fire re-check to skip synthetic harness, ran=%d", ran.Load())
	}
}

func TestFiveHourStarter_KVClaimDedupesSameAnchorAndAllowsNextCycle(t *testing.T) {
	if err := kvstore.ConfigureLocal(true, filepath.Join(t.TempDir(), "state.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := kvstore.ShutdownLocal(); err != nil {
			t.Error(err)
		}
	})

	curNow := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	codexAuth := &Auth{
		ID:       "codex-dedupe-5h",
		Provider: "codex",
		Metadata: map[string]any{"account_id": "codex-dedupe-5h"},
		Quota: QuotaState{
			ObservedAt: curNow,
			Signals:    codexDualSignals(curNow.Add(24*time.Hour), 0, 10080, curNow, 0, true),
		},
	}
	m, _, g := newUsageGuardManager(t, "codex", "gpt-6.3-astra", codexAuth)
	cfg := &config.Config{}
	cfg.Routing.CodexWeeklyStarter = "gpt-6.3-astra"
	m.SetConfig(cfg)
	g.ctx = t.Context()
	g.fiveHourNow = func() time.Time { return curNow }
	g.fiveHourRandDur = func(time.Duration) time.Duration { return 10 * time.Minute }
	g.starterWait = func(_ context.Context, _ time.Duration) bool { return true }
	m.usageGuard = g

	fired := make(chan int32, 4)
	var count atomic.Int32
	m.SetWeeklyHarness(func(_ context.Context, _ *Auth, _ string) error {
		fired <- count.Add(1)
		return nil
	})

	// First sweep fires for anchor = 10:00.
	m.evaluateFiveHourStarters(t.Context(), g, curNow)
	select {
	case got := <-fired:
		if got != 1 {
			t.Fatalf("first fire count = %d, want 1", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("first 5h starter did not fire")
	}

	// Wait until pending slot clears, then sweep again for the exact same anchor -> must NOT double-fire.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		g.mu.Lock()
		_, stillPending := g.fiveHourPending[fiveHourStarterKey{authID: codexAuth.ID, channel: ""}]
		g.mu.Unlock()
		if !stillPending {
			break
		}
		runtime.Gosched()
	}
	m.evaluateFiveHourStarters(t.Context(), g, curNow.Add(15*time.Minute))
	if count.Load() != 1 {
		t.Fatalf("duplicate sweep for same anchor fired %d times, want 1", count.Load())
	}

	// Next 5h cycle expires 5 hours later (anchor = 15:00) -> must cleanly fire again!
	curNow = curNow.Add(5 * time.Hour)
	if err := m.mutateAuthAvailability(t.Context(), codexAuth.ID, func(auth *Auth, _ time.Time) bool {
		auth.Quota.Signals = codexDualSignals(curNow.Add(19*time.Hour), 20, 10080, curNow, 0, true)
		auth.Quota.ObservedAt = curNow
		return true
	}); err != nil {
		t.Fatal(err)
	}
	m.evaluateFiveHourStarters(t.Context(), g, curNow)
	select {
	case got := <-fired:
		if got != 2 {
			t.Fatalf("second cycle fire count = %d, want 2", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("next 5h cycle starter did not fire")
	}
}

func TestFiveHourStarter_OrganicTrafficSuppressesRescheduleUntilFreshPoll(t *testing.T) {
	antigravityrelay.ResetQuotaForTest()
	t.Cleanup(antigravityrelay.ResetQuotaForTest)

	curNow := time.Date(2026, 12, 25, 10, 1, 0, 0, time.UTC)
	prevReset := curNow.Add(-1 * time.Minute)
	restoreClock := antigravityrelay.SetQuotaClockForTest(func() time.Time { return curNow.Add(-5 * time.Minute) })
	t.Cleanup(restoreClock)

	agAuth := &Auth{
		ID:       "ag-organic-suppress",
		Provider: "antigravity",
		Metadata: map[string]any{"email": "ag-organic-suppress@example.com"},
	}
	m, _, g := newUsageGuardManager(t, "antigravity", "gemini-4-neon-high", agAuth)
	cfg := &config.Config{}
	cfg.Antigravity.Relay.Enabled = true
	cfg.Routing.GeminiWeeklyStarter = "gemini-4-neon-high"
	cfg.Routing.Agy3PWeeklyStarter = "claude-sonnet-5-5-low"
	m.SetConfig(cfg)
	g.ctx = t.Context()
	g.fiveHourNow = func() time.Time { return curNow }
	g.fiveHourRandDur = func(time.Duration) time.Duration { return 20 * time.Minute }
	waitStarted := make(chan struct{}, 2)
	g.starterWait = func(ctx context.Context, _ time.Duration) bool {
		waitStarted <- struct{}{}
		<-ctx.Done()
		return false
	}
	m.usageGuard = g

	var ran atomic.Int32
	m.SetWeeklyHarness(func(_ context.Context, _ *Auth, _ string) error {
		ran.Add(1)
		return nil
	})

	// Capture a stale summary (queried at 09:56) whose gemini-5h expired at 10:00.
	antigravityrelay.CaptureQuota(agAuth.ID, antigravityrelay.MethodRetrieveUserQuotaSummary, []byte(
		`{"groups":[{"displayName":"Gemini","buckets":[{"bucketId":"gemini-weekly","remainingFraction":1.0,"resetTime":"`+curNow.Add(25*time.Hour).Format(time.RFC3339)+`"},{"bucketId":"gemini-5h","remainingFraction":0.0,"resetTime":"`+prevReset.Format(time.RFC3339)+`"}]}]}`,
	))

	// First sweep schedules a synthetic gemini-5h start.
	m.evaluateFiveHourStarterForChannel(t.Context(), g, agAuth, "", curNow)
	select {
	case <-waitStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("initial gemini 5h starter was not scheduled")
	}

	// One minute later, a real user turn succeeds on gemini-4-neon-high.
	curNow = curNow.Add(1 * time.Minute)
	if !m.RecordOrganicFiveHourStart(agAuth.ID, "antigravity", "gemini-4-neon-high", curNow) {
		t.Fatal("expected RecordOrganicFiveHourStart to cancel pending synthetic start")
	}

	// Wait for the cancelled goroutine to clear both pending state and in-memory claim.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		g.mu.Lock()
		_, stillPending := g.fiveHourPending[fiveHourStarterKey{authID: agAuth.ID, channel: ""}]
		_, stillClaimed := g.fiveHourClaimed[fiveHourStarterKey{authID: agAuth.ID, channel: ""}]
		g.mu.Unlock()
		if !stillPending && !stillClaimed {
			break
		}
		runtime.Gosched()
	}

	// Subsequent poll-lag sweeps (summary still stale at 09:56) must NOT reschedule!
	curNow = curNow.Add(2 * time.Minute)
	m.evaluateFiveHourStarterForChannel(t.Context(), g, agAuth, "", curNow)
	g.mu.Lock()
	_, rescheduled := g.fiveHourPending[fiveHourStarterKey{authID: agAuth.ID, channel: ""}]
	g.mu.Unlock()
	if rescheduled {
		t.Fatal("organic inference start must suppress rescheduling while summary poll is still stale")
	}
	if ran.Load() != 0 {
		t.Fatalf("expected 0 synthetic harness runs, got %d", ran.Load())
	}

	// Once 5 hours elapse (next 5h cycle), evaluation may schedule again.
	curNow = curNow.Add(fiveHourWindowDuration)
	m.evaluateFiveHourStarterForChannel(t.Context(), g, agAuth, "", curNow)
	select {
	case <-waitStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("expected scheduling to re-enable after 5h window elapsed")
	}
}

func TestFiveHourStarter_RollingUnstartedWindowPreservesPreviousAnchorAndTriggers(t *testing.T) {
	antigravityrelay.ResetQuotaForTest()
	antigravityrelay.ResetIsolationForTest()
	t.Cleanup(func() {
		antigravityrelay.ResetQuotaForTest()
		antigravityrelay.ResetIsolationForTest()
	})

	curNow := time.Date(2026, 12, 25, 13, 0, 0, 0, time.UTC)
	restoreClock := antigravityrelay.SetQuotaClockForTest(func() time.Time { return curNow })
	t.Cleanup(restoreClock)

	t.Run("antigravity gemini-5h rolling resetTime after expiry triggers anchored start", func(t *testing.T) {
		agAuth := &Auth{
			ID:       "ag-rolling-5h",
			Provider: "antigravity",
			Status:   StatusActive,
			Metadata: map[string]any{"email": "rolling5h@example.com"},
		}
		m, _, g := newUsageGuardManager(t, "antigravity", "gemini-4-neon-high", agAuth)
		cfg := &config.Config{}
		cfg.Antigravity.Relay.Enabled = true
		cfg.Routing.GeminiWeeklyStarter = "gemini-4-neon-high"
		m.SetConfig(cfg)

		g.ctx = t.Context()
		g.fiveHourNow = func() time.Time { return curNow }
		g.fiveHourRandDur = func(span time.Duration) time.Duration { return span / 2 }
		gotDelay := make(chan time.Duration, 1)
		g.starterWait = func(ctx context.Context, d time.Duration) bool {
			gotDelay <- d
			return true
		}
		m.usageGuard = g

		started := make(chan string, 1)
		m.SetWeeklyHarness(func(_ context.Context, a *Auth, model string) error {
			started <- a.ID + "/" + model
			return nil
		})
		antigravityrelay.SetSummaryCallback(m.ObserveGeminiSummary)
		t.Cleanup(func() { antigravityrelay.SetSummaryCallback(nil) })

		prev5hReset := curNow.Add(15 * time.Minute)
		weeklyReset := curNow.Add(25 * time.Hour)
		// 1. Observe active gemini-5h window before expiry so anchor (prev5hReset) is recorded.
		antigravityrelay.CaptureQuota(agAuth.ID, antigravityrelay.MethodRetrieveUserQuotaSummary, []byte(
			`{"groups":[{"displayName":"Gemini","buckets":[{"bucketId":"gemini-weekly","remainingFraction":0.95,"resetTime":"`+weeklyReset.Format(time.RFC3339)+`"},{"bucketId":"gemini-5h","remainingFraction":0.80,"resetTime":"`+prev5hReset.Format(time.RFC3339)+`"}]}]}`,
		))

		// 2. 10 minutes after prev5hReset, Google reports remainingFraction=1 and rolling resetTime=now+5h.
		curNow = prev5hReset.Add(10 * time.Minute)
		antigravityrelay.CaptureQuota(agAuth.ID, antigravityrelay.MethodRetrieveUserQuotaSummary, []byte(
			`{"groups":[{"displayName":"Gemini","buckets":[{"bucketId":"gemini-weekly","remainingFraction":0.95,"resetTime":"`+weeklyReset.Format(time.RFC3339)+`"},{"bucketId":"gemini-5h","remainingFraction":1,"resetTime":"`+curNow.Add(fiveHourWindowDuration).Format(time.RFC3339)+`"}]}]}`,
		))

		// Remaining anchor window is [prev5hReset+10m, prev5hReset+40m] = 30m, midpoint = 15m.
		select {
		case d := <-gotDelay:
			if d != 15*time.Minute {
				t.Fatalf("anchored delay = %v, want 15m (from preserved T_reset anchor)", d)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("rolling unstarted gemini-5h did not schedule last-resort 5h starter")
		}
		select {
		case got := <-started:
			if got != "ag-rolling-5h/gemini-4-neon-high" {
				t.Fatalf("started = %q, want ag-rolling-5h/gemini-4-neon-high", got)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("rolling unstarted gemini-5h starter did not run")
		}
	})

	t.Run("codex 5h rolling reset_at at 0% used is treated as unstarted", func(t *testing.T) {
		now := time.Date(2026, 12, 25, 14, 0, 0, 0, time.UTC)
		a := &Auth{
			ID:       "codex-rolling-5h",
			Provider: "codex",
			Status:   StatusActive,
			Quota: QuotaState{
				ObservedAt: now,
				Signals:    codexDualSignals(now.Add(24*time.Hour), 5, 10080, now.Add(fiveHourWindowDuration), 0, true),
			},
		}
		snap, _, ok := budgetWindowSnapshotForAuth(a, "", now)
		if !ok || !snap.HasFiveHour || snap.FiveHourRunning {
			t.Fatalf("codex 0%%-used +5h rolling reset must report FiveHourRunning=false: ok=%v snap=%+v", ok, snap)
		}
		if !needsLastResortFiveHourStart(snap, defaultWeeklyPerFiveHourAlpha, now) {
			t.Fatalf("expected tight codex account with rolling unstarted 5h to trigger last-resort starter: %+v", snap)
		}
	})
}
