package auth

import (
	"context"
	"errors"
	"net/http"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/antigravityrelay"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/kvstore"
	ex "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

func TestWeeklyJitter(t *testing.T) {
	for base, spread := range map[time.Duration]time.Duration{usageGuardInterval: time.Minute, usageRecoveryInterval: 7 * time.Minute, lapsedSubscriptionInterval: 0} {
		for range 500 {
			d := jitterUsage(base)
			if d < base-spread || d > base+spread || d%time.Millisecond != 0 {
				t.Fatal(d)
			}
		}
	}
	now := time.Now()
	a := &Auth{ID: "a", Provider: "codex"}
	calls := 0
	g := &usageGuard{jitter: func(base time.Duration) time.Duration { calls++; return base + 321*time.Millisecond }}
	if g.usageCheckDue(a, now) || g.usageCheckDue(a, now.Add(15*time.Minute)) || !g.usageCheckDue(a, now.Add(15*time.Minute+321*time.Millisecond)) || calls != 1 {
		t.Fatal("unstable deadline")
	}
}

func TestWeeklyTransitions(t *testing.T) {
	now := time.Now()
	if weeklyReset(weeklyReading{}, weeklyReading{}, now) || weeklyReset(weeklyReading{Used: 50}, weeklyReading{Used: 49}, now) {
		t.Fatal("false reset")
	}
	// Mid-window quota refill keeping the same future reset timestamp must not start.
	sameReset := now.Add(37 * time.Hour).Unix()
	if weeklyReset(weeklyReading{Used: 65, Reset: sameReset}, weeklyReading{Used: 0, Reset: sameReset}, now) {
		t.Fatal("mid-window quota refill with unchanged reset timestamp should not trigger starter")
	}
	// Rolling unstarted Codex timestamp at 0% used must not start.
	if weeklyReset(weeklyReading{Used: 0, Reset: now.Add(7 * 24 * time.Hour).Unix()}, weeklyReading{Used: 0, Reset: now.Add(7*24*time.Hour + 15*time.Minute).Unix()}, now) {
		t.Fatal("rolling unstarted timestamp at 0% used should not trigger starter")
	}
	// Running weekly window expiring at 0% used into an unstarted bucket must start.
	if !weeklyReset(weeklyReading{Used: 0, Reset: now.Add(-time.Minute).Unix()}, weeklyReading{Used: 0, Reset: 0}, now) {
		t.Fatal("missed weekly reset after 0%-used running window expired")
	}
	for _, next := range []weeklyReading{{}, {Reset: now.Add(7 * 24 * time.Hour).Unix()}} {
		if !weeklyReset(weeklyReading{Used: 78, Reset: now.Add(time.Hour).Unix()}, next, now) {
			t.Fatal("missed early reset")
		}
	}
	for _, raw := range []string{`{"rate_limit":{"secondary_window":{"used_percent":0,"limit_window_seconds":2592000}}}`, `{"rate_limit":{"secondary_window":{"used_percent":0}}}`} {
		o, err := parseUsageObservation("codex", []byte(raw))
		if err != nil || o.week != nil {
			t.Fatal("ambiguous month or window accepted")
		}
	}
}

type weeklyExecutor struct {
	*bankedExecutor
	calls     atomic.Int32
	bootstrap bool
}

func (e *weeklyExecutor) Execute(ctx context.Context, a *Auth, r ex.Request, o ex.Options) (ex.Response, error) {
	if e.calls.Add(1) == 1 {
		return ex.Response{}, streamQuotaError{customStatusError: customStatusError{code: http.StatusTooManyRequests, msg: "usage_limit_reached"}, credentialScoped: true}
	}
	return ex.Response{Payload: []byte("ok")}, nil
}
func (e *weeklyExecutor) ExecuteStream(ctx context.Context, a *Auth, r ex.Request, o ex.Options) (*ex.StreamResult, error) {
	resp, err := e.Execute(ctx, a, r, o)
	if err != nil && !e.bootstrap {
		return nil, err
	}
	ch := make(chan ex.StreamChunk, 1)
	ch <- ex.StreamChunk{Payload: resp.Payload, Err: err}
	close(ch)
	return &ex.StreamResult{Chunks: ch}, nil
}
func TestWeeklyTransparentReset(t *testing.T) {
	if err := kvstore.ConfigureLocal(true, filepath.Join(t.TempDir(), "state.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := kvstore.ShutdownLocal(); err != nil {
			t.Error(err)
		}
	})
	for _, path := range []string{"execute", "stream", "bootstrap"} {
		t.Run(path, func(t *testing.T) {
			ctx := t.Context()
			a := &Auth{ID: path, Provider: "codex", Metadata: map[string]any{"account_id": path}}
			m, base, g := newUsageGuardManager(t, "codex", "gpt", a)
			cfg := &config.Config{}
			cfg.Routing.CodexWeeklyStarter = "gpt-6.3-astra"
			m.SetConfig(cfg)
			e := &weeklyExecutor{bankedExecutor: &bankedExecutor{usageGuardExecutor: base, status: `{"rate_limit":{"limit_reached":true,"primary_window":{"used_percent":100,"limit_window_seconds":604800}}}`, answer: `{"code":"reset"}`}, bootstrap: path == "bootstrap"}
			m.RegisterExecutor(e)
			a, _ = m.GetByID(path)
			if _, err := m.ConfigureBankedReset(ctx, a, &BankedResetPlan{Grants: []string{"codex_rate_limits"}}); err != nil {
				t.Fatal(err)
			}
			g.ctx = ctx
			m.usageGuard = g
			m.recordWeek(ctx, a, weeklyReading{Used: 98})
			req := ex.Request{Model: "gpt", Payload: []byte("{}")}
			if path == "execute" {
				out, err := m.Execute(ctx, []string{"codex"}, req, ex.Options{})
				if err != nil || string(out.Payload) != "ok" {
					t.Fatalf("execute %v", err)
				}
			} else {
				out, err := m.ExecuteStream(ctx, []string{"codex"}, req, ex.Options{Stream: true})
				if err != nil {
					t.Fatal(err)
				}
				var got string
				for chunk := range out.Chunks {
					if chunk.Err != nil {
						t.Fatal(chunk.Err)
					}
					got += string(chunk.Payload)
				}
				if got != "ok" {
					t.Fatal(got)
				}
			}
			if e.posts.Load() != 1 || e.calls.Load() != 2 || m.recordWeek(ctx, a, weeklyReading{}) {
				t.Fatal("unexpected claim, replay or starter")
			}
		})
	}
}

func TestWeeklyConcurrentClients(t *testing.T) {
	if err := kvstore.ConfigureLocal(true, filepath.Join(t.TempDir(), "state.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := kvstore.ShutdownLocal(); err != nil {
			t.Error(err)
		}
	})
	ctx := t.Context()
	a := &Auth{ID: "weekly-many", Provider: "codex", Metadata: map[string]any{"account_id": "weekly-many"}}
	m, base, g := newUsageGuardManager(t, "codex", "gpt", a)
	a, _ = m.GetByID(a.ID)
	entered, release := make(chan struct{}), make(chan struct{})
	e := &bankedExecutor{usageGuardExecutor: base, status: `{"rate_limit":{"limit_reached":true,"secondary_window":{"used_percent":100,"limit_window_seconds":604800}}}`, answer: `{"code":"reset"}`, before: func() { close(entered); <-release }}
	m.RegisterExecutor(e)
	if _, err := m.ConfigureBankedReset(ctx, a, &BankedResetPlan{Grants: []string{"codex_rate_limits"}}); err != nil {
		t.Fatal(err)
	}
	g.ctx = ctx
	m.usageGuard = g
	started := time.Now()
	quota := streamQuotaError{customStatusError: customStatusError{code: 429, msg: "usage_limit_reached"}, credentialScoped: true}
	answered := make(chan bool, 12)
	for range 12 {
		go func() { answered <- m.retryAfterReset(ctx, a, quota, started) }()
	}
	<-entered
	cancelCtx, cancel := context.WithCancel(ctx)
	cancel()
	if m.retryAfterReset(cancelCtx, a, quota, started) {
		t.Fatal("cancelled request retried")
	}
	close(release)
	for range 12 {
		if !<-answered {
			t.Fatal("caller missed shared reset")
		}
	}
	if e.posts.Load() != 1 {
		t.Fatal("multiple claims")
	}
}

func TestWeeklyStarterAfterFreshReset(t *testing.T) {
	if err := kvstore.ConfigureLocal(true, filepath.Join(t.TempDir(), "state.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := kvstore.ShutdownLocal(); err != nil {
			t.Error(err)
		}
	})
	ctx := t.Context()
	a := &Auth{ID: "weekly", Provider: "codex", Metadata: map[string]any{"account_id": "weekly"}}
	m, _, g := newUsageGuardManager(t, "codex", "gpt-6.3-astra", a)
	a, _ = m.GetByID(a.ID)
	cfg := &config.Config{}
	cfg.Routing.CodexWeeklyStarter = "gpt-6.3-astra"
	m.SetConfig(cfg)
	calls := make(chan string, 2)
	m.SetWeeklyHarness(func(_ context.Context, a *Auth, model string) error { calls <- a.ID + "/" + model; return nil })
	g.ctx = ctx
	m.observeWeek(ctx, g, a, weeklyReading{Used: 99})
	m.observeWeek(ctx, g, a, weeklyReading{})
	select {
	case got := <-calls:
		if got != "weekly/gpt-6.3-astra" {
			t.Fatal(got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no starter")
	}
	if m.recordWeek(ctx, a, weeklyReading{}) {
		t.Fatal("duplicate reset")
	}
}

func TestWeeklyAGYUsesSharedBucket(t *testing.T) {
	if err := kvstore.ConfigureLocal(true, filepath.Join(t.TempDir(), "state.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := kvstore.ShutdownLocal(); err != nil {
			t.Error(err)
		}
	})
	cfg, err := config.ParseConfigBytes([]byte("config-version: 8\nrouting:\n  agy-usage-polling: true\n  gemini-weekly-starter: gemini-4-neon-high\n  codex-weekly-starter: gpt-6.3-astra\n"))
	if err != nil || !cfg.Routing.AgyUsagePolling || cfg.Routing.CodexWeeklyStarter != "gpt-6.3-astra" {
		t.Fatalf("routing config: %v", err)
	}
	cfg.Antigravity.Relay.Enabled = true
	a := &Auth{ID: "weekly-agy", Provider: "antigravity", Metadata: map[string]any{"email": "weekly@example.com"}}
	m, _, g := newUsageGuardManager(t, "antigravity", "gemini-4-neon-high", a)
	m.SetConfig(cfg)
	g.ctx = t.Context()
	m.usageGuard = g
	calls := make(chan string, 4)
	m.SetWeeklyHarness(func(_ context.Context, a *Auth, model string) error { calls <- a.ID + "/" + model; return nil })
	antigravityrelay.ResetQuotaForTest()
	t.Cleanup(antigravityrelay.ResetQuotaForTest)
	antigravityrelay.SetSummaryCallback(m.ObserveGeminiSummary)
	for _, raw := range []string{
		`{"buckets":[{"bucketId":"gemini-weekly","remainingFraction":0.2,"resetTime":"2030-01-01T00:00:00Z"}]}`,
		`{"buckets":[{"bucketId":"gemini-5h","remainingFraction":1,"resetTime":"1970-01-01T00:00:00Z"}]}`,
		`{"buckets":[{"bucketId":"gemini-weekly","remainingFraction":1,"resetTime":"1970-01-01T00:00:00Z"}]}`,
	} {
		antigravityrelay.CaptureQuota(a.ID, antigravityrelay.MethodRetrieveUserQuotaSummary, []byte(raw))
	}
	select {
	case got := <-calls:
		if got != "weekly-agy/gemini-4-neon-high" {
			t.Fatal(got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no Gemini starter")
	}
}

func TestWeeklyAGY3PBucketWithNilReset(t *testing.T) {
	if err := kvstore.ConfigureLocal(true, filepath.Join(t.TempDir(), "state.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := kvstore.ShutdownLocal(); err != nil {
			t.Error(err)
		}
	})
	cfg, err := config.ParseConfigBytes([]byte("config-version: 8\nrouting:\n  agy-3p-weekly-starter: claude-sonnet-5-5-low\n"))
	if err != nil || cfg.Routing.Agy3PWeeklyStarter != "claude-sonnet-5-5-low" {
		t.Fatalf("routing config: %v", err)
	}
	cfg.Antigravity.Relay.Enabled = true
	a := &Auth{ID: "weekly-agy-3p", Provider: "antigravity", Metadata: map[string]any{"email": "weekly3p@example.com"}}
	m, _, g := newUsageGuardManager(t, "antigravity", "claude-sonnet-5-5-low", a)
	m.SetConfig(cfg)
	g.ctx = t.Context()
	m.usageGuard = g
	if !m.agyUsageEnabled(a) {
		t.Fatal("expected agy-3p-weekly-starter to enable AGY usage polling")
	}
	calls := make(chan string, 4)
	m.SetWeeklyHarness(func(_ context.Context, a *Auth, model string) error { calls <- a.ID + "/" + model; return nil })
	antigravityrelay.ResetQuotaForTest()
	t.Cleanup(antigravityrelay.ResetQuotaForTest)
	antigravityrelay.SetSummaryCallback(m.ObserveGeminiSummary)
	for _, raw := range []string{
		`{"groups":[{"displayName":"Claude and GPT models","buckets":[{"bucketId":"3p-weekly","remainingFraction":0,"resetTime":"2030-01-01T00:00:00Z"},{"bucketId":"3p-5h","remainingFraction":1,"disabled":true}]}]}`,
		`{"groups":[{"displayName":"Claude and GPT models","buckets":[{"bucketId":"3p-weekly","remainingFraction":0,"resetTime":"2030-01-01T00:00:00Z"},{"bucketId":"3p-5h","remainingFraction":1}]}]}`,
		`{"groups":[{"displayName":"Claude and GPT models","buckets":[{"bucketId":"3p-weekly","remainingFraction":1},{"bucketId":"3p-5h","remainingFraction":1}]}]}`,
		`{"groups":[{"displayName":"Claude and GPT models","buckets":[{"bucketId":"3p-weekly","remainingFraction":1},{"bucketId":"3p-5h","remainingFraction":1}]}]}`,
	} {
		antigravityrelay.CaptureQuota(a.ID, antigravityrelay.MethodRetrieveUserQuotaSummary, []byte(raw))
	}
	select {
	case got := <-calls:
		if got != "weekly-agy-3p/claude-sonnet-5-5-low" {
			t.Fatal(got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no 3p weekly starter")
	}
	select {
	case extra := <-calls:
		t.Fatalf("unexpected duplicate starter: %s", extra)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestWeeklyAGYChannelsIndependent(t *testing.T) {
	if err := kvstore.ConfigureLocal(true, filepath.Join(t.TempDir(), "state.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := kvstore.ShutdownLocal(); err != nil {
			t.Error(err)
		}
	})
	cfg, err := config.ParseConfigBytes([]byte("config-version: 8\nrouting:\n  gemini-weekly-starter: gemini-4-neon-high\n  agy-3p-weekly-starter: claude-sonnet-5-5-low\n"))
	if err != nil {
		t.Fatalf("routing config: %v", err)
	}
	cfg.Antigravity.Relay.Enabled = true
	a := &Auth{ID: "weekly-agy-both", Provider: "antigravity", Metadata: map[string]any{"email": "both@example.com"}}
	m, _, g := newUsageGuardManager(t, "antigravity", "gemini-4-neon-high", a)
	m.SetConfig(cfg)
	g.ctx = t.Context()
	m.usageGuard = g
	calls := make(chan string, 4)
	m.SetWeeklyHarness(func(_ context.Context, a *Auth, model string) error { calls <- a.ID + "/" + model; return nil })
	antigravityrelay.ResetQuotaForTest()
	t.Cleanup(antigravityrelay.ResetQuotaForTest)
	antigravityrelay.SetSummaryCallback(m.ObserveGeminiSummary)
	for _, raw := range []string{
		`{"groups":[{"displayName":"Gemini Models","buckets":[{"bucketId":"gemini-weekly","remainingFraction":0.4,"resetTime":"2030-01-01T00:00:00Z"}]},{"displayName":"Claude and GPT models","buckets":[{"bucketId":"3p-weekly","remainingFraction":0.3,"resetTime":"2030-01-02T00:00:00Z"}]}]}`,
		`{"groups":[{"displayName":"Gemini Models","buckets":[{"bucketId":"gemini-weekly","remainingFraction":1,"resetTime":"2030-01-08T00:00:00Z"}]},{"displayName":"Claude and GPT models","buckets":[{"bucketId":"3p-weekly","remainingFraction":1}]}]}`,
	} {
		antigravityrelay.CaptureQuota(a.ID, antigravityrelay.MethodRetrieveUserQuotaSummary, []byte(raw))
	}
	got := map[string]bool{}
	for range 2 {
		select {
		case c := <-calls:
			got[c] = true
		case <-time.After(5 * time.Second):
			t.Fatalf("expected both channels to trigger, got %v", got)
		}
	}
	if !got["weekly-agy-both/gemini-4-neon-high"] || !got["weekly-agy-both/claude-sonnet-5-5-low"] {
		t.Fatalf("unexpected channel triggers: %v", got)
	}
}

func TestWeeklyStarterJitterBoundsAndPrecision(t *testing.T) {
	const maxDelay = time.Duration(weeklyStarterMaxJitterMS) * time.Millisecond
	const halfDelay = maxDelay / 2
	seenLow := false
	seenHigh := false
	seenSubSecond := false
	seenSubMillisecond := false
	distinct := make(map[time.Duration]struct{})
	for range 2000 {
		d := weeklyStarterJitter()
		if d < 0 || d > maxDelay {
			t.Fatalf("weeklyStarterJitter() = %v, want within [0, %v]", d, maxDelay)
		}
		if d%starterJitterGranularity != 0 {
			t.Fatalf("weeklyStarterJitter() = %v, want %v granularity", d, starterJitterGranularity)
		}
		if d < halfDelay {
			seenLow = true
		} else {
			seenHigh = true
		}
		if d%time.Second != 0 {
			seenSubSecond = true
		}
		if d%time.Millisecond != 0 {
			seenSubMillisecond = true
		}
		distinct[d] = struct{}{}
	}
	if !seenLow || !seenHigh || !seenSubSecond || !seenSubMillisecond || len(distinct) < 100 {
		t.Fatalf("unexpected jitter distribution: low=%v high=%v subSecond=%v subMs=%v distinct=%d", seenLow, seenHigh, seenSubSecond, seenSubMillisecond, len(distinct))
	}
}

func TestWeeklyStarterJitterAppliedAndCancellable(t *testing.T) {
	if err := kvstore.ConfigureLocal(true, filepath.Join(t.TempDir(), "state.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := kvstore.ShutdownLocal(); err != nil {
			t.Error(err)
		}
	})

	t.Run("delays weekly starter until wait completes", func(t *testing.T) {
		ctx := t.Context()
		a := &Auth{ID: "weekly-jitter", Provider: "antigravity", Metadata: map[string]any{"email": "jitter@example.com"}}
		m, _, g := newUsageGuardManager(t, "antigravity", "gemini-4-neon-high", a)
		a, _ = m.GetByID(a.ID)
		cfg := &config.Config{}
		cfg.Antigravity.Relay.Enabled = true
		cfg.Routing.GeminiWeeklyStarter = "gemini-4-neon-high"
		m.SetConfig(cfg)

		const wantDelay = 47_123 * time.Millisecond
		waitEntered := make(chan time.Duration, 1)
		releaseWait := make(chan struct{})
		g.starterJitter = func() time.Duration { return wantDelay }
		g.starterWait = func(waitCtx context.Context, d time.Duration) bool {
			waitEntered <- d
			select {
			case <-waitCtx.Done():
				return false
			case <-releaseWait:
				return true
			}
		}

		calls := make(chan string, 1)
		m.SetWeeklyHarness(func(_ context.Context, authObj *Auth, model string) error {
			calls <- authObj.ID + "/" + model
			return nil
		})
		m.observeWeek(ctx, g, a, weeklyReading{Used: 50})
		m.observeWeek(ctx, g, a, weeklyReading{})

		select {
		case gotDelay := <-waitEntered:
			if gotDelay != wantDelay {
				t.Fatalf("wait delay = %v, want %v", gotDelay, wantDelay)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("weekly starter did not wait for jitter")
		}

		select {
		case got := <-calls:
			t.Fatalf("weekly starter ran before jitter elapsed: %s", got)
		default:
		}

		close(releaseWait)
		select {
		case got := <-calls:
			if got != "weekly-jitter/gemini-4-neon-high" {
				t.Fatalf("starter call = %q, want weekly-jitter/gemini-4-neon-high", got)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("weekly starter did not run after jitter wait released")
		}
	})

	t.Run("cancelling context aborts during jitter wait", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		a := &Auth{ID: "weekly-cancel", Provider: "antigravity", Metadata: map[string]any{"email": "cancel@example.com"}}
		m, _, g := newUsageGuardManager(t, "antigravity", "gemini-4-neon-high", a)
		a, _ = m.GetByID(a.ID)
		cfg := &config.Config{}
		cfg.Antigravity.Relay.Enabled = true
		cfg.Routing.GeminiWeeklyStarter = "gemini-4-neon-high"
		m.SetConfig(cfg)

		waitEntered := make(chan struct{})
		waitDone := make(chan bool, 1)
		g.starterJitter = func() time.Duration { return 90_000 * time.Millisecond }
		g.starterWait = func(waitCtx context.Context, d time.Duration) bool {
			close(waitEntered)
			ok := waitWeeklyStarterDelay(waitCtx, d)
			waitDone <- ok
			return ok
		}

		var ran atomic.Int32
		m.SetWeeklyHarness(func(_ context.Context, _ *Auth, _ string) error {
			ran.Add(1)
			return nil
		})
		m.observeWeek(ctx, g, a, weeklyReading{Used: 50})
		m.observeWeek(ctx, g, a, weeklyReading{})

		select {
		case <-waitEntered:
		case <-time.After(5 * time.Second):
			t.Fatal("weekly starter did not enter wait")
		}
		cancel()

		select {
		case ok := <-waitDone:
			if ok {
				t.Fatal("expected cancelled waitWeeklyStarterDelay to return false")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("waitWeeklyStarterDelay did not return promptly on context cancel")
		}
		if ran.Load() != 0 {
			t.Fatalf("weekly starter ran despite cancelled context: %d", ran.Load())
		}
	})

	t.Run("usage poll skips weekly starter jitter", func(t *testing.T) {
		ctx := t.Context()
		a := &Auth{ID: "weekly-usage-poll", Provider: "antigravity", Metadata: map[string]any{"email": "poll@example.com"}}
		m, _, g := newUsageGuardManager(t, "antigravity", "gemini-4-neon-high", a)
		a, _ = m.GetByID(a.ID)
		cfg := &config.Config{}
		cfg.Antigravity.Relay.Enabled = true
		cfg.Routing.AgyUsagePolling = true
		m.SetConfig(cfg)

		var jitterCalls atomic.Int32
		g.starterJitter = func() time.Duration {
			jitterCalls.Add(1)
			return 60 * time.Second
		}
		calls := make(chan string, 1)
		m.SetWeeklyHarness(func(_ context.Context, authObj *Auth, model string) error {
			calls <- authObj.ID + "/" + model
			return nil
		})

		m.runWeeklyHarness(ctx, g, a, true)
		select {
		case got := <-calls:
			if got != "weekly-usage-poll/" {
				t.Fatalf("usage poll call = %q, want weekly-usage-poll/", got)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("usage poll did not run immediately")
		}
		if jitterCalls.Load() != 0 {
			t.Fatalf("expected usage poll not to call starterJitter, got %d", jitterCalls.Load())
		}
	})
}

func TestWeeklyAGY3PStalePastResetTimeStillTriggers(t *testing.T) {
	if err := kvstore.ConfigureLocal(true, filepath.Join(t.TempDir(), "state.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := kvstore.ShutdownLocal(); err != nil {
			t.Error(err)
		}
	})
	cfg := &config.Config{}
	cfg.Antigravity.Relay.Enabled = true
	cfg.Routing.Agy3PWeeklyStarter = "claude-sonnet-5-5-low"

	a := &Auth{ID: "weekly-agy-3p-past-reset", Provider: "antigravity", Metadata: map[string]any{"email": "pastreset@example.com"}}
	m, _, g := newUsageGuardManager(t, "antigravity", "claude-sonnet-5-5-low", a)
	m.SetConfig(cfg)
	g.ctx = t.Context()
	g.starterJitter = func() time.Duration { return 0 }
	m.usageGuard = g

	calls := make(chan string, 2)
	m.SetWeeklyHarness(func(_ context.Context, authObj *Auth, model string) error {
		calls <- authObj.ID + "/" + model
		return nil
	})
	antigravityrelay.ResetQuotaForTest()
	t.Cleanup(antigravityrelay.ResetQuotaForTest)
	antigravityrelay.SetSummaryCallback(m.ObserveGeminiSummary)

	pastReset := time.Now().Add(-5 * time.Minute).UTC().Format(time.RFC3339)
	// First poll sees exhausted 3p-weekly with its reset time; second poll sees
	// remainingFraction=1 while Google still echoes the now-elapsed resetTime.
	antigravityrelay.CaptureQuota(a.ID, antigravityrelay.MethodRetrieveUserQuotaSummary,
		[]byte(`{"groups":[{"displayName":"Claude and GPT models","buckets":[{"bucketId":"3p-weekly","remainingFraction":0,"resetTime":"`+pastReset+`"}]}]}`))
	antigravityrelay.CaptureQuota(a.ID, antigravityrelay.MethodRetrieveUserQuotaSummary,
		[]byte(`{"groups":[{"displayName":"Claude and GPT models","buckets":[{"bucketId":"3p-weekly","remainingFraction":1,"resetTime":"`+pastReset+`"}]}]}`))

	select {
	case got := <-calls:
		if got != "weekly-agy-3p-past-reset/claude-sonnet-5-5-low" {
			t.Fatalf("starter call = %q, want weekly-agy-3p-past-reset/claude-sonnet-5-5-low", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("stale past resetTime at 0% used prevented 3p-weekly starter from running")
	}
}

func TestWeeklyAGY3PMidWeekRefillThenResetTriggersStarter(t *testing.T) {
	if err := kvstore.ConfigureLocal(true, filepath.Join(t.TempDir(), "state.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := kvstore.ShutdownLocal(); err != nil {
			t.Error(err)
		}
	})
	cfg := &config.Config{}
	cfg.Antigravity.Relay.Enabled = true
	cfg.Routing.Agy3PWeeklyStarter = "claude-sonnet-5-5-low"

	var clockMu sync.Mutex
	curNow := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	getNow := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curNow
	}
	advanceNow := func(d time.Duration) {
		clockMu.Lock()
		curNow = curNow.Add(d)
		clockMu.Unlock()
	}
	restoreClock := antigravityrelay.SetQuotaClockForTest(getNow)
	t.Cleanup(restoreClock)

	a := &Auth{ID: "weekly-agy-3p-refill", Provider: "antigravity", Metadata: map[string]any{"email": "refill3p@example.com"}}
	m, _, g := newUsageGuardManager(t, "antigravity", "claude-sonnet-5-5-low", a)
	m.SetConfig(cfg)
	g.ctx = t.Context()
	g.fiveHourNow = getNow
	g.starterJitter = func() time.Duration { return 0 }
	m.usageGuard = g

	calls := make(chan string, 4)
	m.SetWeeklyHarness(func(_ context.Context, authObj *Auth, model string) error {
		calls <- authObj.ID + "/" + model
		return nil
	})
	antigravityrelay.ResetQuotaForTest()
	t.Cleanup(antigravityrelay.ResetQuotaForTest)
	antigravityrelay.SetSummaryCallback(m.ObserveGeminiSummary)

	resetAt := getNow().Add(37 * time.Hour).UTC().Format(time.RFC3339)
	// 1. Running weekly window with partial usage.
	antigravityrelay.CaptureQuota(a.ID, antigravityrelay.MethodRetrieveUserQuotaSummary,
		[]byte(`{"groups":[{"displayName":"Claude and GPT models","buckets":[{"bucketId":"3p-weekly","remainingFraction":0.4,"resetTime":"`+resetAt+`"}]}]}`))
	// 2. Mid-week global quota refill resets remainingFraction to 1.0 without moving resetTime.
	advanceNow(time.Hour)
	antigravityrelay.CaptureQuota(a.ID, antigravityrelay.MethodRetrieveUserQuotaSummary,
		[]byte(`{"groups":[{"displayName":"Claude and GPT models","buckets":[{"bucketId":"3p-weekly","remainingFraction":1,"resetTime":"`+resetAt+`"}]}]}`))
	if _, busy := g.jobs.Load(a.ID + "/claude-sonnet-5-5-low"); busy {
		t.Fatal("mid-week refill with unchanged resetTime started weekly harness")
	}
	select {
	case got := <-calls:
		t.Fatalf("unexpected starter during mid-week refill: %s", got)
	default:
	}

	// 3. Real weekly boundary expires: resetTime clears to null while remainingFraction stays 1.0.
	advanceNow(36*time.Hour + 5*time.Minute)
	antigravityrelay.CaptureQuota(a.ID, antigravityrelay.MethodRetrieveUserQuotaSummary,
		[]byte(`{"groups":[{"displayName":"Claude and GPT models","buckets":[{"bucketId":"3p-weekly","remainingFraction":1}]}]}`))
	select {
	case got := <-calls:
		if got != "weekly-agy-3p-refill/claude-sonnet-5-5-low" {
			t.Fatalf("starter call = %q, want weekly-agy-3p-refill/claude-sonnet-5-5-low", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("3p-weekly starter did not run when running window expired at 0% used after mid-week refill")
	}

	// 4. Subsequent unstarted poll must not duplicate-trigger.
	advanceNow(15 * time.Minute)
	antigravityrelay.CaptureQuota(a.ID, antigravityrelay.MethodRetrieveUserQuotaSummary,
		[]byte(`{"groups":[{"displayName":"Claude and GPT models","buckets":[{"bucketId":"3p-weekly","remainingFraction":1}]}]}`))
	if _, busy := g.jobs.Load(a.ID + "/claude-sonnet-5-5-low"); busy {
		t.Fatal("duplicate starter launched on subsequent unstarted poll")
	}
	select {
	case extra := <-calls:
		t.Fatalf("unexpected duplicate starter: %s", extra)
	default:
	}
}

func TestWeeklyStarterRollbackOnFailureAndJitterCancel(t *testing.T) {
	if err := kvstore.ConfigureLocal(true, filepath.Join(t.TempDir(), "state.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := kvstore.ShutdownLocal(); err != nil {
			t.Error(err)
		}
	})

	t.Run("retries on next poll after transient CLI failure", func(t *testing.T) {
		ctx := t.Context()
		a := &Auth{ID: "weekly-retry-fail", Provider: "antigravity", Metadata: map[string]any{"email": "retryfail@example.com"}}
		m, _, g := newUsageGuardManager(t, "antigravity", "claude-sonnet-5-5-low", a)
		a, _ = m.GetByID(a.ID)
		cfg := &config.Config{}
		cfg.Antigravity.Relay.Enabled = true
		cfg.Routing.Agy3PWeeklyStarter = "claude-sonnet-5-5-low"
		m.SetConfig(cfg)
		g.starterJitter = func() time.Duration { return 0 }

		var attempts atomic.Int32
		done := make(chan int32, 2)
		m.SetWeeklyHarness(func(_ context.Context, _ *Auth, _ string) error {
			n := attempts.Add(1)
			done <- n
			if n == 1 {
				return errors.New("transient CLI failure")
			}
			return nil
		})

		m.observeWeekChannel(ctx, g, a, agy3PWeeklyChannel, weeklyReading{Used: 100})
		m.observeWeekChannel(ctx, g, a, agy3PWeeklyChannel, weeklyReading{Used: 0})
		if got := <-done; got != 1 {
			t.Fatalf("first attempt = %d, want 1", got)
		}
		// Wait until the failed goroutine rolls back KV and releases its job slot.
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if _, busy := g.jobs.Load(a.ID + "/claude-sonnet-5-5-low"); !busy {
				break
			}
			runtime.Gosched()
		}
		// Next quota observation still sees Used=0 and retries the starter.
		m.observeWeekChannel(ctx, g, a, agy3PWeeklyChannel, weeklyReading{Used: 0})
		select {
		case got := <-done:
			if got != 2 {
				t.Fatalf("second attempt = %d, want 2", got)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("weekly starter did not retry after KV rollback on CLI failure")
		}
	})

	t.Run("routine OAuth refresh during jitter does not abort starter", func(t *testing.T) {
		ctx := t.Context()
		a := &Auth{ID: "weekly-oauth-refresh", Provider: "antigravity", Metadata: map[string]any{"email": "oauthrefresh@example.com"}}
		m, _, g := newUsageGuardManager(t, "antigravity", "claude-sonnet-5-5-low", a)
		a, _ = m.GetByID(a.ID)
		cfg := &config.Config{}
		cfg.Antigravity.Relay.Enabled = true
		cfg.Routing.Agy3PWeeklyStarter = "claude-sonnet-5-5-low"
		m.SetConfig(cfg)

		waitEntered := make(chan struct{})
		releaseWait := make(chan struct{})
		g.starterJitter = func() time.Duration { return 15_000 * time.Millisecond }
		g.starterWait = func(waitCtx context.Context, _ time.Duration) bool {
			close(waitEntered)
			select {
			case <-waitCtx.Done():
				return false
			case <-releaseWait:
				return true
			}
		}

		gotVersion := make(chan uint64, 1)
		m.SetWeeklyHarness(func(_ context.Context, authObj *Auth, _ string) error {
			gotVersion <- authObj.CredentialVersion
			return nil
		})

		m.observeWeekChannel(ctx, g, a, agy3PWeeklyChannel, weeklyReading{Used: 80})
		m.observeWeekChannel(ctx, g, a, agy3PWeeklyChannel, weeklyReading{Used: 0})

		<-waitEntered
		// Simulate a routine 30-minute OAuth token refresh bumping CredentialVersion.
		m.mu.Lock()
		m.auths[a.ID].CredentialVersion++
		wantVersion := m.auths[a.ID].CredentialVersion
		m.mu.Unlock()
		close(releaseWait)

		select {
		case v := <-gotVersion:
			if v != wantVersion {
				t.Fatalf("starter ran with CredentialVersion=%d, want refreshed %d", v, wantVersion)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("routine OAuth refresh during jitter aborted weekly starter")
		}
	})
}

func TestWeeklyAGY3PUnstartedInitialDiscoveryAndStuckKVRecovery(t *testing.T) {
	if err := kvstore.ConfigureLocal(true, filepath.Join(t.TempDir(), "state.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := kvstore.ShutdownLocal(); err != nil {
			t.Error(err)
		}
	})

	var clockMu sync.Mutex
	curNow := time.Date(2026, 12, 26, 19, 0, 0, 0, time.UTC)
	getNow := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curNow
	}
	advanceNow := func(d time.Duration) {
		clockMu.Lock()
		curNow = curNow.Add(d)
		clockMu.Unlock()
	}
	restoreClock := antigravityrelay.SetQuotaClockForTest(getNow)
	t.Cleanup(restoreClock)

	cfg := &config.Config{}
	cfg.Antigravity.Relay.Enabled = true
	cfg.Routing.Agy3PWeeklyStarter = "claude-sonnet-5-5-low"

	t.Run("starts_unstarted_3p_bucket_on_initial_discovery_and_deduplicates", func(t *testing.T) {
		antigravityrelay.ResetQuotaForTest()
		t.Cleanup(antigravityrelay.ResetQuotaForTest)

		a := &Auth{ID: "agy-unstarted-new", Provider: "antigravity", Metadata: map[string]any{"email": "new3p@example.com"}}
		m, _, g := newUsageGuardManager(t, "antigravity", "claude-sonnet-5-5-low", a)
		m.SetConfig(cfg)
		g.ctx = t.Context()
		g.fiveHourNow = getNow
		g.starterJitter = func() time.Duration { return 0 }
		m.usageGuard = g

		calls := make(chan string, 4)
		m.SetWeeklyHarness(func(_ context.Context, authObj *Auth, model string) error {
			calls <- authObj.ID + "/" + model
			return nil
		})
		antigravityrelay.SetSummaryCallback(m.ObserveGeminiSummary)

		// First-ever summary sees 3p-weekly at 100% with nil resetTime.
		antigravityrelay.CaptureQuota(a.ID, antigravityrelay.MethodRetrieveUserQuotaSummary,
			[]byte(`{"groups":[{"displayName":"Claude and GPT models","buckets":[{"bucketId":"3p-weekly","remainingFraction":1},{"bucketId":"3p-5h","remainingFraction":1}]}]}`))
		select {
		case got := <-calls:
			if got != "agy-unstarted-new/claude-sonnet-5-5-low" {
				t.Fatalf("starter call = %q, want agy-unstarted-new/claude-sonnet-5-5-low", got)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("3p-weekly starter did not run on initial discovery of unstarted bucket")
		}

		// Subsequent unstarted poll 15 minutes later must not duplicate-trigger.
		advanceNow(15 * time.Minute)
		antigravityrelay.CaptureQuota(a.ID, antigravityrelay.MethodRetrieveUserQuotaSummary,
			[]byte(`{"groups":[{"displayName":"Claude and GPT models","buckets":[{"bucketId":"3p-weekly","remainingFraction":1},{"bucketId":"3p-5h","remainingFraction":1}]}]}`))
		select {
		case extra := <-calls:
			t.Fatalf("unexpected duplicate starter within retry window: %s", extra)
		case <-time.After(100 * time.Millisecond):
		}

		// If the bucket is still unstarted 6 hours later, retry automatically.
		advanceNow(weeklyUnstartedRetryInterval)
		antigravityrelay.CaptureQuota(a.ID, antigravityrelay.MethodRetrieveUserQuotaSummary,
			[]byte(`{"groups":[{"displayName":"Claude and GPT models","buckets":[{"bucketId":"3p-weekly","remainingFraction":1},{"bucketId":"3p-5h","remainingFraction":1}]}]}`))
		select {
		case got := <-calls:
			if got != "agy-unstarted-new/claude-sonnet-5-5-low" {
				t.Fatalf("retry starter call = %q, want agy-unstarted-new/claude-sonnet-5-5-low", got)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("3p-weekly starter did not retry after weeklyUnstartedRetryInterval")
		}
	})

	t.Run("recovers_from_legacy_stuck_zero_kv_entry_and_rolls_back_on_failure", func(t *testing.T) {
		antigravityrelay.ResetQuotaForTest()
		t.Cleanup(antigravityrelay.ResetQuotaForTest)

		email := "stuck3p@example.com"
		a := &Auth{ID: "agy-stuck-kv", Provider: "antigravity", Metadata: map[string]any{"email": email}}
		m, _, g := newUsageGuardManager(t, "antigravity", "claude-sonnet-5-5-low", a)
		m.SetConfig(cfg)
		g.ctx = t.Context()
		g.fiveHourNow = getNow
		g.starterJitter = func() time.Duration { return 0 }
		m.usageGuard = g

		// Pre-seed the exact legacy KV value left behind by earlier builds when
		// an account was discovered with 3p-weekly already unstarted.
		client, ok := kvstore.LocalKVClient()
		if !ok {
			t.Fatal("expected local KV client")
		}
		kvKey := "weekly-starter:" + kvstore.HashKeyPart("antigravity/"+agy3PWeeklyChannel+"/"+email)
		if _, err := client.KVSet(t.Context(), kvKey, []byte(`{"Used":0,"Reset":0}`), kvstore.KVSetOptions{}); err != nil {
			t.Fatalf("KVSet seed failed: %v", err)
		}

		var attempts atomic.Int32
		done := make(chan int32, 2)
		m.SetWeeklyHarness(func(_ context.Context, _ *Auth, _ string) error {
			n := attempts.Add(1)
			done <- n
			if n == 1 {
				return errors.New("transient error on stuck recovery")
			}
			return nil
		})
		antigravityrelay.SetSummaryCallback(m.ObserveGeminiSummary)

		antigravityrelay.CaptureQuota(a.ID, antigravityrelay.MethodRetrieveUserQuotaSummary,
			[]byte(`{"groups":[{"displayName":"Claude and GPT models","buckets":[{"bucketId":"3p-weekly","remainingFraction":1}]}]}`))
		if got := <-done; got != 1 {
			t.Fatalf("first attempt = %d, want 1", got)
		}
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if _, busy := g.jobs.Load(a.ID + "/claude-sonnet-5-5-low"); !busy {
				break
			}
			runtime.Gosched()
		}

		// After rollback on failure, the next poll must retry immediately.
		advanceNow(10 * time.Minute)
		antigravityrelay.CaptureQuota(a.ID, antigravityrelay.MethodRetrieveUserQuotaSummary,
			[]byte(`{"groups":[{"displayName":"Claude and GPT models","buckets":[{"bucketId":"3p-weekly","remainingFraction":1}]}]}`))
		select {
		case got := <-done:
			if got != 2 {
				t.Fatalf("second attempt = %d, want 2", got)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("stuck 3p-weekly starter did not retry after transient failure rollback")
		}
	})

	t.Run("skips_unsupported_catalog_and_already_running_zero_used_bucket", func(t *testing.T) {
		antigravityrelay.ResetQuotaForTest()
		t.Cleanup(antigravityrelay.ResetQuotaForTest)

		freeAuth := &Auth{ID: "agy-free-no-claude", Provider: "antigravity", Metadata: map[string]any{"email": "free@example.com"}}
		runningAuth := &Auth{ID: "agy-running-zero", Provider: "antigravity", Metadata: map[string]any{"email": "running0@example.com"}}
		m, _, g := newUsageGuardManager(t, "antigravity", "claude-sonnet-5-5-low", freeAuth, runningAuth)
		m.SetConfig(cfg)
		g.ctx = t.Context()
		g.fiveHourNow = getNow
		g.starterJitter = func() time.Duration { return 0 }
		m.usageGuard = g

		calls := make(chan string, 2)
		m.SetWeeklyHarness(func(_ context.Context, authObj *Auth, model string) error {
			calls <- authObj.ID + "/" + model
			return nil
		})
		antigravityrelay.SetSummaryCallback(m.ObserveGeminiSummary)

		// freeAuth catalog only exposes Gemini models, not claude-sonnet-5-5-low.
		antigravityrelay.CaptureQuota(freeAuth.ID, antigravityrelay.MethodFetchAvailableModels,
			[]byte(`{"models":{"gemini-3-flash":{"quotaInfo":{"remainingFraction":1}}}}`))
		antigravityrelay.CaptureQuota(freeAuth.ID, antigravityrelay.MethodRetrieveUserQuotaSummary,
			[]byte(`{"groups":[{"displayName":"Claude and GPT models","buckets":[{"bucketId":"3p-weekly","remainingFraction":1}]}]}`))

		// runningAuth has a running future resetTime at 0% used on initial discovery.
		futureReset := getNow().Add(48 * time.Hour).UTC().Format(time.RFC3339)
		antigravityrelay.CaptureQuota(runningAuth.ID, antigravityrelay.MethodRetrieveUserQuotaSummary,
			[]byte(`{"groups":[{"displayName":"Claude and GPT models","buckets":[{"bucketId":"3p-weekly","remainingFraction":1,"resetTime":"`+futureReset+`"}]}]}`))

		select {
		case got := <-calls:
			t.Fatalf("unexpected starter call for unsupported or already-running bucket: %s", got)
		case <-time.After(100 * time.Millisecond):
		}
	})
}
