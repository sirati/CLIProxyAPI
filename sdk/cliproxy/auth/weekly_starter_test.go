package auth

import (
	"context"
	"net/http"
	"path/filepath"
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
