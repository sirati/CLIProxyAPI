package riskguard

import (
	"context"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/kvstore"
)

// fakeClock is a controllable time source for deterministic window tests.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func useFakeClock(t *testing.T) *fakeClock {
	t.Helper()
	clk := &fakeClock{t: time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)}
	restore := SetClock(clk.Now)
	Reset()
	t.Cleanup(func() {
		restore()
		Reset()
	})
	return clk
}

func TestLimiterEnforcesLimitsPerCredential(t *testing.T) {
	clk := useFakeClock(t)
	l := &Limiter{}
	limits := Limits{RequestsPerMinute: 2}

	for i := 0; i < 2; i++ {
		if _, d := l.Admit("cred-a", limits, 0); !d.OK {
			t.Fatalf("admit %d on cred-a refused: %+v", i, d)
		}
	}
	_, refused := l.Admit("cred-a", limits, 0)
	if refused.OK || refused.Reason != "requests_per_minute" {
		t.Fatalf("third admit on cred-a = %+v, want requests_per_minute refusal", refused)
	}
	if refused.RetryAfter != time.Minute {
		t.Fatalf("RetryAfter = %s, want 1m (oldest request leaves the window)", refused.RetryAfter)
	}
	// A different credential has its own window.
	if _, d := l.Admit("cred-b", limits, 0); !d.OK {
		t.Fatalf("cred-b admit refused although only cred-a is saturated: %+v", d)
	}
	clk.Advance(61 * time.Second)
	if _, d := l.Admit("cred-a", limits, 0); !d.OK {
		t.Fatalf("cred-a admit after the window refused: %+v", d)
	}
}

func TestLimiterConcurrencyAndRelease(t *testing.T) {
	useFakeClock(t)
	l := &Limiter{}
	limits := Limits{MaxConcurrent: 1}

	release, d := l.Admit("cred", limits, 0)
	if !d.OK {
		t.Fatalf("first admit refused: %+v", d)
	}
	if _, d2 := l.Admit("cred", limits, 0); d2.OK || d2.Reason != "max_concurrent" {
		t.Fatalf("second concurrent admit = %+v, want max_concurrent refusal", d2)
	}
	if _, d3 := l.Admit("other", limits, 0); !d3.OK {
		t.Fatalf("other credential refused: %+v", d3)
	}
	release()
	release() // idempotent
	if got := l.InFlight("cred"); got != 0 {
		t.Fatalf("in-flight after double release = %d, want 0", got)
	}
	if _, d4 := l.Admit("cred", limits, 0); !d4.OK {
		t.Fatalf("admit after release refused: %+v", d4)
	}
}

func TestLimiterTenSecondHourAndTokenWindows(t *testing.T) {
	clk := useFakeClock(t)
	l := &Limiter{}

	burst := Limits{RequestsPer10s: 1, RequestsPerHour: 2}
	if _, d := l.Admit("cred", burst, 0); !d.OK {
		t.Fatalf("first admit refused: %+v", d)
	}
	if _, d := l.Admit("cred", burst, 0); d.OK || d.Reason != "requests_per_10s" {
		t.Fatalf("burst admit = %+v, want requests_per_10s", d)
	}
	clk.Advance(11 * time.Second)
	if _, d := l.Admit("cred", burst, 0); !d.OK {
		t.Fatalf("admit after 10s refused: %+v", d)
	}
	clk.Advance(11 * time.Second)
	if _, d := l.Admit("cred", burst, 0); d.OK || d.Reason != "requests_per_hour" {
		t.Fatalf("hourly admit = %+v, want requests_per_hour", d)
	}

	tokens := Limits{InputTokensPerMinute: 1000}
	if _, d := l.Admit("tok", tokens, 5000); !d.OK {
		t.Fatalf("oversized request in an empty window refused: %+v", d)
	}
	if _, d := l.Admit("tok", tokens, 10); d.OK || d.Reason != "input_tokens_per_minute" {
		t.Fatalf("token admit = %+v, want input_tokens_per_minute", d)
	}
}

func TestLimiterDisabledLimitsAdmitEverything(t *testing.T) {
	useFakeClock(t)
	l := &Limiter{}
	for i := 0; i < 100; i++ {
		if _, d := l.Admit("cred", Limits{}, 1<<20); !d.OK {
			t.Fatalf("admit %d with no limits refused: %+v", i, d)
		}
	}
}

func TestBreakerTripsOnTerminalAndRepeatedFingerprints(t *testing.T) {
	clk := useFakeClock(t)
	b := &Breaker{}
	settings := BreakerSettings{Enabled: true, Quarantine: 30 * time.Minute, Threshold: 3, Window: 10 * time.Minute}

	if b.RecordTerminal("net", "cred", ClassTOSViolation, BreakerSettings{}) {
		t.Fatal("disabled breaker tripped")
	}
	for i := 0; i < 2; i++ {
		if b.RecordFingerprint429("net", "cred", settings) {
			t.Fatalf("breaker tripped after %d fingerprints, threshold 3", i+1)
		}
	}
	clk.Advance(11 * time.Minute) // the first two fall out of the window
	if b.RecordFingerprint429("net", "cred", settings) {
		t.Fatal("breaker tripped on a stale count")
	}
	b.RecordFingerprint429("net", "cred", settings)
	if !b.RecordFingerprint429("net", "cred", settings) {
		t.Fatal("breaker did not trip on the third fingerprint within the window")
	}
	q, ok := b.Quarantined("net")
	if !ok || q.Reason != "fingerprint_429_repeated" || q.CredentialHash != "cred" {
		t.Fatalf("Quarantined = %+v %v, want fingerprint quarantine", q, ok)
	}
	if _, other := b.Quarantined("other-net"); other {
		t.Fatal("unrelated network quarantined")
	}
	if snap := b.Snapshot(); len(snap) != 1 {
		t.Fatalf("Snapshot = %+v, want one quarantine", snap)
	}
	clk.Advance(31 * time.Minute)
	if _, still := b.Quarantined("net"); still {
		t.Fatal("quarantine did not expire")
	}
	if !b.RecordTerminal("net2", "cred2", ClassValidationRequired, settings) {
		t.Fatal("terminal error did not trip the breaker")
	}
}

func TestBreakerPersistsQuarantineAcrossRestart(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "kv.db")
	if err := kvstore.ConfigureLocal(true, dbPath); err != nil {
		t.Fatalf("ConfigureLocal: %v", err)
	}
	t.Cleanup(func() {
		_ = kvstore.ShutdownLocal()
		Reset()
	})

	clk := useFakeClock(t)
	settings := BreakerSettings{Enabled: true, Quarantine: 30 * time.Minute, Threshold: 3, Window: 10 * time.Minute}
	netHash := NetworkHash("direct")

	if !DefaultBreaker().RecordTerminal(netHash, "cred-hash", ClassTOSViolation, settings) {
		t.Fatal("DefaultBreaker().RecordTerminal did not trip")
	}

	// Simulate a proxy restart by clearing in-memory breaker state and reopening kv.db.
	Reset()
	if err := kvstore.ShutdownLocal(); err != nil {
		t.Fatalf("ShutdownLocal: %v", err)
	}
	if err := kvstore.ConfigureLocal(true, dbPath); err != nil {
		t.Fatalf("reopen ConfigureLocal: %v", err)
	}

	q, ok := DefaultBreaker().Quarantined(netHash)
	if !ok || q.Reason != string(ClassTOSViolation) || q.CredentialHash != "cred-hash" {
		t.Fatalf("Quarantined after restart = %+v %v, want persisted quarantine", q, ok)
	}

	// Snapshot also reloads persisted quarantines on a fresh process before any call checks them.
	Reset()
	snap := DefaultBreaker().Snapshot()
	if len(snap) != 1 || snap[0].NetworkHash != netHash || snap[0].Reason != string(ClassTOSViolation) {
		t.Fatalf("Snapshot after restart = %+v, want persisted quarantine", snap)
	}

	// Expiry clears both in-memory and persisted state.
	clk.Advance(31 * time.Minute)
	if _, still := DefaultBreaker().Quarantined(netHash); still {
		t.Fatal("quarantine stayed active after expiry")
	}
	Reset()
	if _, still := DefaultBreaker().Quarantined(netHash); still {
		t.Fatal("expired quarantine came back after restart")
	}
}

func TestBreakerClearRemovesMemoryAndPersistedQuarantine(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "kv.db")
	if err := kvstore.ConfigureLocal(true, dbPath); err != nil {
		t.Fatalf("ConfigureLocal: %v", err)
	}
	t.Cleanup(func() {
		_ = kvstore.ShutdownLocal()
		Reset()
	})

	useFakeClock(t)
	settings := BreakerSettings{Enabled: true, Quarantine: 30 * time.Minute, Threshold: 3, Window: 10 * time.Minute}
	netA := NetworkHash("direct")
	netB := NetworkHash("http://proxy-b.example:8080")

	DefaultBreaker().RecordTerminal(netA, "cred-a", ClassTOSViolation, settings)
	DefaultBreaker().RecordTerminal(netB, "cred-b", ClassTOSViolation, settings)
	// Also record a partial fingerprint-429 count on netA; Clear should reset it too.
	DefaultBreaker().RecordFingerprint429(netA, "cred-a", settings)

	// Simulate fresh process before clearing so Clear must load from KV too.
	Reset()
	if cleared := DefaultBreaker().Clear(netA); cleared != 1 {
		t.Fatalf("Clear(netA) = %d, want 1", cleared)
	}
	if _, still := DefaultBreaker().Quarantined(netA); still {
		t.Fatal("netA stayed quarantined after Clear")
	}
	if _, still := DefaultBreaker().Quarantined(netB); !still {
		t.Fatal("netB was cleared when clearing only netA")
	}

	// Simulate restart: netA stays gone, netB stays persisted.
	Reset()
	if _, still := DefaultBreaker().Quarantined(netA); still {
		t.Fatal("cleared netA quarantine came back after restart")
	}
	if _, still := DefaultBreaker().Quarantined(netB); !still {
		t.Fatal("netB quarantine lost after restart")
	}

	// Clear all removes netB from both memory and KV.
	Reset()
	if cleared := DefaultBreaker().Clear(""); cleared != 1 {
		t.Fatalf("Clear(all) = %d, want 1", cleared)
	}
	Reset()
	if snap := DefaultBreaker().Snapshot(); len(snap) != 0 {
		t.Fatalf("Snapshot after Clear(all) + restart = %+v, want empty", snap)
	}
}

func TestRequestAttemptsSelectionReasons(t *testing.T) {
	ctx := WithRequestAttempts(context.Background())
	if again := WithRequestAttempts(ctx); RequestAttemptsFrom(again) != RequestAttemptsFrom(ctx) {
		t.Fatal("WithRequestAttempts replaced an existing counter")
	}
	attempts := RequestAttemptsFrom(ctx)
	if retry, reason := attempts.Begin("a"); retry != 0 || reason != "initial" {
		t.Fatalf("first Begin = %d %q", retry, reason)
	}
	attempts.RecordClass(ClassQuota)
	if retry, reason := attempts.Begin("b"); retry != 1 || reason != "rotation:quota" {
		t.Fatalf("second Begin = %d %q", retry, reason)
	}
	if retry, reason := attempts.Begin("b"); retry != 2 || reason != "same_credential_retry" {
		t.Fatalf("third Begin = %d %q", retry, reason)
	}
	if attempts.Count() != 3 {
		t.Fatalf("Count = %d, want 3", attempts.Count())
	}
	var none *RequestAttempts
	if retry, reason := none.Begin("x"); retry != 0 || reason != "initial" || none.Count() != 0 {
		t.Fatal("nil counter must behave as a fresh request")
	}
}

func TestIdentityHashesArePrivacyPreserving(t *testing.T) {
	withPassword := NetworkIdentity("http://user:secret@Proxy.Example:8080")
	if strings.Contains(withPassword, "secret") || withPassword != "http://user@proxy.example:8080" {
		t.Fatalf("NetworkIdentity = %q, want password dropped and host lowered", withPassword)
	}
	if NetworkHash("http://user:secret@proxy.example:8080") != NetworkHash("http://user:other@proxy.example:8080") {
		t.Fatal("network hash depends on the proxy password")
	}
	if NetworkHash("") != NetworkHash("direct") {
		t.Fatal("empty and direct proxies must share one identity")
	}
	if CredentialHash("a.json") == CredentialHash("b.json") || len(CredentialHash("a.json")) != 16 {
		t.Fatal("credential hash must be a distinct 16-hex-digit value")
	}
	if CredentialHash("x") == NetworkHash("x") {
		t.Fatal("identity hashes must be domain separated")
	}
	if PromptHash("You are  OpenCode") != PromptHash("you are opencode") {
		t.Fatal("prompt hash must ignore case and Unicode spacing")
	}
	if PromptHash("   ") != "" {
		t.Fatal("blank prompt must hash to empty")
	}
}

func TestClientClass(t *testing.T) {
	cases := map[string]string{
		"":                                     "unknown",
		"antigravity/1.11.3 linux/amd64":       "antigravity/1.11",
		"claude-cli/2.1.4 (external, cli)":     "claude-cli/2.1",
		"opencode/0.15.0":                      "opencode/0.15",
		"Mozilla/5.0 (Windows NT 10.0; Win64)": "browser",
		"curl/8.4.0":                           "curl/8.4",
		"python-requests/2.31.0":               "python-requests/2.31",
		"Some Agent":                           "some",
		"codex_cli_rs/0.114.0 (Mac OS 14.2.0)": "codex_cli_rs/0.114",
		"weird$$name/1":                        "weirdname/1",
		"/1.0":                                 "other",
		"GeminiCLI/0.12.0/gemini-2.5-pro (linux)": "geminicli/0.12",
	}
	for ua, want := range cases {
		if got := ClientClass(ua); got != want {
			t.Errorf("ClientClass(%q) = %q, want %q", ua, got, want)
		}
	}
}

func TestFirstSeenAndWarmupProfile(t *testing.T) {
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	ts, ok := FirstSeen(map[string]any{MetadataFirstSeenAt: now.Add(-time.Hour).Format(time.RFC3339)})
	if !ok || !ts.Equal(now.Add(-time.Hour)) {
		t.Fatalf("FirstSeen RFC3339 = %v %v", ts, ok)
	}
	if ms, okMS := FirstSeen(map[string]any{MetadataFirstSeenAt: float64(now.UnixMilli())}); !okMS || !ms.Equal(now) {
		t.Fatalf("FirstSeen unix ms = %v %v", ms, okMS)
	}
	if _, okNone := FirstSeen(map[string]any{}); okNone {
		t.Fatal("missing first_seen_at must be unknown")
	}

	cfg := &config.Config{}
	cfg.Antigravity.RiskGuards.Limits.RequestsPerMinute = 30
	cfg.Antigravity.RiskGuards.Warmup.MaxAge = "72h"
	cfg.Antigravity.RiskGuards.Warmup.Limits.RequestsPerMinute = 5
	s := SettingsFromConfig(cfg)
	if limits, warm := s.LimitsFor(now.Add(-time.Hour), true, now); !warm || limits.RequestsPerMinute != 5 {
		t.Fatalf("young credential limits = %+v warm=%v, want warm-up profile", limits, warm)
	}
	if limits, warm := s.LimitsFor(now.Add(-100*time.Hour), true, now); warm || limits.RequestsPerMinute != 30 {
		t.Fatalf("old credential limits = %+v warm=%v, want regular profile", limits, warm)
	}
	if limits, warm := s.LimitsFor(time.Time{}, false, now); warm || limits.RequestsPerMinute != 30 {
		t.Fatalf("unknown-age credential limits = %+v warm=%v, want regular profile", limits, warm)
	}
	if off := SettingsFromConfig(nil); off.StopOnFingerprint429 || off.Limits.Enabled() || off.Breaker.Enabled || off.MaxAttemptsPerRequest != 0 {
		t.Fatalf("nil config settings = %+v, want all guards off", off)
	}
}

func TestEventsRecordPerCredential(t *testing.T) {
	useFakeClock(t)
	e := &Events{}
	e.Record("a", ClassFingerprint)
	e.Record("a", ClassFingerprint)
	e.Record("a", ClassNone)
	e.Record("b", ClassTOSViolation)
	if got := e.Snapshot("a"); got["fingerprint_429"].Count != 2 || len(got) != 1 {
		t.Fatalf("Snapshot(a) = %+v", got)
	}
	if got := e.Snapshot("b"); got["terminal_tos_violation"].Count != 1 {
		t.Fatalf("Snapshot(b) = %+v", got)
	}
	if e.Snapshot("c") != nil {
		t.Fatal("unknown credential must have no events")
	}
}
