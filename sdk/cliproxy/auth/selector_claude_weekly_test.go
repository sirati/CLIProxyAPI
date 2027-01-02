package auth

import (
	"context"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/antigravityrelay"
	internallogging "github.com/router-for-me/CLIProxyAPI/v8/internal/logging"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

func claudeWeeklyAuth(id string, signals map[string]string) *Auth {
	return &Auth{ID: id, Provider: "claude", Quota: QuotaState{Signals: signals}}
}

func claudeWeeklySignals(weeklyReset time.Time) map[string]string {
	return map[string]string{
		"Anthropic-Ratelimit-Unified-7d-Status":      "allowed",
		"Anthropic-Ratelimit-Unified-7d-Utilization": "0.4",
		"Anthropic-Ratelimit-Unified-7d-Reset":       strconv.FormatInt(weeklyReset.Unix(), 10),
	}
}

func pickClaudeWeekly(t *testing.T, model string, auths ...*Auth) string {
	t.Helper()
	selector := NewClaudeWeeklyResetFirstSelector(&FillFirstSelector{})
	got, err := selector.Pick(context.Background(), "claude", model, cliproxyexecutor.Options{}, auths)
	if err != nil {
		t.Fatalf("Pick() error = %v", err)
	}
	return got.ID
}

func TestClaudeWeeklyResetFirst_PicksSoonestWeeklyReset(t *testing.T) {
	t.Parallel()
	now := time.Now()
	got := pickClaudeWeekly(t, "claude-opus-5-5",
		claudeWeeklyAuth("a", claudeWeeklySignals(now.Add(6*24*time.Hour))),
		claudeWeeklyAuth("b", claudeWeeklySignals(now.Add(20*time.Hour))),
		claudeWeeklyAuth("c", claudeWeeklySignals(now.Add(3*24*time.Hour))),
	)
	if got != "b" {
		t.Fatalf("picked %q, want b (soonest weekly reset)", got)
	}
}

func TestClaudeWeeklyResetFirst_RunningWindowBeatsUnobserved(t *testing.T) {
	t.Parallel()
	now := time.Now()
	got := pickClaudeWeekly(t, "claude-opus-5-5",
		claudeWeeklyAuth("a", nil),
		claudeWeeklyAuth("z", claudeWeeklySignals(now.Add(6*24*time.Hour))),
	)
	if got != "z" {
		t.Fatalf("picked %q, want z (only credential with a running weekly window)", got)
	}
}

func TestClaudeWeeklyResetFirst_PassedResetIsNotRunning(t *testing.T) {
	t.Parallel()
	now := time.Now()
	got := pickClaudeWeekly(t, "claude-opus-5-5",
		claudeWeeklyAuth("a", claudeWeeklySignals(now.Add(-time.Hour))),
		claudeWeeklyAuth("z", claudeWeeklySignals(now.Add(5*24*time.Hour))),
	)
	if got != "z" {
		t.Fatalf("picked %q, want z (a's window already reset)", got)
	}
}

func TestClaudeWeeklyResetFirst_NoRunningWindowUsesFallback(t *testing.T) {
	t.Parallel()
	now := time.Now()
	got := pickClaudeWeekly(t, "claude-opus-5-5",
		claudeWeeklyAuth("b", nil),
		claudeWeeklyAuth("a", claudeWeeklySignals(now.Add(-time.Minute))),
	)
	if got != "a" {
		t.Fatalf("picked %q, want a (fill-first fallback)", got)
	}
}

func TestClaudeWeeklyResetFirst_SkipsRejectedWindows(t *testing.T) {
	t.Parallel()
	now := time.Now()
	fiveHourOut := claudeWeeklySignals(now.Add(time.Hour))
	fiveHourOut["Anthropic-Ratelimit-Unified-5h-Status"] = "rejected"
	fiveHourOut["Anthropic-Ratelimit-Unified-5h-Reset"] = strconv.FormatInt(now.Add(2*time.Hour).Unix(), 10)
	weekOut := claudeWeeklySignals(now.Add(2 * time.Hour))
	weekOut["Anthropic-Ratelimit-Unified-7d-Status"] = "rejected"

	got := pickClaudeWeekly(t, "claude-opus-5-5",
		claudeWeeklyAuth("a", fiveHourOut),
		claudeWeeklyAuth("b", weekOut),
		claudeWeeklyAuth("c", claudeWeeklySignals(now.Add(4*24*time.Hour))),
	)
	if got != "c" {
		t.Fatalf("picked %q, want c (a and b report rejected windows)", got)
	}
}

func TestClaudeWeeklyResetFirst_FableWindowOnlyGatesFable(t *testing.T) {
	t.Parallel()
	now := time.Now()
	fableOut := claudeWeeklySignals(now.Add(time.Hour))
	fableOut["Anthropic-Ratelimit-Unified-7d_oi-Status"] = "rejected"
	fableOut["Anthropic-Ratelimit-Unified-7d_oi-Reset"] = strconv.FormatInt(now.Add(time.Hour).Unix(), 10)
	auths := []*Auth{
		claudeWeeklyAuth("a", fableOut),
		claudeWeeklyAuth("b", claudeWeeklySignals(now.Add(3*24*time.Hour))),
	}

	if got := pickClaudeWeekly(t, "claude-opus-5-5", auths...); got != "a" {
		t.Fatalf("opus picked %q, want a (Fable window does not apply)", got)
	}
	if got := pickClaudeWeekly(t, "claude-fable-5-1", auths...); got != "b" {
		t.Fatalf("fable picked %q, want b (a's Fable window is rejected)", got)
	}
}

func TestClaudeWeeklyResetFirst_HigherPriorityTierWins(t *testing.T) {
	t.Parallel()
	now := time.Now()
	high := claudeWeeklyAuth("high", claudeWeeklySignals(now.Add(6*24*time.Hour)))
	high.Attributes = map[string]string{"priority": "10"}
	got := pickClaudeWeekly(t, "claude-opus-5-5",
		high,
		claudeWeeklyAuth("low", claudeWeeklySignals(now.Add(time.Hour))),
	)
	if got != "high" {
		t.Fatalf("picked %q, want high (priority tier first)", got)
	}
}

func TestClaudeWeeklyResetFirst_IgnoresNonClaudeSignals(t *testing.T) {
	t.Parallel()
	now := time.Now()
	codex := &Auth{ID: "a", Provider: "codex", Quota: QuotaState{Signals: claudeWeeklySignals(now.Add(time.Hour))}}
	got := pickClaudeWeekly(t, "gpt-6-sol", codex, claudeWeeklyAuth("b", nil))
	if got != "a" {
		t.Fatalf("picked %q, want a (fill-first fallback, no Claude windows)", got)
	}
}

func TestClaudeWeeklyResetFirst_WeightedFallbackDropsZeroWeight(t *testing.T) {
	t.Parallel()
	now := time.Now()
	zero := claudeWeeklyAuth("a", claudeWeeklySignals(now.Add(time.Hour)))
	zero.Attributes = map[string]string{AttributeWeight: "0"}
	selector := NewClaudeWeeklyResetFirstSelector(&WeightedRoundRobinSelector{})
	got, err := selector.Pick(context.Background(), "claude", "claude-opus-5-5", cliproxyexecutor.Options{}, []*Auth{
		zero,
		claudeWeeklyAuth("b", claudeWeeklySignals(now.Add(5*24*time.Hour))),
	})
	if err != nil {
		t.Fatalf("Pick() error = %v", err)
	}
	if got.ID != "b" {
		t.Fatalf("picked %q, want b (weight 0 is excluded)", got.ID)
	}
}

// The manager learns weekly windows from real response headers via MarkResult,
// and a new session behind session affinity binds to the soonest weekly reset.
func TestManagerSelectAuth_ClaudeWeeklyResetFirstFromObservedHeaders(t *testing.T) {
	const model = "claude-weekly-test-model"
	selector := NewSessionAffinitySelector(NewClaudeWeeklyResetFirstSelector(&RoundRobinSelector{}))
	t.Cleanup(selector.Stop)
	manager := NewManager(nil, selector, nil)
	manager.RegisterExecutor(&aliasRoutingExecutor{id: "claude"})

	now := time.Now()
	resets := map[string]time.Time{
		"claude-late":  now.Add(6 * 24 * time.Hour),
		"claude-soon":  now.Add(30 * time.Hour),
		"claude-fresh": {},
	}
	reg := registry.GetGlobalRegistry()
	for id := range resets {
		if _, errRegister := manager.Register(context.Background(), &Auth{ID: id, Provider: "claude", Status: StatusActive}); errRegister != nil {
			t.Fatalf("register %s: %v", id, errRegister)
		}
		reg.RegisterClient(id, "claude", []*registry.ModelInfo{{ID: model}})
		t.Cleanup(func() { reg.UnregisterClient(id) })
		manager.RefreshSchedulerEntry(id)
	}
	for id, reset := range resets {
		if reset.IsZero() {
			continue
		}
		ctx := internallogging.WithResponseHeadersHolder(context.Background())
		internallogging.SetResponseHeaders(ctx, http.Header{
			"Anthropic-Ratelimit-Unified-Status":         []string{"allowed"},
			"Anthropic-Ratelimit-Unified-7d-Status":      []string{"allowed"},
			"Anthropic-Ratelimit-Unified-7d-Utilization": []string{"0.3"},
			"Anthropic-Ratelimit-Unified-7d-Reset":       []string{strconv.FormatInt(reset.Unix(), 10)},
		})
		manager.MarkResult(ctx, Result{AuthID: id, Provider: "claude", Model: model, RouteModel: model, Success: true})
	}

	selected, errSelect := manager.SelectAuth(context.Background(), "claude", model, cliproxyexecutor.Options{
		Headers: http.Header{"X-Claude-Code-Session-Id": []string{"weekly-reset-session"}},
	})
	if errSelect != nil {
		t.Fatalf("SelectAuth() error = %v", errSelect)
	}
	if selected.ID != "claude-soon" {
		t.Fatalf("SelectAuth() = %q, want claude-soon", selected.ID)
	}
}

func claudeFableSignals(weeklyReset time.Time, weeklyUsed, fableUsed string) map[string]string {
	signals := claudeWeeklySignals(weeklyReset)
	signals["Anthropic-Ratelimit-Unified-7d-Utilization"] = weeklyUsed
	signals["Anthropic-Ratelimit-Unified-7d_oi-Status"] = "allowed"
	signals["Anthropic-Ratelimit-Unified-7d_oi-Utilization"] = fableUsed
	signals["Anthropic-Ratelimit-Unified-7d_oi-Reset"] = strconv.FormatInt(weeklyReset.Unix(), 10)
	return signals
}

func TestClaudeWeeklyResetFirst_KeepsFableReserveForFable(t *testing.T) {
	t.Parallel()
	now := time.Now()
	// a: weekly 40% left, Fable 80% left -> reserve 40%, so a is held for Fable.
	reservedSoon := claudeWeeklyAuth("a", claudeFableSignals(now.Add(10*time.Hour), "0.6", "0.2"))
	// b: weekly 70% left, Fable 80% left -> 30 points above the reserve.
	free := claudeWeeklyAuth("b", claudeFableSignals(now.Add(5*24*time.Hour), "0.3", "0.2"))

	if got := pickClaudeWeekly(t, "claude-opus-5-5", reservedSoon, free); got != "b" {
		t.Fatalf("opus picked %q, want b (a's weekly quota is kept for Fable)", got)
	}
	if got := pickClaudeWeekly(t, "claude-fable-5-1", reservedSoon, free); got != "a" {
		t.Fatalf("fable picked %q, want a (soonest reset; the reserve is for Fable)", got)
	}
}

func TestClaudeWeeklyResetFirst_FableReserveMargin(t *testing.T) {
	t.Parallel()
	now := time.Now()
	// Weekly 46% left, reserve 40%: 6 points away, outside the 5-point margin.
	outside := claudeWeeklyAuth("a", claudeFableSignals(now.Add(10*time.Hour), "0.54", "0.2"))
	later := claudeWeeklyAuth("b", claudeWeeklySignals(now.Add(5*24*time.Hour)))
	if got := pickClaudeWeekly(t, "claude-opus-5-5", outside, later); got != "a" {
		t.Fatalf("picked %q, want a (not yet within the reserve margin)", got)
	}
	// Weekly 44% left: 4 points away, inside the margin.
	inside := claudeWeeklyAuth("a", claudeFableSignals(now.Add(10*time.Hour), "0.56", "0.2"))
	if got := pickClaudeWeekly(t, "claude-opus-5-5", inside, later); got != "b" {
		t.Fatalf("picked %q, want b (a is within the reserve margin)", got)
	}
}

func TestClaudeWeeklyResetFirst_ReservedAfterUnobserved(t *testing.T) {
	t.Parallel()
	now := time.Now()
	reserved := claudeWeeklyAuth("a", claudeFableSignals(now.Add(10*time.Hour), "0.9", "0.2"))
	if got := pickClaudeWeekly(t, "claude-opus-5-5", reserved, claudeWeeklyAuth("z", nil)); got != "z" {
		t.Fatalf("picked %q, want z (credentials without a Fable reserve go first)", got)
	}
	if got := pickClaudeWeekly(t, "claude-opus-5-5", reserved); got != "a" {
		t.Fatalf("picked %q, want a (reserved credentials still serve when nothing else is left)", got)
	}
}

func TestClaudeWeeklyResetFirst_SpentFableWindowReservesNothing(t *testing.T) {
	t.Parallel()
	now := time.Now()
	// Fable fully used: reserve 0, weekly 20% left stays usable for others.
	spent := claudeWeeklyAuth("a", claudeFableSignals(now.Add(10*time.Hour), "0.8", "1"))
	later := claudeWeeklyAuth("b", claudeWeeklySignals(now.Add(5*24*time.Hour)))
	if got := pickClaudeWeekly(t, "claude-opus-5-5", spent, later); got != "a" {
		t.Fatalf("picked %q, want a (no Fable quota left to protect)", got)
	}
}

func TestClaudeWeeklyResetFirst_AntigravityPicksSoonestBucketAndRebindsPreGeneration(t *testing.T) {
	antigravityrelay.ResetQuotaForTest()
	antigravityrelay.ResetIsolationForTest()
	t.Cleanup(func() {
		antigravityrelay.ResetQuotaForTest()
		antigravityrelay.ResetIsolationForTest()
	})

	now := time.Now().UTC()
	soon := now.Add(48 * time.Hour).Format(time.RFC3339)
	late := now.Add(144 * time.Hour).Format(time.RFC3339)
	exhausted := now.Add(24 * time.Hour).Format(time.RFC3339)

	// ag-exhausted: 3p-weekly exhausted (0%), resets soonest -> must be skipped.
	antigravityrelay.CaptureQuota("ag-exhausted", antigravityrelay.MethodRetrieveUserQuotaSummary, []byte(
		`{"groups":[{"displayName":"Gemini Models","buckets":[{"bucketId":"gemini-weekly","remainingFraction":0,"resetTime":"`+exhausted+`"}]},{"displayName":"Claude and GPT models","buckets":[{"bucketId":"3p-weekly","remainingFraction":0,"resetTime":"`+exhausted+`"}]}]}`,
	))
	// ag-soon: gemini exhausted, 3p-weekly 74% left resetting in 48h -> must win for Claude Opus.
	antigravityrelay.CaptureQuota("ag-soon", antigravityrelay.MethodRetrieveUserQuotaSummary, []byte(
		`{"groups":[{"displayName":"Gemini Models","buckets":[{"bucketId":"gemini-weekly","remainingFraction":0,"resetTime":"`+soon+`"}]},{"displayName":"Claude and GPT models","buckets":[{"bucketId":"3p-weekly","remainingFraction":0.74,"resetTime":"`+soon+`"}]}]}`,
	))
	// ag-late: both buckets healthy, 3p-weekly resetting in 144h -> startup picks it, but Turn 1 Opus must rebind to ag-soon.
	antigravityrelay.CaptureQuota("ag-late", antigravityrelay.MethodRetrieveUserQuotaSummary, []byte(
		`{"groups":[{"displayName":"Gemini Models","buckets":[{"bucketId":"gemini-weekly","remainingFraction":0.4,"resetTime":"`+late+`"}]},{"displayName":"Claude and GPT models","buckets":[{"bucketId":"3p-weekly","remainingFraction":0.82,"resetTime":"`+late+`"}]}]}`,
	))

	auths := []*Auth{
		{ID: "ag-exhausted", Provider: "antigravity", Status: StatusActive},
		{ID: "ag-soon", Provider: "antigravity", Status: StatusActive},
		{ID: "ag-late", Provider: "antigravity", Status: StatusActive},
	}
	selector := NewSessionAffinitySelector(NewClaudeWeeklyResetFirstSelector(&WeightedRoundRobinSelector{}))
	headers := http.Header{"X-Session-Id": []string{"agy-relay:s:inst-opus-1"}}

	// Startup control-plane call (model="") picks ag-late (only account with both buckets clean).
	startupOpts := cliproxyexecutor.Options{
		Headers:  headers,
		Metadata: map[string]any{},
		Passthrough: &cliproxyexecutor.PassthroughRequest{
			API:  antigravityrelay.APICloudCode,
			Call: antigravityrelay.MethodLoadCodeAssist,
		},
	}
	startupAuth, err := selector.Pick(context.Background(), "antigravity", "", startupOpts, auths)
	if err != nil {
		t.Fatalf("startup Pick error = %v", err)
	}
	if startupAuth.ID != "ag-late" {
		t.Fatalf("startup Pick = %q, want ag-late", startupAuth.ID)
	}

	// Turn 1 streamGenerateContent for claude-opus-5-5-high rebinds pre-generation to ag-soon.
	turn1Opts := cliproxyexecutor.Options{
		Headers:  headers,
		Metadata: map[string]any{},
		Passthrough: &cliproxyexecutor.PassthroughRequest{
			API:  antigravityrelay.APICloudCode,
			Call: "streamGenerateContent",
			Body: []byte(`{"model":"claude-opus-5-5-high"}`),
		},
	}
	turn1Auth, err := selector.Pick(context.Background(), "antigravity", "claude-opus-5-5-high", turn1Opts, auths)
	if err != nil {
		t.Fatalf("turn 1 Pick error = %v", err)
	}
	if turn1Auth.ID != "ag-soon" {
		t.Fatalf("turn 1 Pick = %q, want ag-soon (soonest non-exhausted 3p-weekly reset)", turn1Auth.ID)
	}
	if xa, _ := turn1Opts.Metadata[cliproxyexecutor.CrossAccountFailoverMetadataKey].(bool); !xa {
		t.Fatal("expected CrossAccountFailoverMetadataKey=true on pre-generation rebind so project ID is isolated")
	}

	// Once Turn 1 completes and records a generate binding, Turn 2 stays sticky even if another account appears.
	antigravityrelay.RecordGenerateBinding("header:agy-relay:s:inst-opus-1", turn1Opts.Passthrough.Body, "ag-soon", now)
	turn2Opts := cliproxyexecutor.Options{
		Headers:  headers,
		Metadata: map[string]any{},
		Passthrough: &cliproxyexecutor.PassthroughRequest{
			API:  antigravityrelay.APICloudCode,
			Call: "streamGenerateContent",
			Body: []byte(`{"model":"claude-opus-5-5-high"}`),
		},
	}
	turn2Auth, err := selector.Pick(context.Background(), "antigravity", "claude-opus-5-5-high", turn2Opts, auths)
	if err != nil {
		t.Fatalf("turn 2 Pick error = %v", err)
	}
	if turn2Auth.ID != "ag-soon" {
		t.Fatalf("turn 2 Pick = %q, want sticky ag-soon", turn2Auth.ID)
	}
}

func TestClaudeWeeklyResetFirst_AntigravityStartupModelHintPicksSoonestWithoutRebind(t *testing.T) {
	antigravityrelay.ResetQuotaForTest()
	antigravityrelay.ResetIsolationForTest()
	t.Cleanup(func() {
		antigravityrelay.ResetQuotaForTest()
		antigravityrelay.ResetIsolationForTest()
	})

	now := time.Now().UTC()
	soon := now.Add(48 * time.Hour).Format(time.RFC3339)
	late := now.Add(144 * time.Hour).Format(time.RFC3339)
	exhausted := now.Add(24 * time.Hour).Format(time.RFC3339)

	antigravityrelay.CaptureQuota("ag-exhausted", antigravityrelay.MethodRetrieveUserQuotaSummary, []byte(
		`{"groups":[{"displayName":"Gemini Models","buckets":[{"bucketId":"gemini-weekly","remainingFraction":0,"resetTime":"`+exhausted+`"}]},{"displayName":"Claude and GPT models","buckets":[{"bucketId":"3p-weekly","remainingFraction":0,"resetTime":"`+exhausted+`"}]}]}`,
	))
	antigravityrelay.CaptureQuota("ag-soon", antigravityrelay.MethodRetrieveUserQuotaSummary, []byte(
		`{"groups":[{"displayName":"Gemini Models","buckets":[{"bucketId":"gemini-weekly","remainingFraction":0,"resetTime":"`+soon+`"}]},{"displayName":"Claude and GPT models","buckets":[{"bucketId":"3p-weekly","remainingFraction":0.74,"resetTime":"`+soon+`"}]}]}`,
	))
	antigravityrelay.CaptureQuota("ag-late", antigravityrelay.MethodRetrieveUserQuotaSummary, []byte(
		`{"groups":[{"displayName":"Gemini Models","buckets":[{"bucketId":"gemini-weekly","remainingFraction":0.4,"resetTime":"`+late+`"}]},{"displayName":"Claude and GPT models","buckets":[{"bucketId":"3p-weekly","remainingFraction":0.82,"resetTime":"`+late+`"}]}]}`,
	))

	auths := []*Auth{
		{ID: "ag-exhausted", Provider: "antigravity", Status: StatusActive},
		{ID: "ag-soon", Provider: "antigravity", Status: StatusActive},
		{ID: "ag-late", Provider: "antigravity", Status: StatusActive},
	}
	selector := NewSessionAffinitySelector(NewClaudeWeeklyResetFirstSelector(&WeightedRoundRobinSelector{}))
	headers := http.Header{"X-Session-Id": []string{"agy-relay:s:inst-opus-hint"}}

	// With the startup URL model hint, loadCodeAssist picks ag-soon right away.
	startupOpts := cliproxyexecutor.Options{
		Headers: headers,
		Metadata: map[string]any{
			cliproxyexecutor.AntigravityStartupModelHintMetadataKey: "claude-opus-5-5",
		},
		Passthrough: &cliproxyexecutor.PassthroughRequest{
			API:  antigravityrelay.APICloudCode,
			Call: antigravityrelay.MethodLoadCodeAssist,
		},
	}
	startupAuth, err := selector.Pick(context.Background(), "antigravity", "", startupOpts, auths)
	if err != nil {
		t.Fatalf("startup Pick error = %v", err)
	}
	if startupAuth.ID != "ag-soon" {
		t.Fatalf("startup Pick = %q, want ag-soon", startupAuth.ID)
	}

	// Turn 1 hits ag-soon directly with no cross-account failover rebind.
	turn1Opts := cliproxyexecutor.Options{
		Headers:  headers,
		Metadata: map[string]any{},
		Passthrough: &cliproxyexecutor.PassthroughRequest{
			API:  antigravityrelay.APICloudCode,
			Call: "streamGenerateContent",
			Body: []byte(`{"model":"claude-opus-5-5-high"}`),
		},
	}
	turn1Auth, err := selector.Pick(context.Background(), "antigravity", "claude-opus-5-5-high", turn1Opts, auths)
	if err != nil {
		t.Fatalf("turn 1 Pick error = %v", err)
	}
	if turn1Auth.ID != "ag-soon" {
		t.Fatalf("turn 1 Pick = %q, want ag-soon", turn1Auth.ID)
	}
	if xa, _ := turn1Opts.Metadata[cliproxyexecutor.CrossAccountFailoverMetadataKey].(bool); xa {
		t.Fatal("expected CrossAccountFailoverMetadataKey=false because startup already picked ag-soon")
	}
}

func TestSelectorExcludesZeroWeightUnwrapsNestedWeightedSelectors(t *testing.T) {
	t.Parallel()

	wrappedWeighted := NewSessionAffinitySelector(NewClaudeWeeklyResetFirstSelector(&WeightedRoundRobinSelector{}))
	t.Cleanup(wrappedWeighted.Stop)
	wrappedRR := NewSessionAffinitySelector(NewClaudeWeeklyResetFirstSelector(&RoundRobinSelector{}))
	t.Cleanup(wrappedRR.Stop)
	affinityWeighted := NewSessionAffinitySelector(&WeightedRoundRobinSelector{})
	t.Cleanup(affinityWeighted.Stop)

	cases := []struct {
		name string
		sel  Selector
		want bool
	}{
		{name: "bare weighted", sel: &WeightedRoundRobinSelector{}, want: true},
		{name: "weekly wrapping weighted", sel: NewClaudeWeeklyResetFirstSelector(&WeightedRoundRobinSelector{}), want: true},
		{name: "affinity wrapping weighted", sel: affinityWeighted, want: true},
		{name: "affinity wrapping weekly wrapping weighted", sel: wrappedWeighted, want: true},
		{name: "affinity wrapping weekly wrapping round-robin", sel: wrappedRR, want: false},
		{name: "fill-first", sel: &FillFirstSelector{}, want: false},
		{name: "nil", sel: nil, want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := selectorExcludesZeroWeight(tc.sel); got != tc.want {
				t.Fatalf("selectorExcludesZeroWeight(%s) = %t, want %t", tc.name, got, tc.want)
			}
			if got := selectorUsesWeights(tc.sel); got != tc.want {
				t.Fatalf("selectorUsesWeights(%s) = %t, want %t", tc.name, got, tc.want)
			}
		})
	}

	// Count-tokens via SessionAffinitySelector -> ClaudeWeeklyResetFirstSelector -> WeightedRoundRobinSelector
	// must also exclude weight-0 credentials.
	zero := claudeWeeklyAuth("claude-zero", nil)
	zero.Attributes = map[string]string{AttributeWeight: "0"}
	zero.Status = StatusActive
	positive := claudeWeeklyAuth("claude-pos", nil)
	positive.Attributes = map[string]string{AttributeWeight: "1"}
	positive.Status = StatusActive
	picked, err := wrappedWeighted.Pick(context.Background(), "claude", "claude-opus-5-5", cliproxyexecutor.Options{
		Metadata: map[string]any{countTokensOperationMetadataKey: true},
	}, []*Auth{zero, positive})
	if err != nil {
		t.Fatalf("count_tokens Pick() error = %v", err)
	}
	if picked == nil || picked.ID != "claude-pos" {
		t.Fatalf("count_tokens Pick() = %v, want claude-pos", picked)
	}
}
