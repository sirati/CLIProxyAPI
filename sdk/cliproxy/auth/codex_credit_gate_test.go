package auth

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MoeForge/moego/ojson"
	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	internallogging "github.com/router-for-me/CLIProxyAPI/v8/internal/logging"
)

func cfgWithCodexCredits(allow bool) *internalconfig.Config {
	cfg := &internalconfig.Config{}
	cfg.Codex.AllowCreditUsage = allow
	return cfg
}

// creditUsageExecutor answers Codex /wham/usage with a weekly window, a credit
// balance and weekly reset credits, and the reset consume endpoint. It never
// reaches the network.
type creditUsageExecutor struct {
	*usageGuardExecutor

	mu           sync.Mutex
	weeklyUsed   map[string]float64
	resetCredits int
	consumeCode  string
	consumeFail  bool
	consumeIDs   []string
}

func (e *creditUsageExecutor) setWeeklyUsed(authID string, used float64) {
	e.mu.Lock()
	e.weeklyUsed[authID] = used
	e.mu.Unlock()
}

func (e *creditUsageExecutor) HttpRequest(_ context.Context, auth *Auth, req *http.Request) (*http.Response, error) {
	accountID, _ := auth.Metadata["account_id"].(string)
	if req.Header.Get("Chatgpt-Account-Id") != accountID {
		return nil, fmt.Errorf("unexpected account %q", req.Header.Get("Chatgpt-Account-Id"))
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	switch {
	case req.Method == http.MethodGet && req.URL.String() == codexUsageURL:
		used := e.weeklyUsed[auth.ID]
		limited := used >= 100
		resetAt := time.Now().Add(72 * time.Hour).Unix()
		body := fmt.Sprintf(`{"plan_type":"pro","rate_limit":{"allowed":%t,"limit_reached":%t,"primary_window":{"used_percent":3,"limit_window_seconds":18000},"secondary_window":{"used_percent":%g,"limit_window_seconds":604800,"reset_at":%d}},"credits":{"has_credits":true,"unlimited":false,"balance":"58682.7900622500"},"rate_limit_reset_credits":{"available_count":%d,"applicable_available_count":%d}}`,
			!limited, limited, used, resetAt, e.resetCredits, e.resetCredits)
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
	case req.Method == http.MethodPost && req.URL.String() == codexResetConsumeURL:
		raw, _ := io.ReadAll(req.Body)
		e.consumeIDs = append(e.consumeIDs, ojson.GetBytes(raw, "redeem_request_id").String())
		if e.consumeFail {
			return &http.Response{StatusCode: http.StatusBadGateway, Body: io.NopCloser(strings.NewReader("{}"))}, nil
		}
		if e.consumeCode == "reset" {
			e.weeklyUsed[auth.ID] = 0
			e.resetCredits--
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"code":"` + e.consumeCode + `"}`))}, nil
	}
	return nil, fmt.Errorf("unexpected request %s %s", req.Method, req.URL)
}

func newCreditGateManager(t *testing.T, model string, metadata map[string]any) (*Manager, *creditUsageExecutor, *usageGuard, string, string) {
	t.Helper()
	gated, other := guardedPair("codex", metadata)
	manager, base, guard := newUsageGuardManager(t, "codex", model, gated, other)
	executor := &creditUsageExecutor{usageGuardExecutor: base, weeklyUsed: map[string]float64{}, resetCredits: 1, consumeCode: "reset"}
	manager.RegisterExecutor(executor)
	return manager, executor, guard, gated.ID, other.ID
}

func TestCodexCreditGate_UsageSnapshotHoldsUntilAllowed(t *testing.T) {
	model := "credit-gate-snapshot-model"
	manager, executor, guard, a, b := newCreditGateManager(t, model, map[string]any{})
	ctx := context.Background()

	executor.setWeeklyUsed(a, 40)
	manager.checkUsageGuards(ctx, guard)
	if got := selectUsageGuarded(t, manager, "codex", model); got != a {
		t.Fatalf("selected %q, want %s while the weekly window has room", got, a)
	}

	// The weekly window is used up while the account has credits: with credit
	// usage off the proxy holds the credential instead of spending credits.
	executor.setWeeklyUsed(a, 100)
	manager.checkUsageGuards(ctx, guard)
	auth, _ := manager.GetByID(a)
	if !CodexCreditGateHolding(auth, time.Now()) {
		t.Fatalf("credit gate did not hold: status=%q quota=%+v", auth.StatusMessage, auth.Quota)
	}
	if !auth.Quota.NextRecoverAt.After(time.Now().Add(71 * time.Hour)) {
		t.Fatalf("hold ends %v, want the weekly reset", auth.Quota.NextRecoverAt)
	}
	if got := selectUsageGuarded(t, manager, "codex", model); got != b {
		t.Fatalf("selected %q, want %s (credit usage is off)", got, b)
	}
	if auth.Quota.Signals["X-Codex-Credits-Balance"] != "58682.7900622500" {
		t.Fatalf("credit balance not observed: %v", auth.Quota.Signals)
	}

	// Turning credit usage on routes to the credential again.
	allow := true
	if _, errSet := manager.SetCodexCreditUsage(ctx, a, &allow); errSet != nil {
		t.Fatal(errSet)
	}
	if got := selectUsageGuarded(t, manager, "codex", model); got != a {
		t.Fatalf("selected %q, want %s (credit usage allowed)", got, a)
	}
	manager.checkUsageGuards(ctx, guard)
	if auth, _ := manager.GetByID(a); CodexCreditGateHolding(auth, time.Now()) {
		t.Fatal("credit gate held a credential that may spend credits")
	}

	// Turning it off again applies the latest snapshot right away.
	allow = false
	if _, errSet := manager.SetCodexCreditUsage(ctx, a, &allow); errSet != nil {
		t.Fatal(errSet)
	}
	if got := selectUsageGuarded(t, manager, "codex", model); got != b {
		t.Fatalf("selected %q, want %s after turning credit usage off", got, b)
	}

	// The window resets: the hold is lifted by the next check.
	executor.setWeeklyUsed(a, 2)
	manager.checkUsageGuards(ctx, guard)
	if got := selectUsageGuarded(t, manager, "codex", model); got != a {
		t.Fatalf("selected %q, want %s after the weekly reset", got, a)
	}
}

func TestCodexCreditGate_ConfigDefaultAllowsCredits(t *testing.T) {
	model := "credit-gate-config-model"
	manager, executor, guard, a, _ := newCreditGateManager(t, model, map[string]any{})
	cfg := manager.runtimeConfig.Load()
	manager.runtimeConfig.Store(cfgWithCodexCredits(true))
	t.Cleanup(func() { manager.runtimeConfig.Store(cfg) })

	executor.setWeeklyUsed(a, 100)
	manager.checkUsageGuards(context.Background(), guard)
	if auth, _ := manager.GetByID(a); CodexCreditGateHolding(auth, time.Now()) {
		t.Fatal("config default allow-credit-usage was ignored")
	}
	// A per-credential off beats the config default.
	allow := false
	if _, errSet := manager.SetCodexCreditUsage(context.Background(), a, &allow); errSet != nil {
		t.Fatal(errSet)
	}
	if auth, _ := manager.GetByID(a); !CodexCreditGateHolding(auth, time.Now()) {
		t.Fatal("per-credential off did not hold")
	}
}

func markCodexHeaders(t *testing.T, m *Manager, authID, model string, headers http.Header) {
	t.Helper()
	ctx := internallogging.WithResponseHeadersHolder(context.Background())
	internallogging.SetResponseHeaders(ctx, headers)
	m.MarkResult(ctx, Result{AuthID: authID, Provider: "codex", Model: model, Success: true})
}

func TestCodexCreditGate_InFlightHeaders(t *testing.T) {
	model := "credit-gate-inflight-model"
	manager, _, _, a, b := newCreditGateManager(t, model, map[string]any{})
	reset := time.Now().Add(48 * time.Hour).Unix()
	headers := func(weekly, balance string) http.Header {
		h := http.Header{}
		h.Set("X-Codex-Primary-Used-Percent", "10")
		h.Set("X-Codex-Primary-Window-Minutes", "300")
		h.Set("X-Codex-Primary-Reset-After-Seconds", "3600")
		h.Set("X-Codex-Secondary-Used-Percent", weekly)
		h.Set("X-Codex-Secondary-Window-Minutes", "10080")
		h.Set("X-Codex-Secondary-Reset-At", fmt.Sprint(reset))
		h.Set("X-Codex-Credits-Has-Credits", "true")
		h.Set("X-Codex-Credits-Balance", balance)
		return h
	}

	markCodexHeaders(t, manager, a, model, headers("80", "500"))
	if got := selectUsageGuarded(t, manager, "codex", model); got != a {
		t.Fatalf("selected %q, want %s with room in both windows", got, a)
	}

	// The balance fell although the windows report room: the last request was
	// billed to credits, so the credential is held right away.
	markCodexHeaders(t, manager, a, model, headers("99", "499.5"))
	auth, _ := manager.GetByID(a)
	if !CodexCreditGateHolding(auth, time.Now()) || !strings.Contains(auth.StatusMessage, "credit balance fell") {
		t.Fatalf("falling balance did not hold: %q", auth.StatusMessage)
	}
	if got := selectUsageGuarded(t, manager, "codex", model); got != b {
		t.Fatalf("selected %q, want %s", got, b)
	}

	// A response with a used-up weekly window holds until the weekly reset.
	if _, _, errReset := manager.ResetQuota(context.Background(), a); errReset != nil {
		t.Fatal(errReset)
	}
	markCodexHeaders(t, manager, a, model, headers("100", "499.5"))
	auth, _ = manager.GetByID(a)
	if !CodexCreditGateHolding(auth, time.Now()) || auth.Quota.NextRecoverAt.Unix() != reset {
		t.Fatalf("used-up weekly window: status=%q recover=%v want %v", auth.StatusMessage, auth.Quota.NextRecoverAt, time.Unix(reset, 0))
	}
	if got := selectUsageGuarded(t, manager, "codex", model); got != b {
		t.Fatalf("selected %q, want %s", got, b)
	}
}

func TestCodexCreditGate_InFlightAllowedOrNoCredits(t *testing.T) {
	model := "credit-gate-inflight-allowed-model"
	manager, _, _, a, b := newCreditGateManager(t, model, map[string]any{MetadataAllowCreditUsage: true})
	h := http.Header{}
	h.Set("X-Codex-Secondary-Used-Percent", "100")
	h.Set("X-Codex-Secondary-Window-Minutes", "10080")
	h.Set("X-Codex-Credits-Has-Credits", "true")
	h.Set("X-Codex-Credits-Balance", "10")
	markCodexHeaders(t, manager, a, model, h)
	if auth, _ := manager.GetByID(a); CodexCreditGateHolding(auth, time.Now()) {
		t.Fatal("held a credential with credit usage on")
	}

	allow := false
	if _, errSet := manager.SetCodexCreditUsage(context.Background(), a, &allow); errSet != nil {
		t.Fatal(errSet)
	}
	if auth, _ := manager.GetByID(a); !CodexCreditGateHolding(auth, time.Now()) {
		t.Fatal("turning credit usage off did not apply the gate")
	}
	// Without credits Codex rejects requests itself; the gate stays out of it.
	h.Set("X-Codex-Credits-Has-Credits", "false")
	h.Set("X-Codex-Credits-Balance", "0")
	markCodexHeaders(t, manager, b, model, h)
	if auth, _ := manager.GetByID(b); CodexCreditGateHolding(auth, time.Now()) {
		t.Fatal("gate held an account without credits")
	}
}

func usePlanMetadata(steps ...UseOncePlanStep) map[string]any {
	return map[string]any{MetadataUseOnce: true, MetadataUseOncePlan: UseOncePlanMetadata(steps), MetadataUseOnceStep: 0}
}

func TestUseOncePlan_ResetStepRedeemsWithoutCredits(t *testing.T) {
	model := "use-once-plan-model"
	manager, executor, guard, a, b := newCreditGateManager(t, model, usePlanMetadata(
		UseOncePlanStep{Action: UseOnceStepUse, Target: 0},
		UseOncePlanStep{Action: UseOnceStepReset},
		UseOncePlanStep{Action: UseOnceStepUse, Target: 10},
	))
	ctx := context.Background()

	executor.setWeeklyUsed(a, 50)
	manager.checkUsageGuards(ctx, guard)
	if got := selectUsageGuarded(t, manager, "codex", model); got != a {
		t.Fatalf("selected %q, want %s on the first use step", got, a)
	}

	// The window is used up: the plan redeems a weekly reset instead of
	// spilling into credits, and moves on to the second use step.
	executor.setWeeklyUsed(a, 100)
	manager.checkUsageGuards(ctx, guard)
	auth, _ := manager.GetByID(a)
	if len(executor.consumeIDs) != 1 || executor.consumeIDs[0] == "" {
		t.Fatalf("consume calls = %v, want one with a request id", executor.consumeIDs)
	}
	if steps, step, ok := UseOncePlanState(auth); !ok || step != 2 || steps[step].Target != 10 {
		t.Fatalf("plan step = %d (%v), want the second use step", step, ok)
	}
	if UseOncePhase(auth) != UseOnceStepUse || UseOnceStopped(auth) || CodexCreditGateHolding(auth, time.Now()) {
		t.Fatalf("after the reset: phase=%q stopped=%v status=%q", UseOncePhase(auth), UseOnceStopped(auth), auth.StatusMessage)
	}
	if _, ok := auth.Metadata[metadataUseOnceResetRequest]; ok {
		t.Fatal("finished reset kept its request id")
	}
	if target, _ := metadataNumber(auth.Metadata[MetadataUseOnceTarget]); target != 10 {
		t.Fatalf("use_once_target = %v, want 10", auth.Metadata[MetadataUseOnceTarget])
	}
	if got := selectUsageGuarded(t, manager, "codex", model); got != a {
		t.Fatalf("selected %q, want %s after the reset", got, a)
	}

	executor.setWeeklyUsed(a, 30)
	manager.checkUsageGuards(ctx, guard)
	if got := selectUsageGuarded(t, manager, "codex", model); got != a {
		t.Fatalf("selected %q, want %s with 70%% left", got, a)
	}
	// 8% left is below the last target: the plan ends.
	executor.setWeeklyUsed(a, 92)
	manager.checkUsageGuards(ctx, guard)
	auth, _ = manager.GetByID(a)
	if !UseOnceStopped(auth) || UseOncePhase(auth) != "stopped" || auth.Disabled {
		t.Fatalf("plan did not finish: phase=%q disabled=%v", UseOncePhase(auth), auth.Disabled)
	}
	if got := selectUsageGuarded(t, manager, "codex", model); got != b {
		t.Fatalf("selected %q, want %s after the plan", got, b)
	}
	if len(executor.consumeIDs) != 1 {
		t.Fatalf("consume calls = %d, want 1", len(executor.consumeIDs))
	}
}

func TestUseOncePlan_ResetStepRetriesSameRequestAndSkipsOnNaturalReset(t *testing.T) {
	model := "use-once-plan-retry-model"
	manager, executor, guard, a, b := newCreditGateManager(t, model, usePlanMetadata(
		UseOncePlanStep{Action: UseOnceStepUse, Target: 0},
		UseOncePlanStep{Action: UseOnceStepReset},
		UseOncePlanStep{Action: UseOnceStepUse, Target: 0},
	))
	ctx := context.Background()
	executor.consumeFail = true

	executor.setWeeklyUsed(a, 100)
	manager.checkUsageGuards(ctx, guard)
	auth, _ := manager.GetByID(a)
	if UseOncePhase(auth) != UseOnceStepReset || !UseOnceStopped(auth) {
		t.Fatalf("phase = %q, want the reset step with routing stopped", UseOncePhase(auth))
	}
	if got := selectUsageGuarded(t, manager, "codex", model); got != b {
		t.Fatalf("selected %q, want %s while waiting on the reset", got, b)
	}
	manager.checkUsageGuards(ctx, guard)
	if len(executor.consumeIDs) != 2 || executor.consumeIDs[0] != executor.consumeIDs[1] {
		t.Fatalf("retry used request ids %v, want the stored id twice", executor.consumeIDs)
	}

	// The week resets on its own before a redemption worked: the step ends
	// without spending a weekly reset.
	executor.consumeFail = false
	executor.setWeeklyUsed(a, 1)
	manager.checkUsageGuards(ctx, guard)
	auth, _ = manager.GetByID(a)
	if _, step, _ := UseOncePlanState(auth); step != 2 || UseOnceStopped(auth) {
		t.Fatalf("step = %d stopped=%v, want the last use step routing", step, UseOnceStopped(auth))
	}
	if len(executor.consumeIDs) != 2 {
		t.Fatalf("natural reset still redeemed: %v", executor.consumeIDs)
	}
	if got := selectUsageGuarded(t, manager, "codex", model); got != a {
		t.Fatalf("selected %q, want %s", got, a)
	}
}

func TestUseOncePlan_DeclinedResetStopsPlan(t *testing.T) {
	model := "use-once-plan-declined-model"
	manager, executor, guard, a, _ := newCreditGateManager(t, model, usePlanMetadata(
		UseOncePlanStep{Action: UseOnceStepUse, Target: 0},
		UseOncePlanStep{Action: UseOnceStepReset},
		UseOncePlanStep{Action: UseOnceStepUse, Target: 0},
	))
	executor.resetCredits = 0
	executor.setWeeklyUsed(a, 100)
	manager.checkUsageGuards(context.Background(), guard)
	auth, _ := manager.GetByID(a)
	if UseOncePhase(auth) != "stopped" || !strings.Contains(auth.StatusMessage, "no weekly reset left") {
		t.Fatalf("phase=%q status=%q, want the plan stopped", UseOncePhase(auth), auth.StatusMessage)
	}
	if len(executor.consumeIDs) != 0 {
		t.Fatal("redeemed without reset credits")
	}
}

func TestValidateUseOncePlan(t *testing.T) {
	use := func(target float64) UseOncePlanStep { return UseOncePlanStep{Action: UseOnceStepUse, Target: target} }
	reset := UseOncePlanStep{Action: UseOnceStepReset}
	valid := [][]UseOncePlanStep{
		{use(20)},
		{use(0), reset, use(10)},
		{use(0), reset, use(0), reset, use(5)},
		{reset, use(0)},
	}
	for _, plan := range valid {
		if err := ValidateUseOncePlan(plan); err != nil {
			t.Fatalf("%v rejected: %v", plan, err)
		}
	}
	invalid := [][]UseOncePlanStep{
		nil,
		{use(10), reset, use(0)},
		{use(0), reset},
		{use(0), use(10)},
		{use(0), reset, reset, use(0)},
		{use(101)},
		{{Action: "spend"}},
	}
	for _, plan := range invalid {
		if err := ValidateUseOncePlan(plan); err == nil {
			t.Fatalf("%v accepted", plan)
		}
	}
	// Plans read back from an auth file arrive as generic JSON.
	steps, ok := parseUseOncePlan([]any{map[string]any{"action": "use", "target": 0.0}, map[string]any{"action": "reset"}, map[string]any{"action": "use", "target": "10"}})
	if !ok || len(steps) != 3 || steps[2].Target != 10 {
		t.Fatalf("parsed %v %v", steps, ok)
	}
}
