package auth

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

func TestDecideUsageGuard(t *testing.T) {
	t.Parallel()
	minimum := func(v float64) usageGuardSettings { return usageGuardSettings{minRemaining: v, hasMinRemaining: true} }
	useOnce := func(lastRemaining float64) usageGuardSettings {
		return usageGuardSettings{useOnce: true, lastRemaining: lastRemaining, hasLastRemaining: true}
	}
	for _, tc := range []struct {
		name      string
		settings  usageGuardSettings
		remaining float64
		want      usageGuardAction
		wantLast  float64
		setLast   bool
	}{
		{"min: above", minimum(20), 30, usageGuardAllow, 0, false},
		{"min: at threshold", minimum(20), 20, usageGuardAllow, 0, false},
		{"min: below", minimum(20), 19.5, usageGuardHold, 0, false},
		{"once: first reading is stored", usageGuardSettings{useOnce: true}, 70, usageGuardAllow, 70, true},
		{"once: remainder falling is use", useOnce(70), 40, usageGuardAllow, 40, true},
		{"once: unchanged", useOnce(70), 70, usageGuardAllow, 0, false},
		{"once: remainder up 5 points", useOnce(70), 75, usageGuardAllow, 75, true},
		{"once: remainder up over 5 points is a reset", useOnce(70), 75.1, usageGuardRetire, 75.1, true},
		{"once: window reset retires", useOnce(40), 96, usageGuardRetire, 96, true},
		{"once: empty", useOnce(1), 0, usageGuardRetire, 0, true},
		{"once: below minimum retires", usageGuardSettings{useOnce: true, lastRemaining: 15, hasLastRemaining: true, minRemaining: 12, hasMinRemaining: true}, 11, usageGuardRetire, 11, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := decideUsageGuard(tc.settings, tc.remaining)
			if got.action != tc.want {
				t.Fatalf("action = %v (%s), want %v", got.action, got.reason, tc.want)
			}
			if got.setLastRemaining != tc.setLast || (tc.setLast && got.lastRemaining != tc.wantLast) {
				t.Fatalf("last remaining = %v/%v, want %v/%v", got.lastRemaining, got.setLastRemaining, tc.wantLast, tc.setLast)
			}
		})
	}
}

func TestUsageGuardSettingsFromMetadata(t *testing.T) {
	t.Parallel()
	for _, provider := range []string{"claude", "codex"} {
		settings, ok := usageGuardSettingsOf(&Auth{Provider: provider, Metadata: map[string]any{
			MetadataMinRemaining: json.Number("15"), MetadataUseOnce: "true",
		}})
		if !ok || !settings.useOnce || !settings.hasMinRemaining || settings.minRemaining != 15 {
			t.Fatalf("%s: settings = %+v ok=%v", provider, settings, ok)
		}
	}
	if _, ok := usageGuardSettingsOf(&Auth{Provider: "gemini", Metadata: map[string]any{MetadataUseOnce: true}}); ok {
		t.Fatal("a provider without a usage endpoint enabled the usage guard")
	}
	if _, ok := usageGuardSettingsOf(&Auth{Provider: "claude", Metadata: map[string]any{MetadataMinRemaining: 0.0}}); ok {
		t.Fatal("min_remaining 0 enabled the usage guard")
	}
}

func TestParseCodexWeeklyUsage(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		body string
		want float64
		ok   bool
	}{
		{"weekly is secondary", `{"rate_limit":{"primary_window":{"used_percent":90,"limit_window_seconds":18000},"secondary_window":{"used_percent":37,"limit_window_seconds":604800}}}`, 37, true},
		{"weekly is primary", `{"rate_limit":{"primary_window":{"used_percent":12.5,"limit_window_seconds":604800}}}`, 12.5, true},
		{"team monthly window", `{"rate_limit":{"primary_window":{"used_percent":5,"limit_window_seconds":18000},"secondary_window":{"used_percent":61,"limit_window_seconds":2592000}}}`, 61, true},
		{"camelCase, no durations", `{"rateLimit":{"primaryWindow":{"usedPercent":80},"secondaryWindow":{"usedPercent":22}}}`, 22, true},
		{"only a five-hour window", `{"rate_limit":{"primary_window":{"used_percent":40,"limit_window_seconds":18000}}}`, 0, false},
		{"no used_percent", `{"rate_limit":{"secondary_window":{"limit_window_seconds":604800}}}`, 0, false},
		{"no rate_limit", `{"plan_type":"plus"}`, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseCodexWeeklyUsage([]byte(tc.body))
			if (err == nil) != tc.ok || got != tc.want {
				t.Fatalf("parseCodexWeeklyUsage() = %v, %v; want %v, ok=%v", got, err, tc.want, tc.ok)
			}
		})
	}
}

// usageGuardExecutor answers its provider's usage endpoint with a
// per-credential weekly usage.
type usageGuardExecutor struct {
	provider string

	mu       sync.Mutex
	weekly   map[string]float64
	failures map[string]bool
	calls    map[string]int
}

func (e *usageGuardExecutor) setRemaining(authID string, remaining float64) {
	e.mu.Lock()
	e.weekly[authID] = 100 - remaining
	e.mu.Unlock()
}

func (e *usageGuardExecutor) Identifier() string { return e.provider }

func (*usageGuardExecutor) Execute(context.Context, *Auth, cliproxyexecutor.Request, cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	return cliproxyexecutor.Response{}, nil
}

func (*usageGuardExecutor) ExecuteStream(context.Context, *Auth, cliproxyexecutor.Request, cliproxyexecutor.Options) (*cliproxyexecutor.StreamResult, error) {
	return nil, &Error{HTTPStatus: http.StatusNotImplemented, Message: "not implemented"}
}

func (*usageGuardExecutor) Refresh(_ context.Context, auth *Auth) (*Auth, error) { return auth, nil }

func (*usageGuardExecutor) CountTokens(context.Context, *Auth, cliproxyexecutor.Request, cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	return cliproxyexecutor.Response{}, nil
}

func (e *usageGuardExecutor) HttpRequest(_ context.Context, auth *Auth, req *http.Request) (*http.Response, error) {
	switch e.provider {
	case "codex":
		accountID, _ := auth.Metadata["account_id"].(string)
		if req.URL.String() != codexUsageURL || req.Header.Get("Chatgpt-Account-Id") != accountID {
			return nil, fmt.Errorf("unexpected request %s account %q", req.URL, req.Header.Get("Chatgpt-Account-Id"))
		}
	default:
		if req.URL.String() != claudeUsageURL || req.Header.Get("Anthropic-Beta") == "" {
			return nil, fmt.Errorf("unexpected request %s", req.URL)
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.calls[auth.ID]++
	if e.failures[auth.ID] {
		return &http.Response{StatusCode: http.StatusBadGateway, Body: io.NopCloser(strings.NewReader("{}"))}, nil
	}
	body := fmt.Sprintf(`{"five_hour":{"utilization":3,"resets_at":"2026-10-17T12:00:00Z"},"seven_day":{"utilization":%g,"resets_at":"2026-10-20T00:00:00Z"}}`, e.weekly[auth.ID])
	if e.provider == "codex" {
		body = fmt.Sprintf(`{"plan_type":"plus","rate_limit":{"allowed":true,"limit_reached":false,"primary_window":{"used_percent":3,"limit_window_seconds":18000},"secondary_window":{"used_percent":%g,"limit_window_seconds":604800}}}`, e.weekly[auth.ID])
	}
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader([]byte(body)))}, nil
}

func newUsageGuardManager(t *testing.T, provider, model string, auths ...*Auth) (*Manager, *usageGuardExecutor, *usageGuard) {
	t.Helper()
	manager := NewManager(nil, &FillFirstSelector{}, nil)
	executor := &usageGuardExecutor{provider: provider, weekly: map[string]float64{}, failures: map[string]bool{}, calls: map[string]int{}}
	manager.RegisterExecutor(executor)
	reg := registry.GetGlobalRegistry()
	for _, auth := range auths {
		if auth.Metadata == nil {
			auth.Metadata = make(map[string]any)
		}
		if authAccessToken(auth) == "" {
			auth.Metadata["access_token"] = "usage-test-token-" + auth.ID
		}
		if _, errRegister := manager.Register(context.Background(), auth); errRegister != nil {
			t.Fatalf("register %s: %v", auth.ID, errRegister)
		}
		reg.RegisterClient(auth.ID, provider, []*registry.ModelInfo{{ID: model}})
		id := auth.ID
		t.Cleanup(func() { reg.UnregisterClient(id) })
		manager.RefreshSchedulerEntry(auth.ID)
	}
	return manager, executor, &usageGuard{
		cancel:        func() {},
		holds:         map[string]time.Time{},
		starterJitter: func() time.Duration { return 0 },
	}
}

func selectUsageGuarded(t *testing.T, manager *Manager, provider, model string) string {
	t.Helper()
	selected, errSelect := manager.SelectAuth(context.Background(), provider, model, cliproxyexecutor.Options{})
	if errSelect != nil {
		t.Fatalf("SelectAuth() error = %v", errSelect)
	}
	return selected.ID
}

// guardedPair returns two active credentials a and b of provider; a carries
// metadata. Codex credentials get distinct ChatGPT account ids.
func guardedPair(provider string, metadata map[string]any) (*Auth, *Auth) {
	if metadata == nil {
		metadata = map[string]any{}
	}
	metadata["refresh_token"] = "refresh-a"
	a := &Auth{ID: provider + "-a", Provider: provider, Status: StatusActive, Metadata: metadata}
	b := &Auth{ID: provider + "-b", Provider: provider, Status: StatusActive, Metadata: map[string]any{"refresh_token": "refresh-b"}}
	if provider == "codex" {
		a.Metadata["account_id"] = "acct-a"
		b.Metadata["account_id"] = "acct-b"
	}
	return a, b
}

func TestUsageGuard_MinRemainingHoldsAndReleases(t *testing.T) {
	for _, provider := range []string{"claude", "codex"} {
		t.Run(provider, func(t *testing.T) {
			model := "usage-guard-min-model-" + provider
			guarded, other := guardedPair(provider, map[string]any{MetadataMinRemaining: 20.0})
			a, b := guarded.ID, other.ID
			manager, executor, guard := newUsageGuardManager(t, provider, model, guarded, other)
			ctx := context.Background()

			executor.setRemaining(a, 50)
			manager.checkUsageGuards(ctx, guard)
			if got := selectUsageGuarded(t, manager, provider, model); got != a {
				t.Fatalf("selected %q, want %s (50%% left is above the minimum)", got, a)
			}
			if executor.calls[a] != 1 || executor.calls[b] != 1 {
				t.Fatalf("calls = %v, want both OAuth credentials polled (%s guarded)", executor.calls, a)
			}

			executor.setRemaining(a, 15)
			manager.checkUsageGuards(ctx, guard)
			if got := selectUsageGuarded(t, manager, provider, model); got != b {
				t.Fatalf("selected %q, want %s (%s has 15%% left, below 20%%)", got, b, a)
			}

			// A failed check keeps the hold rather than guessing.
			executor.failures[a] = true
			manager.checkUsageGuards(ctx, guard)
			if got := selectUsageGuarded(t, manager, provider, model); got != b {
				t.Fatalf("selected %q after a failed check, want %s (hold kept)", got, b)
			}
			executor.failures[a] = false

			// The weekly window reset: remaining is back up, so the hold is lifted.
			executor.setRemaining(a, 98)
			manager.checkUsageGuards(ctx, guard)
			if got := selectUsageGuarded(t, manager, provider, model); got != a {
				t.Fatalf("selected %q, want %s (hold released)", got, a)
			}
			if auth, _ := manager.GetByID(a); auth.Disabled {
				t.Fatal("min_remaining disabled the credential")
			}
		})
	}
}

func TestUsageGuard_UseOnceRetiresOnWindowReset(t *testing.T) {
	for _, provider := range []string{"claude", "codex"} {
		t.Run(provider, func(t *testing.T) {
			model := "usage-guard-once-model-" + provider
			once, other := guardedPair(provider, map[string]any{MetadataUseOnce: true})
			a, b := once.ID, other.ID
			manager, executor, guard := newUsageGuardManager(t, provider, model, once, other)
			ctx := context.Background()

			executor.setRemaining(a, 60)
			manager.checkUsageGuards(ctx, guard)
			auth, _ := manager.GetByID(a)
			if last, _ := metadataNumber(auth.Metadata[metadataUseOnceLastRemaining]); last != 60 {
				t.Fatalf("last remaining = %v, want 60", auth.Metadata[metadataUseOnceLastRemaining])
			}

			// Using the credential is the point: a falling remainder never retires it.
			executor.setRemaining(a, 30)
			manager.checkUsageGuards(ctx, guard)
			if got := selectUsageGuarded(t, manager, provider, model); got != a {
				t.Fatalf("selected %q, want %s (a falling remainder must not retire)", got, a)
			}
			for _, remaining := range []float64{34, 38} {
				executor.setRemaining(a, remaining)
				manager.checkUsageGuards(ctx, guard)
				if auth, _ := manager.GetByID(a); auth.Disabled {
					t.Fatalf("remaining rising 4 points (to %v%%) retired the credential", remaining)
				}
			}

			// The window reset: remaining jumped from 38% to 97%.
			executor.setRemaining(a, 97)
			manager.checkUsageGuards(ctx, guard)
			auth, ok := manager.GetByID(a)
			if !ok {
				t.Fatal("retiring removed the credential; the login must be kept")
			}
			if auth.Disabled || auth.Metadata["disabled"] == true || !UseOnceStopped(auth) {
				t.Fatalf("auth not retired: disabled=%v metadata=%v", auth.Disabled, auth.Metadata)
			}
			if got := selectUsageGuarded(t, manager, provider, model); got != b {
				t.Fatalf("selected %q, want %s (%s retired)", got, b, a)
			}

			// Enabled credentials remain refreshable while routing is stopped.
			if _, errRefresh := manager.ForceRefreshAuth(ctx, a); errRefresh != nil {
				t.Fatalf("refresh stopped credential: %v", errRefresh)
			}
			if auth, _ := manager.GetByID(a); !UseOnceStopped(auth) || auth.Disabled {
				t.Fatal("refresh changed routing stop")
			}
			// Resetting cooldown cannot bypass a persistent routing stop.
			if _, _, errReset := manager.ResetQuota(ctx, a); errReset != nil {
				t.Fatal(errReset)
			}
			if got := selectUsageGuarded(t, manager, provider, model); got != b {
				t.Fatal("quota reset bypassed stop")
			}
			// A later quota-window reset does not bring it back.
			executor.setRemaining(a, 100)
			calls := executor.calls[a]
			manager.checkUsageGuards(ctx, guard)
			if auth, _ := manager.GetByID(a); auth.Disabled || !UseOnceStopped(auth) || executor.calls[a] != calls+1 {
				t.Fatal("a stopped credential was not observed or resumed routing")
			}
		})
	}
}

func TestUsageGuard_ReleaseLeavesUpstreamCooldown(t *testing.T) {
	const model = "usage-guard-429-model"
	guarded := &Auth{ID: "claude-a", Provider: "claude", Status: StatusActive, Metadata: map[string]any{MetadataMinRemaining: 20.0}}
	manager, executor, guard := newUsageGuardManager(t, "claude", model, guarded)
	ctx := context.Background()

	executor.setRemaining("claude-a", 10)
	manager.checkUsageGuards(ctx, guard)
	// An upstream 429 replaces the hold with its own longer cooldown.
	upstream := time.Now().Add(3 * time.Hour)
	if errMutate := manager.mutateAuthAvailability(ctx, "claude-a", func(auth *Auth, _ time.Time) bool {
		auth.Quota.NextRecoverAt = upstream
		auth.NextRetryAfter = upstream
		return true
	}); errMutate != nil {
		t.Fatal(errMutate)
	}
	executor.setRemaining("claude-a", 90)
	manager.checkUsageGuards(ctx, guard)
	auth, _ := manager.GetByID("claude-a")
	if !auth.Quota.Exceeded || !auth.Quota.NextRecoverAt.Equal(upstream) {
		t.Fatalf("release cleared an upstream cooldown: %+v", auth.Quota)
	}
}

func TestUsageGuard_UseOnceReenabledStartsOver(t *testing.T) {
	const model = "usage-guard-reenable-model"
	once := &Auth{ID: "claude-a", Provider: "claude", Status: StatusActive, Metadata: map[string]any{MetadataUseOnce: true}}
	manager, executor, guard := newUsageGuardManager(t, "claude", model, once)
	ctx := context.Background()

	executor.setRemaining("claude-a", 70)
	manager.checkUsageGuards(ctx, guard)
	executor.setRemaining("claude-a", 80)
	manager.checkUsageGuards(ctx, guard)
	if auth, _ := manager.GetByID("claude-a"); !UseOnceStopped(auth) {
		t.Fatal("precondition: credential did not retire")
	}

	// The operator re-enables it from the panel.
	if errMutate := manager.mutateAuthAvailability(ctx, "claude-a", func(auth *Auth, _ time.Time) bool {
		auth.Disabled, auth.Status = false, StatusActive
		auth.Metadata["disabled"] = false
		delete(auth.Metadata, metadataUseOnceRetired)
		delete(auth.Metadata, metadataUseOnceLastRemaining)
		return true
	}); errMutate != nil {
		t.Fatal(errMutate)
	}
	executor.setRemaining("claude-a", 78)
	manager.checkUsageGuards(ctx, guard)
	auth, _ := manager.GetByID("claude-a")
	if auth.Disabled {
		t.Fatal("re-enabled credential retired again against its old remainder")
	}
	if last, _ := metadataNumber(auth.Metadata[metadataUseOnceLastRemaining]); last != 78 {
		t.Fatalf("last remaining = %v, want 78", auth.Metadata[metadataUseOnceLastRemaining])
	}
	if _, ok := auth.Metadata[metadataUseOnceRetired]; ok {
		t.Fatal("retired marker kept after re-enable")
	}
	executor.setRemaining("claude-a", 83.5)
	manager.checkUsageGuards(ctx, guard)
	if auth, _ := manager.GetByID("claude-a"); !UseOnceStopped(auth) {
		t.Fatal("did not retire when remaining rose 5.5 points")
	}
}
