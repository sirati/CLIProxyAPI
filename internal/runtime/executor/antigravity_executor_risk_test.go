package executor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/riskguard"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

const (
	riskBare429Body  = `{"error":{"code":429,"message":"Resource has been exhausted (e.g. check quota).","status":"RESOURCE_EXHAUSTED"}}`
	riskQuota429Body = `{"error":{"code":429,"message":"You have exhausted your capacity on this model.","status":"RESOURCE_EXHAUSTED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"QUOTA_EXHAUSTED"},{"@type":"type.googleapis.com/google.rpc.RetryInfo","retryDelay":"90s"}]}}`
	riskLocationBody = `{"error":{"code":403,"message":"Location not supported","status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"UNSUPPORTED_LOCATION"}]}}`
	riskGeminiOKBody = `{"response":{"candidates":[{"content":{"role":"model","parts":[{"text":"ok"}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":1,"candidatesTokenCount":1,"totalTokenCount":2}}}`
	riskGeminiModel  = "gemini-3-flash"
	riskClaudeModel  = "claude-sonnet-4-6"
	riskClientUA     = "antigravity/1.11.3 linux/amd64"
)

var riskRequestPayload = []byte(`{"request":{"systemInstruction":{"parts":[{"text":"You are a coding agent."}]},"contents":[{"role":"user","parts":[{"text":"hi"}]}]}}`)

// riskUpstream is a fake Antigravity upstream that counts generate calls per
// credential token and background control-plane calls separately.
type riskUpstream struct {
	mu         sync.Mutex
	calls      map[string]int
	total      int
	background int
}

func newRiskUpstream(t *testing.T, respond func(w http.ResponseWriter, r *http.Request, token string)) (*riskUpstream, *httptest.Server) {
	t.Helper()
	u := &riskUpstream{calls: make(map[string]int)}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		_ = r.Body.Close()
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if strings.Contains(r.URL.Path, "loadCodeAssist") || strings.Contains(r.URL.Path, "fetchAvailableModels") || strings.Contains(r.URL.Path, "onboardUser") {
			u.mu.Lock()
			u.background++
			u.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{}`))
			return
		}
		u.mu.Lock()
		u.calls[token]++
		u.total++
		u.mu.Unlock()
		respond(w, r, token)
	}))
	t.Cleanup(srv.Close)
	return u, srv
}

func (u *riskUpstream) count(token string) int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.calls[token]
}

func (u *riskUpstream) totalCalls() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.total
}

func (u *riskUpstream) backgroundCalls() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.background
}

func writeRiskJSON(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}

func writeRiskSSE(w http.ResponseWriter, frame string) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("data: " + frame + "\n\n"))
}

type riskCred struct {
	id    string
	token string
}

func newRiskManager(t *testing.T, cfg *config.Config, baseURL, model string, n int, customize ...func(*cliproxyauth.Auth)) (*cliproxyauth.Manager, []riskCred) {
	t.Helper()
	resetAntigravityCreditsRetryState()
	riskguard.Reset()
	t.Cleanup(func() {
		resetAntigravityCreditsRetryState()
		riskguard.Reset()
	})
	manager := cliproxyauth.NewManager(nil, &cliproxyauth.FillFirstSelector{}, nil)
	manager.SetConfig(cfg)
	manager.SetRetryConfig(0, 0, 0)
	manager.RegisterExecutor(NewAntigravityExecutor(cfg))

	reg := registry.GetGlobalRegistry()
	prefix := strings.NewReplacer("/", "-", " ", "-").Replace(t.Name())
	creds := make([]riskCred, 0, n)
	for i := 1; i <= n; i++ {
		id := fmt.Sprintf("%s-cred-%d", prefix, i)
		token := "tok-" + id
		auth := &cliproxyauth.Auth{
			ID:         id,
			Provider:   "antigravity",
			Status:     cliproxyauth.StatusActive,
			Attributes: map[string]string{"base_url": baseURL},
			Metadata: map[string]any{
				"access_token":  token,
				"refresh_token": "rt-" + id,
				"project_id":    "project-" + id,
				"expired":       time.Now().Add(time.Hour).Format(time.RFC3339),
			},
		}
		for _, fn := range customize {
			fn(auth)
		}
		reg.RegisterClient(id, "antigravity", []*registry.ModelInfo{{ID: model}})
		authID := id
		t.Cleanup(func() { reg.UnregisterClient(authID) })
		t.Cleanup(func() { closeAntigravityAuthIdleTransports(auth) })
		if _, errRegister := manager.Register(context.Background(), auth); errRegister != nil {
			t.Fatalf("Register(%s) error = %v", id, errRegister)
		}
		creds = append(creds, riskCred{id: id, token: token})
	}
	return manager, creds
}

func riskOptions() cliproxyexecutor.Options {
	return cliproxyexecutor.Options{
		SourceFormat:   sdktranslator.FormatAntigravity,
		ResponseFormat: sdktranslator.FormatAntigravity,
		Headers:        http.Header{"User-Agent": []string{riskClientUA}},
	}
}

func riskExecute(m *cliproxyauth.Manager, model string) error {
	_, err := m.Execute(context.Background(), []string{"antigravity"}, cliproxyexecutor.Request{Model: model, Payload: riskRequestPayload}, riskOptions())
	return err
}

func riskStream(t *testing.T, m *cliproxyauth.Manager, model string) error {
	t.Helper()
	result, err := m.ExecuteStream(context.Background(), []string{"antigravity"}, cliproxyexecutor.Request{Model: model, Payload: riskRequestPayload}, riskOptions())
	if err != nil {
		return err
	}
	var streamErr error
	for chunk := range result.Chunks {
		if chunk.Err != nil && streamErr == nil {
			streamErr = chunk.Err
		}
	}
	return streamErr
}

func riskClassOf(err error) riskguard.Class {
	var sErr statusErr
	if errors.As(err, &sErr) {
		return sErr.riskClass
	}
	return riskguard.ClassNone
}

func assertRiskCredentialNotCooled(t *testing.T, m *cliproxyauth.Manager, id, model string) {
	t.Helper()
	auth, ok := m.GetByID(id)
	if !ok || auth == nil {
		t.Fatalf("auth %s missing", id)
	}
	if auth.Disabled || auth.Status == cliproxyauth.StatusDisabled {
		t.Fatalf("auth %s disabled: status=%q msg=%q", id, auth.Status, auth.StatusMessage)
	}
	if auth.Unavailable || !auth.NextRetryAfter.IsZero() || auth.Quota.Exceeded {
		t.Fatalf("auth %s cooled: unavailable=%v next=%v quota=%+v", id, auth.Unavailable, auth.NextRetryAfter, auth.Quota)
	}
	if state := auth.ModelStates[model]; state != nil && (state.Unavailable || !state.NextRetryAfter.IsZero() || state.Quota.Exceeded) {
		t.Fatalf("auth %s model %s cooled: %+v", id, model, state)
	}
	if !cliproxyauth.IsAuthAvailableForModel(auth, model, time.Now()) {
		t.Fatalf("auth %s not available for %s", id, model)
	}
}

// usageCapture collects usage records for one test's credentials.
type usageCapture struct {
	prefix  string
	records chan usage.Record
}

func (c *usageCapture) HandleUsage(_ context.Context, record usage.Record) {
	if !strings.HasPrefix(record.AuthID, c.prefix) {
		return
	}
	select {
	case c.records <- record:
	default:
	}
}

func captureRiskUsage(t *testing.T) *usageCapture {
	t.Helper()
	c := &usageCapture{prefix: strings.NewReplacer("/", "-", " ", "-").Replace(t.Name()) + "-cred-", records: make(chan usage.Record, 16)}
	usage.RegisterPlugin(c)
	return c
}

func (c *usageCapture) next(t *testing.T) usage.Record {
	t.Helper()
	select {
	case record := <-c.records:
		return record
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for usage record")
		return usage.Record{}
	}
}

// TestAntigravityRiskFingerprint429StopsWithoutRotationOrCooldown covers the
// issue #7768 acceptance criterion: with stop-on-fingerprint-429, a
// detail-free RESOURCE_EXHAUSTED makes exactly one upstream attempt, never
// rotates to a sibling credential, and cools nothing, whether it arrives as an
// HTTP 429, an HTTP 200 in-band error, or an SSE error frame.
func TestAntigravityRiskFingerprint429StopsWithoutRotationOrCooldown(t *testing.T) {
	cases := []struct {
		name    string
		model   string
		respond func(w http.ResponseWriter)
		run     func(t *testing.T, m *cliproxyauth.Manager, model string) error
	}{
		{
			name:    "http_429_execute",
			model:   riskGeminiModel,
			respond: func(w http.ResponseWriter) { writeRiskJSON(w, http.StatusTooManyRequests, riskBare429Body) },
			run:     func(_ *testing.T, m *cliproxyauth.Manager, model string) error { return riskExecute(m, model) },
		},
		{
			name:    "http_200_inband_error_execute",
			model:   riskGeminiModel,
			respond: func(w http.ResponseWriter) { writeRiskJSON(w, http.StatusOK, riskBare429Body) },
			run:     func(_ *testing.T, m *cliproxyauth.Manager, model string) error { return riskExecute(m, model) },
		},
		{
			name:    "sse_error_frame_claude_nonstream",
			model:   riskClaudeModel,
			respond: func(w http.ResponseWriter) { writeRiskSSE(w, riskBare429Body) },
			run:     func(_ *testing.T, m *cliproxyauth.Manager, model string) error { return riskExecute(m, model) },
		},
		{
			name:    "sse_error_frame_stream",
			model:   riskClaudeModel,
			respond: func(w http.ResponseWriter) { writeRiskSSE(w, riskBare429Body) },
			run:     riskStream,
		},
		{
			name:    "http_429_stream",
			model:   riskClaudeModel,
			respond: func(w http.ResponseWriter) { writeRiskJSON(w, http.StatusTooManyRequests, riskBare429Body) },
			run:     riskStream,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			upstream, srv := newRiskUpstream(t, func(w http.ResponseWriter, _ *http.Request, _ string) { tc.respond(w) })
			cfg := &config.Config{}
			cfg.Antigravity.RiskGuards.StopOnFingerprint429 = true
			manager, creds := newRiskManager(t, cfg, srv.URL, tc.model, 3)
			manager.SetRetryConfig(2, 0, 0)

			errRun := tc.run(t, manager, tc.model)
			if errRun == nil {
				t.Fatal("request succeeded, want fingerprint-like 429 error")
			}
			if got := upstream.totalCalls(); got != 1 {
				t.Fatalf("upstream attempts = %d, want exactly 1 (no rotation, no retry)", got)
			}
			if !cliproxyauth.IsRequestStopError(errRun) {
				t.Fatalf("error %T is not a request stop: %v", errRun, errRun)
			}
			if class := riskClassOf(errRun); class != riskguard.ClassFingerprint {
				t.Fatalf("risk class = %q, want %q", class, riskguard.ClassFingerprint)
			}
			for _, cred := range creds {
				assertRiskCredentialNotCooled(t, manager, cred.id, tc.model)
			}
			if events := riskguard.DefaultEvents().Snapshot(creds[0].id); events[string(riskguard.ClassFingerprint)].Count != 1 {
				t.Fatalf("credential events = %+v, want one fingerprint_429 event on the attempted credential", events)
			}
		})
	}
}

// TestAntigravityRiskFingerprint429DefaultKeepsLegacyRotation documents that
// the stop is opt-in: without the guard, upstream rotates across credentials
// on a detail-free 429.
func TestAntigravityRiskFingerprint429DefaultKeepsLegacyRotation(t *testing.T) {
	upstream, srv := newRiskUpstream(t, func(w http.ResponseWriter, _ *http.Request, _ string) {
		writeRiskJSON(w, http.StatusTooManyRequests, riskBare429Body)
	})
	manager, _ := newRiskManager(t, &config.Config{}, srv.URL, riskGeminiModel, 3)
	if errRun := riskExecute(manager, riskGeminiModel); errRun == nil {
		t.Fatal("request succeeded, want 429")
	} else if cliproxyauth.IsRequestStopError(errRun) {
		t.Fatal("default config turned the fingerprint-like 429 into a request stop")
	}
	if got := upstream.totalCalls(); got < 2 {
		t.Fatalf("upstream attempts = %d, want rotation across credentials", got)
	}
}

// TestAntigravityRiskQuota429KeepsRetryAfterAndFailover verifies that a
// genuine quota 429 still cools the credential for its retry hint and fails
// over to a sibling, and that usage metadata records the rotation.
func TestAntigravityRiskQuota429KeepsRetryAfterAndFailover(t *testing.T) {
	var credOneToken string
	upstream, srv := newRiskUpstream(t, func(w http.ResponseWriter, _ *http.Request, token string) {
		if token == credOneToken {
			writeRiskJSON(w, http.StatusTooManyRequests, riskQuota429Body)
			return
		}
		writeRiskJSON(w, http.StatusOK, riskGeminiOKBody)
	})
	cfg := &config.Config{}
	cfg.Antigravity.RiskGuards.StopOnFingerprint429 = true
	manager, creds := newRiskManager(t, cfg, srv.URL, riskGeminiModel, 2)
	credOneToken = creds[0].token
	capture := captureRiskUsage(t)

	if errRun := riskExecute(manager, riskGeminiModel); errRun != nil {
		t.Fatalf("request error = %v, want failover success", errRun)
	}
	if upstream.count(creds[0].token) != 1 || upstream.count(creds[1].token) != 1 {
		t.Fatalf("attempts cred1=%d cred2=%d, want 1 each", upstream.count(creds[0].token), upstream.count(creds[1].token))
	}
	cooled, _ := manager.GetByID(creds[0].id)
	if cliproxyauth.IsAuthAvailableForModel(cooled, riskGeminiModel, time.Now()) {
		t.Fatal("quota-exhausted credential is still selectable; Retry-After cooldown was lost")
	}
	if cooled.Disabled {
		t.Fatal("quota 429 disabled the credential")
	}
	assertRiskCredentialNotCooled(t, manager, creds[1].id, riskGeminiModel)

	first, second := capture.next(t), capture.next(t)
	if first.AuthID != creds[0].id {
		first, second = second, first
	}
	if first.Fail.Class != string(riskguard.ClassQuota) || first.Risk == nil || first.Risk.RetryNumber != 0 || first.Risk.SelectionReason != "initial" {
		t.Fatalf("first usage record fail=%+v risk=%+v, want quota class on the initial attempt", first.Fail, first.Risk)
	}
	if second.Failed || second.AuthID != creds[1].id || second.Risk == nil || second.Risk.RetryNumber != 1 || second.Risk.SelectionReason != "rotation:quota" {
		t.Fatalf("second usage record auth=%s failed=%v risk=%+v, want rotation:quota retry 1", second.AuthID, second.Failed, second.Risk)
	}
}

// TestAntigravityRiskTerminal403DisablesOnlyThatCredential verifies that a
// TOS_VIOLATION or VALIDATION_REQUIRED 403 durably disables one credential,
// persists its reason, link and trace, leaves siblings untouched, survives a
// stale refresh merge and registry reconciliation, and triggers no background
// upstream calls for the disabled credential.
func TestAntigravityRiskTerminal403DisablesOnlyThatCredential(t *testing.T) {
	cases := []struct {
		name       string
		body       string
		reason     string
		class      riskguard.Class
		linkKey    string
		linkValue  string
		wantStatus string
	}{
		{"tos_violation", antigravityTOSBody, "tos_violation", riskguard.ClassTOSViolation, "tos_appeal_url", "https://forms.gle/hGzM9MEUv2azZsrb9", "tos_violation"},
		{"validation_required", antigravityValidationRequiredBody, "validation_required", riskguard.ClassValidationRequired, "validation_url", "https://accounts.google.com/signin/continue", "validation_required"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var credOneToken string
			upstream, srv := newRiskUpstream(t, func(w http.ResponseWriter, _ *http.Request, token string) {
				if token == credOneToken {
					w.Header().Set("X-Cloudaicompanion-Trace-Id", "trace-"+tc.name)
					writeRiskJSON(w, http.StatusForbidden, tc.body)
					return
				}
				writeRiskJSON(w, http.StatusOK, riskGeminiOKBody)
			})
			cfg := &config.Config{QuotaExceeded: config.QuotaExceeded{AntigravityCredits: true}}
			manager, creds := newRiskManager(t, cfg, srv.URL, riskGeminiModel, 2)
			credOneToken = creds[0].token
			preDisable, _ := manager.GetByID(creds[0].id)
			capture := captureRiskUsage(t)

			_ = riskExecute(manager, riskGeminiModel)
			if upstream.count(creds[0].token) != 1 {
				t.Fatalf("terminal credential attempts = %d, want 1", upstream.count(creds[0].token))
			}
			if tc.reason == "validation_required" {
				cooled, _ := manager.GetByID(creds[0].id)
				if cooled.Disabled || cooled.Status != cliproxyauth.StatusError || cooled.StatusMessage != tc.wantStatus || !cooled.Unavailable || cooled.NextRetryAfter.IsZero() {
					t.Fatalf("strike 1 validation_required state disabled=%v status=%q msg=%q unavail=%v next=%v, want cooled error",
						cooled.Disabled, cooled.Status, cooled.StatusMessage, cooled.Unavailable, cooled.NextRetryAfter)
				}
				manager.ExpireValidationRequiredCooldownForTest(creds[0].id)
				_ = riskExecute(manager, riskGeminiModel)
				if upstream.count(creds[0].token) != 2 {
					t.Fatalf("validation_required strike 2 attempts = %d, want 2", upstream.count(creds[0].token))
				}
			}
			disabled, _ := manager.GetByID(creds[0].id)
			if !disabled.Disabled || disabled.Status != cliproxyauth.StatusDisabled || disabled.StatusMessage != tc.wantStatus {
				t.Fatalf("terminal credential disabled=%v status=%q msg=%q, want durable %s", disabled.Disabled, disabled.Status, disabled.StatusMessage, tc.wantStatus)
			}
			if got, _ := disabled.Metadata[cliproxyauth.TerminalReasonMetadataKey].(string); got != tc.reason {
				t.Fatalf("metadata terminal_reason = %q, want %q", got, tc.reason)
			}
			if got, _ := disabled.Metadata[tc.linkKey].(string); got != tc.linkValue {
				t.Fatalf("metadata %s = %q, want %q", tc.linkKey, got, tc.linkValue)
			}
			if got, _ := disabled.Metadata["terminal_trace_id"].(string); got != "trace-"+tc.name {
				t.Fatalf("metadata terminal_trace_id = %q, want upstream trace", got)
			}
			if !cliproxyauth.HasTerminalAccountSuspension(disabled) {
				t.Fatal("HasTerminalAccountSuspension = false")
			}
			assertRiskCredentialNotCooled(t, manager, creds[1].id, riskGeminiModel)

			record := capture.next(t)
			if record.AuthID != creds[0].id {
				record = capture.next(t)
			}
			if record.Fail.Class != string(tc.class) {
				t.Fatalf("usage Fail.Class = %q, want %q", record.Fail.Class, tc.class)
			}

			// A refresh result built from a pre-suspension snapshot must not revive it.
			stale := preDisable.Clone()
			stale.Metadata["access_token"] = "refreshed-token"
			if _, errUpdate := manager.UpdateRefreshedAuth(context.Background(), preDisable, stale); errUpdate != nil {
				t.Fatalf("UpdateRefreshedAuth error = %v", errUpdate)
			}
			manager.ReconcileRegistryModelStates(context.Background(), creds[0].id)
			after, _ := manager.GetByID(creds[0].id)
			if !after.Disabled || after.Status != cliproxyauth.StatusDisabled || !cliproxyauth.HasTerminalAccountSuspension(after) {
				t.Fatalf("terminal state lost after refresh/reconcile: disabled=%v status=%q msg=%q", after.Disabled, after.Status, after.StatusMessage)
			}

			// Background control-plane calls stay silent for the disabled credential.
			// The request itself may have refreshed credits for the healthy sibling.
			backgroundBefore := upstream.backgroundCalls()
			exec := NewAntigravityExecutor(cfg)
			exec.maybeRefreshAntigravityCreditsHint(context.Background(), after, "refreshed-token")
			exec.queueAntigravityCreditsRefresh(context.Background(), after, "refreshed-token", 0)
			exec.updateAntigravityCreditsBalance(context.Background(), after, "refreshed-token")
			if got := upstream.backgroundCalls() - backgroundBefore; got != 0 {
				t.Fatalf("background upstream calls for the disabled credential = %d, want 0", got)
			}
		})
	}
}

// TestAntigravityRiskLocation403DoesNotCoolCredential covers issue #7668: a
// proxy geo-location rejection never cools or disables the account; it holds
// the network identity briefly instead, so no credential behind that exit IP
// keeps hitting upstream, and the hold lifts on its own.
func TestAntigravityRiskLocation403DoesNotCoolCredential(t *testing.T) {
	clock := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	restore := riskguard.SetClock(func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return clock
	})
	t.Cleanup(restore)

	var locationServed bool
	var serveMu sync.Mutex
	upstream, srv := newRiskUpstream(t, func(w http.ResponseWriter, _ *http.Request, _ string) {
		serveMu.Lock()
		first := !locationServed
		locationServed = true
		serveMu.Unlock()
		if first {
			writeRiskJSON(w, http.StatusForbidden, riskLocationBody)
			return
		}
		writeRiskJSON(w, http.StatusOK, riskGeminiOKBody)
	})
	manager, creds := newRiskManager(t, &config.Config{}, srv.URL, riskGeminiModel, 2)
	if errRun := riskExecute(manager, riskGeminiModel); errRun == nil {
		t.Fatal("request succeeded although both credentials share the rejected exit location")
	}
	if got := upstream.totalCalls(); got != 1 {
		t.Fatalf("upstream attempts = %d, want 1 (the held network is refused locally)", got)
	}
	for _, cred := range creds {
		assertRiskCredentialNotCooled(t, manager, cred.id, riskGeminiModel)
	}
	if events := riskguard.DefaultEvents().Snapshot(creds[0].id); events[string(riskguard.ClassNetworkLocation)].Count != 1 {
		t.Fatalf("credential events = %+v, want one network_location event", events)
	}
	snapshot := riskguard.DefaultBreaker().Snapshot()
	if len(snapshot) != 1 || snapshot[0].Reason != string(riskguard.ClassNetworkLocation) || !snapshot[0].Until.Equal(clock.Add(riskguard.LocationHold)) {
		t.Fatalf("breaker snapshot = %+v, want a %s network_location hold", snapshot, riskguard.LocationHold)
	}

	clockMu.Lock()
	clock = clock.Add(riskguard.LocationHold + time.Second)
	clockMu.Unlock()
	if errRun := riskExecute(manager, riskGeminiModel); errRun != nil {
		t.Fatalf("request after the hold error = %v", errRun)
	}
}

// TestAntigravityRiskCredentialLimitsArePerCredential verifies that a
// saturated credential is skipped locally (no upstream call, no cooldown) and
// that the request fails locally once every credential is saturated.
func TestAntigravityRiskCredentialLimitsArePerCredential(t *testing.T) {
	clock := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	restore := riskguard.SetClock(func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return clock
	})
	t.Cleanup(restore)

	upstream, srv := newRiskUpstream(t, func(w http.ResponseWriter, _ *http.Request, _ string) {
		writeRiskJSON(w, http.StatusOK, riskGeminiOKBody)
	})
	cfg := &config.Config{}
	cfg.Antigravity.RiskGuards.Limits.RequestsPerMinute = 1
	manager, creds := newRiskManager(t, cfg, srv.URL, riskGeminiModel, 2)

	for i := 0; i < 2; i++ {
		if errRun := riskExecute(manager, riskGeminiModel); errRun != nil {
			t.Fatalf("request %d error = %v", i+1, errRun)
		}
	}
	if upstream.count(creds[0].token) != 1 || upstream.count(creds[1].token) != 1 {
		t.Fatalf("attempts cred1=%d cred2=%d, want one per credential", upstream.count(creds[0].token), upstream.count(creds[1].token))
	}
	errSaturated := riskExecute(manager, riskGeminiModel)
	if errSaturated == nil {
		t.Fatal("third request succeeded although every credential is at its limit")
	}
	if class := riskClassOf(errSaturated); class != riskguard.ClassLocalLimit {
		t.Fatalf("saturated error class = %q (%v), want local_limit", class, errSaturated)
	}
	if got := upstream.totalCalls(); got != 2 {
		t.Fatalf("upstream attempts = %d, want 2 (local refusals never reach upstream)", got)
	}
	for _, cred := range creds {
		assertRiskCredentialNotCooled(t, manager, cred.id, riskGeminiModel)
	}

	clockMu.Lock()
	clock = clock.Add(61 * time.Second)
	clockMu.Unlock()
	if errRun := riskExecute(manager, riskGeminiModel); errRun != nil {
		t.Fatalf("request after the window error = %v", errRun)
	}
}

// TestAntigravityRiskMaxAttemptsPerRequest verifies the per-request attempt
// cap with a 503, which upstream fails over (after its same-credential
// micro-retries) where it ends the request on a quota 429.
func TestAntigravityRiskMaxAttemptsPerRequest(t *testing.T) {
	const unavailableBody = `{"error":{"code":503,"message":"The service is currently unavailable.","status":"UNAVAILABLE"}}`
	for _, capped := range []bool{false, true} {
		t.Run(map[bool]string{false: "uncapped", true: "capped"}[capped], func(t *testing.T) {
			var credOneToken string
			upstream, srv := newRiskUpstream(t, func(w http.ResponseWriter, _ *http.Request, token string) {
				if token == credOneToken {
					writeRiskJSON(w, http.StatusServiceUnavailable, unavailableBody)
					return
				}
				writeRiskJSON(w, http.StatusOK, riskGeminiOKBody)
			})
			cfg := &config.Config{}
			if capped {
				cfg.Antigravity.RiskGuards.MaxAttemptsPerRequest = 1
			}
			manager, creds := newRiskManager(t, cfg, srv.URL, riskGeminiModel, 2)
			credOneToken = creds[0].token

			errRun := riskExecute(manager, riskGeminiModel)
			if upstream.count(creds[0].token) == 0 {
				t.Fatal("the first credential was never tried")
			}
			if !capped {
				if errRun != nil || upstream.count(creds[1].token) != 1 {
					t.Fatalf("uncapped: error = %v, sibling attempts = %d, want failover to the sibling", errRun, upstream.count(creds[1].token))
				}
				return
			}
			if errRun == nil {
				t.Fatal("request succeeded, want the per-request attempt cap to stop failover")
			}
			if got := upstream.count(creds[1].token); got != 0 {
				t.Fatalf("sibling attempts = %d, want none past the cap", got)
			}
			if !cliproxyauth.IsRequestStopError(errRun) {
				t.Fatalf("attempt cap error is not a request stop: %v", errRun)
			}
			assertRiskCredentialNotCooled(t, manager, creds[1].id, riskGeminiModel)
		})
	}
}

// TestAntigravityRiskNetworkBreakerQuarantinesSharedIdentity verifies the
// optional breaker: a terminal 403 quarantines every credential behind the
// same network identity, observably and without upstream calls.
func TestAntigravityRiskNetworkBreakerQuarantinesSharedIdentity(t *testing.T) {
	var credOneToken string
	upstream, srv := newRiskUpstream(t, func(w http.ResponseWriter, _ *http.Request, token string) {
		if token == credOneToken {
			writeRiskJSON(w, http.StatusForbidden, antigravityTOSBody)
			return
		}
		writeRiskJSON(w, http.StatusOK, riskGeminiOKBody)
	})
	cfg := &config.Config{}
	cfg.Antigravity.RiskGuards.NetworkBreaker.Enabled = true
	manager, creds := newRiskManager(t, cfg, srv.URL, riskGeminiModel, 2)
	credOneToken = creds[0].token

	if errRun := riskExecute(manager, riskGeminiModel); errRun == nil {
		t.Fatal("request succeeded on a quarantined network identity")
	}
	if got := upstream.totalCalls(); got != 1 {
		t.Fatalf("upstream attempts = %d, want 1 (the sibling shares the quarantined identity)", got)
	}
	snapshot := riskguard.DefaultBreaker().Snapshot()
	if len(snapshot) != 1 || snapshot[0].NetworkHash != riskguard.NetworkHash("") || snapshot[0].Reason != string(riskguard.ClassTOSViolation) {
		t.Fatalf("breaker snapshot = %+v, want one quarantine of the direct identity", snapshot)
	}
	sibling, _ := manager.GetByID(creds[1].id)
	if sibling.Disabled || sibling.Status == cliproxyauth.StatusDisabled {
		t.Fatal("breaker disabled the sibling credential instead of quarantining its network")
	}
}

// TestAntigravityRiskValidationRequiredDoesNotQuarantineNetwork verifies that a
// per-account 403 VALIDATION_REQUIRED sign-in/verification challenge disables
// only that account and never trips the shared network quarantine even when
// NetworkBreaker is enabled.
func TestAntigravityRiskValidationRequiredDoesNotQuarantineNetwork(t *testing.T) {
	const googleSignInValidationBody = `{"error":{"code":403,"message":"Verify your account to continue.","status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"VALIDATION_REQUIRED","domain":"cloudcode-pa.googleapis.com","metadata":{"validation_learn_more_url":"https://support.google.com/accounts?p=al_alert","validation_error_message":"Verify your account to continue.","validation_url_link_text":"Verify your account","validation_url":"https://accounts.google.com/v3/signin/continue?plt=test&continue=https://developers.google.com/gemini-code-assist/auth/auth_success_gemini&sarp=1&scc=1&flowName=GlifWebSignIn&authuser","validation_learn_more_link_text":"Learn more"}}]}}`

	var credOneToken string
	upstream, srv := newRiskUpstream(t, func(w http.ResponseWriter, _ *http.Request, token string) {
		if token == credOneToken {
			w.Header().Set("X-Cloudaicompanion-Trace-Id", "trace-signin-validation")
			writeRiskJSON(w, http.StatusForbidden, googleSignInValidationBody)
			return
		}
		writeRiskJSON(w, http.StatusOK, riskGeminiOKBody)
	})
	cfg := &config.Config{}
	cfg.Antigravity.RiskGuards.NetworkBreaker.Enabled = true
	manager, creds := newRiskManager(t, cfg, srv.URL, riskGeminiModel, 2)
	credOneToken = creds[0].token

	// First request hits creds[0], which receives 403 VALIDATION_REQUIRED.
	// Strike 1 cools creds[0] without disabling it and without quarantining the network.
	_ = riskExecute(manager, riskGeminiModel)
	if got := upstream.count(creds[0].token); got != 1 {
		t.Fatalf("challenged credential attempts = %d, want 1", got)
	}
	first, _ := manager.GetByID(creds[0].id)
	if first.Disabled || first.Status != cliproxyauth.StatusError || first.StatusMessage != "validation_required" || !first.Unavailable || first.NextRetryAfter.IsZero() {
		t.Fatalf("strike 1 challenged credential disabled=%v status=%q msg=%q unavail=%v next=%v, want cooled validation_required",
			first.Disabled, first.Status, first.StatusMessage, first.Unavailable, first.NextRetryAfter)
	}
	sibling, _ := manager.GetByID(creds[1].id)
	if sibling.Disabled || sibling.Status == cliproxyauth.StatusDisabled {
		t.Fatalf("sibling unexpectedly disabled: %+v", sibling)
	}
	if snap := riskguard.DefaultBreaker().Snapshot(); len(snap) != 0 {
		t.Fatalf("VALIDATION_REQUIRED strike 1 tripped network quarantine: %+v, want none", snap)
	}
	// Subsequent request while creds[0] is cooling immediately routes to the healthy sibling.
	if errRun := riskExecute(manager, riskGeminiModel); errRun != nil {
		t.Fatalf("follow-up request on healthy sibling failed: %v", errRun)
	}
	if got := upstream.count(creds[1].token); got != 1 {
		t.Fatalf("healthy sibling attempts = %d, want 1", got)
	}

	// After the first-strike cooldown expires, a second VALIDATION_REQUIRED durably disables creds[0].
	manager.ExpireValidationRequiredCooldownForTest(creds[0].id)
	_ = riskExecute(manager, riskGeminiModel)
	if got := upstream.count(creds[0].token); got != 2 {
		t.Fatalf("challenged credential attempts after strike 2 = %d, want 2", got)
	}
	challenged, _ := manager.GetByID(creds[0].id)
	if !challenged.Disabled || challenged.Status != cliproxyauth.StatusDisabled || challenged.StatusMessage != "validation_required" {
		t.Fatalf("strike 2 challenged credential disabled=%v status=%q msg=%q, want disabled validation_required", challenged.Disabled, challenged.Status, challenged.StatusMessage)
	}
	if got, _ := challenged.Metadata["validation_url_text"].(string); got != "Verify your account" {
		t.Fatalf("validation_url_text = %q, want %q", got, "Verify your account")
	}
	if snap := riskguard.DefaultBreaker().Snapshot(); len(snap) != 0 {
		t.Fatalf("VALIDATION_REQUIRED strike 2 tripped network quarantine: %+v, want none", snap)
	}
}

// TestAntigravityRiskPermissionDenied403QuarantinesNetwork verifies that a
// non-validation 403 PERMISSION_DENIED still trips the shared network
// quarantine when NetworkBreaker is enabled.
func TestAntigravityRiskPermissionDenied403QuarantinesNetwork(t *testing.T) {
	const permDeniedBody = `{"error":{"code":403,"message":"Access denied.","status":"PERMISSION_DENIED"}}`
	var credOneToken string
	upstream, srv := newRiskUpstream(t, func(w http.ResponseWriter, _ *http.Request, token string) {
		if token == credOneToken {
			writeRiskJSON(w, http.StatusForbidden, permDeniedBody)
			return
		}
		writeRiskJSON(w, http.StatusOK, riskGeminiOKBody)
	})
	cfg := &config.Config{}
	cfg.Antigravity.RiskGuards.NetworkBreaker.Enabled = true
	manager, creds := newRiskManager(t, cfg, srv.URL, riskGeminiModel, 2)
	credOneToken = creds[0].token

	if errRun := riskExecute(manager, riskGeminiModel); errRun == nil {
		t.Fatal("expected 403 PERMISSION_DENIED error")
	}
	snapshot := riskguard.DefaultBreaker().Snapshot()
	if len(snapshot) != 1 || snapshot[0].Reason != string(riskguard.ClassPermissionDenied) {
		t.Fatalf("breaker snapshot = %+v, want one %s quarantine", snapshot, riskguard.ClassPermissionDenied)
	}
	// Subsequent request on sibling is refused locally without hitting upstream.
	if errRun := riskExecute(manager, riskGeminiModel); errRun == nil {
		t.Fatal("expected sibling request to be refused while quarantined")
	}
	if got := upstream.totalCalls(); got != 1 {
		t.Fatalf("upstream attempts = %d, want 1 (quarantine blocks sibling locally)", got)
	}
}

// TestAntigravityRiskUsageMetadataIsPrivacyPreserving verifies the usage
// record carries hashes and classes, never raw identities.
func TestAntigravityRiskUsageMetadataIsPrivacyPreserving(t *testing.T) {
	_, srv := newRiskUpstream(t, func(w http.ResponseWriter, _ *http.Request, _ string) {
		writeRiskJSON(w, http.StatusOK, riskGeminiOKBody)
	})
	cfg := &config.Config{}
	firstSeen := time.Now().Add(-2 * time.Hour).UTC().Truncate(time.Second)
	manager, creds := newRiskManager(t, cfg, srv.URL, riskGeminiModel, 1, func(a *cliproxyauth.Auth) {
		a.Metadata[riskguard.MetadataFirstSeenAt] = firstSeen.Format(time.RFC3339)
	})
	capture := captureRiskUsage(t)
	if errRun := riskExecute(manager, riskGeminiModel); errRun != nil {
		t.Fatalf("request error = %v", errRun)
	}
	record := capture.next(t)
	risk := record.Risk
	if risk == nil {
		t.Fatal("usage record has no risk metadata")
	}
	if risk.CredentialHash != riskguard.CredentialHash(creds[0].id) || strings.Contains(risk.CredentialHash, creds[0].id) {
		t.Fatalf("credential hash = %q", risk.CredentialHash)
	}
	if risk.NetworkHash != riskguard.NetworkHash("") {
		t.Fatalf("network hash = %q, want direct identity hash", risk.NetworkHash)
	}
	if risk.ClientClass != "antigravity/1.11" {
		t.Fatalf("client class = %q, want antigravity/1.11", risk.ClientClass)
	}
	if risk.PromptHash == "" || risk.PromptHash != riskguard.PromptHash("You are a coding agent.") {
		t.Fatalf("prompt hash = %q, want system instruction hash", risk.PromptHash)
	}
	if risk.RetryNumber != 0 || risk.SelectionReason != "initial" {
		t.Fatalf("retry=%d reason=%q, want 0/initial", risk.RetryNumber, risk.SelectionReason)
	}
	if risk.CredentialFirstSeen != firstSeen.Format(time.RFC3339) || risk.CredentialAgeSeconds < 7000 {
		t.Fatalf("first seen=%q age=%ds, want the first_seen_at metadata and about 2h", risk.CredentialFirstSeen, risk.CredentialAgeSeconds)
	}
}

// TestAntigravityRiskGuardsLeaveUpstreamMicroRetriesAlone checks the fit with
// upstream's same-auth TPU micro-retries: a transient TPU 429 is capacity, not
// a fingerprint-like 429, so stop-on-fingerprint-429 lets the executor retry
// it, and the retries stay inside the one attempt that
// max-attempts-per-request counts.
func TestAntigravityRiskGuardsLeaveUpstreamMicroRetriesAlone(t *testing.T) {
	installFakeTPUSleeper(t, nil)
	var mu sync.Mutex
	served := 0
	upstream, srv := newRiskUpstream(t, func(w http.ResponseWriter, _ *http.Request, _ string) {
		mu.Lock()
		served++
		first := served == 1
		mu.Unlock()
		if first {
			writeRiskJSON(w, http.StatusTooManyRequests, `{"error":{"code":429,"message":"PREFILL_QUEUE_OVERLOADED","status":"RESOURCE_EXHAUSTED"}}`)
			return
		}
		writeRiskJSON(w, http.StatusOK, riskGeminiOKBody)
	})
	cfg := &config.Config{}
	cfg.Antigravity.RiskGuards.StopOnFingerprint429 = true
	cfg.Antigravity.RiskGuards.MaxAttemptsPerRequest = 1
	manager, creds := newRiskManager(t, cfg, srv.URL, riskGeminiModel, 2)

	if errRun := riskExecute(manager, riskGeminiModel); errRun != nil {
		t.Fatalf("request failed, want the micro-retry to succeed: %v", errRun)
	}
	if got := upstream.totalCalls(); got != 2 {
		t.Fatalf("upstream calls = %d, want 2 (one micro-retry on the same credential)", got)
	}
	if got := upstream.count(creds[0].token); got != 2 {
		t.Fatalf("calls on the first credential = %d, want 2", got)
	}
	if events := riskguard.DefaultEvents().Snapshot(creds[0].id); events[string(riskguard.ClassFingerprint)].Count != 0 {
		t.Fatalf("credential events = %+v, want no fingerprint_429 event", events)
	}
}

// TestAntigravityRiskQuarantineDoesNotLoopUnderOutageHold verifies that a
// local network quarantine (HTTP 503) is never mistaken for an upstream outage
// by WithOutageHold: the call fails immediately without retrying or hitting
// upstream.
func TestAntigravityRiskQuarantineDoesNotLoopUnderOutageHold(t *testing.T) {
	restoreTiming := cliproxyauth.SetOutageGateTimingForTest(5*time.Millisecond, 20*time.Millisecond)
	t.Cleanup(restoreTiming)

	upstream, srv := newRiskUpstream(t, func(w http.ResponseWriter, _ *http.Request, _ string) {
		writeRiskJSON(w, http.StatusOK, riskGeminiOKBody)
	})
	cfg := &config.Config{}
	cfg.Antigravity.RiskGuards.NetworkBreaker.Enabled = true
	manager, _ := newRiskManager(t, cfg, srv.URL, riskGeminiModel, 2)

	riskguard.DefaultBreaker().RecordTerminal(
		riskguard.NetworkHash(""),
		"trigger-cred",
		riskguard.ClassTOSViolation,
		riskguard.BreakerSettingsFromConfig(cfg.Antigravity.RiskGuards.NetworkBreaker),
	)

	ctx, cancel := context.WithTimeout(cliproxyauth.WithOutageHold(context.Background()), 2*time.Second)
	defer cancel()
	_, errRun := manager.Execute(ctx, []string{"antigravity"}, cliproxyexecutor.Request{Model: riskGeminiModel, Payload: riskRequestPayload}, riskOptions())
	if errRun == nil {
		t.Fatal("request succeeded while network is quarantined")
	}
	if errors.Is(errRun, context.DeadlineExceeded) {
		t.Fatal("WithOutageHold looped on local network quarantine until deadline exceeded")
	}
	if got := upstream.totalCalls(); got != 0 {
		t.Fatalf("upstream attempts = %d, want 0 while quarantined", got)
	}
	if class := riskClassOf(errRun); class != riskguard.ClassNetworkQuarantine {
		t.Fatalf("risk class = %q (%v), want %q", class, errRun, riskguard.ClassNetworkQuarantine)
	}
}
