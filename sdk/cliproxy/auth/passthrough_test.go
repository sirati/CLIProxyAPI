package auth

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/antigravityrelay"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	cliproxysession "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/session"
)

// Even while the relay is on, the proactive refresh loop keeps Antigravity
// OAuth tokens fresh (Refresh only contacts oauth2.googleapis.com/token, never
// Cloud Code/AICode) so idle credentials do not let their refresh tokens lapse.
func TestAntigravityRelayKeepsProactiveOAuthRefreshScheduled(t *testing.T) {
	m := NewManager(nil, nil, nil)
	now := time.Now()
	antigravity := &Auth{ID: "ag", Provider: "antigravity", Metadata: map[string]any{
		"access_token": "a", "refresh_token": "r", "expired": now.Add(time.Minute).Format(time.RFC3339),
	}}
	t.Cleanup(func() { antigravityrelay.Configure(antigravityrelay.Settings{}) })

	if _, scheduled := m.nextRefreshCheckAt(now, antigravity, time.Minute); !scheduled {
		t.Fatal("an expiring Antigravity credential is not scheduled while the relay is off")
	}
	antigravityrelay.Configure(antigravityrelay.Settings{Enabled: true})
	if _, scheduled := m.nextRefreshCheckAt(now, antigravity, time.Minute); !scheduled {
		t.Fatal("an Antigravity credential stopped scheduling proactive OAuth refresh while the relay is on")
	}
}

// While the relay is on, idle Antigravity credentials do not auto-refresh, so
// an expired access token with a valid refresh token must stay selectable for
// on-demand refresh during execution.
func TestAntigravityRelayExpiredTokenRemainsSelectableForOnDemandRefresh(t *testing.T) {
	now := time.Now()
	expiredAt := now.Add(-24 * time.Hour).Format(time.RFC3339)
	t.Cleanup(func() { antigravityrelay.Configure(antigravityrelay.Settings{}) })

	cred := &Auth{ID: "ag-expired", Provider: "antigravity", Status: StatusActive, Metadata: map[string]any{
		"access_token": "old-token", "refresh_token": "rt-valid", "expired": expiredAt,
	}}
	if blocked, _, _ := isAuthBlockedForModel(cred, "gemini-3-flash", now); !blocked {
		t.Fatal("expired credential should be blocked when relay is disabled")
	}

	antigravityrelay.Configure(antigravityrelay.Settings{Enabled: true})
	if blocked, reason, _ := isAuthBlockedForModel(cred, "gemini-3-flash", now); blocked {
		t.Fatalf("expired relay credential with refresh_token blocked (reason=%v), want selectable", reason)
	}
	if isAuthBlockedByQuotaOrAuthForModel(cred, "gemini-3-flash", now) {
		t.Fatal("expired relay credential with refresh_token blocked for session affinity, want selectable")
	}

	noRefresh := cred.Clone()
	delete(noRefresh.Metadata, "refresh_token")
	if blocked, _, _ := isAuthBlockedForModel(noRefresh, "gemini-3-flash", now); !blocked {
		t.Fatal("expired relay credential without refresh_token should remain blocked")
	}

	requiresSignIn := cred.Clone()
	requiresSignIn.RequiresSignIn = true
	if blocked, _, _ := isAuthBlockedForModel(requiresSignIn, "gemini-3-flash", now); !blocked {
		t.Fatal("relay credential requiring sign-in should remain blocked")
	}

	rejected := cred.Clone()
	rejected.RejectedAccessToken = "old-token"
	if blocked, _, _ := isAuthBlockedForModel(rejected, "gemini-3-flash", now); !blocked {
		t.Fatal("relay credential with rejected active access token should remain blocked")
	}
}

func TestAntigravityGenericNotFoundCooldownDroppedOnRestoreAndHandoff(t *testing.T) {
	now := time.Now()
	const generic404Body = `{ "error": { "code": 404, "message": "Requested entity was not found.", "status": "NOT_FOUND" } }`

	m := NewManager(nil, nil, nil)
	cred := &Auth{ID: "ag-1", Provider: "antigravity", Status: StatusActive}
	if _, err := m.Register(context.Background(), cred); err != nil {
		t.Fatalf("Register() error = %v", err)
	}

	records := []CooldownStateRecord{
		{
			Provider:       "antigravity",
			AuthID:         "ag-1",
			Model:          "gemini-4-neon-high",
			Status:         "cooling",
			Reason:         "not_found",
			NextRetryAfter: now.Add(12 * time.Hour),
			UpdatedAt:      now,
			LastError:      &Error{HTTPStatus: http.StatusNotFound, Message: generic404Body},
		},
		{
			Provider:       "antigravity",
			AuthID:         "ag-1",
			Model:          "gemini-4-explicit-missing",
			Status:         "cooling",
			Reason:         "not_found",
			NextRetryAfter: now.Add(12 * time.Hour),
			UpdatedAt:      now,
			LastError:      &Error{HTTPStatus: http.StatusNotFound, Message: "model not found"},
		},
		{
			Provider:           "antigravity",
			AuthID:             "ag-1",
			Model:              "gemini-4-forced",
			Status:             "cooling",
			Reason:             "not_found",
			NextRetryAfter:     now.Add(2 * time.Hour),
			ForceCooldownUntil: now.Add(2 * time.Hour),
			UpdatedAt:          now,
			LastError:          &Error{Code: ErrorCodeForceCooldown, HTTPStatus: http.StatusNotFound, Message: generic404Body},
		},
	}
	if err := m.ImportHandoffCooldown(context.Background(), records); err != nil {
		t.Fatalf("ImportHandoffCooldown() error = %v", err)
	}

	current, ok := m.GetByID("ag-1")
	if !ok || current == nil {
		t.Fatal("missing ag-1 after restore")
	}
	if blocked, reason, _ := isAuthBlockedForModel(current, "gemini-4-neon-high", now); blocked {
		t.Fatalf("stale generic 404 cooldown was restored (reason=%v), want dropped", reason)
	}
	if blocked, _, _ := isAuthBlockedForModel(current, "gemini-4-explicit-missing", now); !blocked {
		t.Fatal("explicit model-not-found 404 cooldown should remain blocked after restore")
	}
	if blocked, _, _ := isAuthBlockedForModel(current, "gemini-4-forced", now); !blocked {
		t.Fatal("forced 404 cooldown should remain blocked after restore")
	}

	// An in-flight generic 404 forwarded from an older binary during handoff
	// drain must also be ignored rather than re-arming a 12h model cooldown.
	raw, errMarshal := json.Marshal(handoffResult{
		AuthID:   "ag-1",
		Provider: "antigravity",
		Model:    "gemini-4-neon-high",
		Success:  false,
		Error:    &Error{HTTPStatus: http.StatusNotFound, Message: generic404Body},
	})
	if errMarshal != nil {
		t.Fatalf("marshal handoffResult: %v", errMarshal)
	}
	if errApply := m.ApplyHandoffResult(context.Background(), raw); errApply != nil {
		t.Fatalf("ApplyHandoffResult() error = %v", errApply)
	}
	after, _ := m.GetByID("ag-1")
	if blocked, reason, _ := isAuthBlockedForModel(after, "gemini-4-neon-high", now); blocked {
		t.Fatalf("ApplyHandoffResult cooled generic 404 (reason=%v), want unblocked", reason)
	}
}

func TestAntigravityDurableBucketExhaustionRebindsSessionAffinityOnSiblingModel(t *testing.T) {
	antigravityrelay.ResetQuotaForTest()
	t.Cleanup(antigravityrelay.ResetQuotaForTest)

	now := time.Date(2026, 12, 9, 16, 0, 0, 0, time.UTC)
	restoreClock := antigravityrelay.SetQuotaClockForTest(func() time.Time { return now })
	t.Cleanup(restoreClock)

	// Record durable quota exhaustion on gemini-4-neon-high, which shares its
	// quota bucket with sibling gemini-4-neon-xhigh.
	antigravityrelay.RecordQuotaExhausted("ag-1", "gemini-4-neon-high", now.Add(48*time.Hour))

	ag1 := &Auth{
		ID:       "ag-1",
		Provider: "antigravity",
		Status:   StatusActive,
		ModelStates: map[string]*ModelState{
			"gemini-4-neon-high": {
				Status:         StatusError,
				Unavailable:    true,
				NextRetryAfter: now.Add(48 * time.Hour),
				Quota:          QuotaState{Exceeded: true, Reason: "quota", NextRecoverAt: now.Add(48 * time.Hour)},
			},
		},
	}

	if !isAuthBlockedByQuotaOrAuthForModel(ag1, "gemini-4-neon-xhigh", now) {
		t.Fatal("isAuthBlockedByQuotaOrAuthForModel(sibling) = false, want true for durable Antigravity bucket exhaustion")
	}

	selector := NewSessionAffinitySelectorWithConfig(SessionAffinityConfig{
		Fallback: &RoundRobinSelector{},
		RebindOn: SessionAffinityRebindOnQuota,
	})
	defer selector.Stop()
	opts := cliproxyexecutor.Options{
		Headers:     http.Header{"X-Session-Id": {"agy-relay:test:inst-1"}},
		Passthrough: &cliproxyexecutor.PassthroughRequest{API: antigravityrelay.APICloudCode, Call: "streamGenerateContent"},
	}
	if selector.shouldPreserveBindingWhenUnavailable(context.Background(), []*Auth{ag1}, "gemini-4-neon-xhigh", opts, "ag-1", now) {
		t.Fatal("shouldPreserveBindingWhenUnavailable(sibling) = true, want false so session rebinds off exhausted account")
	}
}

func TestSessionAffinityPassthroughIgnoresRelayedBodyInOnResultAndPeek(t *testing.T) {
	selector := NewSessionAffinitySelector(&RoundRobinSelector{})
	t.Cleanup(selector.Stop)

	bodyPayload := []byte(`{"prompt_cache_key":"relayed-body-key","metadata":{"user_id":"user_1_account__session_relayed-body-id"},"request":{"contents":[{"role":"user","parts":[{"text":"hello world"}]}]}}`)
	agDirect := &Auth{ID: "ag-direct", Provider: "antigravity", Status: StatusActive}
	directOpts := cliproxyexecutor.Options{
		Headers:         http.Header{},
		OriginalRequest: bodyPayload,
		Metadata:        map[string]any{},
	}
	picked, errPick := selector.Pick(context.Background(), "antigravity", "gemini-4-neon-xhigh", directOpts, []*Auth{agDirect})
	if errPick != nil || picked == nil || picked.ID != "ag-direct" {
		t.Fatalf("direct Pick() = (%v, %v), want ag-direct", picked, errPick)
	}
	if gotDirect, okDirect := selector.peekRequestBinding([]string{"antigravity"}, "gemini-4-neon-xhigh", directOpts); !okDirect || gotDirect != "ag-direct" {
		t.Fatalf("direct peekRequestBinding() = (%q, %v), want (\"ag-direct\", true)", gotDirect, okDirect)
	}

	// Passthrough peekRequestBinding must ignore OriginalRequest and return unbound.
	ptOpts := cliproxyexecutor.Options{
		Headers:         http.Header{},
		OriginalRequest: bodyPayload,
		Metadata:        map[string]any{},
		Passthrough:     &cliproxyexecutor.PassthroughRequest{API: antigravityrelay.APICloudCode, Call: "streamGenerateContent"},
	}
	if gotPT, okPT := selector.peekRequestBinding([]string{"antigravity"}, "gemini-4-neon-xhigh", ptOpts); okPT || gotPT != "" {
		t.Fatalf("passthrough peekRequestBinding() = (%q, %v), want (\"\", false)", gotPT, okPT)
	}

	// Seed a model-less cache key matching the body-extracted session ID (the nsModel=""
	// key path used for passthrough OnResult). A failing passthrough OnResult without
	// headers must NOT extract a session ID from OriginalRequest or evict this binding.
	bodyID, _ := extractSessionIDs(http.Header{}, bodyPayload, map[string]any{})
	if bodyID == "" {
		t.Fatal("expected bodyPayload to produce an extracted session ID for regression check")
	}
	modelLessKey := sessionAffinityCacheKey("antigravity", cliproxysession.BoundSessionIdentity(bodyID), "", "")
	selector.cache.Set(modelLessKey, "ag-direct")

	selector.OnResult(Result{
		AuthID:   "ag-direct",
		Provider: "antigravity",
		Model:    "gemini-4-neon-xhigh",
		Success:  false,
		Error:    &Error{Code: "upstream_error", Message: "boom", HTTPStatus: http.StatusInternalServerError},
		Options:  ptOpts,
	})
	if gotAuth, ok := selector.cache.Get(modelLessKey); !ok || gotAuth != "ag-direct" {
		t.Fatalf("passthrough OnResult evicted body-keyed binding: cache.Get() = (%q, %v), want (\"ag-direct\", true)", gotAuth, ok)
	}
}

type emptyBodyPassthroughStreamExecutor struct {
	release <-chan struct{}
}

func (e *emptyBodyPassthroughStreamExecutor) Identifier() string { return "antigravity" }

func (e *emptyBodyPassthroughStreamExecutor) Execute(context.Context, *Auth, cliproxyexecutor.Request, cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	return cliproxyexecutor.Response{}, &Error{HTTPStatus: http.StatusNotImplemented, Message: "not implemented"}
}

func (e *emptyBodyPassthroughStreamExecutor) ExecuteStream(_ context.Context, _ *Auth, _ cliproxyexecutor.Request, _ cliproxyexecutor.Options) (*cliproxyexecutor.StreamResult, error) {
	ch := make(chan cliproxyexecutor.StreamChunk, 2)
	ch <- cliproxyexecutor.StreamChunk{Payload: []byte("data: {\"ok\":true}\n\n")}
	go func() {
		if e.release != nil {
			<-e.release
		}
		close(ch)
	}()
	return &cliproxyexecutor.StreamResult{
		Headers: http.Header{"Content-Type": {"text/event-stream"}},
		Chunks:  ch,
	}, nil
}

func (e *emptyBodyPassthroughStreamExecutor) Refresh(_ context.Context, a *Auth) (*Auth, error) {
	return a, nil
}

func (e *emptyBodyPassthroughStreamExecutor) CountTokens(context.Context, *Auth, cliproxyexecutor.Request, cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	return cliproxyexecutor.Response{}, &Error{HTTPStatus: http.StatusNotImplemented, Message: "not implemented"}
}

func (e *emptyBodyPassthroughStreamExecutor) HttpRequest(context.Context, *Auth, *http.Request) (*http.Response, error) {
	return nil, &Error{HTTPStatus: http.StatusNotImplemented, Message: "not implemented"}
}

type passthroughResultCaptureHook struct {
	NoopHook
	ch chan Result
}

func (h *passthroughResultCaptureHook) OnResult(_ context.Context, res Result) {
	if res.Options.Passthrough != nil {
		// Read fields that would race if caller mutated a shared PassthroughRequest in-place.
		_ = len(res.Options.Passthrough.Body)
		_ = res.Options.Passthrough.Call
		_ = res.Options.Passthrough.RawQuery
	}
	h.ch <- res
}

func TestWrapStreamResultShallowCopiesEmptyBodyPassthrough(t *testing.T) {
	for _, tc := range []struct {
		name string
		body []byte
	}{
		{name: "nil body", body: nil},
		{name: "empty slice body", body: []byte{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			release := make(chan struct{})
			m := NewManager(nil, nil, nil)
			m.RegisterExecutor(&emptyBodyPassthroughStreamExecutor{release: release})
			if _, err := m.Register(context.Background(), &Auth{
				ID:       "ag-empty-sse",
				Provider: "antigravity",
				Status:   StatusActive,
			}); err != nil {
				t.Fatalf("Register: %v", err)
			}

			hook := &passthroughResultCaptureHook{ch: make(chan Result, 2)}
			unhook := m.AddHook(hook)
			t.Cleanup(unhook)

			origPT := &cliproxyexecutor.PassthroughRequest{
				Method:   http.MethodGet,
				API:      antigravityrelay.APIAICode,
				Call:     "watchSession",
				RawQuery: "alt=sse",
				Body:     tc.body,
			}
			opts := cliproxyexecutor.Options{
				Stream:      true,
				Passthrough: origPT,
			}

			streamRes, errExec := m.ExecuteStream(context.Background(), []string{"antigravity"}, cliproxyexecutor.Request{}, opts)
			if errExec != nil {
				t.Fatalf("ExecuteStream: %v", errExec)
			}

			// Mutate caller's PassthroughRequest concurrently with the running stream
			// goroutine; without an unconditional shallow copy for empty bodies this
			// races with recordExecutionResult and hooks.
			close(release)
			origPT.Body = []byte("mutated-by-caller")
			origPT.Call = "mutated-call"

			var payloads int
			for chunk := range streamRes.Chunks {
				if chunk.Err != nil {
					t.Fatalf("unexpected chunk err: %v", chunk.Err)
				}
				if len(chunk.Payload) > 0 {
					payloads++
				}
			}
			if payloads != 1 {
				t.Fatalf("payload chunks = %d, want 1", payloads)
			}

			select {
			case res := <-hook.ch:
				if !res.Success {
					t.Fatalf("expected Success=true, got %+v", res)
				}
				if res.Options.Passthrough == nil {
					t.Fatal("expected non-nil Passthrough on Result")
				}
				if res.Options.Passthrough == origPT {
					t.Fatal("Result.Options.Passthrough aliases caller's PassthroughRequest on empty body")
				}
				if res.Options.Passthrough.Call != "watchSession" {
					t.Fatalf("Result.Options.Passthrough.Call = %q, want watchSession", res.Options.Passthrough.Call)
				}
				if res.Options.Passthrough.Body != nil {
					t.Fatalf("Result.Options.Passthrough.Body = %q, want nil", string(res.Options.Passthrough.Body))
				}
			case <-time.After(3 * time.Second):
				t.Fatal("timed out waiting for OnResult hook")
			}
		})
	}
}
