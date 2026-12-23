package api

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/api/handlers"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

func TestHardToSProviderIsolation(t *testing.T) {
	var (
		mu                 sync.Mutex
		leakedProviderHdrs []string
		antigravityCalls   int
		claudeCalls        int
		codexCalls         int
		failClaudeWith429  bool
	)
	recordLeaked := func(hdrs http.Header) {
		if v := hdrs.Get(handlers.ProviderHeader); v != "" {
			leakedProviderHdrs = append(leakedProviderHdrs, v)
		}
	}
	claudeExec := &fakeProviderExecutor{
		id: "claude",
		onExecute: func(a *coreauth.Auth, req cliproxyexecutor.Request, opts cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
			mu.Lock()
			claudeCalls++
			recordLeaked(opts.Headers)
			fail := failClaudeWith429
			mu.Unlock()
			if fail {
				ra := 5 * time.Minute
				return cliproxyexecutor.Response{}, fakeStatusErr{code: http.StatusTooManyRequests, msg: "claude rate limited", retryAfter: &ra}
			}
			return cliproxyexecutor.Response{
				Payload: []byte(`{"id":"msg_iso","type":"message","role":"assistant","model":"` + req.Model + `","content":[{"type":"text","text":"claude:` + a.ID + `"}]}`),
			}, nil
		},
	}
	codexExec := &fakeProviderExecutor{
		id: "codex",
		onExecute: func(a *coreauth.Auth, req cliproxyexecutor.Request, opts cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
			mu.Lock()
			codexCalls++
			recordLeaked(opts.Headers)
			mu.Unlock()
			return cliproxyexecutor.Response{
				Payload: []byte(`{"id":"resp_iso","object":"response","status":"completed","model":"` + req.Model + `","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"codex:` + a.ID + `"}]}]}`),
			}, nil
		},
	}
	agExec := &fakeProviderExecutor{
		id: "antigravity",
		onExecute: func(a *coreauth.Auth, req cliproxyexecutor.Request, opts cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
			mu.Lock()
			antigravityCalls++
			recordLeaked(opts.Headers)
			mu.Unlock()
			return cliproxyexecutor.Response{
				Payload: []byte(`{"id":"msg_ag","type":"message","role":"assistant","model":"` + req.Model + `","content":[{"type":"text","text":"antigravity:` + a.ID + `"}]}`),
			}, nil
		},
	}

	cfg := &config.Config{
		SDKConfig: config.SDKConfig{APIKeys: []string{"iso-key"}},
		ServerID:  "provider-isolation-test",
	}

	node := newTestPeerNode(t, cfg, func(am *coreauth.Manager, reg *registry.ModelRegistry) {
		am.SetConfig(cfg)
		am.RegisterExecutor(claudeExec)
		am.RegisterExecutor(codexExec)
		am.RegisterExecutor(agExec)

		cAuth, _ := am.Register(coreauth.WithSkipPersist(context.Background()), &coreauth.Auth{ID: "claude-iso", Provider: "claude", Status: coreauth.StatusActive})
		xAuth, _ := am.Register(coreauth.WithSkipPersist(context.Background()), &coreauth.Auth{ID: "codex-iso", Provider: "codex", Status: coreauth.StatusActive})
		agAuth, _ := am.Register(coreauth.WithSkipPersist(context.Background()), &coreauth.Auth{ID: "ag-iso", Provider: "antigravity", Status: coreauth.StatusActive})

		// Register overlapping model IDs across claude + antigravity AND codex + antigravity.
		reg.RegisterClient(cAuth.ID, "claude", []*registry.ModelInfo{
			{ID: "claude-sonnet-iso", Object: "model", OwnedBy: "anthropic", Type: "claude"},
			{ID: "claude-only-iso", Object: "model", OwnedBy: "anthropic", Type: "claude"},
		})
		reg.RegisterClient(xAuth.ID, "codex", []*registry.ModelInfo{
			{ID: "gpt-5-iso", Object: "model", OwnedBy: "openai", Type: "codex"},
			{ID: "codex-only-iso", Object: "model", OwnedBy: "openai", Type: "codex"},
		})
		reg.RegisterClient(agAuth.ID, "antigravity", []*registry.ModelInfo{
			{ID: "claude-sonnet-iso", Object: "model", OwnedBy: "antigravity", Type: "antigravity"},
			{ID: "gpt-5-iso", Object: "model", OwnedBy: "antigravity", Type: "antigravity"},
		})
	})

	doPost := func(path, body, providerHdr string) (*http.Response, string) {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, node.httpSrv.URL+path, bytes.NewBufferString(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer iso-key")
		req.Header.Set("Content-Type", "application/json")
		if providerHdr != "" {
			req.Header.Set(handlers.ProviderHeader, providerHdr)
		}
		resp, errDo := http.DefaultClient.Do(req)
		if errDo != nil {
			t.Fatal(errDo)
		}
		defer func() { _ = resp.Body.Close() }()
		raw, _ := io.ReadAll(resp.Body)
		return resp, string(raw)
	}

	// 1. Even with relay disabled and claude returning 429, /v1/messages for overlapping claude-sonnet-iso
	// MUST NOT fail over to antigravity!
	mu.Lock()
	failClaudeWith429 = true
	mu.Unlock()
	resp, body := doPost("/v1/messages", `{"model":"claude-sonnet-iso","max_tokens":16,"messages":[{"role":"user","content":"hi"}]}`, "")
	if resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("/v1/messages 429 isolation status = %d body=%s, want 429 or 503 (must never fail over to antigravity)", resp.StatusCode, body)
	}
	if !strings.Contains(body, "rate_limit_error") && !strings.Contains(body, "rate limited") {
		t.Fatalf("/v1/messages 429 isolation body = %s, want Claude rate limit error", body)
	}
	mu.Lock()
	if antigravityCalls != 0 {
		t.Fatalf("antigravityCalls = %d, want 0 (cross-provider leak!)", antigravityCalls)
	}
	failClaudeWith429 = false
	mu.Unlock()

	// 2. X-CLIProxy-Provider: claude rejects Codex-only model with 400 (never routes to codex).
	resp, body = doPost("/v1/messages", `{"model":"codex-only-iso","max_tokens":16,"messages":[{"role":"user","content":"hi"}]}`, "claude")
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "not served by provider claude") {
		t.Fatalf("claude header + codex model = %d body=%s, want 400 not served by provider claude", resp.StatusCode, body)
	}
	mu.Lock()
	if codexCalls != 0 {
		t.Fatalf("codexCalls = %d, want 0", codexCalls)
	}
	mu.Unlock()

	// 3. X-CLIProxy-Provider: codex rejects Claude-only model with 400 (never routes to claude).
	resp, body = doPost("/v1/responses", `{"model":"claude-only-iso","input":"hi"}`, "codex")
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "not served by provider codex") {
		t.Fatalf("codex header + claude model = %d body=%s, want 400 not served by provider codex", resp.StatusCode, body)
	}

	// 4. Valid X-CLIProxy-Provider: codex routes to codex and strips header before upstream forwarding.
	resp, body = doPost("/v1/responses", `{"model":"gpt-5-iso","input":"hi"}`, "codex")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "codex:codex-iso") {
		t.Fatalf("codex header + gpt-5-iso = %d body=%s", resp.StatusCode, body)
	}
	mu.Lock()
	if len(leakedProviderHdrs) != 0 {
		t.Fatalf("X-CLIProxy-Provider leaked to executor: %v", leakedProviderHdrs)
	}
	if antigravityCalls != 0 {
		t.Fatalf("antigravityCalls = %d, want 0", antigravityCalls)
	}
	mu.Unlock()
}
