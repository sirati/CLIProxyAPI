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

	"github.com/gorilla/websocket"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/api/handlers"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

func TestNonAGYSoftAccountAffinityAndDiscovery_ClaudeAndCodex(t *testing.T) {
	var (
		mu              sync.Mutex
		seenPrefHeaders []string
		claudeFailAuth1 bool
		codexFailAuth1  bool
	)
	recordLeaked := func(hdrs http.Header) {
		if v := hdrs.Get(handlers.PreferredAccountHeader); v != "" {
			seenPrefHeaders = append(seenPrefHeaders, handlers.PreferredAccountHeader+"="+v)
		}
		if v := hdrs.Get(handlers.PinAccountHeader); v != "" {
			seenPrefHeaders = append(seenPrefHeaders, handlers.PinAccountHeader+"="+v)
		}
		if v := hdrs.Get(handlers.ParentSessionIDHeader); v != "" {
			seenPrefHeaders = append(seenPrefHeaders, handlers.ParentSessionIDHeader+"="+v)
		}
	}
	claudeExec := &fakeProviderExecutor{
		id: "claude",
		onExecute: func(a *coreauth.Auth, req cliproxyexecutor.Request, opts cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
			mu.Lock()
			recordLeaked(opts.Headers)
			fail1 := claudeFailAuth1
			mu.Unlock()
			if fail1 && a.ID == "claude-1" {
				ra := 10 * time.Minute
				return cliproxyexecutor.Response{}, fakeStatusErr{code: http.StatusTooManyRequests, msg: "claude rate limited", retryAfter: &ra}
			}
			return cliproxyexecutor.Response{
				Payload: []byte(`{"id":"msg_1","type":"message","role":"assistant","model":"` + req.Model + `","content":[{"type":"text","text":"served-by:` + a.ID + `"}]}`),
			}, nil
		},
		onStream: func(a *coreauth.Auth, req cliproxyexecutor.Request, opts cliproxyexecutor.Options) (*cliproxyexecutor.StreamResult, error) {
			mu.Lock()
			recordLeaked(opts.Headers)
			fail1 := claudeFailAuth1
			mu.Unlock()
			if fail1 && a.ID == "claude-1" {
				ra := 10 * time.Minute
				return nil, fakeStatusErr{code: http.StatusTooManyRequests, msg: "claude stream rate limited", retryAfter: &ra}
			}
			ch := make(chan cliproxyexecutor.StreamChunk, 1)
			ch <- cliproxyexecutor.StreamChunk{Payload: []byte("event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"text\":\"stream:" + a.ID + "\"}}\n\n")}
			close(ch)
			return &cliproxyexecutor.StreamResult{Chunks: ch}, nil
		},
	}
	codexExec := &fakeProviderExecutor{
		id: "codex",
		onExecute: func(a *coreauth.Auth, req cliproxyexecutor.Request, opts cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
			mu.Lock()
			recordLeaked(opts.Headers)
			fail1 := codexFailAuth1
			mu.Unlock()
			if fail1 && a.ID == "codex-1" {
				ra := 10 * time.Minute
				return cliproxyexecutor.Response{}, fakeStatusErr{code: http.StatusTooManyRequests, msg: "codex rate limited", retryAfter: &ra}
			}
			return cliproxyexecutor.Response{
				Payload: []byte(`{"id":"resp_1","object":"response","status":"completed","model":"` + req.Model + `","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"served-by:` + a.ID + `"}]}]}`),
			}, nil
		},
		onStream: func(a *coreauth.Auth, req cliproxyexecutor.Request, opts cliproxyexecutor.Options) (*cliproxyexecutor.StreamResult, error) {
			mu.Lock()
			recordLeaked(opts.Headers)
			fail1 := codexFailAuth1
			mu.Unlock()
			if fail1 && a.ID == "codex-1" {
				ra := 10 * time.Minute
				return nil, fakeStatusErr{code: http.StatusTooManyRequests, msg: "codex stream rate limited", retryAfter: &ra}
			}
			ch := make(chan cliproxyexecutor.StreamChunk, 1)
			ch <- cliproxyexecutor.StreamChunk{Payload: []byte("event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_s1\",\"status\":\"completed\",\"output\":[{\"type\":\"message\",\"role\":\"assistant\",\"content\":[{\"type\":\"output_text\",\"text\":\"stream:" + a.ID + "\"}]}]}}\n\n")}
			close(ch)
			return &cliproxyexecutor.StreamResult{Chunks: ch}, nil
		},
	}

	cfg := &config.Config{
		SDKConfig: config.SDKConfig{APIKeys: []string{"test-key", "other-tenant-key"}},
		ServerID:  "soft-affinity-test-server",
	}
	cfg.Routing.SessionAffinity = true
	cfg.Routing.RecoveryNotifications = true

	node := newTestPeerNode(t, cfg, func(am *coreauth.Manager, reg *registry.ModelRegistry) {
		am.SetConfig(cfg)
		sel := coreauth.NewSessionAffinitySelectorWithConfig(coreauth.SessionAffinityConfig{
			Fallback: &coreauth.FillFirstSelector{},
			TTL:      time.Hour,
		})
		t.Cleanup(sel.Stop)
		am.SetSelector(sel)
		am.RegisterExecutor(claudeExec)
		am.RegisterExecutor(codexExec)

		c1, _ := am.Register(coreauth.WithSkipPersist(context.Background()), &coreauth.Auth{
			ID: "claude-1", Provider: "claude", Status: coreauth.StatusActive,
			Attributes: map[string]string{"priority": "10"},
			Metadata:   map[string]any{"email": "shared-one@example.com"},
		})
		c2, _ := am.Register(coreauth.WithSkipPersist(context.Background()), &coreauth.Auth{
			ID: "claude-2", Provider: "claude", Status: coreauth.StatusActive,
			Metadata: map[string]any{"email": "shared-two@example.com"},
		})
		cDisabled, _ := am.Register(coreauth.WithSkipPersist(context.Background()), &coreauth.Auth{
			ID: "claude-disabled", Provider: "claude", Status: coreauth.StatusDisabled, Disabled: true,
			Metadata: map[string]any{"email": "disabled-claude@example.com"},
		})
		for _, a := range []*coreauth.Auth{c1, c2, cDisabled} {
			reg.RegisterClient(a.ID, "claude", []*registry.ModelInfo{{ID: "claude-pin-model", Object: "model", OwnedBy: "anthropic", Type: "claude"}})
		}

		x1, _ := am.Register(coreauth.WithSkipPersist(context.Background()), &coreauth.Auth{
			ID: "codex-1", Provider: "codex", Status: coreauth.StatusActive,
			Attributes: map[string]string{"priority": "10"},
			Metadata:   map[string]any{"email": "shared-one@example.com"},
		})
		x2, _ := am.Register(coreauth.WithSkipPersist(context.Background()), &coreauth.Auth{
			ID: "codex-2", Provider: "codex", Status: coreauth.StatusActive,
			Metadata: map[string]any{"email": "shared-two@example.com"},
		})
		for _, a := range []*coreauth.Auth{x1, x2} {
			reg.RegisterClient(a.ID, "codex", []*registry.ModelInfo{{ID: "gpt-5-pin-model", Object: "model", OwnedBy: "openai", Type: "codex"}})
		}
	})

	doJSON := func(t *testing.T, path, body, hdrName, hdrVal, sessionID string) (*http.Response, string) {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, node.httpSrv.URL+path, bytes.NewBufferString(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer test-key")
		req.Header.Set("Content-Type", "application/json")
		if hdrName != "" && hdrVal != "" {
			req.Header.Set(hdrName, hdrVal)
		}
		if sessionID != "" {
			req.Header.Set("Session-Id", sessionID)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		raw, _ := io.ReadAll(resp.Body)
		return resp, string(raw)
	}

	// 1. Unpreferred Claude picks priority claude-1 and exposes X-CLIProxy-Auth-ID.
	resp, body := doJSON(t, "/v1/messages", `{"model":"claude-pin-model","max_tokens":16,"messages":[{"role":"user","content":"parent prompt 1"}]}`, "", "", "claude-parent")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "served-by:claude-1") || resp.Header.Get(handlers.AuthIDResponseHeader) != "claude-1" {
		t.Fatalf("unpreferred claude = %d header=%q body=%s", resp.StatusCode, resp.Header.Get(handlers.AuthIDResponseHeader), body)
	}

	// 2. Both X-CLIProxy-Preferred-Account and X-CLIProxy-Pin-Account select lower-priority claude-2 by shared email / ID.
	resp, body = doJSON(t, "/v1/messages", `{"model":"claude-pin-model","max_tokens":16,"messages":[{"role":"user","content":"fork prompt 2"}]}`, handlers.PreferredAccountHeader, "SHARED-TWO@EXAMPLE.COM", "claude-fork-pref")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "served-by:claude-2") || resp.Header.Get(handlers.AuthIDResponseHeader) != "claude-2" {
		t.Fatalf("preferred claude non-stream = %d header=%q body=%s", resp.StatusCode, resp.Header.Get(handlers.AuthIDResponseHeader), body)
	}
	resp, body = doJSON(t, "/v1/messages", `{"model":"claude-pin-model","max_tokens":16,"stream":true,"messages":[{"role":"user","content":"fork prompt 3"}]}`, handlers.PinAccountHeader, "claude-2", "claude-fork-pin")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "stream:claude-2") || resp.Header.Get(handlers.AuthIDResponseHeader) != "claude-2" {
		t.Fatalf("pin-alias claude stream = %d header=%q body=%s", resp.StatusCode, resp.Header.Get(handlers.AuthIDResponseHeader), body)
	}

	// 3. Soft preference on Codex (/v1/responses and /backend-api/codex/responses) by shared email selects codex-2.
	for i, endpoint := range []string{"/v1/responses", "/backend-api/codex/responses"} {
		hdr := handlers.PreferredAccountHeader
		if i == 1 {
			hdr = handlers.PinAccountHeader
		}
		resp, body = doJSON(t, endpoint, `{"model":"gpt-5-pin-model","input":"codex fork"}`, hdr, "shared-two@example.com", "codex-fork-"+endpoint)
		if resp.StatusCode != http.StatusOK || !strings.Contains(body, "served-by:codex-2") || resp.Header.Get(handlers.AuthIDResponseHeader) != "codex-2" {
			t.Fatalf("preferred codex %s = %d header=%q body=%s", endpoint, resp.StatusCode, resp.Header.Get(handlers.AuthIDResponseHeader), body)
		}
		resp, body = doJSON(t, endpoint, `{"model":"gpt-5-pin-model","stream":true,"input":"codex fork stream"}`, hdr, "codex-2", "codex-fork-stream-"+endpoint)
		if resp.StatusCode != http.StatusOK || !strings.Contains(body, "stream:codex-2") || resp.Header.Get(handlers.AuthIDResponseHeader) != "codex-2" {
			t.Fatalf("preferred codex stream %s = %d header=%q body=%s", endpoint, resp.StatusCode, resp.Header.Get(handlers.AuthIDResponseHeader), body)
		}
	}

	// 3b. X-CLIProxy-Parent-Session-ID inherits the parent session's bound credential
	// for both Claude (metadata.user_id session UUID) and Codex (Session-Id header),
	// scoped to the same API key (cross-tenant API key cannot resolve another caller's session).
	parentClaudeUUID := "11111111-2222-3333-4444-555555555555"
	resp, body = doJSON(t, "/v1/messages", `{"model":"claude-pin-model","max_tokens":16,"metadata":{"user_id":"user_1_session_`+parentClaudeUUID+`"},"messages":[{"role":"user","content":"parent claude on claude-2"}]}`, handlers.PreferredAccountHeader, "claude-2", "")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "served-by:claude-2") {
		t.Fatalf("seed parent claude = %d body=%s", resp.StatusCode, body)
	}
	resp, body = doJSON(t, "/v1/messages", `{"model":"claude-pin-model","max_tokens":16,"metadata":{"user_id":"user_1_session_aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"},"messages":[{"role":"user","content":"child claude via parent session id"}]}`, handlers.ParentSessionIDHeader, parentClaudeUUID, "")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "served-by:claude-2") || resp.Header.Get(handlers.AuthIDResponseHeader) != "claude-2" {
		t.Fatalf("claude parent-session-id affinity = %d header=%q body=%s, want claude-2", resp.StatusCode, resp.Header.Get(handlers.AuthIDResponseHeader), body)
	}
	// Cross-tenant API key MUST NOT resolve test-key's parent session binding -> falls back to priority claude-1.
	crossReq, errCross := http.NewRequest(http.MethodPost, node.httpSrv.URL+"/v1/messages", bytes.NewBufferString(`{"model":"claude-pin-model","max_tokens":16,"metadata":{"user_id":"user_2_session_ffffffff-1111-2222-3333-444444444444"},"messages":[{"role":"user","content":"cross tenant"}]}`))
	if errCross != nil {
		t.Fatal(errCross)
	}
	crossReq.Header.Set("Authorization", "Bearer other-tenant-key")
	crossReq.Header.Set("Content-Type", "application/json")
	crossReq.Header.Set(handlers.ParentSessionIDHeader, parentClaudeUUID)
	crossResp, errCrossDo := http.DefaultClient.Do(crossReq)
	if errCrossDo != nil {
		t.Fatal(errCrossDo)
	}
	crossBody, _ := io.ReadAll(crossResp.Body)
	_ = crossResp.Body.Close()
	if crossResp.StatusCode != http.StatusOK || !strings.Contains(string(crossBody), "served-by:claude-1") {
		t.Fatalf("cross-tenant parent-session-id = %d body=%s, want claude-1 (isolated)", crossResp.StatusCode, string(crossBody))
	}

	// Codex fork via X-CLIProxy-Parent-Session-ID inherits parent codex-2.
	resp, body = doJSON(t, "/v1/responses", `{"model":"gpt-5-pin-model","input":"codex child via parent session"}`, handlers.ParentSessionIDHeader, "codex-fork-/v1/responses", "codex-child-via-parent")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "served-by:codex-2") || resp.Header.Get(handlers.AuthIDResponseHeader) != "codex-2" {
		t.Fatalf("codex parent-session-id affinity = %d header=%q body=%s, want codex-2", resp.StatusCode, resp.Header.Get(handlers.AuthIDResponseHeader), body)
	}

	// 4. Unknown and disabled preferred accounts fall back normally to healthy claude-1 (200, NOT 404/403!).
	for _, want := range []string{"nonexistent-account", "claude-disabled"} {
		resp, body = doJSON(t, "/v1/messages", `{"model":"claude-pin-model","max_tokens":16,"messages":[{"role":"user","content":"fallback `+want+`"}]}`, handlers.PreferredAccountHeader, want, "claude-fallback-"+want)
		if resp.StatusCode != http.StatusOK || !strings.Contains(body, "served-by:claude-1") || resp.Header.Get(handlers.AuthIDResponseHeader) != "claude-1" {
			t.Fatalf("fallback for %q = %d header=%q body=%s, want 200 claude-1", want, resp.StatusCode, resp.Header.Get(handlers.AuthIDResponseHeader), body)
		}
	}

	// 5. Live 429 on preferred claude-1 MUST fail over cleanly to healthy claude-2 and report X-CLIProxy-Auth-ID: claude-2.
	mu.Lock()
	claudeFailAuth1 = true
	mu.Unlock()
	resp, body = doJSON(t, "/v1/messages", `{"model":"claude-pin-model","max_tokens":16,"messages":[{"role":"user","content":"claude switchover"}]}`, handlers.PreferredAccountHeader, "claude-1", "claude-switchover-1")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "served-by:claude-2") {
		t.Fatalf("claude soft-affinity 429 failover = %d %s, want 200 on claude-2", resp.StatusCode, body)
	}
	if got := resp.Header.Get(handlers.AuthIDResponseHeader); got != "claude-2" {
		t.Fatalf("claude switchover %s = %q, want claude-2", handlers.AuthIDResponseHeader, got)
	}

	// 6. Live 429 on preferred codex-1 MUST fail over cleanly to healthy codex-2 and report X-CLIProxy-Auth-ID: codex-2.
	mu.Lock()
	codexFailAuth1 = true
	mu.Unlock()
	resp, body = doJSON(t, "/v1/responses", `{"model":"gpt-5-pin-model","input":"codex switchover"}`, handlers.PinAccountHeader, "codex-1", "codex-switchover-1")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "served-by:codex-2") {
		t.Fatalf("codex soft-affinity 429 failover = %d %s, want 200 on codex-2", resp.StatusCode, body)
	}
	if got := resp.Header.Get(handlers.AuthIDResponseHeader); got != "codex-2" {
		t.Fatalf("codex switchover %s = %q, want codex-2", handlers.AuthIDResponseHeader, got)
	}

	// 7. Codex WebSocket upgrade respects soft affinity:
	// - Unknown preferred account upgrades cleanly (NOT 404) and serves on healthy codex-2.
	// - Cooling preferred codex-1 upgrades cleanly without a misleading X-CLIProxy-Auth-ID and falls back to codex-2.
	// - Healthy preferred codex-2 upgrades with X-CLIProxy-Auth-ID: codex-2 and serves on codex-2.
	wsURL := "ws" + strings.TrimPrefix(node.httpSrv.URL, "http") + "/v1/responses"
	for _, tc := range []struct {
		name           string
		hdrName        string
		hdrVal         string
		wantUpgradeHdr string
		wantServed     string
	}{
		{name: "unknown preferred ws falls back", hdrName: handlers.PreferredAccountHeader, hdrVal: "unknown-ws-account", wantUpgradeHdr: "", wantServed: "stream:codex-2"},
		{name: "cooling preferred ws falls back", hdrName: handlers.PinAccountHeader, hdrVal: "codex-1", wantUpgradeHdr: "", wantServed: "stream:codex-2"},
		{name: "healthy preferred ws routes directly", hdrName: handlers.PreferredAccountHeader, hdrVal: "codex-2", wantUpgradeHdr: "codex-2", wantServed: "stream:codex-2"},
		{name: "parent session id ws routes directly", hdrName: handlers.ParentSessionIDHeader, hdrVal: "codex-fork-/v1/responses", wantUpgradeHdr: "codex-2", wantServed: "stream:codex-2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hdrs := http.Header{
				"Authorization": {"Bearer test-key"},
				tc.hdrName:      {tc.hdrVal},
			}
			conn, upgResp, errDial := websocket.DefaultDialer.Dial(wsURL, hdrs)
			if errDial != nil {
				t.Fatalf("ws dial error: %v (resp=%v)", errDial, upgResp)
			}
			defer func() { _ = conn.Close() }()
			if got := upgResp.Header.Get(handlers.AuthIDResponseHeader); got != tc.wantUpgradeHdr {
				t.Fatalf("ws upgrade %s = %q, want %q", handlers.AuthIDResponseHeader, got, tc.wantUpgradeHdr)
			}
			if errWrite := conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"response.create","model":"gpt-5-pin-model","input":[{"type":"message","role":"user","content":[{"type":"input_text","text":"hi ws"}]}]}`)); errWrite != nil {
				t.Fatalf("ws write: %v", errWrite)
			}
			_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			_, msgBytes, errRead := conn.ReadMessage()
			if errRead != nil {
				t.Fatalf("ws read: %v", errRead)
			}
			if !strings.Contains(string(msgBytes), tc.wantServed) {
				t.Fatalf("ws response = %s, want %q", string(msgBytes), tc.wantServed)
			}
		})
	}

	// 8. Verify neither X-CLIProxy-Preferred-Account nor X-CLIProxy-Pin-Account leaked to any executor.
	mu.Lock()
	leaked := append([]string(nil), seenPrefHeaders...)
	mu.Unlock()
	if len(leaked) != 0 {
		t.Fatalf("account preference headers leaked into executor opts.Headers: %v", leaked)
	}
}
