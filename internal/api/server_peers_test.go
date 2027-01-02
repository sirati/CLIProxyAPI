package api

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/handoff"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/peer"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor"
	sdkaccess "github.com/router-for-me/CLIProxyAPI/v8/sdk/access"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

type fakeProviderExecutor struct {
	id         string
	mu         sync.Mutex
	calls      []string
	failStatus int
	retryAfter time.Duration
	onExecute  func(auth *coreauth.Auth, req cliproxyexecutor.Request, opts cliproxyexecutor.Options) (cliproxyexecutor.Response, error)
	onStream   func(auth *coreauth.Auth, req cliproxyexecutor.Request, opts cliproxyexecutor.Options) (*cliproxyexecutor.StreamResult, error)
}

func (f *fakeProviderExecutor) Identifier() string { return f.id }
func (f *fakeProviderExecutor) Refresh(_ context.Context, auth *coreauth.Auth) (*coreauth.Auth, error) {
	return auth, nil
}
func (f *fakeProviderExecutor) CountTokens(_ context.Context, auth *coreauth.Auth, req cliproxyexecutor.Request, opts cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	return cliproxyexecutor.Response{Payload: []byte(`{"input_tokens":42}`)}, nil
}
func (f *fakeProviderExecutor) HttpRequest(_ context.Context, _ *coreauth.Auth, _ *http.Request) (*http.Response, error) {
	return nil, fmt.Errorf("not implemented")
}

type fakeStatusErr struct {
	code       int
	msg        string
	retryAfter *time.Duration
}

func (e fakeStatusErr) Error() string              { return e.msg }
func (e fakeStatusErr) StatusCode() int            { return e.code }
func (e fakeStatusErr) RetryAfter() *time.Duration { return e.retryAfter }

func (f *fakeProviderExecutor) Execute(_ context.Context, auth *coreauth.Auth, req cliproxyexecutor.Request, opts cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	f.mu.Lock()
	f.calls = append(f.calls, auth.ID+":"+req.Model)
	failStatus := f.failStatus
	retryAfter := f.retryAfter
	handler := f.onExecute
	f.mu.Unlock()

	if handler != nil {
		return handler(auth, req, opts)
	}
	if failStatus != 0 {
		var ra *time.Duration
		if retryAfter > 0 {
			d := retryAfter
			ra = &d
		}
		return cliproxyexecutor.Response{}, fakeStatusErr{code: failStatus, msg: "rate limited", retryAfter: ra}
	}
	return cliproxyexecutor.Response{
		Payload: []byte(fmt.Sprintf(`{"id":"msg_1","type":"message","role":"assistant","model":%q,"served_by":%q,"content":[{"type":"text","text":"hello from %s"}]}`, req.Model, auth.ID, auth.ID)),
	}, nil
}

func (f *fakeProviderExecutor) ExecuteStream(_ context.Context, auth *coreauth.Auth, req cliproxyexecutor.Request, opts cliproxyexecutor.Options) (*cliproxyexecutor.StreamResult, error) {
	f.mu.Lock()
	f.calls = append(f.calls, auth.ID+":stream:"+req.Model)
	handler := f.onStream
	f.mu.Unlock()

	if handler != nil {
		return handler(auth, req, opts)
	}
	ch := make(chan cliproxyexecutor.StreamChunk, 2)
	switch f.id {
	case "claude":
		ch <- cliproxyexecutor.StreamChunk{Payload: []byte("event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"text\":\"hi-" + auth.ID + "\"}}\n\n")}
	case "codex":
		ch <- cliproxyexecutor.StreamChunk{Payload: []byte("event: response.completed\ndata: {\"type\":\"response.completed\",\"served_by\":\"" + auth.ID + "\"}\n\n")}
	case "antigravity":
		ch <- cliproxyexecutor.StreamChunk{Payload: []byte("data: {\"response\":{\"served_by\":\"" + auth.ID + "\"}}\n\n")}
	default:
		// OpenAI / Gemini handlers wrap chunks with "data: <chunk>\n\n".
		ch <- cliproxyexecutor.StreamChunk{Payload: []byte(`{"id":"chatcmpl-1","served_by":"` + auth.ID + `"}`)}
	}
	close(ch)
	return &cliproxyexecutor.StreamResult{Chunks: ch}, nil
}

type testPeerNode struct {
	srv        *Server
	httpSrv    *httptest.Server
	authMgr    *coreauth.Manager
	peerMgr    *peer.Manager
	reg        *registry.ModelRegistry
	configPath string
}

func newTestPeerNode(t *testing.T, cfg *config.Config, registerLocal func(*coreauth.Manager, *registry.ModelRegistry)) *testPeerNode {
	t.Helper()
	gin.SetMode(gin.TestMode)

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	if errWrite := os.WriteFile(cfgPath, []byte("server:\n  server-id: "+cfg.ServerID+"\n"), 0o600); errWrite != nil {
		t.Fatalf("write temp config: %v", errWrite)
	}

	reg := registry.GetGlobalRegistry()
	authMgr := coreauth.NewManager(nil, nil, nil)
	peerMgr := peer.NewManager(authMgr, reg)
	authMgr.RegisterExecutor(executor.NewPeerExecutor(cfg, peerMgr))

	if registerLocal != nil {
		registerLocal(authMgr, reg)
	}

	accessMgr := sdkaccess.NewManager()
	opts := []ServerOption{WithPeerManager(peerMgr)}
	if cfg.RemoteManagement.SecretKey != "" {
		opts = append(opts, WithLocalManagementPassword(cfg.RemoteManagement.SecretKey))
	}
	srv := NewServer(cfg, authMgr, accessMgr, cfgPath, opts...)
	peerMgr.Start(context.Background(), cfg)
	httpSrv := httptest.NewServer(srv.engine)

	t.Cleanup(func() {
		peerMgr.Stop()
		httpSrv.Close()
		// Clean up any global registry entries registered by this node's auths.
		for _, a := range authMgr.List() {
			reg.UnregisterClient(a.ID)
		}
	})

	return &testPeerNode{
		srv:        srv,
		httpSrv:    httpSrv,
		authMgr:    authMgr,
		peerMgr:    peerMgr,
		reg:        reg,
		configPath: cfgPath,
	}
}

func TestPeerEndToEndMultiHopExposureBackoffAndProtocols(t *testing.T) {
	claudeExecC := &fakeProviderExecutor{id: "claude"}
	codexExecC := &fakeProviderExecutor{id: "codex"}
	agExecC := &fakeProviderExecutor{id: "antigravity"}
	secretExecC := &fakeProviderExecutor{id: "gemini"}

	// Node C owns 4 local accounts: claude, codex, antigravity (all exposed), and gemini (NOT exposed!).
	cfgC := &config.Config{
		SDKConfig: config.SDKConfig{APIKeys: []string{"client-key-c"}},
		ServerID:  "node-c-e2e",
		RemoteManagement: config.RemoteManagement{
			SecretKey: "mgmt-secret-c",
		},
		Peers: config.PeersConfig{
			Inbound: []config.PeerInboundConfig{
				{
					ID:    "peer-b",
					Token: "cpapeer_secret_b_to_c",
					Expose: config.PeerExposeConfig{
						Providers: []string{"claude", "codex", "antigravity"},
					},
				},
			},
		},
	}
	nodeC := newTestPeerNode(t, cfgC, func(am *coreauth.Manager, reg *registry.ModelRegistry) {
		am.RegisterExecutor(claudeExecC)
		am.RegisterExecutor(codexExecC)
		am.RegisterExecutor(agExecC)
		am.RegisterExecutor(secretExecC)

		a1, _ := am.Register(coreauth.WithSkipPersist(context.Background()), &coreauth.Auth{
			ID: "c-claude-1", Provider: "claude", Status: coreauth.StatusActive,
			Metadata: map[string]any{"email": "c-claude@example.com"},
		})
		reg.RegisterClient(a1.ID, "claude", []*registry.ModelInfo{{ID: "claude-sonnet-4-6-e2e", Object: "model", OwnedBy: "anthropic", Type: "claude"}})

		a2, _ := am.Register(coreauth.WithSkipPersist(context.Background()), &coreauth.Auth{
			ID: "c-codex-1", Provider: "codex", Status: coreauth.StatusActive,
			Metadata: map[string]any{"email": "c-codex@example.com"},
		})
		reg.RegisterClient(a2.ID, "codex", []*registry.ModelInfo{{ID: "gpt-5.4-e2e", Object: "model", OwnedBy: "openai", Type: "codex"}})

		a3, _ := am.Register(coreauth.WithSkipPersist(context.Background()), &coreauth.Auth{
			ID: "c-ag-1", Provider: "antigravity", Status: coreauth.StatusActive,
			Metadata: map[string]any{"email": "c-ag@example.com"},
		})
		reg.RegisterClient(a3.ID, "antigravity", []*registry.ModelInfo{{ID: "gemini-4-neon-e2e", Object: "model", OwnedBy: "antigravity", Type: "antigravity"}})

		aSecret, _ := am.Register(coreauth.WithSkipPersist(context.Background()), &coreauth.Auth{
			ID: "c-gemini-private", Provider: "gemini", Status: coreauth.StatusActive,
		})
		reg.RegisterClient(aSecret.ID, "gemini", []*registry.ModelInfo{{ID: "gemini-private-only-e2e", Object: "model", OwnedBy: "google", Type: "gemini"}})
	})

	// Node B connects to C and re-exports transitively to A.
	allowTransit := true
	cfgB := &config.Config{
		SDKConfig: config.SDKConfig{APIKeys: []string{"client-key-b"}},
		ServerID:  "node-b-e2e",
		Peers: config.PeersConfig{
			Inbound: []config.PeerInboundConfig{
				{
					ID:    "peer-a",
					Token: "cpapeer_secret_a_to_b",
					Expose: config.PeerExposeConfig{
						Providers:    []string{"claude", "codex", "antigravity"},
						AllowTransit: &allowTransit,
					},
				},
			},
			Outbound: []config.PeerOutboundConfig{
				{ID: "to-c", URL: nodeC.httpSrv.URL, Token: "cpapeer_secret_b_to_c"},
			},
		},
	}
	nodeB := newTestPeerNode(t, cfgB, nil)
	nodeB.peerMgr.SyncAllNow(context.Background())

	// Node A connects ONLY to Node B (2-hop transit to Node C!).
	cfgA := &config.Config{
		SDKConfig: config.SDKConfig{APIKeys: []string{"client-key-a"}},
		ServerID:  "node-a-e2e",
		Antigravity: config.AntigravityConfig{
			Relay: config.AntigravityRelayConfig{
				Enabled: true,
			},
		},
		Peers: config.PeersConfig{
			Outbound: []config.PeerOutboundConfig{
				{ID: "to-b", URL: nodeB.httpSrv.URL, Token: "cpapeer_secret_a_to_b"},
			},
		},
	}
	nodeA := newTestPeerNode(t, cfgA, nil)
	nodeA.peerMgr.SyncAllNow(context.Background())

	// 1. Security check: peer token MUST be rejected on Node C's /v8/management/peers.
	reqMgmt, _ := http.NewRequest(http.MethodGet, nodeC.httpSrv.URL+"/v8/management/peers", nil)
	reqMgmt.Header.Set("Authorization", "Bearer cpapeer_secret_b_to_c")
	respMgmt, err := http.DefaultClient.Do(reqMgmt)
	if err != nil {
		t.Fatalf("mgmt probe failed: %v", err)
	}
	_ = respMgmt.Body.Close()
	if respMgmt.StatusCode != http.StatusUnauthorized && respMgmt.StatusCode != http.StatusForbidden {
		t.Fatalf("peer token must be rejected on management API, got %d", respMgmt.StatusCode)
	}

	// 2. Exposure check: /v1/models on Node C with peer token MUST NOT expose gemini-private-only-e2e.
	reqModels, _ := http.NewRequest(http.MethodGet, nodeC.httpSrv.URL+"/v1/models", nil)
	reqModels.Header.Set("Authorization", "Bearer cpapeer_secret_b_to_c")
	respModels, err := http.DefaultClient.Do(reqModels)
	if err != nil {
		t.Fatalf("/v1/models peer request failed: %v", err)
	}
	modelsBody, _ := io.ReadAll(respModels.Body)
	_ = respModels.Body.Close()
	if respModels.StatusCode != http.StatusOK {
		t.Fatalf("/v1/models returned %d: %s", respModels.StatusCode, string(modelsBody))
	}
	if strings.Contains(string(modelsBody), "gemini-private-only-e2e") {
		t.Fatalf("unexposed model leaked into peer /v1/models: %s", string(modelsBody))
	}
	if !strings.Contains(string(modelsBody), "claude-sonnet-4-6-e2e") {
		t.Fatalf("expected exposed model in peer /v1/models: %s", string(modelsBody))
	}

	// 3. Loop detection check: sending X-CPA-Peer-Path containing node-c-e2e returns 508 Loop Detected.
	reqLoop, _ := http.NewRequest(http.MethodPost, nodeC.httpSrv.URL+"/v1/messages", strings.NewReader(`{"model":"claude-sonnet-4-6-e2e","messages":[{"role":"user","content":"hi"}]}`))
	reqLoop.Header.Set("Authorization", "Bearer cpapeer_secret_b_to_c")
	reqLoop.Header.Set("Content-Type", "application/json")
	reqLoop.Header.Set(peer.HeaderPeerPath, "node-a-e2e,node-c-e2e")
	respLoop, err := http.DefaultClient.Do(reqLoop)
	if err != nil {
		t.Fatalf("loop check request failed: %v", err)
	}
	_ = respLoop.Body.Close()
	if respLoop.StatusCode != http.StatusLoopDetected {
		t.Fatalf("expected 508 Loop Detected, got %d", respLoop.StatusCode)
	}

	// 4. Multi-hop Claude non-streaming: Client -> A -> B -> C!
	reqClaude, _ := http.NewRequest(http.MethodPost, nodeA.httpSrv.URL+"/v1/messages", strings.NewReader(`{"model":"claude-sonnet-4-6-e2e","max_tokens":16,"messages":[{"role":"user","content":"hi"}]}`))
	reqClaude.Header.Set("Authorization", "Bearer client-key-a")
	reqClaude.Header.Set("Content-Type", "application/json")
	respClaude, err := http.DefaultClient.Do(reqClaude)
	if err != nil {
		t.Fatalf("multi-hop claude request failed: %v", err)
	}
	claudeBody, _ := io.ReadAll(respClaude.Body)
	_ = respClaude.Body.Close()
	if respClaude.StatusCode != http.StatusOK || !strings.Contains(string(claudeBody), "hello from c-claude-1") {
		t.Fatalf("multi-hop claude unexpected response (%d): %s", respClaude.StatusCode, string(claudeBody))
	}
	// Verify internal X-CPA-Peer-* headers are stripped before reaching the end client.
	if respClaude.Header.Get(peer.HeaderPeerAccount) != "" || respClaude.Header.Get(peer.HeaderPeerBackoff) != "" {
		t.Fatalf("internal peer headers must not leak to downstream clients: %v", respClaude.Header)
	}

	// 5. Multi-hop Claude SSE streaming: Client -> A -> B -> C!
	reqClaudeStream, _ := http.NewRequest(http.MethodPost, nodeA.httpSrv.URL+"/v1/messages", strings.NewReader(`{"model":"claude-sonnet-4-6-e2e","max_tokens":16,"stream":true,"messages":[{"role":"user","content":"hi"}]}`))
	reqClaudeStream.Header.Set("Authorization", "Bearer client-key-a")
	reqClaudeStream.Header.Set("Content-Type", "application/json")
	respClaudeStream, err := http.DefaultClient.Do(reqClaudeStream)
	if err != nil {
		t.Fatalf("multi-hop claude stream failed: %v", err)
	}
	claudeStreamBody, _ := io.ReadAll(respClaudeStream.Body)
	_ = respClaudeStream.Body.Close()
	if respClaudeStream.StatusCode != http.StatusOK || !strings.Contains(string(claudeStreamBody), "hi-c-claude-1") {
		t.Fatalf("multi-hop claude stream unexpected (%d): %s", respClaudeStream.StatusCode, string(claudeStreamBody))
	}

	// 6. Multi-hop Codex /v1/responses SSE streaming: Client -> A -> B -> C!
	reqCodex, _ := http.NewRequest(http.MethodPost, nodeA.httpSrv.URL+"/v1/responses", strings.NewReader(`{"model":"gpt-5.4-e2e","stream":true,"input":"hello"}`))
	reqCodex.Header.Set("Authorization", "Bearer client-key-a")
	reqCodex.Header.Set("Content-Type", "application/json")
	respCodex, err := http.DefaultClient.Do(reqCodex)
	if err != nil {
		t.Fatalf("multi-hop codex stream failed: %v", err)
	}
	codexBody, _ := io.ReadAll(respCodex.Body)
	_ = respCodex.Body.Close()
	if respCodex.StatusCode != http.StatusOK || !strings.Contains(string(codexBody), "c-codex-1") {
		t.Fatalf("multi-hop codex stream unexpected (%d): %s", respCodex.StatusCode, string(codexBody))
	}

	// 7. Multi-hop Antigravity Relay passthrough: Client (agy) -> A -> B -> C!
	reqAG, _ := http.NewRequest(http.MethodPost, nodeA.httpSrv.URL+"/agy/inst1/v1internal:streamGenerateContent?alt=sse", strings.NewReader(`{"model":"gemini-4-neon-e2e","request":{}}`))
	reqAG.Header.Set("Authorization", "Bearer client-key-a")
	reqAG.Header.Set("User-Agent", "antigravity/cli/1.5.29 (linux/amd64)")
	reqAG.Header.Set("Content-Type", "application/json")
	respAG, err := http.DefaultClient.Do(reqAG)
	if err != nil {
		t.Fatalf("multi-hop antigravity relay failed: %v", err)
	}
	agBody, _ := io.ReadAll(respAG.Body)
	_ = respAG.Body.Close()
	if respAG.StatusCode != http.StatusOK || !strings.Contains(string(agBody), "c-ag-1") {
		t.Fatalf("multi-hop antigravity relay unexpected (%d): %s", respAG.StatusCode, string(agBody))
	}

	// 8. Authoritative egress backoff propagation: Node C returns 429 with 120s cooldown.
	// Inline X-CPA-Peer-Backoff must propagate through B to A and cool down A's virtual peer auth!
	claudeExecC.mu.Lock()
	claudeExecC.failStatus = http.StatusTooManyRequests
	claudeExecC.retryAfter = 120 * time.Second
	claudeExecC.mu.Unlock()

	req429, _ := http.NewRequest(http.MethodPost, nodeA.httpSrv.URL+"/v1/messages", strings.NewReader(`{"model":"claude-sonnet-4-6-e2e","max_tokens":16,"messages":[{"role":"user","content":"rate limit me"}]}`))
	req429.Header.Set("Authorization", "Bearer client-key-a")
	req429.Header.Set("Content-Type", "application/json")
	resp429, err := http.DefaultClient.Do(req429)
	if err != nil {
		t.Fatalf("backoff propagation request failed: %v", err)
	}
	_ = resp429.Body.Close()
	if resp429.StatusCode != http.StatusTooManyRequests && resp429.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 429 or 503 propagated, got %d", resp429.StatusCode)
	}

	canonClaude := peer.CanonicalAccountID("node-c-e2e", "c-claude-1")
	virtB, okB := nodeB.authMgr.GetByID("peer:" + canonClaude)
	if !okB || virtB == nil || !virtB.NextRetryAfter.After(time.Now().Add(60*time.Second)) {
		t.Fatalf("expected authoritative egress backoff (~120s) on node B virtual auth, got %+v", virtB)
	}
	virtA, ok := nodeA.authMgr.GetByID("peer:" + canonClaude)
	if !ok || virtA == nil {
		t.Fatalf("virtual auth missing on node A")
	}
	if !virtA.NextRetryAfter.After(time.Now().Add(60 * time.Second)) {
		t.Fatalf("expected authoritative egress backoff (~120s) on node A virtual auth, got NextRetryAfter=%v", virtA.NextRetryAfter)
	}
}

func TestPeerEndToEndNativeFallbackOldProxy(t *testing.T) {
	// Simulate an older CLIProxyAPI server that does NOT implement /peer/v1/* at all,
	// only standard /v1/models and /v1/chat/completions (SSE).
	var hits atomic.Int32
	oldProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer old-api-key" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/v1/models":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"object":"list","data":[{"id":"gpt-4o-fallback-e2e","object":"model","owned_by":"openai"}]}`))
		case "/v1/chat/completions":
			hits.Add(1)
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("data: {\"id\":\"chatcmpl-old\",\"choices\":[{\"delta\":{\"content\":\"from-old-proxy\"}}]}\n\ndata: [DONE]\n\n"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer oldProxy.Close()

	cfgA := &config.Config{
		SDKConfig: config.SDKConfig{APIKeys: []string{"client-key-a"}},
		ServerID:  "modern-node-a",
		Peers: config.PeersConfig{
			Outbound: []config.PeerOutboundConfig{
				{ID: "old-peer", URL: oldProxy.URL, Token: "old-api-key"},
			},
		},
	}
	nodeA := newTestPeerNode(t, cfgA, nil)
	nodeA.peerMgr.SyncAllNow(context.Background())

	req, _ := http.NewRequest(http.MethodPost, nodeA.httpSrv.URL+"/v1/chat/completions", strings.NewReader(`{"model":"gpt-4o-fallback-e2e","stream":true,"messages":[{"role":"user","content":"hi"}]}`))
	req.Header.Set("Authorization", "Bearer client-key-a")
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("native fallback chat request failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK via native fallback, got %d: %s", resp.StatusCode, string(body))
	}
	// Verify OpenAI SSE framing is NOT double-wrapped ("data: data: ...").
	if strings.Contains(string(body), "data: data:") {
		t.Fatalf("OpenAI SSE stream was double-wrapped: %s", string(body))
	}
	if !strings.Contains(string(body), "from-old-proxy") {
		t.Fatalf("missing payload from old proxy: %s", string(body))
	}
	if hits.Load() != 1 {
		t.Fatalf("expected 1 hit on old proxy, got %d", hits.Load())
	}
}

func TestManagementV8PeersCRUD(t *testing.T) {
	cfg := &config.Config{
		ServerID: "11111111-1111-4111-8111-111111111111",
		RemoteManagement: config.RemoteManagement{
			AllowRemote: true,
			SecretKey:   "super-secret-mgmt",
		},
	}
	node := newTestPeerNode(t, cfg, func(am *coreauth.Manager, reg *registry.ModelRegistry) {
		a, _ := am.Register(coreauth.WithSkipPersist(context.Background()), &coreauth.Auth{
			ID: "local-claude-mgmt", Provider: "claude", Status: coreauth.StatusActive,
			Metadata: map[string]any{"email": "admin@example.com"},
		})
		reg.RegisterClient(a.ID, "claude", []*registry.ModelInfo{{ID: "claude-mgmt-test", Object: "model", Type: "claude"}})
	})

	doMgmt := func(method, path string, body any) (*http.Response, []byte) {
		var r io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			r = bytes.NewReader(b)
		}
		req, _ := http.NewRequest(method, node.httpSrv.URL+path, r)
		req.Header.Set("Authorization", "Bearer super-secret-mgmt")
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s failed: %v", method, path, err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp, raw
	}

	// Create inbound peer without token -> auto-generates cpapeer_ token.
	resp, raw := doMgmt(http.MethodPut, "/v8/management/peers/inbound/laptop", map[string]any{
		"name": "My Laptop",
		"expose": map[string]any{
			"providers": []string{"claude"},
		},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("upsert inbound failed (%d): %s", resp.StatusCode, string(raw))
	}
	var createRes struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(raw, &createRes); err != nil || !strings.HasPrefix(createRes.Token, "cpapeer_") {
		t.Fatalf("expected auto-generated cpapeer_ token, got %q (raw=%s)", createRes.Token, string(raw))
	}

	// GET /v8/management/peers returns inbound peer + exposable accounts.
	resp, raw = doMgmt(http.MethodGet, "/v8/management/peers", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), "local-claude-mgmt") || !strings.Contains(string(raw), "My Laptop") {
		t.Fatalf("GET /v8/management/peers unexpected (%d): %s", resp.StatusCode, string(raw))
	}

	// Verify config file persisted peers section.
	savedYAML, err := os.ReadFile(node.configPath)
	if err != nil || !strings.Contains(string(savedYAML), "peers:") || !strings.Contains(string(savedYAML), "laptop") {
		t.Fatalf("expected peers persisted to config.yaml, got err=%v content=%s", err, string(savedYAML))
	}

	// Delete inbound peer.
	resp, raw = doMgmt(http.MethodDelete, "/v8/management/peers/inbound/laptop", nil)
	if resp.StatusCode != http.StatusOK || strings.Contains(string(raw), "My Laptop") {
		t.Fatalf("DELETE inbound peer unexpected (%d): %s", resp.StatusCode, string(raw))
	}
}

func TestPeerEventsSSEExitsOnHandoffFreezeAndManagerStop(t *testing.T) {
	handoff.Unfreeze()
	t.Cleanup(handoff.Unfreeze)

	openEvents := func(t *testing.T, node *testPeerNode, token string) *bufio.Reader {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		t.Cleanup(cancel)
		req, errReq := http.NewRequestWithContext(ctx, http.MethodGet, node.httpSrv.URL+"/peer/v1/events", nil)
		if errReq != nil {
			t.Fatal(errReq)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, errDo := http.DefaultClient.Do(req)
		if errDo != nil {
			t.Fatalf("GET /peer/v1/events: %v", errDo)
		}
		t.Cleanup(func() { _ = resp.Body.Close() })
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("peer events status = %d, want 200", resp.StatusCode)
		}
		reader := bufio.NewReader(resp.Body)
		var sawState bool
		for {
			line, errRead := reader.ReadString('\n')
			if errRead != nil {
				t.Fatalf("read initial peer state event: %v", errRead)
			}
			if strings.HasPrefix(line, "event: state") {
				sawState = true
			}
			if strings.TrimSpace(line) == "" && sawState {
				break
			}
		}
		return reader
	}

	makeNode := func(t *testing.T) *testPeerNode {
		t.Helper()
		cfg := &config.Config{
			ServerID: "peer-events-freeze-node",
			Peers: config.PeersConfig{
				Inbound: []config.PeerInboundConfig{
					{ID: "peer-client", Token: "cpapeer_test_events_token"},
				},
			},
		}
		return newTestPeerNode(t, cfg, nil)
	}

	// Sub-case 1: handoff.Freeze(nil) ends active /peer/v1/events SSE cleanly and rejects new ones with 503 + HitFrozen.
	node1 := makeNode(t)
	reader1 := openEvents(t, node1, "cpapeer_test_events_token")
	eofCh1 := make(chan error, 1)
	go func() {
		for {
			_, errRead := reader1.ReadString('\n')
			if errRead != nil {
				eofCh1 <- errRead
				return
			}
		}
	}()
	handoff.Freeze(nil)
	select {
	case errEOF := <-eofCh1:
		if errEOF == nil {
			t.Fatal("expected EOF after handoff.Freeze")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("peer events SSE stream did not exit promptly after handoff.Freeze")
	}

	frozenCtx, marker := handoff.WithRequestMarker(context.Background())
	rec := httptest.NewRecorder()
	frozenReq := httptest.NewRequest(http.MethodGet, "/peer/v1/events", nil).WithContext(frozenCtx)
	frozenReq.Header.Set("Authorization", "Bearer cpapeer_test_events_token")
	node1.srv.Handler().ServeHTTP(rec, frozenReq)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("frozen peer events status = %d, want 503", rec.Code)
	}
	if !marker.HitFrozen() {
		t.Fatal("expected frozen peer events request to mark RequestMarker.HitFrozen()")
	}

	// Sub-case 2: peerManager.Stop() closes subscribers cleanly even during concurrent NotifyStateChanged broadcasts.
	handoff.Unfreeze()
	node2 := makeNode(t)
	reader2 := openEvents(t, node2, "cpapeer_test_events_token")
	eofCh2 := make(chan error, 1)
	go func() {
		for {
			_, errRead := reader2.ReadString('\n')
			if errRead != nil {
				eofCh2 <- errRead
				return
			}
		}
	}()

	stopBroadcast := make(chan struct{})
	var broadcastWG sync.WaitGroup
	broadcastWG.Add(1)
	go func() {
		defer broadcastWG.Done()
		cfgCopy := node2.srv.getConfig()
		for {
			select {
			case <-stopBroadcast:
				return
			default:
				node2.peerMgr.ApplyConfig(cfgCopy)
			}
		}
	}()

	node2.peerMgr.Stop()
	close(stopBroadcast)
	broadcastWG.Wait()

	select {
	case errEOF := <-eofCh2:
		if errEOF == nil {
			t.Fatal("expected EOF after peerManager.Stop")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("peer events SSE stream did not exit promptly after peerManager.Stop")
	}
}
