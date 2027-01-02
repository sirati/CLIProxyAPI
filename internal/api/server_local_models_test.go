package api

import (
	"bufio"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/constant"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/handoff"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/localmodels"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor"
	_ "github.com/router-for-me/CLIProxyAPI/v8/internal/translator"
	sdkaccess "github.com/router-for-me/CLIProxyAPI/v8/sdk/access"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/api/handlers"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

type localModelsTestFixture struct {
	server           *Server
	httpServer       *httptest.Server
	localMgr         *localmodels.Manager
	authMgr          *coreauth.Manager
	managementSecret string
	clientAPIKey     string
	stateMu          sync.Mutex
	servingState     string
	holdStreamCh     chan struct{}
	streamStartedCh  chan struct{}
	upstreamCatalog  chan string
}

func newLocalModelsTestFixture(t *testing.T) *localModelsTestFixture {
	t.Helper()
	f := &localModelsTestFixture{
		managementSecret: "test-mgmt-secret",
		clientAPIKey:     "test-client-key",
		servingState:     "inactive",
		upstreamCatalog:  make(chan string, 8),
	}

	catalogPayload := func(state string) string {
		return fmt.Sprintf(`{
			"object": "list",
			"data": [
				{
					"id": "qwen3_8_27b_quasar.ninfer",
					"display_name": "Qwen 3.8 27B Quasar",
					"context_length": 262144,
					"max_output_tokens": 32768,
					"aliases": ["local"],
					"api_formats": ["anthropic"],
					"capabilities": {"thinking": true, "tool_search": false},
					"serving_state": %q,
					"serving_detail": {"phase": %q, "held_requests": 0}
				},
				{
					"id": "claude_only_local.ninfer",
					"display_name": "Claude Only Local",
					"context_length": 65536,
					"max_output_tokens": 8192,
					"api_formats": ["anthropic"],
					"serving_state": "serving"
				}
			]
		}`, state, strings.ToUpper(state))
	}

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/models":
			if r.URL.Query().Get("watch") == "true" {
				flusher, ok := w.(http.Flusher)
				if !ok {
					http.Error(w, "no flush", http.StatusInternalServerError)
					return
				}
				w.Header().Set("Content-Type", "text/event-stream")
				w.Header().Set("Cache-Control", "no-cache")
				f.stateMu.Lock()
				st := f.servingState
				f.stateMu.Unlock()
				_, _ = fmt.Fprintf(w, "event: catalog\ndata: %s\n\n", strings.ReplaceAll(catalogPayload(st), "\n", ""))
				flusher.Flush()
				for {
					select {
					case <-r.Context().Done():
						return
					case nextState := <-f.upstreamCatalog:
						_, _ = fmt.Fprintf(w, "event: catalog\ndata: %s\n\n", strings.ReplaceAll(catalogPayload(nextState), "\n", ""))
						flusher.Flush()
					}
				}
			}
			f.stateMu.Lock()
			st := f.servingState
			f.stateMu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(catalogPayload(st)))

		case "/v1/messages":
			f.stateMu.Lock()
			holdCh := f.holdStreamCh
			startedCh := f.streamStartedCh
			f.stateMu.Unlock()
			if startedCh != nil {
				select {
				case startedCh <- struct{}{}:
				default:
				}
			}
			if holdCh != nil {
				select {
				case <-holdCh:
				case <-r.Context().Done():
					return
				}
			}
			w.Header().Set("Content-Type", "text/event-stream")
			flusher, _ := w.(http.Flusher)
			frames := []string{
				`event: message_start` + "\n" + `data: {"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant","model":"qwen3_8_27b_quasar.ninfer","content":[],"usage":{"input_tokens":10,"output_tokens":0}}}` + "\n\n",
				`event: content_block_start` + "\n" + `data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}` + "\n\n",
				`event: content_block_delta` + "\n" + `data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"local-gateway-ok"}}` + "\n\n",
				`event: content_block_stop` + "\n" + `data: {"type":"content_block_stop","index":0}` + "\n\n",
				`event: message_delta` + "\n" + `data: {"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{"output_tokens":3}}` + "\n\n",
				`event: message_stop` + "\n" + `data: {"type":"message_stop"}` + "\n\n",
			}
			for _, frame := range frames {
				_, _ = w.Write([]byte(frame))
				if flusher != nil {
					flusher.Flush()
				}
			}
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(upstream.Close)

	cfg := &config.Config{
		ServerID: "srv-local-test-1",
		SDKConfig: config.SDKConfig{
			APIKeys: []string{f.clientAPIKey},
		},
		RemoteManagement: config.RemoteManagement{
			SecretKey: f.managementSecret,
		},
		LocalProviders: []config.LocalProviderConfig{
			{
				Name:      "ninfer",
				BaseURL:   upstream.URL,
				APIFormat: "anthropic",
				Harnesses: []string{"antigravity", "claude-code"},
				Models: []config.LocalProviderModelOverride{
					{
						Name:      "claude_only_local.ninfer",
						Harnesses: []string{"claude-code"},
					},
				},
			},
		},
	}

	authMgr := coreauth.NewManager(nil, nil, nil)
	localMgr := localmodels.NewManager(upstream.Client())
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		localMgr.Stop()
	})

	localMgr.Start(ctx, cfg.LocalProviders)
	localMgr.WaitInitialSync(ctx, 2*time.Second)

	localAuth := &coreauth.Auth{
		ID:       "local:ninfer",
		Provider: constant.Local,
		Label:    "ninfer",
		Status:   coreauth.StatusActive,
		Attributes: map[string]string{
			"source":                   "config:local[ninfer]",
			coreauth.AttributeAuthKind: coreauth.AuthKindAPIKey,
			"api_key":                  "local",
			"base_url":                 upstream.URL,
			"local_provider":           "ninfer",
			"local_api_format":         "anthropic",
			"cloak_mode":               "never",
		},
		Metadata: map[string]any{
			"disable_cooling": true,
		},
	}
	if _, err := authMgr.Register(ctx, localAuth); err != nil {
		t.Fatalf("register local auth: %v", err)
	}
	authMgr.RegisterExecutor(executor.NewLocalExecutor(cfg, localMgr))

	// Register a cloud Gemini auth so we can verify /local/agy NEVER leaks or invokes cloud models.
	cloudAuth := &coreauth.Auth{
		ID:       "gemini:cloud-test",
		Provider: constant.Gemini,
		Label:    "gemini-cloud",
		Status:   coreauth.StatusActive,
		Attributes: map[string]string{
			"api_key": "fake-cloud-key",
		},
	}
	if _, err := authMgr.Register(ctx, cloudAuth); err != nil {
		t.Fatalf("register cloud auth: %v", err)
	}

	reg := registry.GetGlobalRegistry()
	reg.RegisterClient(localAuth.ID, constant.Local, localMgr.ModelsForProvider("ninfer"))
	reg.RegisterClient(cloudAuth.ID, constant.Gemini, []*registry.ModelInfo{
		{
			ID:          "gemini-2.5-pro",
			Object:      "model",
			Type:        constant.Gemini,
			OwnedBy:     "google",
			DisplayName: "Gemini 2.5 Pro",
		},
	})
	t.Cleanup(func() {
		reg.UnregisterClient(localAuth.ID)
		reg.UnregisterClient(cloudAuth.ID)
	})

	accessMgr := sdkaccess.NewManager()
	srv := NewServer(cfg, authMgr, accessMgr, "", WithLocalModelsManager(localMgr), WithLocalManagementPassword(f.managementSecret))
	httpSrv := httptest.NewServer(srv.Handler())
	t.Cleanup(httpSrv.Close)

	f.server = srv
	f.httpServer = httpSrv
	f.localMgr = localMgr
	f.authMgr = authMgr
	return f
}

func TestLocalModelsDiscoveryTokenScopingAndHarnessIsolation(t *testing.T) {
	f := newLocalModelsTestFixture(t)
	client := f.httpServer.Client()

	// 1. Management endpoint returns full catalog + scoped Antigravity gateway token.
	req, _ := http.NewRequest(http.MethodGet, f.httpServer.URL+"/v8/management/local/models?harness=antigravity", nil)
	req.Header.Set("Authorization", "Bearer "+f.managementSecret)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET /v8/management/local/models error: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v8/management/local/models status = %d, want 200", resp.StatusCode)
	}
	var mgmtSnap localmodels.Snapshot
	if err := json.NewDecoder(resp.Body).Decode(&mgmtSnap); err != nil {
		t.Fatalf("decode management snapshot: %v", err)
	}
	if mgmtSnap.Revision == 0 {
		t.Fatalf("expected non-zero monotonic revision")
	}
	if len(mgmtSnap.Models) != 1 || mgmtSnap.Models[0].ID != "qwen3_8_27b_quasar.ninfer" {
		t.Fatalf("antigravity harness filter returned %+v, want only qwen3_8_27b_quasar.ninfer", mgmtSnap.Models)
	}
	if mgmtSnap.Models[0].Launch.Antigravity == nil {
		t.Fatalf("missing launch.antigravity on antigravity-exposed model")
	}
	scopedToken := mgmtSnap.Models[0].Launch.Antigravity.APIKey
	if !strings.HasPrefix(scopedToken, localAgyGatewayTokenPrefix) {
		t.Fatalf("scoped gateway token = %q, want prefix %q", scopedToken, localAgyGatewayTokenPrefix)
	}
	if mgmtSnap.Models[0].Launch.Antigravity.GatewayURLPath != "/local/agy" {
		t.Fatalf("gateway_url_path = %q, want /local/agy", mgmtSnap.Models[0].Launch.Antigravity.GatewayURLPath)
	}

	// 2. Client mirror /v1/local/models succeeds with client key and omits scoped gateway token.
	reqClient, _ := http.NewRequest(http.MethodGet, f.httpServer.URL+"/v1/local/models?harness=antigravity", nil)
	reqClient.Header.Set("Authorization", "Bearer "+f.clientAPIKey)
	respClient, err := client.Do(reqClient)
	if err != nil {
		t.Fatalf("GET /v1/local/models error: %v", err)
	}
	defer respClient.Body.Close()
	if respClient.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/local/models status = %d, want 200", respClient.StatusCode)
	}
	var clientSnap localmodels.Snapshot
	if err := json.NewDecoder(respClient.Body).Decode(&clientSnap); err != nil {
		t.Fatalf("decode client snapshot: %v", err)
	}
	if len(clientSnap.Models) != 1 || clientSnap.Models[0].Launch.Antigravity.APIKey != "" {
		t.Fatalf("GET /v1/local/models must omit launch.antigravity.api_key, got %+v", clientSnap.Models)
	}

	// 3. Scoped gateway token is REJECTED on /v1/models and /v8/management/local/models.
	for _, forbiddenPath := range []string{"/v1/models", "/v1/local/models", "/v8/management/local/models"} {
		badReq, _ := http.NewRequest(http.MethodGet, f.httpServer.URL+forbiddenPath, nil)
		badReq.Header.Set("Authorization", "Bearer "+scopedToken)
		badResp, err := client.Do(badReq)
		if err != nil {
			t.Fatalf("GET %s error: %v", forbiddenPath, err)
		}
		_ = badResp.Body.Close()
		if badResp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("scoped gateway token on %s status = %d, want 401", forbiddenPath, badResp.StatusCode)
		}
	}

	// 4. /local/agy/v1beta/models accepts scoped token and lists ONLY antigravity-exposed local models.
	agyModelsReq, _ := http.NewRequest(http.MethodGet, f.httpServer.URL+"/local/agy/v1beta/models?pageSize=1000", nil)
	agyModelsReq.Header.Set("Authorization", "Bearer "+scopedToken)
	agyModelsResp, err := client.Do(agyModelsReq)
	if err != nil {
		t.Fatalf("GET /local/agy/v1beta/models error: %v", err)
	}
	defer agyModelsResp.Body.Close()
	if agyModelsResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /local/agy/v1beta/models status = %d, want 200", agyModelsResp.StatusCode)
	}
	var agyCatalog struct {
		Models []map[string]any `json:"models"`
	}
	if err := json.NewDecoder(agyModelsResp.Body).Decode(&agyCatalog); err != nil {
		t.Fatalf("decode /local/agy/v1beta/models: %v", err)
	}
	if len(agyCatalog.Models) != 1 || agyCatalog.Models[0]["name"] != "models/qwen3_8_27b_quasar.ninfer" {
		t.Fatalf("/local/agy/v1beta/models = %+v, want only models/qwen3_8_27b_quasar.ninfer", agyCatalog.Models)
	}

	// 5. /local/agy rejects cloud models and non-antigravity local models.
	for _, blockedModel := range []string{"gemini-2.5-pro", "claude_only_local.ninfer"} {
		body := `{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}`
		reqBlock, _ := http.NewRequest(http.MethodPost, f.httpServer.URL+"/local/agy/v1beta/models/"+blockedModel+":streamGenerateContent?alt=sse", strings.NewReader(body))
		reqBlock.Header.Set("Authorization", "Bearer "+scopedToken)
		reqBlock.Header.Set("Content-Type", "application/json")
		respBlock, err := client.Do(reqBlock)
		if err != nil {
			t.Fatalf("POST /local/agy blocked model %s error: %v", blockedModel, err)
		}
		_ = respBlock.Body.Close()
		if respBlock.StatusCode != http.StatusBadRequest {
			t.Fatalf("POST /local/agy model %s status = %d, want 400", blockedModel, respBlock.StatusCode)
		}
	}

	// 6. Codex (/v1/responses) rejects models not exposed to codex harness.
	codexReq, _ := http.NewRequest(http.MethodPost, f.httpServer.URL+"/v1/responses", strings.NewReader(`{"model":"qwen3_8_27b_quasar.ninfer","input":"hi"}`))
	codexReq.Header.Set("Authorization", "Bearer "+f.clientAPIKey)
	codexReq.Header.Set("Content-Type", "application/json")
	codexResp, err := client.Do(codexReq)
	if err != nil {
		t.Fatalf("POST /v1/responses error: %v", err)
	}
	_ = codexResp.Body.Close()
	if codexResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("POST /v1/responses for non-codex local model status = %d, want 400", codexResp.StatusCode)
	}

	// 7. Provider catalog /v8/management/routing/providers/antigravity/models includes local model
	// with available=true, supporting_credentials=1, available_credentials=1 even while serving_state=inactive.
	provReq, _ := http.NewRequest(http.MethodGet, f.httpServer.URL+"/v8/management/routing/providers/antigravity/models", nil)
	provReq.Header.Set("Authorization", "Bearer "+f.managementSecret)
	provResp, err := client.Do(provReq)
	if err != nil {
		t.Fatalf("GET provider models error: %v", err)
	}
	defer provResp.Body.Close()
	if provResp.StatusCode != http.StatusOK {
		t.Fatalf("GET provider models status = %d, want 200", provResp.StatusCode)
	}
	var provBody map[string]any
	if err := json.NewDecoder(provResp.Body).Decode(&provBody); err != nil {
		t.Fatalf("decode provider models: %v", err)
	}
	rawProvBytes, _ := json.Marshal(provBody)
	if gotID := ojson.GetBytes(rawProvBytes, "models.0.id").String(); gotID != "qwen3_8_27b_quasar.ninfer" {
		t.Fatalf("provider models = %s, want qwen3_8_27b_quasar.ninfer", string(rawProvBytes))
	}
	if !ojson.GetBytes(rawProvBytes, "models.0.is_local").Bool() ||
		!ojson.GetBytes(rawProvBytes, "models.0.available").Bool() ||
		ojson.GetBytes(rawProvBytes, "models.0.supporting_credentials").Int() != 1 ||
		ojson.GetBytes(rawProvBytes, "models.0.available_credentials").Int() != 1 ||
		ojson.GetBytes(rawProvBytes, "models.0.serving_state").String() != "inactive" {
		t.Fatalf("unexpected local provider model summary: %s", string(rawProvBytes))
	}

	// 8. Route availability reports local inactive model as available=true when reachable.
	availReq, _ := http.NewRequest(http.MethodGet, f.httpServer.URL+"/v8/management/routing/availability?provider=antigravity&model=qwen3_8_27b_quasar.ninfer", nil)
	availReq.Header.Set("Authorization", "Bearer "+f.managementSecret)
	availResp, err := client.Do(availReq)
	if err != nil {
		t.Fatalf("GET route availability error: %v", err)
	}
	defer availResp.Body.Close()
	var availRaw map[string]any
	_ = json.NewDecoder(availResp.Body).Decode(&availRaw)
	availBytes, _ := json.Marshal(availRaw)
	if !ojson.GetBytes(availBytes, "available").Bool() ||
		!ojson.GetBytes(availBytes, "is_local").Bool() ||
		ojson.GetBytes(availBytes, "serving_state").String() != "inactive" {
		t.Fatalf("unexpected route availability: %s", string(availBytes))
	}
}

func TestLocalAgyGatewayStreamWithAutomaticPreFirstTokenKeepAlive(t *testing.T) {
	f := newLocalModelsTestFixture(t)

	tickCh := make(chan time.Time, 4)
	restoreTicker := handlers.SetStreamingKeepAliveTickerFactoryForTest(func(_ time.Duration) (<-chan time.Time, func()) {
		return tickCh, func() {}
	})
	defer restoreTicker()

	holdCh := make(chan struct{})
	startedCh := make(chan struct{}, 1)
	f.stateMu.Lock()
	f.holdStreamCh = holdCh
	f.streamStartedCh = startedCh
	f.stateMu.Unlock()

	scopedToken := f.server.localGatewayToken()
	body := `{"contents":[{"role":"user","parts":[{"text":"hello"}]}]}`
	req, _ := http.NewRequest(http.MethodPost, f.httpServer.URL+"/local/agy/v1beta/models/qwen3_8_27b_quasar.ninfer:streamGenerateContent?alt=sse", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+scopedToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(handlers.PinAccountHeader, "nonexistent-google-account")

	type streamResult struct {
		resp *http.Response
		err  error
	}
	respCh := make(chan streamResult, 1)
	go func() {
		r, err := f.httpServer.Client().Do(req)
		respCh <- streamResult{resp: r, err: err}
	}()

	select {
	case <-startedCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for upstream /v1/messages call")
	}

	// Emit a synthetic pre-first-token keepalive tick while upstream is held in GPU queue.
	tickCh <- time.Now()

	var resp *http.Response
	select {
	case res := <-respCh:
		if res.err != nil {
			t.Fatalf("stream request failed: %v", res.err)
		}
		resp = res.resp
	case <-time.After(3 * time.Second):
		t.Fatal("expected pre-first-token keepalive to flush SSE response headers while upstream is held")
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("stream status = %d, want 200", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "text/event-stream") {
		t.Fatalf("Content-Type = %q, want text/event-stream", ct)
	}

	// Unblock upstream so the actual response streams through.
	close(holdCh)

	scanner := bufio.NewScanner(resp.Body)
	var sawData bool
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "data:") && strings.Contains(line, "local-gateway-ok") {
			sawData = true
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("reading SSE stream: %v", err)
	}
	if !sawData {
		t.Fatal("did not observe translated local-gateway-ok SSE chunk")
	}
}

func TestLocalModelsSSEWatchStreamsStateTransitions(t *testing.T) {
	f := newLocalModelsTestFixture(t)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, f.httpServer.URL+"/v8/management/local/models?watch=true", nil)
	req.Header.Set("Authorization", "Bearer "+f.managementSecret)
	resp, err := f.httpServer.Client().Do(req)
	if err != nil {
		t.Fatalf("GET /v8/management/local/models?watch=true error: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	reader := bufio.NewReader(resp.Body)
	readEvent := func() (eventName string, id string, snap localmodels.Snapshot) {
		t.Helper()
		for {
			line, errRead := reader.ReadString('\n')
			if errRead != nil {
				t.Fatalf("read SSE event: %v", errRead)
			}
			line = strings.TrimRight(line, "\r\n")
			if line == "" {
				if eventName != "" {
					return eventName, id, snap
				}
				continue
			}
			if v, ok := strings.CutPrefix(line, "id:"); ok {
				id = strings.TrimSpace(v)
			} else if v, ok := strings.CutPrefix(line, "event:"); ok {
				eventName = strings.TrimSpace(v)
			} else if v, ok := strings.CutPrefix(line, "data:"); ok {
				if errUnmarshal := json.Unmarshal([]byte(strings.TrimSpace(v)), &snap); errUnmarshal != nil {
					t.Fatalf("unmarshal SSE data: %v", errUnmarshal)
				}
			}
		}
	}

	ev1, id1, snap1 := readEvent()
	if ev1 != "snapshot" || id1 == "" || len(snap1.Models) == 0 || snap1.Models[0].ServingState != localmodels.ServingStateInactive {
		t.Fatalf("initial SSE event = (%q, id=%q, models=%+v), want snapshot/inactive", ev1, id1, snap1.Models)
	}

	// Push live state transition inactive -> queued from mock gpu-arbiter.
	f.upstreamCatalog <- "queued"

	ev2, id2, snap2 := readEvent()
	if ev2 != "update" || snap2.Revision <= snap1.Revision || id2 == id1 {
		t.Fatalf("second SSE event = (%q, id=%q, rev=%d), want update with rev > %d", ev2, id2, snap2.Revision, snap1.Revision)
	}
	if len(snap2.Models) == 0 || snap2.Models[0].ServingState != localmodels.ServingStateQueued {
		t.Fatalf("second SSE event models = %+v, want serving_state=queued", snap2.Models)
	}
}

func TestLocalModelsProviderCatalogsAndClaudeCodeExecution(t *testing.T) {
	f := newLocalModelsTestFixture(t)
	client := f.httpServer.Client()

	// 1. /v8/management/routing/providers/claude/models exposes both claude-code local models.
	reqClaude, _ := http.NewRequest(http.MethodGet, f.httpServer.URL+"/v8/management/routing/providers/claude/models", nil)
	reqClaude.Header.Set("Authorization", "Bearer "+f.managementSecret)
	respClaude, err := client.Do(reqClaude)
	if err != nil {
		t.Fatalf("GET claude provider models: %v", err)
	}
	defer respClaude.Body.Close()
	var claudeCatalog map[string]any
	_ = json.NewDecoder(respClaude.Body).Decode(&claudeCatalog)
	claudeBytes, _ := json.Marshal(claudeCatalog)
	if count := len(ojson.GetBytes(claudeBytes, "models").Array()); count != 2 {
		t.Fatalf("claude provider models count = %d, want 2: %s", count, string(claudeBytes))
	}
	if !ojson.GetBytes(claudeBytes, "models.0.launch.claude-code.disable_tool_search").Bool() {
		t.Fatalf("expected disable_tool_search=true on claude-code launch config: %s", string(claudeBytes))
	}

	// 2. /v8/management/routing/providers/codex/models excludes both non-codex local models.
	reqCodex, _ := http.NewRequest(http.MethodGet, f.httpServer.URL+"/v8/management/routing/providers/codex/models", nil)
	reqCodex.Header.Set("Authorization", "Bearer "+f.managementSecret)
	respCodex, err := client.Do(reqCodex)
	if err != nil {
		t.Fatalf("GET codex provider models: %v", err)
	}
	defer respCodex.Body.Close()
	var codexCatalog map[string]any
	_ = json.NewDecoder(respCodex.Body).Decode(&codexCatalog)
	codexBytes, _ := json.Marshal(codexCatalog)
	if count := len(ojson.GetBytes(codexBytes, "models").Array()); count != 0 {
		t.Fatalf("codex provider models count = %d, want 0: %s", count, string(codexBytes))
	}

	// 3. /v8/management/routing/providers/local/models lists both with is_local=true and serving_state.
	reqLocal, _ := http.NewRequest(http.MethodGet, f.httpServer.URL+"/v8/management/routing/providers/local/models", nil)
	reqLocal.Header.Set("Authorization", "Bearer "+f.managementSecret)
	respLocal, err := client.Do(reqLocal)
	if err != nil {
		t.Fatalf("GET local provider models: %v", err)
	}
	defer respLocal.Body.Close()
	var localCatalog map[string]any
	_ = json.NewDecoder(respLocal.Body).Decode(&localCatalog)
	localBytes, _ := json.Marshal(localCatalog)
	if count := len(ojson.GetBytes(localBytes, "models").Array()); count != 2 {
		t.Fatalf("local provider models count = %d, want 2: %s", count, string(localBytes))
	}
	if !ojson.GetBytes(localBytes, "models.0.is_local").Bool() || ojson.GetBytes(localBytes, "models.0.local_provider").String() != "ninfer" {
		t.Fatalf("unexpected local provider catalog entry: %s", string(localBytes))
	}

	// 4. POST /v1/messages with X-CLIProxy-Provider: local and alias "local" succeeds
	// even when X-CLIProxy-Pin-Account points at a nonexistent subscription account.
	msgBody := `{"model":"local","max_tokens":32,"stream":true,"messages":[{"role":"user","content":"hi"}]}`
	reqMsg, _ := http.NewRequest(http.MethodPost, f.httpServer.URL+"/v1/messages", strings.NewReader(msgBody))
	reqMsg.Header.Set("Authorization", "Bearer "+f.clientAPIKey)
	reqMsg.Header.Set("Content-Type", "application/json")
	reqMsg.Header.Set("Anthropic-Version", "2023-06-01")
	reqMsg.Header.Set(handlers.ProviderHeader, constant.Local)
	reqMsg.Header.Set(handlers.PinAccountHeader, "nonexistent-claude-account")
	respMsg, err := client.Do(reqMsg)
	if err != nil {
		t.Fatalf("POST /v1/messages error: %v", err)
	}
	defer respMsg.Body.Close()
	if respMsg.StatusCode != http.StatusOK {
		t.Fatalf("POST /v1/messages status = %d, want 200", respMsg.StatusCode)
	}
	scanner := bufio.NewScanner(respMsg.Body)
	sawChunk := false
	for scanner.Scan() {
		if strings.Contains(scanner.Text(), "local-gateway-ok") {
			sawChunk = true
		}
	}
	if !sawChunk {
		t.Fatal("expected local-gateway-ok in /v1/messages SSE response")
	}
}

func TestLocalModelsWatchExitsOnHandoffFreezeAndManagerStop(t *testing.T) {
	handoff.Unfreeze()
	t.Cleanup(handoff.Unfreeze)

	openWatch := func(t *testing.T, f *localModelsTestFixture) (*http.Response, *bufio.Reader) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		t.Cleanup(cancel)
		req, errReq := http.NewRequestWithContext(ctx, http.MethodGet, f.httpServer.URL+"/v8/management/local/models?watch=true", nil)
		if errReq != nil {
			t.Fatal(errReq)
		}
		req.Header.Set("Authorization", "Bearer "+f.managementSecret)
		resp, errDo := http.DefaultClient.Do(req)
		if errDo != nil {
			t.Fatalf("GET /v8/management/local/models?watch=true: %v", errDo)
		}
		t.Cleanup(func() { _ = resp.Body.Close() })
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("watch status = %d, want 200", resp.StatusCode)
		}
		reader := bufio.NewReader(resp.Body)
		var sawSnapshot bool
		for {
			line, errRead := reader.ReadString('\n')
			if errRead != nil {
				t.Fatalf("read initial snapshot: %v", errRead)
			}
			if strings.HasPrefix(line, "event: snapshot") {
				sawSnapshot = true
			}
			if strings.TrimSpace(line) == "" && sawSnapshot {
				break
			}
		}
		return resp, reader
	}

	// Sub-case 1: handoff.Freeze(nil) closes active SSE watch cleanly and rejects new watches with 503 + HitFrozen.
	f1 := newLocalModelsTestFixture(t)
	_, reader1 := openWatch(t, f1)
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
		t.Fatal("local models SSE stream did not exit promptly after handoff.Freeze")
	}

	frozenCtx, marker := handoff.WithRequestMarker(context.Background())
	rec := httptest.NewRecorder()
	frozenReq := httptest.NewRequest(http.MethodGet, "/v8/management/local/models?watch=true", nil).WithContext(frozenCtx)
	frozenReq.RemoteAddr = "127.0.0.1:12345"
	frozenReq.Header.Set("Authorization", "Bearer "+f1.managementSecret)
	f1.server.Handler().ServeHTTP(rec, frozenReq)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("frozen local models watch status = %d, want 503", rec.Code)
	}
	if !marker.HitFrozen() {
		t.Fatal("expected frozen local models watch to mark RequestMarker.HitFrozen()")
	}

	// Sub-case 2: localModels.Stop() closes m.watchers and terminates active SSE cleanly even without Freeze.
	handoff.Unfreeze()
	f2 := newLocalModelsTestFixture(t)
	_, reader2 := openWatch(t, f2)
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
	f2.localMgr.Stop()
	select {
	case errEOF := <-eofCh2:
		if errEOF == nil {
			t.Fatal("expected EOF after localModels.Stop")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("local models SSE stream did not exit promptly after localModels.Stop")
	}
}
