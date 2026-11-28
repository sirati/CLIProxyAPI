package api

import (
	"bufio"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/antigravityrelay"
	proxyconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/riskguard"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	sdkconfig "github.com/router-for-me/CLIProxyAPI/v8/sdk/config"
)

const relayAPITestUserAgent = "antigravity/cli/1.5.18 (aidev_client; os_type=linux; arch=amd64; cl=1030252320; auth_method=consumer; host_path=t3-code/0.0.1)"

const relayAPITestReject = `{"error":{"code":403,"message":"Make sure you use the official Antigravity client, latest supported version 1.5.18.","status":"PERMISSION_DENIED"}}`

type relayAPITest struct {
	server  *Server
	proxy   *httptest.Server
	manager *auth.Manager
}

// newRelayAPITest starts the proxy with the relay pointed at upstream, which
// stands in for Cloud Code. Nothing leaves the test.
func newRelayAPITest(t *testing.T, upstream string, keys []string, credentials ...*auth.Auth) *relayAPITest {
	t.Helper()
	if len(keys) == 0 {
		keys = []string{"test-key"}
	}
	cfg := &proxyconfig.Config{SDKConfig: sdkconfig.SDKConfig{APIKeys: keys}}
	cfg.Antigravity.Relay = proxyconfig.AntigravityRelayConfig{Enabled: true, UpstreamURL: upstream, UserinfoURL: upstream + "/oauth2/v2/userinfo"}
	server := newTestServerWithConfig(t, cfg)
	antigravityrelay.Configure(antigravityrelay.Settings{Enabled: true, BlockOtherClients: true, SupportedClientVersions: []string{"1.5.18"}})
	t.Cleanup(func() { antigravityrelay.Configure(antigravityrelay.Settings{}) })
	antigravityrelay.ResetBindingsForTest()
	t.Cleanup(antigravityrelay.ResetBindingsForTest)
	manager := server.handlers.AuthManager
	manager.RegisterExecutor(executor.NewAntigravityExecutor(server.getConfig()))
	if len(credentials) == 0 {
		credentials = []*auth.Auth{relayAPICredential("ag-1", "user1@example.com", "real-token")}
	}
	for _, credential := range credentials {
		if _, err := manager.Register(context.Background(), credential); err != nil {
			t.Fatalf("register credential: %v", err)
		}
	}
	proxy := httptest.NewServer(server.engine)
	t.Cleanup(proxy.Close)
	return &relayAPITest{server: server, proxy: proxy, manager: manager}
}

func relayAPICredential(id, email, token string) *auth.Auth {
	return &auth.Auth{
		ID:       id,
		Provider: "antigravity",
		FileName: id + ".json",
		Metadata: map[string]any{
			"type":         "antigravity",
			"email":        email,
			"access_token": token,
			"expired":      time.Now().Add(time.Hour).Format(time.RFC3339),
		},
	}
}

func (r *relayAPITest) call(t *testing.T, method, path, key, userAgent, body string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, r.proxy.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept-Encoding", "identity")
	if userAgent != "" {
		req.Header.Set("User-Agent", userAgent)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	return resp
}

func readRelayBody(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func TestAntigravityRelayStreamsServerSentEventsWithFlushes(t *testing.T) {
	proceed := make(chan struct{})
	var gotAuth, gotQuery, gotBody string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth, gotQuery = r.Header.Get("Authorization"), r.URL.RawQuery
		body, _ := io.ReadAll(r.Body)
		gotBody = string(body)
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: {\"response\":{\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"Hel\"}]}}]}}\n\n")
		w.(http.Flusher).Flush()
		// The second event goes out only after the client has read the first,
		// which it can only do if the proxy flushed it.
		select {
		case <-proceed:
		case <-time.After(10 * time.Second):
		}
		_, _ = io.WriteString(w, "data: {\"response\":{\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"lo\"}]},\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"promptTokenCount\":3,\"candidatesTokenCount\":2,\"totalTokenCount\":5}}}\n\n")
	}))
	defer upstream.Close()
	rt := newRelayAPITest(t, upstream.URL, nil)

	body := `{"model":"gemini-3-pro-high","project":"p-1","request":{"contents":[]}}`
	resp := rt.call(t, http.MethodPost, "/v1internal:streamGenerateContent?alt=sse", "test-key", relayAPITestUserAgent, body)
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("status = %d, content type %q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	reader := bufio.NewReader(resp.Body)
	first := make(chan string, 1)
	go func() {
		line, _ := reader.ReadString('\n')
		first <- line
	}()
	select {
	case line := <-first:
		if !strings.Contains(line, `"Hel"`) {
			t.Fatalf("first line = %q", line)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("first event did not arrive before the upstream finished: the relay does not flush")
	}
	close(proceed)
	rest, _ := io.ReadAll(reader)
	if !strings.Contains(string(rest), `"lo"`) {
		t.Fatalf("rest of stream = %q", rest)
	}
	if gotAuth != "Bearer real-token" || gotQuery != "alt=sse" || gotBody != body {
		t.Fatalf("upstream got auth %q query %q body %q", gotAuth, gotQuery, gotBody)
	}
}

func TestAntigravityRelayRejectsOtherClientsWithoutCallingUpstream(t *testing.T) {
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
	defer upstream.Close()
	rt := newRelayAPITest(t, upstream.URL, nil)

	for _, ua := range []string{"", "antigravity/cli/1.5.17 (aidev_client; os_type=linux)", "curl/8.5.0", "GeminiCLI/0.1.0"} {
		resp := rt.call(t, http.MethodPost, "/v1internal:loadCodeAssist", "test-key", ua, `{}`)
		if body := readRelayBody(t, resp); resp.StatusCode != http.StatusForbidden || body != relayAPITestReject {
			t.Fatalf("user agent %q: %d %s", ua, resp.StatusCode, body)
		}
	}
	if calls.Load() != 0 {
		t.Fatalf("upstream calls = %d, want 0", calls.Load())
	}
}

// agy 1.5.18 sends its userinfo call with Go's default user agent; the client
// key authenticates it, so it is forwarded.
func TestAntigravityRelayForwardsAgysUserinfoCall(t *testing.T) {
	var calls atomic.Int32
	var gotAuth string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		gotAuth = r.Header.Get("Authorization")
		_, _ = io.WriteString(w, `{"email":"user@example.com"}`)
	}))
	defer upstream.Close()
	rt := newRelayAPITest(t, upstream.URL, nil)

	resp := rt.call(t, http.MethodGet, "/oauth2/v2/userinfo", "test-key", "Go-http-client/1.1", "")
	if body := readRelayBody(t, resp); resp.StatusCode != http.StatusOK || !strings.Contains(body, "user@example.com") {
		t.Fatalf("userinfo: %d %s", resp.StatusCode, body)
	}
	if calls.Load() != 1 || gotAuth != "Bearer real-token" {
		t.Fatalf("upstream calls = %d with auth %q, want 1 with the credential's token", calls.Load(), gotAuth)
	}
	resp = rt.call(t, http.MethodGet, "/oauth2/v2/userinfo", "wrong-key", "Go-http-client/1.1", "")
	if body := readRelayBody(t, resp); resp.StatusCode != http.StatusForbidden || calls.Load() != 1 {
		t.Fatalf("userinfo with a wrong key: %d %s after %d upstream calls", resp.StatusCode, body, calls.Load())
	}
}

func TestAntigravityRelayAnswersAWrongKeyWith403(t *testing.T) {
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
	defer upstream.Close()
	rt := newRelayAPITest(t, upstream.URL, nil)
	resp := rt.call(t, http.MethodPost, "/v1internal:loadCodeAssist", "wrong-key", relayAPITestUserAgent, `{}`)
	if body := readRelayBody(t, resp); resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "PERMISSION_DENIED") {
		t.Fatalf("wrong key: %d %s", resp.StatusCode, body)
	}
	if calls.Load() != 0 {
		t.Fatalf("upstream calls = %d, want 0", calls.Load())
	}
}

func TestAntigravityRelayNeverPassesA401ToTheClient(t *testing.T) {
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"error":{"code":401,"status":"UNAUTHENTICATED"}}`)
	}))
	defer upstream.Close()
	// Without a refresh token the refresh fails locally, so nothing goes to
	// Google's token endpoint.
	rt := newRelayAPITest(t, upstream.URL, nil)
	for _, req := range []struct{ method, path string }{
		{http.MethodPost, "/v1internal:loadCodeAssist"},
		{http.MethodGet, "/oauth2/v2/userinfo"},
	} {
		resp := rt.call(t, req.method, req.path, "test-key", relayAPITestUserAgent, `{}`)
		if body := readRelayBody(t, resp); resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "PERMISSION_DENIED") {
			t.Fatalf("%s: %d %s, want 403", req.path, resp.StatusCode, body)
		}
	}
	if calls.Load() != 2 {
		t.Fatalf("upstream calls = %d, want one per request", calls.Load())
	}
}

func TestAntigravityRelayHoldsOutagesUntilTheFirstByte(t *testing.T) {
	t.Cleanup(auth.SetOutageGateTimingForTest(10*time.Millisecond, 40*time.Millisecond))
	resetRiskGuardsForRelayTest(t)
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch calls.Add(1) {
		case 1, 2:
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, `{"error":{"code":503,"message":"No capacity available","status":"UNAVAILABLE"}}`)
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"response":{"candidates":[]}}`)
		}
	}))
	defer upstream.Close()
	rt := newRelayAPITest(t, upstream.URL, nil)
	resp := rt.call(t, http.MethodPost, "/v1internal:generateContent", "test-key", relayAPITestUserAgent, `{"model":"gemini-3-flash","request":{}}`)
	if body := readRelayBody(t, resp); resp.StatusCode != http.StatusOK || body != `{"response":{"candidates":[]}}` {
		t.Fatalf("held call: %d %s", resp.StatusCode, body)
	}
	if calls.Load() != 3 {
		t.Fatalf("upstream calls = %d, want two outages then the answer", calls.Load())
	}
	if events := riskguard.DefaultEvents().Snapshot("ag-1"); events[string(riskguard.ClassCapacity)].Count != 2 {
		t.Fatalf("risk events = %v, want two %s", events, riskguard.ClassCapacity)
	}
}

func TestAntigravityRelayPassesClientErrorsThroughWithoutRetry(t *testing.T) {
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, `{"error":{"code":429,"status":"RESOURCE_EXHAUSTED","details":[{"reason":"QUOTA_EXHAUSTED"}]}}`)
	}))
	defer upstream.Close()
	rt := newRelayAPITest(t, upstream.URL, nil)
	resp := rt.call(t, http.MethodPost, "/v1internal:generateContent", "test-key", relayAPITestUserAgent, `{"model":"gemini-3-flash"}`)
	if body := readRelayBody(t, resp); resp.StatusCode != http.StatusTooManyRequests || !strings.Contains(body, "QUOTA_EXHAUSTED") {
		t.Fatalf("429: %d %s", resp.StatusCode, body)
	}
	if calls.Load() != 1 {
		t.Fatalf("upstream calls = %d, want 1", calls.Load())
	}
}

func TestAntigravityRelayBindsEachClientKeyToOneCredential(t *testing.T) {
	var mu sync.Mutex
	seen := map[string]string{} // client key -> upstream token
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		seen[r.Header.Get("X-Test-Key")+"|"+r.Header.Get("Authorization")] = r.Header.Get("Authorization")
		_, _ = io.WriteString(w, `{}`)
	}))
	defer upstream.Close()
	rt := newRelayAPITest(t, upstream.URL, []string{"key-a", "key-b"},
		relayAPICredential("ag-1", "one@example.com", "token-1"),
		relayAPICredential("ag-2", "two@example.com", "token-2"))

	tokenFor := func(key string) string {
		t.Helper()
		var token string
		for range 3 {
			req, _ := http.NewRequest(http.MethodPost, rt.proxy.URL+"/v1internal:listExperiments", strings.NewReader(`{}`))
			req.Header.Set("Authorization", "Bearer "+key)
			req.Header.Set("User-Agent", relayAPITestUserAgent)
			req.Header.Set("X-Test-Key", key)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			readRelayBody(t, resp)
		}
		mu.Lock()
		defer mu.Unlock()
		for k, v := range seen {
			if strings.HasPrefix(k, key+"|") {
				if token != "" {
					t.Fatalf("client %s used two credentials: %v", key, seen)
				}
				token = v
			}
		}
		return token
	}
	a, b := tokenFor("key-a"), tokenFor("key-b")
	if a == "" || b == "" || a == b {
		t.Fatalf("bindings: key-a=%q key-b=%q, want one distinct credential each", a, b)
	}

	// A configured credential wins for every client.
	cfg := rt.server.getConfig()
	cfg.Antigravity.Relay.Credential = "two@example.com"
	mu.Lock()
	clear(seen)
	mu.Unlock()
	if got := tokenFor("key-a"); got != "Bearer token-2" {
		t.Fatalf("configured credential: key-a used %q", got)
	}
}

func TestAntigravityRelayQuotaReachesManagementEndpoint(t *testing.T) {
	antigravityrelay.ResetQuotaForTest()
	t.Cleanup(antigravityrelay.ResetQuotaForTest)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"cloudaicompanionProject":"p-1","paidTier":{"id":"g1-pro-tier","availableCredits":[{"creditType":"GOOGLE_ONE_AI","creditAmount":"7"}]}}`)
	}))
	defer upstream.Close()
	rt := newRelayAPITest(t, upstream.URL, nil)
	resp := rt.call(t, http.MethodPost, "/v1internal:loadCodeAssist", "test-key", relayAPITestUserAgent, `{"metadata":{"ideType":"ANTIGRAVITY"}}`)
	readRelayBody(t, resp)

	rt.server.engine.GET("/test/antigravity-quota", rt.server.mgmt.GetAntigravityQuota)
	deadline := time.Now().Add(5 * time.Second)
	for {
		recorder := httptest.NewRecorder()
		rt.server.engine.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/test/antigravity-quota", nil))
		var view struct {
			Credentials []struct {
				AuthIndex string `json:"auth_index"`
				AuthName  string `json:"auth_name"`
				Email     string `json:"email"`
				Models    struct {
					QueriedAt *string           `json:"queried_at"`
					Items     []json.RawMessage `json:"items"`
				} `json:"models"`
				Credits struct {
					QueriedAt        *string         `json:"queried_at"`
					Tier             *string         `json:"tier"`
					AvailableCredits json.RawMessage `json:"available_credits"`
				} `json:"credits"`
			} `json:"credentials"`
		}
		if err := json.Unmarshal(recorder.Body.Bytes(), &view); err != nil || len(view.Credentials) != 1 {
			t.Fatalf("quota view: %v %s", err, recorder.Body.String())
		}
		got := view.Credentials[0]
		if got.Credits.QueriedAt != nil {
			if got.AuthIndex == "" || got.AuthName != "ag-1.json" || got.Email != "user1@example.com" ||
				got.Models.QueriedAt != nil || got.Models.Items == nil || *got.Credits.Tier != "g1-pro-tier" ||
				string(got.Credits.AvailableCredits) != `[{"creditType":"GOOGLE_ONE_AI","creditAmount":"7"}]` {
				t.Fatalf("quota view = %s", recorder.Body.String())
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("credits were not captured: %s", recorder.Body.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestAntigravityRelayRoutesAreAbsentWhileDisabled(t *testing.T) {
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
	defer upstream.Close()
	rt := newRelayAPITest(t, upstream.URL, nil)
	rt.server.getConfig().Antigravity.Relay.Enabled = false
	resp := rt.call(t, http.MethodPost, "/v1internal:loadCodeAssist", "test-key", relayAPITestUserAgent, `{}`)
	if readRelayBody(t, resp); resp.StatusCode != http.StatusNotFound || calls.Load() != 0 {
		t.Fatalf("disabled relay: %d, upstream calls %d", resp.StatusCode, calls.Load())
	}
}

func TestAntigravityRelayBlocksOtherClientsFromAntigravityCredentials(t *testing.T) {
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
	defer upstream.Close()
	rt := newRelayAPITest(t, upstream.URL, nil)
	reg := registry.GetGlobalRegistry()
	reg.RegisterClient("ag-1", "antigravity", []*registry.ModelInfo{{ID: "relay-ag-only-model"}})
	t.Cleanup(func() { reg.UnregisterClient("ag-1") })

	req, _ := http.NewRequest(http.MethodPost, rt.proxy.URL+"/v1beta/models/relay-ag-only-model:generateContent", strings.NewReader(`{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}`))
	req.Header.Set("Authorization", "Bearer test-key")
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body := readRelayBody(t, resp)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "Make sure you use the official Antigravity client, latest supported version 1.5.18.") {
		t.Fatalf("Gemini API request for an Antigravity-only model: %d %s", resp.StatusCode, body)
	}
	if calls.Load() != 0 {
		t.Fatalf("upstream calls = %d, want 0", calls.Load())
	}
}

func TestAntigravityRelayClientTokensReplaceTheMainKeys(t *testing.T) {
	var calls atomic.Int32
	var gotAuth atomic.Value
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		gotAuth.Store(r.Header.Get("Authorization"))
		_, _ = io.WriteString(w, `{}`)
	}))
	defer upstream.Close()
	rt := newRelayAPITest(t, upstream.URL, []string{"main-key"})

	// Without relay tokens the main key works, as before.
	resp := rt.call(t, http.MethodPost, "/v1internal:loadCodeAssist", "main-key", relayAPITestUserAgent, `{}`)
	if body := readRelayBody(t, resp); resp.StatusCode != http.StatusOK {
		t.Fatalf("main key without relay tokens: %d %s", resp.StatusCode, body)
	}

	rt.server.getConfig().Antigravity.Relay.ClientTokens = []string{" ", "agy-token-1", "agy-token-2"}
	var wrongKey string
	for _, key := range []string{"main-key", "wrong-token", ""} {
		resp = rt.call(t, http.MethodPost, "/v1internal:loadCodeAssist", key, relayAPITestUserAgent, `{}`)
		body := readRelayBody(t, resp)
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "PERMISSION_DENIED") {
			t.Fatalf("key %q with relay tokens: %d %s, want 403", key, resp.StatusCode, body)
		}
		if wrongKey == "" {
			wrongKey = body
		} else if body != wrongKey {
			t.Fatalf("refusals differ: %s vs %s", body, wrongKey)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("upstream calls = %d, want only the first", calls.Load())
	}
	for _, path := range []struct{ method, path string }{
		{http.MethodPost, "/v1internal:loadCodeAssist"},
		{http.MethodGet, "/oauth2/v2/userinfo"},
	} {
		resp = rt.call(t, path.method, path.path, "agy-token-2", relayAPITestUserAgent, `{}`)
		if body := readRelayBody(t, resp); resp.StatusCode != http.StatusOK {
			t.Fatalf("relay token on %s: %d %s", path.path, resp.StatusCode, body)
		}
		if got, _ := gotAuth.Load().(string); got != "Bearer real-token" {
			t.Fatalf("upstream authorization = %q, want the credential's token", got)
		}
	}

	// The main key still works on the normal API routes.
	req, _ := http.NewRequest(http.MethodGet, rt.proxy.URL+"/v1/models", nil)
	req.Header.Set("Authorization", "Bearer main-key")
	modelsResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if body := readRelayBody(t, modelsResp); modelsResp.StatusCode != http.StatusOK {
		t.Fatalf("main key on /v1/models: %d %s", modelsResp.StatusCode, body)
	}
}

func TestAntigravityRelayBindsEachClientTokenToOneCredential(t *testing.T) {
	var mu sync.Mutex
	seen := map[string]map[string]bool{} // test tag -> upstream tokens
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		tag := r.Header.Get("X-Test-Key")
		if seen[tag] == nil {
			seen[tag] = map[string]bool{}
		}
		seen[tag][r.Header.Get("Authorization")] = true
		_, _ = io.WriteString(w, `{}`)
	}))
	defer upstream.Close()
	rt := newRelayAPITest(t, upstream.URL, []string{"main-key"},
		relayAPICredential("ag-1", "one@example.com", "token-1"),
		relayAPICredential("ag-2", "two@example.com", "token-2"))
	rt.server.getConfig().Antigravity.Relay.ClientTokens = []string{"agy-a", "agy-b"}

	tokenFor := func(key string) string {
		t.Helper()
		for range 3 {
			req, _ := http.NewRequest(http.MethodPost, rt.proxy.URL+"/v1internal:listExperiments", strings.NewReader(`{}`))
			req.Header.Set("Authorization", "Bearer "+key)
			req.Header.Set("User-Agent", relayAPITestUserAgent)
			req.Header.Set("X-Test-Key", key)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			readRelayBody(t, resp)
		}
		mu.Lock()
		defer mu.Unlock()
		if len(seen[key]) != 1 {
			t.Fatalf("token %s used credentials %v, want exactly one", key, seen[key])
		}
		for token := range seen[key] {
			return token
		}
		return ""
	}
	if a, b := tokenFor("agy-a"), tokenFor("agy-b"); a == b {
		t.Fatalf("both relay tokens use %q, want one credential each", a)
	}
}

// relayRecordingStore keeps the last saved copy of each credential.
type relayRecordingStore struct {
	mu    sync.Mutex
	saved map[string]*auth.Auth
}

func (s *relayRecordingStore) List(context.Context) ([]*auth.Auth, error) { return nil, nil }
func (s *relayRecordingStore) Delete(context.Context, string) error       { return nil }
func (s *relayRecordingStore) Save(_ context.Context, a *auth.Auth) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.saved == nil {
		s.saved = map[string]*auth.Auth{}
	}
	s.saved[a.ID] = a.Clone()
	return "", nil
}

func (s *relayRecordingStore) get(id string) *auth.Auth {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saved[id]
}

func waitForRelay(t *testing.T, what string, done func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !done() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func resetRiskGuardsForRelayTest(t *testing.T) {
	t.Helper()
	riskguard.Reset()
	t.Cleanup(riskguard.Reset)
}

const relayTOSViolationBody = `{"error":{"code":403,"message":"This service has been disabled in this account for violation of Terms of Service.","status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"TOS_VIOLATION","domain":"cloudcode-pa.googleapis.com","metadata":{"appeal_url":"https://support.google.com/appeal","appeal_url_link_text":"Appeal"}}]},"traceId":"trace-tos-1"}`

func TestAntigravityRelayTerminal403DisablesTheCredentialAndAnswersLocally(t *testing.T) {
	resetRiskGuardsForRelayTest(t)
	var mu sync.Mutex
	tokens := map[string]int{} // upstream token -> calls
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		tokens[r.Header.Get("Authorization")]++
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json; charset=UTF-8")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, relayTOSViolationBody)
	}))
	defer upstream.Close()
	rt := newRelayAPITest(t, upstream.URL, []string{"main-key"},
		relayAPICredential("ag-1", "one@example.com", "token-1"),
		relayAPICredential("ag-2", "two@example.com", "token-2"))
	store := &relayRecordingStore{}
	rt.manager.SetStore(store)
	rt.server.getConfig().Antigravity.Relay.ClientTokens = []string{"agy-token"}

	// The suspension answer reaches agy exactly as Google sent it.
	resp := rt.call(t, http.MethodPost, "/v1internal:loadCodeAssist", "agy-token", relayAPITestUserAgent, `{"metadata":{}}`)
	if body := readRelayBody(t, resp); resp.StatusCode != http.StatusForbidden || body != relayTOSViolationBody {
		t.Fatalf("first answer: %d %s", resp.StatusCode, body)
	}
	mu.Lock()
	if len(tokens) != 1 {
		t.Fatalf("upstream tokens = %v, want one credential", tokens)
	}
	var usedToken string
	for token := range tokens {
		usedToken = token
	}
	mu.Unlock()
	usedID := map[string]string{"Bearer token-1": "ag-1", "Bearer token-2": "ag-2"}[usedToken]

	got, ok := rt.manager.GetByID(usedID)
	if !ok || !got.Disabled || got.Status != auth.StatusDisabled || got.StatusMessage != "tos_violation" || !auth.HasTerminalAccountSuspension(got) {
		t.Fatalf("credential %s after TOS_VIOLATION: %+v", usedID, got)
	}
	saved := store.get(usedID)
	if saved == nil {
		t.Fatal("the suspension was not persisted")
	}
	for key, want := range map[string]string{
		auth.TerminalReasonMetadataKey: "tos_violation",
		"tos_appeal_url":               "https://support.google.com/appeal",
		"terminal_trace_id":            "trace-tos-1",
	} {
		if value, _ := saved.Metadata[key].(string); value != want {
			t.Fatalf("persisted metadata[%s] = %q, want %q", key, value, want)
		}
	}
	if !saved.Disabled {
		t.Fatal("persisted credential is not disabled")
	}
	if events := riskguard.DefaultEvents().Snapshot(usedID); events[string(riskguard.ClassTOSViolation)].Count != 1 {
		t.Fatalf("risk events = %v, want one %s", events, riskguard.ClassTOSViolation)
	}
	other := map[string]string{"ag-1": "ag-2", "ag-2": "ag-1"}[usedID]
	if sibling, _ := rt.manager.GetByID(other); sibling == nil || sibling.Disabled {
		t.Fatalf("sibling credential %s was touched: %+v", other, sibling)
	}

	// Later calls stay on the suspended credential and are refused locally,
	// without moving agy onto the healthy sibling.
	for _, call := range []struct{ method, path string }{
		{http.MethodPost, "/v1internal:loadCodeAssist"},
		{http.MethodPost, "/v1internal:streamGenerateContent?alt=sse"},
		{http.MethodGet, "/oauth2/v2/userinfo"},
	} {
		resp = rt.call(t, call.method, call.path, "agy-token", relayAPITestUserAgent, `{"model":"gemini-3-flash"}`)
		body := readRelayBody(t, resp)
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "PERMISSION_DENIED") ||
			!strings.Contains(body, "TOS_VIOLATION") || !strings.Contains(body, "https://support.google.com/appeal") {
			t.Fatalf("%s after the suspension: %d %s", call.path, resp.StatusCode, body)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(tokens) != 1 || tokens[usedToken] != 1 {
		t.Fatalf("upstream calls after the suspension: %v, want none", tokens)
	}
}

func TestAntigravityRelayValidationRequiredFrameInAStreamDisablesTheCredential(t *testing.T) {
	resetRiskGuardsForRelayTest(t)
	const stream = "data: {\"response\":{\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"Hi\"}]}}]}}\n\n" +
		"data: {\"error\":{\"code\":403,\"message\":\"Verify your account to continue.\",\"status\":\"PERMISSION_DENIED\",\"details\":[{\"@type\":\"type.googleapis.com/google.rpc.ErrorInfo\",\"reason\":\"VALIDATION_REQUIRED\",\"domain\":\"cloudcode-pa.googleapis.com\",\"metadata\":{\"validation_url\":\"https://accounts.google.com/validate\"}}]}}\n\n"
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, stream)
	}))
	defer upstream.Close()
	rt := newRelayAPITest(t, upstream.URL, nil)

	resp := rt.call(t, http.MethodPost, "/v1internal:streamGenerateContent?alt=sse", "test-key", relayAPITestUserAgent, `{"model":"gemini-3-flash","request":{}}`)
	if body := readRelayBody(t, resp); resp.StatusCode != http.StatusOK || body != stream {
		t.Fatalf("stream: %d %q", resp.StatusCode, body)
	}
	waitForRelay(t, "the validation challenge to disable the credential", func() bool {
		got, _ := rt.manager.GetByID("ag-1")
		return got != nil && auth.HasTerminalAccountSuspension(got)
	})
	got, _ := rt.manager.GetByID("ag-1")
	if got.StatusMessage != "validation_required" || got.Metadata["validation_url"] != "https://accounts.google.com/validate" {
		t.Fatalf("credential after VALIDATION_REQUIRED: status %q metadata %v", got.StatusMessage, got.Metadata)
	}

	resp = rt.call(t, http.MethodPost, "/v1internal:generateContent", "test-key", relayAPITestUserAgent, `{"model":"gemini-3-flash"}`)
	body := readRelayBody(t, resp)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "VALIDATION_REQUIRED") || !strings.Contains(body, "https://accounts.google.com/validate") {
		t.Fatalf("call after the challenge: %d %s", resp.StatusCode, body)
	}
	if calls.Load() != 1 {
		t.Fatalf("upstream calls = %d, want 1", calls.Load())
	}
}

func TestAntigravityRelayRecordsFingerprint429AndLocationWithoutRetry(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
		class  riskguard.Class
	}{
		{"fingerprint 429", http.StatusTooManyRequests, `{"error":{"code":429,"message":"Resource has been exhausted (e.g. check quota).","status":"RESOURCE_EXHAUSTED"}}`, riskguard.ClassFingerprint},
		{"location", http.StatusBadRequest, `{"error":{"code":400,"message":"User location is not supported for the API use.","status":"FAILED_PRECONDITION"}}`, riskguard.ClassNetworkLocation},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resetRiskGuardsForRelayTest(t)
			var calls atomic.Int32
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer upstream.Close()
			rt := newRelayAPITest(t, upstream.URL, nil)
			// Even a request stop must not make the relay answer differently.
			rt.server.getConfig().Antigravity.RiskGuards.StopOnFingerprint429 = true

			for range 2 {
				resp := rt.call(t, http.MethodPost, "/v1internal:generateContent", "test-key", relayAPITestUserAgent, `{"model":"gemini-3-flash"}`)
				if body := readRelayBody(t, resp); resp.StatusCode != tc.status || body != tc.body {
					t.Fatalf("answer: %d %s, want the upstream's unchanged", resp.StatusCode, body)
				}
			}
			if calls.Load() != 2 {
				t.Fatalf("upstream calls = %d, want one per client call", calls.Load())
			}
			if events := riskguard.DefaultEvents().Snapshot("ag-1"); events[string(tc.class)].Count != 2 {
				t.Fatalf("risk events = %v, want two %s", events, tc.class)
			}
			got, _ := rt.manager.GetByID("ag-1")
			if got == nil || got.Disabled || auth.HasTerminalAccountSuspension(got) {
				t.Fatalf("credential changed: %+v", got)
			}
		})
	}
}
