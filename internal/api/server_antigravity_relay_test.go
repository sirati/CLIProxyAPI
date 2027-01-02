package api

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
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
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdkconfig "github.com/router-for-me/CLIProxyAPI/v8/sdk/config"
)

// These tests run the relay end to end: a real Server, a real auth Manager
// with the session-affinity selector, and the real Antigravity executor,
// against httptest servers standing in for Cloud Code and Google's token
// endpoint. Nothing leaves the test process.

const (
	relayUA         = "antigravity/cli/1.5.18 (aidev_client; os_type=linux; arch=amd64; cl=1030252320; auth_method=consumer; host_path=t3-code/0.0.1)"
	relayUA1525     = "antigravity/cli/1.5.25 (aidev_client; os_type=linux; arch=amd64; cl=1036773067; auth_method=consumer; datacollection_opt_in=false; host_path=t3-code/0.0.1)"
	relayUA1529     = "antigravity/cli/1.5.29 (aidev_client; os_type=linux; arch=amd64; cl=1041714785; auth_method=consumer; datacollection_opt_in=false; host_path=t3-code/0.0.1)"
	relayUA1530     = "antigravity/cli/1.5.30 (aidev_client; os_type=linux; arch=amd64; cl=1042669935; auth_method=consumer; datacollection_opt_in=false; host_path=t3-code/0.0.1)"
	relayUA1531     = "antigravity/cli/1.5.31 (aidev_client; os_type=linux; arch=amd64; cl=1044443475; auth_method=consumer; datacollection_opt_in=false; host_path=t3-code/0.0.1)"
	relayUA163      = "antigravity/cli/1.6.3 (aidev_client; os_type=linux; arch=amd64; cl=1050865876; auth_method=consumer; datacollection_opt_in=false; host_path=t3-code/0.0.1)"
	relayUA164      = "antigravity/cli/1.6.4 (aidev_client; os_type=linux; arch=amd64; cl=1051926885; auth_method=consumer; datacollection_opt_in=false; host_path=t3-code/0.0.1)"
	relayUA165      = "antigravity/cli/1.6.5 (aidev_client; os_type=linux; arch=amd64; cl=1054234221; auth_method=consumer; datacollection_opt_in=false; host_path=t3-code/0.0.1)"
	relayToken      = "agy-relay-token"
	relayRejectBody = `{"error":{"code":403,"message":"Make sure you use the official Antigravity client, latest supported version 1.6.5.","status":"PERMISSION_DENIED"}}`
	relayModel      = "gemini-3-flash"
)

// upstreamCall is one request the fake Cloud Code received.
type upstreamCall struct {
	Method string
	Path   string
	Query  string
	Token  string
	Header http.Header
	Body   string
}

// fakeCloudCode stands in for Cloud Code, aicode and Google's userinfo
// endpoint. answer decides each response; by default every call succeeds.
type fakeCloudCode struct {
	*httptest.Server
	mu     sync.Mutex
	calls  []upstreamCall
	answer func(w http.ResponseWriter, call upstreamCall)
}

func newFakeCloudCode(t *testing.T, answer func(w http.ResponseWriter, call upstreamCall)) *fakeCloudCode {
	t.Helper()
	f := &fakeCloudCode{answer: answer}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		call := upstreamCall{
			Method: r.Method,
			Path:   r.URL.Path,
			Query:  r.URL.RawQuery,
			Token:  strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "),
			Header: r.Header.Clone(),
			Body:   string(body),
		}
		f.mu.Lock()
		f.calls = append(f.calls, call)
		f.mu.Unlock()
		if f.answer != nil {
			f.answer(w, call)
			return
		}
		answerOK(w, call)
	}))
	t.Cleanup(f.Close)
	return f
}

// answerOK is a plausible successful answer for every relayed method.
func answerOK(w http.ResponseWriter, call upstreamCall) {
	switch {
	case strings.HasSuffix(call.Path, ":streamGenerateContent"):
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: {\"response\":{\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"ok\"}]},\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"promptTokenCount\":3,\"candidatesTokenCount\":1,\"totalTokenCount\":4}}}\n\n")
	case strings.HasSuffix(call.Path, ":generateContent"):
		w.Header().Set("Content-Type", "application/json; charset=UTF-8")
		_, _ = io.WriteString(w, `{"response":{"candidates":[{"content":{"parts":[{"text":"ok from `+call.Token+`"}]}}],"usageMetadata":{"promptTokenCount":3,"candidatesTokenCount":1,"totalTokenCount":4}}}`)
	case strings.HasSuffix(call.Path, "/userinfo"):
		w.Header().Set("Content-Type", "application/json; charset=UTF-8")
		_, _ = io.WriteString(w, `{"email":"user@example.com"}`)
	default:
		w.Header().Set("Content-Type", "application/json; charset=UTF-8")
		_, _ = io.WriteString(w, `{}`)
	}
}

func (f *fakeCloudCode) snapshot() []upstreamCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]upstreamCall(nil), f.calls...)
}

// tokens returns the access tokens the upstream saw, in call order.
func (f *fakeCloudCode) tokens() []string {
	var out []string
	for _, call := range f.snapshot() {
		out = append(out, call.Token)
	}
	return out
}

type relayFixture struct {
	server   *Server
	proxy    *httptest.Server
	manager  *auth.Manager
	cfg      *proxyconfig.Config
	store    *relayRecordingStore
	upstream *fakeCloudCode
}

type relayFixtureOptions struct {
	credentials []*auth.Auth
	// noAffinity leaves the manager's default selector in place.
	noAffinity bool
	configure  func(cfg *proxyconfig.Config)
	transport  http.RoundTripper
}

func newRelayFixture(t *testing.T, upstream *fakeCloudCode, opts relayFixtureOptions) *relayFixture {
	t.Helper()
	t.Setenv("MANAGEMENT_PASSWORD", "")
	cfg := &proxyconfig.Config{SDKConfig: sdkconfig.SDKConfig{APIKeys: []string{"main-key"}}}
	cfg.Antigravity.Relay = proxyconfig.AntigravityRelayConfig{
		Enabled:      true,
		UpstreamURL:  upstream.URL,
		AICodeURL:    upstream.URL,
		UserinfoURL:  upstream.URL + "/oauth2/v2/userinfo",
		ClientTokens: []string{relayToken},
	}
	cfg.Routing.SessionAffinity = !opts.noAffinity
	cfg.RemoteManagement.SecretKey = "configured-secret"
	if opts.configure != nil {
		opts.configure(cfg)
	}
	server := newTestServerWithConfig(t, cfg, WithLocalManagementPassword("local-test"))
	// The server runs on its own copy; the executor and the manager share it,
	// so a test can change the configuration in one place.
	cfg = server.getConfig()
	antigravityrelay.Configure(antigravityrelay.Settings{
		Enabled:                 true,
		BlockOtherClients:       cfg.Antigravity.Relay.BlocksOtherClients(),
		SupportedClientVersions: cfg.Antigravity.Relay.EffectiveSupportedClientVersions(),
		SwitchoverCooldown:      cfg.Antigravity.Relay.EffectiveSwitchoverCooldown(),
	})
	t.Cleanup(func() { antigravityrelay.Configure(antigravityrelay.Settings{}) })
	antigravityrelay.ResetQuotaForTest()
	t.Cleanup(antigravityrelay.ResetQuotaForTest)
	antigravityrelay.ResetIsolationForTest()
	t.Cleanup(antigravityrelay.ResetIsolationForTest)
	antigravityrelay.ClearControlPlaneCacheForTest()
	t.Cleanup(antigravityrelay.ClearControlPlaneCacheForTest)
	riskguard.Reset()
	t.Cleanup(riskguard.Reset)

	manager := server.handlers.AuthManager
	manager.SetConfig(cfg)
	if !opts.noAffinity {
		manager.SetSelector(auth.NewSessionAffinitySelectorWithConfig(auth.SessionAffinityConfig{Fallback: &auth.RoundRobinSelector{}, TTL: time.Hour}))
	}
	if opts.transport != nil {
		manager.SetRoundTripperProvider(relayTransportProvider{opts.transport})
	}
	store := &relayRecordingStore{}
	manager.SetStore(store)
	manager.RegisterExecutor(executor.NewAntigravityExecutor(cfg))
	credentials := opts.credentials
	if len(credentials) == 0 {
		credentials = []*auth.Auth{relayCredential("ag-1", "one@example.com", "token-1")}
	}
	for _, credential := range credentials {
		if _, err := manager.Register(context.Background(), credential); err != nil {
			t.Fatalf("register %s: %v", credential.ID, err)
		}
	}
	proxy := httptest.NewServer(server.engine)
	t.Cleanup(proxy.Close)
	return &relayFixture{server: server, proxy: proxy, manager: manager, cfg: cfg, store: store, upstream: upstream}
}

func relayCredential(id, email, token string) *auth.Auth {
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

// withPriority makes a credential the first choice of every new session.
func withPriority(a *auth.Auth, priority string) *auth.Auth {
	if a.Attributes == nil {
		a.Attributes = map[string]string{}
	}
	a.Attributes["priority"] = priority
	return a
}

type relayRequest struct {
	method    string
	path      string
	body      string
	token     string
	userAgent string
	header    http.Header
}

// agy sends one call the way the Antigravity CLI does.
func (r *relayFixture) agy(t *testing.T, req relayRequest) (*http.Response, string) {
	t.Helper()
	resp := r.send(t, req)
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, string(body)
}

func (r *relayFixture) send(t *testing.T, req relayRequest) *http.Response {
	t.Helper()
	if req.method == "" {
		req.method = http.MethodPost
	}
	if req.token == "" {
		req.token = relayToken
	}
	if req.userAgent == "" {
		req.userAgent = relayUA
	}
	httpReq, err := http.NewRequest(req.method, r.proxy.URL+req.path, strings.NewReader(req.body))
	if err != nil {
		t.Fatal(err)
	}
	for name, values := range req.header {
		httpReq.Header[name] = values
	}
	httpReq.Header.Set("Authorization", "Bearer "+req.token)
	httpReq.Header.Set("User-Agent", req.userAgent)
	if httpReq.Header.Get("Content-Type") == "" {
		httpReq.Header.Set("Content-Type", "application/json")
	}
	httpReq.Header.Set("Accept-Encoding", "identity")
	resp, err := http.DefaultClient.Do(httpReq)
	if err != nil {
		t.Fatalf("%s %s: %v", req.method, req.path, err)
	}
	return resp
}

// management calls a v8 management route with the local management key.
func (r *relayFixture) management(t *testing.T, path string) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.RemoteAddr = "127.0.0.1:9000"
	req.Header.Set("X-Management-Key", "local-test")
	recorder := httptest.NewRecorder()
	r.server.engine.ServeHTTP(recorder, req)
	if recorder.Code != http.StatusOK {
		t.Fatalf("GET %s: %d %s", path, recorder.Code, recorder.Body.String())
	}
	return recorder.Body.String()
}

func (r *relayFixture) credential(t *testing.T, id string) *auth.Auth {
	t.Helper()
	got, ok := r.manager.GetByID(id)
	if !ok || got == nil {
		t.Fatalf("credential %s is gone", id)
	}
	return got
}

// cooled reports whether a credential is cooling down for model.
func cooled(a *auth.Auth, model string) bool {
	now := time.Now()
	if a.Quota.Exceeded || a.NextRetryAfter.After(now) {
		return true
	}
	state := a.ModelStates[model]
	return state != nil && (state.Quota.Exceeded || state.NextRetryAfter.After(now))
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

// relayGoogleTransport sends Google's token endpoint to a fake and refuses
// every other Google host, so a test fails instead of reaching Google.
type relayGoogleTransport struct {
	tokenURL *url.URL
	mu       sync.Mutex
	hosts    []string
}

func (rt *relayGoogleTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	rt.mu.Lock()
	rt.hosts = append(rt.hosts, req.URL.Host+req.URL.Path)
	rt.mu.Unlock()
	host := req.URL.Hostname()
	if host == "oauth2.googleapis.com" && rt.tokenURL != nil {
		clone := req.Clone(req.Context())
		clone.URL.Scheme, clone.URL.Host = rt.tokenURL.Scheme, rt.tokenURL.Host
		clone.Host = rt.tokenURL.Host
		return http.DefaultTransport.RoundTrip(clone)
	}
	if strings.HasSuffix(host, "googleapis.com") || strings.HasSuffix(host, "google.com") {
		return nil, fmt.Errorf("test transport refuses %s", req.URL.Host)
	}
	return http.DefaultTransport.RoundTrip(req)
}

func (rt *relayGoogleTransport) seen() []string {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return append([]string(nil), rt.hosts...)
}

type relayTransportProvider struct{ rt http.RoundTripper }

func (p relayTransportProvider) RoundTripperFor(*auth.Auth) http.RoundTripper { return p.rt }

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

// --- Forwarding -------------------------------------------------------------

func TestAntigravityRelayForwardsTheBodyByteForByteWithOnlyAuthorizationSwapped(t *testing.T) {
	upstream := newFakeCloudCode(t, nil)
	rt := newRelayFixture(t, upstream, relayFixtureOptions{})

	// Odd spacing and key order would not survive a decode and re-encode.
	body := "{ \"project\" : \"p-agy\",\n  \"model\":\"" + relayModel + "\", \"request\": {\"b\":1,\"a\":[2, 3]}, \"userAgent\":\"antigravity\" }"
	header := http.Header{
		"X-Goog-Api-Client":   {"gl-node/22.0.0"},
		"X-Client-Name":       {"antigravity"},
		"Connection":          {"keep-alive, X-Hop-Custom"},
		"X-Hop-Custom":        {"connection-scoped"},
		"Keep-Alive":          {"timeout=5"},
		"Proxy-Authorization": {"Basic cHJveHk6c2VjcmV0"},
		"Forwarded":           {"for=192.0.2.1"},
		"Via":                 {"1.1 front-proxy"},
		"X-Real-Ip":           {"192.0.2.1"},
		"X-Forwarded-For":     {"192.0.2.1"},
		"X-Forwarded-Proto":   {"https"},
		"Cookie":              {"session=secret"},
		"X-Goog-Api-Key":      {"main-key"},
		"X-Api-Key":           {"main-key"},
	}
	query := "?alt=json&key=main-key&%24fields=response&api_key=x&access_token=y&auth_token=z&trace=1"
	resp, got := rt.agy(t, relayRequest{path: "/agy/one/v1internal:generateContent" + query, body: body, header: header})
	if resp.StatusCode != http.StatusOK || !strings.Contains(got, "ok from token-1") {
		t.Fatalf("answer: %d %s", resp.StatusCode, got)
	}

	calls := upstream.snapshot()
	if len(calls) != 1 {
		t.Fatalf("upstream calls = %d, want 1", len(calls))
	}
	call := calls[0]
	if call.Path != "/v1internal:generateContent" || call.Body != body {
		t.Fatalf("upstream got %s with body %q, want the body unchanged", call.Path, call.Body)
	}
	if call.Query != "alt=json&%24fields=response&trace=1" {
		t.Fatalf("upstream query = %q, want the client keys dropped and the rest in order", call.Query)
	}
	if call.Header.Get("Authorization") != "Bearer token-1" {
		t.Fatalf("upstream Authorization = %q", call.Header.Get("Authorization"))
	}
	for name, want := range map[string]string{"User-Agent": relayUA, "X-Goog-Api-Client": "gl-node/22.0.0", "X-Client-Name": "antigravity", "Content-Type": "application/json"} {
		if got := call.Header.Get(name); got != want {
			t.Fatalf("upstream %s = %q, want agy's %q", name, got, want)
		}
	}
	for _, name := range []string{"X-Hop-Custom", "Keep-Alive", "Proxy-Authorization", "Forwarded", "Via", "X-Real-Ip", "X-Forwarded-For", "X-Forwarded-Proto", "Cookie", "X-Goog-Api-Key", "X-Api-Key"} {
		if values := call.Header.Values(name); len(values) > 0 {
			t.Fatalf("upstream received %s: %v", name, values)
		}
	}
	if strings.Contains(strings.Join(call.Header.Values("Connection"), ","), "X-Hop-Custom") {
		t.Fatalf("upstream received agy's Connection header: %v", call.Header.Values("Connection"))
	}
}

func TestAntigravityRelayFlushesServerSentEvents(t *testing.T) {
	proceed := make(chan struct{})
	upstream := newFakeCloudCode(t, func(w http.ResponseWriter, call upstreamCall) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: {\"response\":{\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"Hel\"}]}}]}}\n\n")
		w.(http.Flusher).Flush()
		// The second event is sent only once agy has read the first, which it
		// can only do if the proxy flushed it.
		select {
		case <-proceed:
		case <-time.After(10 * time.Second):
		}
		_, _ = io.WriteString(w, "data: {\"response\":{\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"lo\"}]},\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"promptTokenCount\":3,\"candidatesTokenCount\":2,\"totalTokenCount\":5}}}\n\n")
	})
	rt := newRelayFixture(t, upstream, relayFixtureOptions{})

	resp := rt.send(t, relayRequest{path: "/agy/one/v1internal:streamGenerateContent?alt=sse", body: `{"model":"` + relayModel + `","request":{}}`})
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
		t.Fatal("the first event did not arrive before the upstream finished: the relay does not flush")
	}
	close(proceed)
	rest, _ := io.ReadAll(reader)
	if !strings.Contains(string(rest), `"lo"`) {
		t.Fatalf("rest of the stream = %q", rest)
	}
	if calls := upstream.snapshot(); len(calls) != 1 || calls[0].Query != "alt=sse" || calls[0].Token != "token-1" {
		t.Fatalf("upstream calls = %+v", calls)
	}
}

// --- Sessions ---------------------------------------------------------------

func TestAntigravityRelayKeepsEachInstanceOnOneAccount(t *testing.T) {
	upstream := newFakeCloudCode(t, nil)
	rt := newRelayFixture(t, upstream, relayFixtureOptions{credentials: []*auth.Auth{
		relayCredential("ag-1", "one@example.com", "token-1"),
		relayCredential("ag-2", "two@example.com", "token-2"),
	}})

	calls := []relayRequest{
		{path: "/v1internal:loadCodeAssist", body: `{"metadata":{"ideType":"ANTIGRAVITY"}}`},
		{path: "/v1internal:fetchAvailableModels", body: `{"project":"p"}`},
		{path: "/v1internal:generateContent", body: `{"model":"gemini-3-flash","request":{}}`},
		{path: "/v1internal:streamGenerateContent?alt=sse", body: `{"model":"gemini-3-pro-high","request":{}}`},
		{path: "/v1alpha:listExperiments", body: `{}`},
		{method: http.MethodGet, path: "/oauth2/v2/userinfo", userAgent: "Go-http-client/1.1"},
	}
	used := map[string]map[string]bool{} // instance -> tokens
	for _, instance := range []string{"one", "two"} {
		used[instance] = map[string]bool{}
		for round := 0; round < 2; round++ {
			for _, call := range calls {
				before := len(upstream.snapshot())
				call.path = "/agy/" + instance + call.path
				if resp, body := rt.agy(t, call); resp.StatusCode != http.StatusOK {
					t.Fatalf("%s: %d %s", call.path, resp.StatusCode, body)
				}
				for _, seen := range upstream.snapshot()[before:] {
					used[instance][seen.Token] = true
				}
			}
		}
	}
	if len(used["one"]) != 1 || len(used["two"]) != 1 {
		t.Fatalf("tokens per instance = %v, want one account each for control and generate calls", used)
	}
	for token := range used["one"] {
		if used["two"][token] {
			t.Fatalf("both instances use %s, want them spread over the two accounts", token)
		}
	}

	var view struct {
		Sessions []map[string]any `json:"sessions"`
	}
	raw := rt.management(t, "/v8/management/antigravity/relay/sessions")
	if err := json.Unmarshal([]byte(raw), &view); err != nil || len(view.Sessions) != 2 {
		t.Fatalf("sessions view: %v %s", err, raw)
	}
	if strings.Contains(raw, relayToken) || strings.Contains(raw, "token-1") || strings.Contains(raw, "token-2") {
		t.Fatalf("sessions view shows a token: %s", raw)
	}
	emails := map[string]string{"token-1": "one@example.com", "token-2": "two@example.com"}
	for i, instance := range []string{"one", "two"} {
		session := view.Sessions[i]
		if len(session) != 7 || session["instance"] != instance || session["auth_index"] == "" || session["auth_id"] == "" {
			t.Fatalf("session %d = %v", i, session)
		}
		var token string
		for tok := range used[instance] {
			token = tok
		}
		wantAuthID := map[string]string{"token-1": "ag-1", "token-2": "ag-2"}[token]
		if session["auth_id"] != wantAuthID || session["email"] != emails[token] || session["auth_name"] != wantAuthID+".json" {
			t.Fatalf("session %s = %v, want the account of %s", instance, session, token)
		}
		lastUsed, errLast := time.Parse(time.RFC3339, fmt.Sprint(session["last_used_at"]))
		expires, errExpires := time.Parse(time.RFC3339, fmt.Sprint(session["expires_at"]))
		if errLast != nil || errExpires != nil || !expires.After(lastUsed) || time.Since(lastUsed) > time.Minute {
			t.Fatalf("session %s times = %v / %v", instance, session["last_used_at"], session["expires_at"])
		}
	}
}

// --- Failover and 429 -------------------------------------------------------

const relayQuota429 = `{"error":{"code":429,"message":"You have exhausted your capacity on this model. Your quota will reset after 3h0m0s.","status":"RESOURCE_EXHAUSTED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"QUOTA_EXHAUSTED","domain":"cloudcode-pa.googleapis.com","metadata":{"model":"gemini-3-flash","quotaResetDelay":"3h0m0s"}},{"@type":"type.googleapis.com/google.rpc.RetryInfo","retryDelay":"10800s"}]}}`

const relayFingerprint429 = `{"error":{"code":429,"message":"Resource has been exhausted (e.g. check quota).","status":"RESOURCE_EXHAUSTED"}}`

func answer429For(body string, tokens ...string) func(http.ResponseWriter, upstreamCall) {
	return func(w http.ResponseWriter, call upstreamCall) {
		for _, token := range tokens {
			if call.Token == token && (strings.HasSuffix(call.Path, ":generateContent") || strings.HasSuffix(call.Path, ":streamGenerateContent")) {
				w.Header().Set("Content-Type", "application/json; charset=UTF-8")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = io.WriteString(w, body)
				return
			}
		}
		answerOK(w, call)
	}
}

func TestAntigravityRelayFailsOverOnQuota429(t *testing.T) {
	upstream := newFakeCloudCode(t, answer429For(relayQuota429, "token-1"))
	rt := newRelayFixture(t, upstream, relayFixtureOptions{credentials: []*auth.Auth{
		withPriority(relayCredential("ag-1", "one@example.com", "token-1"), "10"),
		relayCredential("ag-2", "two@example.com", "token-2"),
	}})

	generate := relayRequest{path: "/agy/one/v1internal:generateContent", body: `{"model":"` + relayModel + `","request":{}}`}
	resp, body := rt.agy(t, generate)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "ok from token-2") {
		t.Fatalf("answer: %d %s, want the other account's 200", resp.StatusCode, body)
	}
	if got := upstream.tokens(); strings.Join(got, ",") != "token-1,token-2" {
		t.Fatalf("upstream tokens = %v, want the exhausted account once, then the other", got)
	}
	if !cooled(rt.credential(t, "ag-1"), relayModel) {
		t.Fatalf("ag-1 is not cooling down after its quota 429: %+v", rt.credential(t, "ag-1"))
	}
	if cooled(rt.credential(t, "ag-2"), relayModel) {
		t.Fatal("ag-2 is cooling down")
	}

	// The session moved with the failover: its next calls, control calls
	// included, go to the other account without trying the exhausted one.
	for _, call := range []relayRequest{generate, {path: "/agy/one/v1internal:loadCodeAssist", body: `{}`}} {
		if resp, body := rt.agy(t, call); resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d %s", call.path, resp.StatusCode, body)
		}
	}
	if got := upstream.tokens(); strings.Join(got, ",") != "token-1,token-2,token-2,token-2" {
		t.Fatalf("upstream tokens = %v", got)
	}
}

// A relay session keeps quota failover after its first move. Upstream refuses
// a second move for translated Antigravity sessions, whose thought signatures
// the proxy ties to one account; agy keeps its own conversation state, so its
// session moves on every quota exhaustion like any other.
func TestAntigravityRelayFailsOverAgainAfterTheFirstMove(t *testing.T) {
	var mu sync.Mutex
	exhausted := map[string]bool{"token-1": true}
	upstream := newFakeCloudCode(t, func(w http.ResponseWriter, call upstreamCall) {
		mu.Lock()
		out := exhausted[call.Token]
		mu.Unlock()
		if out {
			answer429For(relayQuota429, call.Token)(w, call)
			return
		}
		answerOK(w, call)
	})
	rt := newRelayFixture(t, upstream, relayFixtureOptions{credentials: []*auth.Auth{
		withPriority(relayCredential("ag-1", "one@example.com", "token-1"), "10"),
		relayCredential("ag-2", "two@example.com", "token-2"),
	}})

	generate := relayRequest{path: "/agy/one/v1internal:generateContent", body: `{"model":"` + relayModel + `","request":{}}`}
	if resp, body := rt.agy(t, generate); resp.StatusCode != http.StatusOK || !strings.Contains(body, "ok from token-2") {
		t.Fatalf("first move: %d %s, want the other account's 200", resp.StatusCode, body)
	}

	// ag-1's window resets and ag-2 runs out.
	mu.Lock()
	exhausted = map[string]bool{"token-2": true}
	mu.Unlock()
	if _, _, errReset := rt.manager.ResetQuota(context.Background(), "ag-1"); errReset != nil {
		t.Fatalf("reset ag-1: %v", errReset)
	}

	if resp, body := rt.agy(t, generate); resp.StatusCode != http.StatusOK || !strings.Contains(body, "ok from token-1") {
		t.Fatalf("second move: %d %s, want the recovered account's 200", resp.StatusCode, body)
	}
	if got := upstream.tokens(); strings.Join(got, ",") != "token-1,token-2,token-2,token-1" {
		t.Fatalf("upstream tokens = %v, want the session to move back to the recovered account", got)
	}
}

func TestAntigravityRelayPassesAFingerprint429OnceWithoutRotation(t *testing.T) {
	upstream := newFakeCloudCode(t, answer429For(relayFingerprint429, "token-1", "token-2"))
	rt := newRelayFixture(t, upstream, relayFixtureOptions{
		credentials: []*auth.Auth{
			relayCredential("ag-1", "one@example.com", "token-1"),
			relayCredential("ag-2", "two@example.com", "token-2"),
		},
		configure: func(cfg *proxyconfig.Config) { cfg.Antigravity.RiskGuards.StopOnFingerprint429 = true },
	})

	resp, body := rt.agy(t, relayRequest{path: "/agy/one/v1internal:generateContent", body: `{"model":"` + relayModel + `","request":{}}`})
	if resp.StatusCode != http.StatusTooManyRequests || body != relayFingerprint429 {
		t.Fatalf("answer: %d %s, want the upstream's 429 unchanged", resp.StatusCode, body)
	}
	if got := upstream.tokens(); len(got) != 1 {
		t.Fatalf("upstream tokens = %v, want one call and no rotation", got)
	}
	for _, id := range []string{"ag-1", "ag-2"} {
		if cooled(rt.credential(t, id), relayModel) {
			t.Fatalf("%s is cooling down after a fingerprint-like 429", id)
		}
	}
	used := map[string]string{"token-1": "ag-1", "token-2": "ag-2"}[upstream.tokens()[0]]
	if events := riskguard.DefaultEvents().Snapshot(used); events[string(riskguard.ClassFingerprint)].Count != 1 {
		t.Fatalf("risk events = %v, want one %s", events, riskguard.ClassFingerprint)
	}
}

func TestAntigravityRelayPassesA429WhenEveryAccountIsExhausted(t *testing.T) {
	upstream := newFakeCloudCode(t, answer429For(relayQuota429, "token-1", "token-2"))
	rt := newRelayFixture(t, upstream, relayFixtureOptions{credentials: []*auth.Auth{
		relayCredential("ag-1", "one@example.com", "token-1"),
		relayCredential("ag-2", "two@example.com", "token-2"),
	}})

	generate := relayRequest{path: "/agy/one/v1internal:generateContent", body: `{"model":"` + relayModel + `","request":{}}`}
	resp, body := rt.agy(t, generate)
	if resp.StatusCode != http.StatusTooManyRequests || body != relayQuota429 {
		t.Fatalf("answer: %d %s, want Google's 429", resp.StatusCode, body)
	}
	if got := upstream.tokens(); len(got) != 2 || got[0] == got[1] {
		t.Fatalf("upstream tokens = %v, want each account once", got)
	}
	for _, id := range []string{"ag-1", "ag-2"} {
		if !cooled(rt.credential(t, id), relayModel) {
			t.Fatalf("%s is not cooling down", id)
		}
	}

	// While both cool down the proxy answers in Google's shape itself.
	resp, body = rt.agy(t, generate)
	if resp.StatusCode != http.StatusTooManyRequests || !strings.Contains(body, `"RESOURCE_EXHAUSTED"`) || !strings.Contains(body, "google.rpc.RetryInfo") {
		t.Fatalf("answer while cooling: %d %s", resp.StatusCode, body)
	}
	if got := upstream.tokens(); len(got) != 2 {
		t.Fatalf("upstream tokens = %v, want no call while every account cools down", got)
	}
}

// --- Terminal account errors --------------------------------------------------

const relayTOSViolationBody = `{"error":{"code":403,"message":"This service has been disabled in this account for violation of Terms of Service.","status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"TOS_VIOLATION","domain":"cloudcode-pa.googleapis.com","metadata":{"appeal_url":"https://support.google.com/appeal","appeal_url_link_text":"Appeal"}}]},"traceId":"trace-tos-1"}`

const relayValidationRequiredBody = `{"error":{"code":403,"message":"Verify your account to continue.","status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"VALIDATION_REQUIRED","domain":"cloudcode-pa.googleapis.com","metadata":{"validation_url":"https://accounts.google.com/validate"}}]}}`

func TestAntigravityRelayKeepsASuspendedSessionOnItsAccount(t *testing.T) {
	for _, tc := range []struct {
		name, body, reason, link, status, google string
	}{
		{"tos violation", relayTOSViolationBody, "TOS_VIOLATION", "https://support.google.com/appeal", "tos_violation", "This service has been disabled in this account for violation of Terms of Service."},
		{"validation required", relayValidationRequiredBody, "VALIDATION_REQUIRED", "https://accounts.google.com/validate", "validation_required", "Verify your account to continue."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			upstream := newFakeCloudCode(t, func(w http.ResponseWriter, call upstreamCall) {
				if call.Token == "token-1" && strings.HasSuffix(call.Path, ":generateContent") {
					w.Header().Set("Content-Type", "application/json; charset=UTF-8")
					w.WriteHeader(http.StatusForbidden)
					_, _ = io.WriteString(w, tc.body)
					return
				}
				answerOK(w, call)
			})
			rt := newRelayFixture(t, upstream, relayFixtureOptions{credentials: []*auth.Auth{
				withPriority(relayCredential("ag-1", "one@example.com", "token-1"), "10"),
				relayCredential("ag-2", "two@example.com", "token-2"),
			}})

			// The session binds to ag-1 and works until Google suspends it.
			if resp, body := rt.agy(t, relayRequest{path: "/agy/one/v1internal:loadCodeAssist", body: `{}`}); resp.StatusCode != http.StatusOK {
				t.Fatalf("loadCodeAssist: %d %s", resp.StatusCode, body)
			}
			resp, body := rt.agy(t, relayRequest{path: "/agy/one/v1internal:generateContent", body: `{"model":"` + relayModel + `"}`})
			if resp.StatusCode != http.StatusForbidden || body != tc.body {
				t.Fatalf("suspension answer: %d %s, want Google's 403 unchanged", resp.StatusCode, body)
			}
			wantTokens := "token-1,token-1"
			if tc.reason == "VALIDATION_REQUIRED" {
				// First VALIDATION_REQUIRED cools ag-1 for 5m +/- 120s instead of disabling it.
				first := rt.credential(t, "ag-1")
				if first.Disabled || first.StatusMessage != tc.status || !first.Unavailable || first.NextRetryAfter.IsZero() {
					t.Fatalf("ag-1 after strike 1 %s: disabled=%v status=%q unavail=%v next=%v, want cooled", tc.reason, first.Disabled, first.StatusMessage, first.Unavailable, first.NextRetryAfter)
				}
				if sibling := rt.credential(t, "ag-2"); sibling.Disabled || cooled(sibling, relayModel) {
					t.Fatalf("ag-2 was touched on strike 1: %+v", sibling)
				}
				// Expire the strike-1 cooldown and trigger the second attempt: now durably disabled.
				rt.manager.ExpireValidationRequiredCooldownForTest("ag-1")
				resp, body = rt.agy(t, relayRequest{path: "/agy/one/v1internal:generateContent", body: `{"model":"` + relayModel + `"}`})
				if resp.StatusCode != http.StatusForbidden || body != tc.body {
					t.Fatalf("strike 2 suspension answer: %d %s, want Google's 403 unchanged", resp.StatusCode, body)
				}
				wantTokens = "token-1,token-1,token-1"
			}
			if got := upstream.tokens(); strings.Join(got, ",") != wantTokens {
				t.Fatalf("upstream tokens = %v, want %s", got, wantTokens)
			}
			suspended := rt.credential(t, "ag-1")
			if !suspended.Disabled || suspended.StatusMessage != tc.status || !auth.HasTerminalAccountSuspension(suspended) {
				t.Fatalf("ag-1 after %s: disabled=%v status=%q", tc.reason, suspended.Disabled, suspended.StatusMessage)
			}
			if saved := rt.store.get("ag-1"); saved == nil || !saved.Disabled || saved.Metadata[auth.TerminalReasonMetadataKey] != tc.status {
				t.Fatalf("the suspension was not persisted: %+v", saved)
			}
			if sibling := rt.credential(t, "ag-2"); sibling.Disabled || cooled(sibling, relayModel) {
				t.Fatalf("ag-2 was touched: %+v", sibling)
			}

			// Its later calls, control calls included, are refused locally and
			// never move to ag-2.
			for _, call := range []relayRequest{
				{path: "/agy/one/v1internal:generateContent", body: `{"model":"` + relayModel + `"}`},
				{path: "/agy/one/v1internal:streamGenerateContent?alt=sse", body: `{"model":"` + relayModel + `"}`},
				{path: "/agy/one/v1internal:loadCodeAssist", body: `{}`},
				{method: http.MethodGet, path: "/agy/one/oauth2/v2/userinfo", userAgent: "Go-http-client/1.1"},
			} {
				resp, body := rt.agy(t, call)
				// The refusal names the reason, Google's own message, the
				// account and the appeal or validation link.
				if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, `"PERMISSION_DENIED"`) ||
					!strings.Contains(body, tc.reason) || !strings.Contains(body, tc.link) || !strings.Contains(body, "one@example.com") ||
					!strings.Contains(body, tc.google) {
					t.Fatalf("%s after the suspension: %d %s", call.path, resp.StatusCode, body)
				}
			}
			wantCount := 2
			if tc.reason == "VALIDATION_REQUIRED" {
				wantCount = 3
			}
			if got := upstream.tokens(); len(got) != wantCount {
				t.Fatalf("upstream tokens = %v, want no call for the suspended session", got)
			}
			raw := rt.management(t, "/v8/management/antigravity/relay/sessions")
			if !strings.Contains(raw, `"instance":"one"`) || !strings.Contains(raw, `"email":"one@example.com"`) {
				t.Fatalf("the suspended session lost its binding: %s", raw)
			}

			// A new session goes to the healthy account.
			if resp, body := rt.agy(t, relayRequest{path: "/agy/two/v1internal:generateContent", body: `{"model":"` + relayModel + `"}`}); resp.StatusCode != http.StatusOK || !strings.Contains(body, "ok from token-2") {
				t.Fatalf("new session: %d %s", resp.StatusCode, body)
			}
		})
	}
}

// Google may also send the suspension as an error frame inside an HTTP 200
// answer. agy gets the answer as sent; the account is disabled and the
// session stays on it all the same.
func TestAntigravityRelayHandlesASuspensionInsideA200Answer(t *testing.T) {
	const stream = "data: {\"response\":{\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"Hi\"}]}}]}}\n\n" +
		"data: " + relayValidationRequiredBody + "\n\n"
	for _, tc := range []struct {
		name, path, answer, contentType, reason, link string
	}{
		{"stream frame", "/agy/one/v1internal:streamGenerateContent?alt=sse", stream, "text/event-stream", "VALIDATION_REQUIRED", "https://accounts.google.com/validate"},
		{"json body", "/agy/one/v1internal:generateContent", relayTOSViolationBody, "application/json; charset=UTF-8", "TOS_VIOLATION", "https://support.google.com/appeal"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			upstream := newFakeCloudCode(t, func(w http.ResponseWriter, call upstreamCall) {
				if call.Token == "token-1" {
					w.Header().Set("Content-Type", tc.contentType)
					_, _ = io.WriteString(w, tc.answer)
					return
				}
				answerOK(w, call)
			})
			rt := newRelayFixture(t, upstream, relayFixtureOptions{credentials: []*auth.Auth{
				withPriority(relayCredential("ag-1", "one@example.com", "token-1"), "10"),
				relayCredential("ag-2", "two@example.com", "token-2"),
			}})

			resp, body := rt.agy(t, relayRequest{path: tc.path, body: `{"model":"` + relayModel + `","request":{}}`})
			if resp.StatusCode != http.StatusOK || body != tc.answer {
				t.Fatalf("answer: %d %q, want Google's 200 unchanged", resp.StatusCode, body)
			}
			wantCalls := 1
			if tc.reason == "VALIDATION_REQUIRED" {
				waitForRelay(t, "strike 1 validation_required to cool ag-1", func() bool {
					cred := rt.credential(t, "ag-1")
					return cred != nil && !cred.Disabled && cred.Unavailable && cred.StatusMessage == "validation_required"
				})
				rt.manager.ExpireValidationRequiredCooldownForTest("ag-1")
				resp, body = rt.agy(t, relayRequest{path: tc.path, body: `{"model":"` + relayModel + `","request":{}}`})
				if resp.StatusCode != http.StatusOK || body != tc.answer {
					t.Fatalf("strike 2 answer: %d %q, want Google's 200 unchanged", resp.StatusCode, body)
				}
				wantCalls = 2
			}
			waitForRelay(t, "the suspension to disable ag-1", func() bool {
				return auth.HasTerminalAccountSuspension(rt.credential(t, "ag-1"))
			})
			if sibling := rt.credential(t, "ag-2"); sibling.Disabled {
				t.Fatal("ag-2 was disabled")
			}
			resp, body = rt.agy(t, relayRequest{path: "/agy/one/v1internal:generateContent", body: `{"model":"` + relayModel + `"}`})
			if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, tc.reason) || !strings.Contains(body, tc.link) {
				t.Fatalf("call after the suspension: %d %s", resp.StatusCode, body)
			}
			if got := upstream.tokens(); len(got) != wantCalls {
				t.Fatalf("upstream tokens = %v, want %d call(s)", got, wantCalls)
			}
		})
	}
}

// --- 401 and authentication ---------------------------------------------------

func TestAntigravityRelayRefreshesExpiredCredentialOnDemand(t *testing.T) {
	var refreshes atomic.Int32
	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		refreshes.Add(1)
		_ = r.ParseForm()
		if r.Form.Get("grant_type") != "refresh_token" || r.Form.Get("refresh_token") != "refresh-expired" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":"invalid_grant"}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"refreshed-on-demand","expires_in":3600,"token_type":"Bearer"}`)
	}))
	defer tokenServer.Close()
	tokenURL, _ := url.Parse(tokenServer.URL)
	transport := &relayGoogleTransport{tokenURL: tokenURL}

	upstream := newFakeCloudCode(t, nil)
	credential := relayCredential("ag-expired", "expired@example.com", "expired-token")
	credential.Metadata["refresh_token"] = "refresh-expired"
	credential.Metadata["expired"] = time.Now().Add(-24 * time.Hour).Format(time.RFC3339)
	rt := newRelayFixture(t, upstream, relayFixtureOptions{credentials: []*auth.Auth{credential}, transport: transport})

	resp, body := rt.agy(t, relayRequest{path: "/agy/one/v1internal:generateContent", body: `{"model":"` + relayModel + `"}`})
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "ok from refreshed-on-demand") {
		t.Fatalf("answer: %d %s, want 200 after on-demand refresh", resp.StatusCode, body)
	}
	if refreshes.Load() != 1 {
		t.Fatalf("token refreshes = %d, want 1", refreshes.Load())
	}
	if got := upstream.tokens(); strings.Join(got, ",") != "refreshed-on-demand" {
		t.Fatalf("upstream tokens = %v, want [refreshed-on-demand]", got)
	}
}

func TestAntigravityRelayRefreshesAfterA401AndRetries(t *testing.T) {
	var refreshes atomic.Int32
	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		refreshes.Add(1)
		_ = r.ParseForm()
		if r.Form.Get("grant_type") != "refresh_token" || r.Form.Get("refresh_token") != "refresh-1" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":"invalid_grant"}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"fresh-token","expires_in":3600,"token_type":"Bearer"}`)
	}))
	defer tokenServer.Close()
	tokenURL, _ := url.Parse(tokenServer.URL)
	transport := &relayGoogleTransport{tokenURL: tokenURL}

	upstream := newFakeCloudCode(t, func(w http.ResponseWriter, call upstreamCall) {
		if call.Token != "fresh-token" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":{"code":401,"message":"Request had invalid authentication credentials.","status":"UNAUTHENTICATED"}}`)
			return
		}
		answerOK(w, call)
	})
	credential := relayCredential("ag-1", "one@example.com", "stale-token")
	credential.Metadata["refresh_token"] = "refresh-1"
	rt := newRelayFixture(t, upstream, relayFixtureOptions{credentials: []*auth.Auth{credential}, transport: transport})

	resp, body := rt.agy(t, relayRequest{path: "/agy/one/v1internal:generateContent", body: `{"model":"` + relayModel + `"}`})
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "ok from fresh-token") {
		t.Fatalf("answer: %d %s, want the retried call's 200", resp.StatusCode, body)
	}
	if got := upstream.tokens(); strings.Join(got, ",") != "stale-token,fresh-token" {
		t.Fatalf("upstream tokens = %v", got)
	}
	if refreshes.Load() != 1 {
		t.Fatalf("token refreshes = %d, want 1", refreshes.Load())
	}
	// The refresh is the only Google call the proxy made itself: no project,
	// credits or model lookups follow it while the relay is on.
	for _, seen := range transport.seen() {
		if strings.Contains(seen, "googleapis.com") && seen != "oauth2.googleapis.com/token" {
			t.Fatalf("the proxy called %s on its own", seen)
		}
	}

	// A credential Google keeps refusing never shows agy a 401.
	upstream.answer = func(w http.ResponseWriter, call upstreamCall) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"error":{"code":401,"status":"UNAUTHENTICATED"}}`)
	}
	for _, call := range []relayRequest{
		{path: "/agy/one/v1internal:loadCodeAssist", body: `{}`},
		{method: http.MethodGet, path: "/agy/one/oauth2/v2/userinfo", userAgent: "Go-http-client/1.1"},
	} {
		resp, body := rt.agy(t, call)
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "PERMISSION_DENIED") {
			t.Fatalf("%s with a refused credential: %d %s, want 403", call.path, resp.StatusCode, body)
		}
	}
}

func TestAntigravityRelayAnswersAnUnknownTokenWith403(t *testing.T) {
	upstream := newFakeCloudCode(t, nil)
	rt := newRelayFixture(t, upstream, relayFixtureOptions{})
	for _, token := range []string{"wrong-token", "main-key"} {
		for _, call := range []relayRequest{
			{path: "/agy/one/v1internal:loadCodeAssist", body: `{}`, token: token},
			{method: http.MethodGet, path: "/agy/one/oauth2/v2/userinfo", token: token, userAgent: "Go-http-client/1.1"},
		} {
			resp, body := rt.agy(t, call)
			if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "PERMISSION_DENIED") {
				t.Fatalf("%s with %s: %d %s", call.path, token, resp.StatusCode, body)
			}
		}
	}
	if calls := upstream.snapshot(); len(calls) != 0 {
		t.Fatalf("upstream calls = %d, want 0", len(calls))
	}
}

// --- Client gate ----------------------------------------------------------------

func TestAntigravityRelayAcceptsOnlyTheOfficialClient(t *testing.T) {
	upstream := newFakeCloudCode(t, nil)
	rt := newRelayFixture(t, upstream, relayFixtureOptions{})

	for _, userAgent := range []string{
		"antigravity/cli/1.5.17 (aidev_client; os_type=linux)",
		"antigravity/cli/1.5.19 (aidev_client; os_type=linux)",
		"antigravity/cli/1.5.26 (aidev_client; os_type=linux)",
		"antigravity/cli/1.5.32 (aidev_client; os_type=linux)",
		"antigravity/cli/1.6.6 (aidev_client; os_type=linux)",
		"antigravity/1.5.18 (aidev_client)",
		"curl/8.5.0",
		"GeminiCLI/0.1.0",
		"Go-http-client/1.1",
	} {
		for _, path := range []string{"/agy/one/v1internal:loadCodeAssist", "/agy/one/v1internal:streamGenerateContent?alt=sse", "/agy/one/v1alpha:listExperiments"} {
			resp, body := rt.agy(t, relayRequest{path: path, body: `{}`, userAgent: userAgent})
			if resp.StatusCode != http.StatusForbidden || body != relayRejectBody {
				t.Fatalf("%s with %q: %d %s", path, userAgent, resp.StatusCode, body)
			}
		}
	}
	if calls := upstream.snapshot(); len(calls) != 0 {
		t.Fatalf("upstream calls = %d, want 0", len(calls))
	}

	// All default supported versions are accepted.
	for _, userAgent := range []string{relayUA, relayUA1525, relayUA1529, relayUA1530, relayUA1531, relayUA163, relayUA164, relayUA165} {
		resp, body := rt.agy(t, relayRequest{path: "/agy/one/v1internal:loadCodeAssist", body: `{}`, userAgent: userAgent})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("loadCodeAssist with %q: %d %s", userAgent, resp.StatusCode, body)
		}
	}

	// agy sends its userinfo call with Go's default user agent; the relay
	// token authenticates it.
	resp, body := rt.agy(t, relayRequest{method: http.MethodGet, path: "/agy/one/oauth2/v2/userinfo", userAgent: "Go-http-client/1.1"})
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "user@example.com") {
		t.Fatalf("userinfo: %d %s", resp.StatusCode, body)
	}
	if calls := upstream.snapshot(); len(calls) != 9 || calls[8].Path != "/oauth2/v2/userinfo" || calls[8].Token != "token-1" {
		t.Fatalf("upstream calls = %+v, want userinfo with the credential's token", calls)
	}
}

// --- Block other clients ----------------------------------------------------------

// relayOtherProviderExecutor serves a second provider without any network.
type relayOtherProviderExecutor struct{ calls atomic.Int32 }

func (e *relayOtherProviderExecutor) Identifier() string { return "gemini" }
func (e *relayOtherProviderExecutor) Execute(context.Context, *auth.Auth, cliproxyexecutor.Request, cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	e.calls.Add(1)
	return cliproxyexecutor.Response{Payload: []byte(`{"candidates":[{"content":{"role":"model","parts":[{"text":"served by gemini"}]},"finishReason":"STOP"}]}`)}, nil
}
func (e *relayOtherProviderExecutor) ExecuteStream(context.Context, *auth.Auth, cliproxyexecutor.Request, cliproxyexecutor.Options) (*cliproxyexecutor.StreamResult, error) {
	return nil, fmt.Errorf("not supported")
}
func (e *relayOtherProviderExecutor) Refresh(_ context.Context, a *auth.Auth) (*auth.Auth, error) {
	return a, nil
}
func (e *relayOtherProviderExecutor) CountTokens(context.Context, *auth.Auth, cliproxyexecutor.Request, cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	return cliproxyexecutor.Response{}, fmt.Errorf("not supported")
}
func (e *relayOtherProviderExecutor) HttpRequest(context.Context, *auth.Auth, *http.Request) (*http.Response, error) {
	return nil, fmt.Errorf("not supported")
}

func TestAntigravityRelayBlocksOtherClientsWhileOtherProvidersServe(t *testing.T) {
	upstream := newFakeCloudCode(t, nil)
	rt := newRelayFixture(t, upstream, relayFixtureOptions{})
	other := &relayOtherProviderExecutor{}
	rt.manager.RegisterExecutor(other)
	if _, err := rt.manager.Register(context.Background(), &auth.Auth{ID: "gm-1", Provider: "gemini", Attributes: map[string]string{"api_key": "gemini-key"}}); err != nil {
		t.Fatal(err)
	}
	reg := registry.GetGlobalRegistry()
	reg.RegisterClient("ag-1", "antigravity", []*registry.ModelInfo{{ID: "relay-ag-only-model"}, {ID: "relay-shared-model"}})
	reg.RegisterClient("gm-1", "gemini", []*registry.ModelInfo{{ID: "relay-shared-model"}})
	t.Cleanup(func() { reg.UnregisterClient("ag-1"); reg.UnregisterClient("gm-1") })

	generate := func(model string) (int, string) {
		req, _ := http.NewRequest(http.MethodPost, rt.proxy.URL+"/v1beta/models/"+model+":generateContent", strings.NewReader(`{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}`))
		req.Header.Set("Authorization", "Bearer main-key")
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}

	status, body := generate("relay-ag-only-model")
	if status != http.StatusForbidden || !strings.Contains(body, "Make sure you use the official Antigravity client, latest supported version 1.6.5.") {
		t.Fatalf("Antigravity-only model: %d %s", status, body)
	}
	status, body = generate("relay-shared-model")
	if status != http.StatusOK || !strings.Contains(body, "served by gemini") || other.calls.Load() != 1 {
		t.Fatalf("shared model: %d %s (gemini calls %d), want the other provider to serve it", status, body, other.calls.Load())
	}
	if calls := upstream.snapshot(); len(calls) != 0 {
		t.Fatalf("Cloud Code calls = %d, want 0", len(calls))
	}

	// agy itself still reaches its account.
	if resp, body := rt.agy(t, relayRequest{path: "/agy/one/v1internal:generateContent", body: `{"model":"relay-ag-only-model"}`}); resp.StatusCode != http.StatusOK {
		t.Fatalf("relayed call: %d %s", resp.StatusCode, body)
	}
}

// --- No proxy-own Google calls ------------------------------------------------

func TestAntigravityRelayMakesNoGoogleCallsOfItsOwn(t *testing.T) {
	var refreshes atomic.Int32
	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		refreshes.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"fresh-token","expires_in":3600,"token_type":"Bearer"}`)
	}))
	defer tokenServer.Close()
	tokenURL, _ := url.Parse(tokenServer.URL)
	transport := &relayGoogleTransport{tokenURL: tokenURL}
	upstream := newFakeCloudCode(t, nil)
	credential := relayCredential("ag-1", "one@example.com", "token-1")
	credential.Metadata["refresh_token"] = "refresh-1"
	rt := newRelayFixture(t, upstream, relayFixtureOptions{credentials: []*auth.Auth{credential}, transport: transport})
	ag := executor.NewAntigravityExecutor(rt.cfg)
	ctx := context.WithValue(context.Background(), "cliproxy.roundtripper", http.RoundTripper(transport))

	// Preparing a credential without a project looks up nothing.
	if _, err := ag.PrepareRequestAuth(ctx, rt.credential(t, "ag-1")); err != nil {
		t.Fatalf("prepare: %v", err)
	}
	// A refresh renews the token and nothing else.
	refreshed, err := ag.Refresh(ctx, rt.credential(t, "ag-1"))
	if err != nil || refreshed.Metadata["access_token"] != "fresh-token" {
		t.Fatalf("refresh: %v", err)
	}
	// Direct HTTP use of the credential (management api-call, plugins) is refused.
	req, _ := http.NewRequest(http.MethodPost, upstream.URL+"/v1internal:fetchAvailableModels", strings.NewReader(`{}`))
	if _, err := rt.manager.HttpRequest(context.Background(), rt.credential(t, "ag-1"), req); err == nil || !strings.Contains(err.Error(), "official Antigravity client") {
		t.Fatalf("HttpRequest with an Antigravity credential: %v, want the relay refusal", err)
	}

	if refreshes.Load() != 1 {
		t.Fatalf("token refreshes = %d, want 1", refreshes.Load())
	}
	for _, seen := range transport.seen() {
		if seen != "oauth2.googleapis.com/token" {
			t.Fatalf("the proxy called %s on its own", seen)
		}
	}
	if calls := upstream.snapshot(); len(calls) != 0 {
		t.Fatalf("Cloud Code calls = %d, want 0", len(calls))
	}
}

// --- Quota capture --------------------------------------------------------------

func TestAntigravityRelayCapturesQuotaForTheManagementEndpoint(t *testing.T) {
	upstream := newFakeCloudCode(t, func(w http.ResponseWriter, call upstreamCall) {
		w.Header().Set("Content-Type", "application/json; charset=UTF-8")
		switch {
		case strings.HasSuffix(call.Path, ":fetchAvailableModels"):
			_, _ = io.WriteString(w, `{"models":{"gemini-3-flash":{"displayName":"Gemini 3 Flash","quotaInfo":{"remainingFraction":0.25,"resetTime":"2026-11-30T01:02:03.456Z"}},"tab_flash_lite":{"displayName":"Tab"}}}`)
		case strings.HasSuffix(call.Path, ":retrieveUserQuotaSummary"):
			_, _ = io.WriteString(w, `{"groups":[{"displayName":"Gemini","description":"Gemini models","buckets":[{"bucketId":"gemini-5h","displayName":"5 hours","window":"FIVE_HOURS","remainingFraction":"0.5","remainingAmount":{"value":"12"},"resetTime":"2026-11-30T05:00:00Z","disabled":false}]}]}`)
		case strings.HasSuffix(call.Path, ":loadCodeAssist"):
			_, _ = io.WriteString(w, `{"cloudaicompanionProject":"p-1","currentTier":{"id":"free-tier"},"paidTier":{"id":"g1-pro-tier","availableCredits":[{"creditType":"GOOGLE_ONE_AI","creditAmount":"7"}]}}`)
		default:
			answerOK(w, call)
		}
	})
	rt := newRelayFixture(t, upstream, relayFixtureOptions{credentials: []*auth.Auth{
		relayCredential("ag-1", "one@example.com", "token-1"),
		relayCredential("ag-2", "two@example.com", "token-2"),
	}})
	restore := antigravityrelay.SetQuotaClockForTest(func() time.Time { return time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC) })
	t.Cleanup(restore)

	var view struct {
		Credentials []map[string]json.RawMessage `json:"credentials"`
	}
	raw := rt.management(t, "/v8/management/antigravity/quota")
	if err := json.Unmarshal([]byte(raw), &view); err != nil || len(view.Credentials) != 2 {
		t.Fatalf("quota view before any capture: %v %s", err, raw)
	}
	wantEmpty := `"models":{"queried_at":null,"items":[]},"summary":{"queried_at":null,"groups":[]},"credits":{"queried_at":null,"tier":null,"available_credits":null}`
	if strings.Count(raw, wantEmpty) != 2 {
		t.Fatalf("quota view before any capture = %s", raw)
	}

	for _, method := range []string{"fetchAvailableModels", "retrieveUserQuotaSummary", "loadCodeAssist"} {
		if resp, body := rt.agy(t, relayRequest{path: "/agy/one/v1internal:" + method, body: `{}`}); resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d %s", method, resp.StatusCode, body)
		}
	}
	used := map[string]string{"token-1": "ag-1", "token-2": "ag-2"}[upstream.tokens()[0]]
	wantCaptured := `{"auth_index":"` + rt.credential(t, used).EnsureIndex() + `","auth_name":"` + used + `.json","email":"` + map[string]string{"ag-1": "one@example.com", "ag-2": "two@example.com"}[used] + `",` +
		`"models":{"queried_at":"2026-11-29T12:00:00Z","items":[{"model":"gemini-3-flash","display_name":"Gemini 3 Flash","remaining_fraction":0.25,"reset_time":"2026-11-30T01:02:04Z"}]},` +
		`"summary":{"queried_at":"2026-11-29T12:00:00Z","groups":[{"display_name":"Gemini","description":"Gemini models","buckets":[{"bucket_id":"gemini-5h","display_name":"5 hours","window":"FIVE_HOURS","remaining_fraction":0.5,"remaining_amount":{"value":"12"},"reset_time":"2026-11-30T05:00:00Z","disabled":false}]}]},` +
		`"credits":{"queried_at":"2026-11-29T12:00:00Z","tier":"g1-pro-tier","available_credits":[{"creditType":"GOOGLE_ONE_AI","creditAmount":"7"}]}}`
	waitForRelay(t, "the quota capture", func() bool {
		return strings.Contains(rt.management(t, "/v8/management/antigravity/quota"), wantCaptured)
	})
	if raw = rt.management(t, "/v8/management/antigravity/quota"); strings.Count(raw, wantEmpty) != 1 {
		t.Fatalf("the other credential's quota changed: %s", raw)
	}
	if got := antigravityrelay.Project(used); got != "p-1" {
		t.Fatalf("captured project = %q, want p-1", got)
	}
}

// --- Project ------------------------------------------------------------------------

func TestAntigravityRelayReplacesTheProjectOnlyWhenKnownAndDifferent(t *testing.T) {
	upstream := newFakeCloudCode(t, nil)
	known := relayCredential("ag-1", "one@example.com", "token-1")
	known.Metadata["project_id"] = "p-own"
	rt := newRelayFixture(t, upstream, relayFixtureOptions{credentials: []*auth.Auth{known}})

	for _, tc := range []struct{ name, body, want string }{
		{"different", `{"project":"p-agy", "model":"m","request":{"x":1}}`, `{"project":"p-own", "model":"m","request":{"x":1}}`},
		{"same", `{"project":"p-own" , "model":"m"}`, `{"project":"p-own" , "model":"m"}`},
		{"absent", `{"model":"m" , "request":{}}`, `{"model":"m" , "request":{}}`},
	} {
		before := len(upstream.snapshot())
		if resp, body := rt.agy(t, relayRequest{path: "/agy/one/v1internal:generateContent", body: tc.body}); resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d %s", tc.name, resp.StatusCode, body)
		}
		if got := upstream.snapshot()[before].Body; got != tc.want {
			t.Fatalf("%s: upstream body = %s, want %s", tc.name, got, tc.want)
		}
	}

	// A credential without a known project sends agy's project unchanged; a
	// project captured from its own loadCodeAssist answer is used once known.
	upstream2 := newFakeCloudCode(t, func(w http.ResponseWriter, call upstreamCall) {
		if strings.HasSuffix(call.Path, ":loadCodeAssist") {
			_, _ = io.WriteString(w, `{"cloudaicompanionProject":{"id":"p-captured"}}`)
			return
		}
		answerOK(w, call)
	})
	rt2 := newRelayFixture(t, upstream2, relayFixtureOptions{credentials: []*auth.Auth{relayCredential("ag-9", "nine@example.com", "token-9")}})
	body := `{"project":"p-agy","model":"m"}`
	rt2.agy(t, relayRequest{path: "/agy/one/v1internal:generateContent", body: body})
	if got := upstream2.snapshot()[0].Body; got != body {
		t.Fatalf("unknown project: upstream body = %s, want agy's", got)
	}
	rt2.agy(t, relayRequest{path: "/agy/one/v1internal:loadCodeAssist", body: `{}`})
	waitForRelay(t, "the project capture", func() bool { return antigravityrelay.Project("ag-9") == "p-captured" })
	rt2.agy(t, relayRequest{path: "/agy/one/v1internal:generateContent", body: body})
	if got := upstream2.snapshot()[2].Body; got != `{"project":"p-captured","model":"m"}` {
		t.Fatalf("captured project: upstream body = %s", got)
	}
}

// --- Pin --------------------------------------------------------------------------------

func TestAntigravityRelayPinSendsEverySessionToOneCredential(t *testing.T) {
	upstream := newFakeCloudCode(t, nil)
	rt := newRelayFixture(t, upstream, relayFixtureOptions{
		credentials: []*auth.Auth{
			relayCredential("ag-1", "one@example.com", "token-1"),
			relayCredential("ag-2", "two@example.com", "token-2"),
		},
		configure: func(cfg *proxyconfig.Config) { cfg.Antigravity.Relay.Credential = "two@example.com" },
	})
	for _, instance := range []string{"one", "two", "three"} {
		for _, call := range []relayRequest{
			{path: "/agy/" + instance + "/v1internal:loadCodeAssist", body: `{}`},
			{path: "/agy/" + instance + "/v1internal:generateContent", body: `{"model":"` + relayModel + `"}`},
		} {
			if resp, body := rt.agy(t, call); resp.StatusCode != http.StatusOK {
				t.Fatalf("%s: %d %s", call.path, resp.StatusCode, body)
			}
		}
	}
	for _, token := range upstream.tokens() {
		if token != "token-2" {
			t.Fatalf("upstream tokens = %v, want only the pinned credential", upstream.tokens())
		}
	}

	// A pin that names no Antigravity credential refuses without calling Google.
	rt.cfg.Antigravity.Relay.Credential = "nobody@example.com"
	before := len(upstream.snapshot())
	if resp, body := rt.agy(t, relayRequest{path: "/agy/one/v1internal:loadCodeAssist", body: `{}`}); resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "PERMISSION_DENIED") {
		t.Fatalf("unknown pin: %d %s", resp.StatusCode, body)
	}
	if len(upstream.snapshot()) != before {
		t.Fatal("an unknown pin reached the upstream")
	}
}

// --- Payload config ------------------------------------------------------------------

func TestAntigravityRelayDoesNotApplyPayloadConfig(t *testing.T) {
	upstream := newFakeCloudCode(t, nil)
	rt := newRelayFixture(t, upstream, relayFixtureOptions{configure: func(cfg *proxyconfig.Config) {
		all := []proxyconfig.PayloadModelRule{{Name: "*"}}
		cfg.Payload.Override = []proxyconfig.PayloadRule{{Models: all, Params: map[string]any{"request.generationConfig.temperature": 0.1}}}
		cfg.Payload.Default = []proxyconfig.PayloadRule{{Models: all, Params: map[string]any{"request.generationConfig.topK": 5}}}
		cfg.Payload.Filter = []proxyconfig.PayloadFilterRule{{Models: all, Params: []string{"request.tools"}}}
	}})
	body := `{"model":"` + relayModel + `","request":{"generationConfig":{"temperature":0.9},"tools":[{"functionDeclarations":[]}]}}`
	for _, path := range []string{"/agy/one/v1internal:generateContent", "/agy/one/v1internal:streamGenerateContent?alt=sse"} {
		if resp, got := rt.agy(t, relayRequest{path: path, body: body}); resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d %s", path, resp.StatusCode, got)
		}
	}
	for _, call := range upstream.snapshot() {
		if call.Body != body {
			t.Fatalf("upstream body = %s, want agy's unchanged", call.Body)
		}
	}
}

func TestAntigravityRelayRoutesAreAbsentWhileDisabled(t *testing.T) {
	upstream := newFakeCloudCode(t, nil)
	rt := newRelayFixture(t, upstream, relayFixtureOptions{})
	rt.cfg.Antigravity.Relay.Enabled = false
	if resp, _ := rt.agy(t, relayRequest{path: "/agy/one/v1internal:loadCodeAssist", body: `{}`}); resp.StatusCode != http.StatusNotFound || len(upstream.snapshot()) != 0 {
		t.Fatalf("disabled relay: %d, upstream calls %d", resp.StatusCode, len(upstream.snapshot()))
	}
}

func TestAntigravityRelayRecoveryNotificationsOnExhaustion(t *testing.T) {
	upstream := newFakeCloudCode(t, func(w http.ResponseWriter, _ upstreamCall) {
		w.Header().Set("Content-Type", "application/json; charset=UTF-8")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, `{"error":{"code":429,"message":"You have exhausted your capacity on this model.","status":"RESOURCE_EXHAUSTED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"QUOTA_EXHAUSTED"},{"@type":"type.googleapis.com/google.rpc.RetryInfo","retryDelay":"300s"}]}}`)
	})
	rt := newRelayFixture(t, upstream, relayFixtureOptions{
		configure: func(cfg *proxyconfig.Config) {
			cfg.Routing.RecoveryNotifications = true
		},
	})
	for _, cred := range rt.manager.List() {
		antigravityrelay.CaptureQuota(cred.ID, antigravityrelay.MethodFetchAvailableModels, []byte(`{"models":{"`+relayModel+`":{"displayName":"Relay Model","quotaInfo":{"remainingFraction":0.8}}}}`))
	}
	extractID := func(body string) string {
		t.Helper()
		var parsed struct {
			Error struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := json.Unmarshal([]byte(body), &parsed); err != nil {
			t.Fatalf("invalid error JSON %q: %v", body, err)
		}
		const prefix = "[cliproxy-recovery:"
		idx := strings.Index(parsed.Error.Message, prefix)
		if idx < 0 {
			t.Fatalf("missing recovery marker in error.message %q", parsed.Error.Message)
		}
		rest := parsed.Error.Message[idx+len(prefix):]
		end := strings.IndexByte(rest, ']')
		if end != 16 {
			t.Fatalf("unexpected recovery ticket in %q", parsed.Error.Message)
		}
		return rest[:end]
	}

	// First call exhausts the sole credential via upstream 429 and attaches a recovery ticket.
	resp, body := rt.agy(t, relayRequest{path: "/agy/one/v1internal:generateContent", body: `{"model":"` + relayModel + `"}`})
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("first exhausted call: %d %s", resp.StatusCode, body)
	}
	id1 := extractID(body)
	status, ok := rt.manager.Recovery(id1, time.Now())
	if !ok || status.State != "waiting" || status.RetryAt == nil {
		t.Fatalf("upstream 429 recovery status = %+v (ok=%v), want waiting with retry_at", status, ok)
	}

	// Second call hits the local cooldown fast path and also attaches a recovery ticket.
	resp2, body2 := rt.agy(t, relayRequest{path: "/agy/one/v1internal:streamGenerateContent?alt=sse", body: `{"model":"` + relayModel + `"}`})
	if resp2.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("local cooldown call: %d %s", resp2.StatusCode, body2)
	}
	id2 := extractID(body2)
	status2, ok2 := rt.manager.Recovery(id2, time.Now())
	if !ok2 || status2.State != "waiting" || status2.RetryAt == nil {
		t.Fatalf("local cooldown recovery status = %+v (ok=%v), want waiting with retry_at", status2, ok2)
	}
	// Management endpoint serves the ticket cleanly.
	req, _ := http.NewRequest(http.MethodGet, rt.proxy.URL+"/v8/management/routing/recovery/"+id2, nil)
	req.Header.Set("Authorization", "Bearer local-test")
	mgmtResp, errMgmt := http.DefaultClient.Do(req)
	if errMgmt != nil {
		t.Fatal(errMgmt)
	}
	defer func() { _ = mgmtResp.Body.Close() }()
	rawMgmt, _ := io.ReadAll(mgmtResp.Body)
	if mgmtResp.StatusCode != http.StatusOK || !strings.Contains(string(rawMgmt), `"state":"waiting"`) {
		t.Fatalf("GET /v8/management/routing/recovery/%s = %d %s", id2, mgmtResp.StatusCode, string(rawMgmt))
	}
	// Once the cooldown lapses, the ticket reports available.
	after, okAfter := rt.manager.Recovery(id2, status2.RetryAt.Add(time.Second))
	if !okAfter || after.State != "available" {
		t.Fatalf("post-cooldown status = %+v (ok=%v), want available", after, okAfter)
	}
}

func TestAntigravityRelayStripsCreditFieldsByDefault(t *testing.T) {
	upstream := newFakeCloudCode(t, nil)
	rt := newRelayFixture(t, upstream, relayFixtureOptions{})
	reqBody := `{"model":"` + relayModel + `","enabledCreditTypes":["GOOGLE_ONE_AI"],"request":{"contents":[]}}`
	if resp, body := rt.agy(t, relayRequest{path: "/agy/one/v1internal:generateContent", body: reqBody}); resp.StatusCode != http.StatusOK {
		t.Fatalf("generateContent: %d %s", resp.StatusCode, body)
	}
	calls := upstream.snapshot()
	if len(calls) != 1 {
		t.Fatalf("expected 1 upstream call, got %d", len(calls))
	}
	if strings.Contains(calls[0].Body, "enabledCreditTypes") || strings.Contains(calls[0].Body, "GOOGLE_ONE_AI") {
		t.Fatalf("upstream received credit opt-in fields despite antigravity-credits=false: %s", calls[0].Body)
	}
}

func TestAntigravityRelaySwitchoverCooldownReportsSwitchoverTimeAndSwitches(t *testing.T) {
	var mu sync.Mutex
	exhaustToken1 := false
	upstream := newFakeCloudCode(t, func(w http.ResponseWriter, call upstreamCall) {
		mu.Lock()
		exhaust := exhaustToken1
		mu.Unlock()
		if exhaust && call.Token == "token-1" && strings.HasSuffix(call.Path, ":generateContent") {
			answer429For(relayQuota429, "token-1")(w, call)
			return
		}
		answerOK(w, call)
	})
	rt := newRelayFixture(t, upstream, relayFixtureOptions{
		credentials: []*auth.Auth{
			withPriority(relayCredential("ag-1", "one@example.com", "token-1"), "10"),
			relayCredential("ag-2", "two@example.com", "token-2"),
		},
		configure: func(cfg *proxyconfig.Config) {
			cfg.Routing.RecoveryNotifications = true
			cfg.Antigravity.Relay.SwitchoverCooldown = "5m"
		},
	})
	for _, cred := range rt.manager.List() {
		antigravityrelay.CaptureQuota(cred.ID, antigravityrelay.MethodFetchAvailableModels, []byte(`{"models":{"`+relayModel+`":{"displayName":"Relay Model","quotaInfo":{"remainingFraction":0.8}}}}`))
	}

	now := time.Now().UTC().Truncate(time.Second)
	var clockMu sync.Mutex
	curNow := now
	restoreClock := auth.SetPassthroughNowForTest(func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curNow
	})
	t.Cleanup(restoreClock)

	generate := relayRequest{
		path: "/agy/one/v1internal:generateContent",
		body: `{"model":"` + relayModel + `","request":{"labels":{"cascade_id":"11111111-1111-4111-8111-111111111111"}}}`,
	}

	// Bind session "one" to ag-1.
	if resp, body := rt.agy(t, generate); resp.StatusCode != http.StatusOK || !strings.Contains(body, "ok from token-1") {
		t.Fatalf("initial call: %d %s", resp.StatusCode, body)
	}

	// ag-1 hits 3h QUOTA_EXHAUSTED. With switchover-cooldown=5m, proxy stops the
	// request without hitting ag-2 yet and reports the 5m switchover timestamp + recovery ticket.
	mu.Lock()
	exhaustToken1 = true
	mu.Unlock()

	resp, body := rt.agy(t, generate)
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("quota call during switchover cooldown: %d %s, want 429", resp.StatusCode, body)
	}
	if got := upstream.tokens(); strings.Join(got, ",") != "token-1,token-1" {
		t.Fatalf("upstream tokens = %v, want no immediate call to token-2", got)
	}
	wantSwitchAt := now.Add(5 * time.Minute).Format(time.RFC3339)
	if !strings.Contains(body, `"reason":"QUOTA_EXHAUSTED"`) || !strings.Contains(body, `"quotaResetTimeStamp":"`+wantSwitchAt+`"`) || !strings.Contains(body, `"quotaResetDelay":"300s"`) || !strings.Contains(body, "Resets in 5m0s.") {
		t.Fatalf("switchover 429 body missing expected 5m switchover fields: %s", body)
	}
	if gotRetry := resp.Header.Get("Retry-After"); gotRetry != "300" {
		t.Fatalf("Retry-After = %q, want 300", gotRetry)
	}
	const markerPrefix = "[cliproxy-recovery:"
	idx := strings.Index(body, markerPrefix)
	if idx < 0 {
		t.Fatalf("missing recovery ticket on switchover 429: %s", body)
	}
	ticketID := body[idx+len(markerPrefix) : idx+len(markerPrefix)+16]
	recBefore, okBefore := rt.manager.Recovery(ticketID, now.Add(time.Minute))
	if !okBefore || recBefore.State != "waiting" || recBefore.RetryAt == nil || recBefore.RetryAt.UTC().Format(time.RFC3339) != wantSwitchAt {
		t.Fatalf("recovery ticket before switchover = %+v (ok=%v), want waiting until %s", recBefore, okBefore, wantSwitchAt)
	}
	recAt, okAt := rt.manager.Recovery(ticketID, now.Add(5*time.Minute))
	if !okAt || recAt.State != "available" {
		t.Fatalf("recovery ticket at switchover = %+v (ok=%v), want available", recAt, okAt)
	}

	// A brand-new unbound session starts immediately on healthy ag-2 without waiting.
	freshResp, freshBody := rt.agy(t, relayRequest{
		path: "/agy/brand-new/v1internal:generateContent",
		body: `{"model":"` + relayModel + `","request":{"labels":{"cascade_id":"22222222-2222-4222-8222-222222222222"}}}`,
	})
	if freshResp.StatusCode != http.StatusOK || !strings.Contains(freshBody, "ok from token-2") {
		t.Fatalf("fresh session: %d %s, want immediate 200 from token-2", freshResp.StatusCode, freshBody)
	}

	// Retrying session "one" after 2m reports remaining 3m (does not reset the timer).
	clockMu.Lock()
	curNow = now.Add(2 * time.Minute)
	clockMu.Unlock()

	respMid, bodyMid := rt.agy(t, generate)
	if respMid.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("mid-cooldown retry: %d %s, want 429", respMid.StatusCode, bodyMid)
	}
	if !strings.Contains(bodyMid, `"quotaResetTimeStamp":"`+wantSwitchAt+`"`) || !strings.Contains(bodyMid, `"quotaResetDelay":"180s"`) || !strings.Contains(bodyMid, "Resets in 3m0s.") {
		t.Fatalf("mid-cooldown 429 body did not keep original switchover deadline: %s", bodyMid)
	}

	// Once the 5m cooldown elapses, the next turn switches seamlessly to ag-2.
	clockMu.Lock()
	curNow = now.Add(5 * time.Minute)
	clockMu.Unlock()

	respAfter, bodyAfter := rt.agy(t, generate)
	if respAfter.StatusCode != http.StatusOK || !strings.Contains(bodyAfter, "ok from token-2") {
		t.Fatalf("post-cooldown call: %d %s, want 200 from token-2", respAfter.StatusCode, bodyAfter)
	}
}

func TestAntigravityRelaySwitchoverCooldownRespectsShorterBoundReset(t *testing.T) {
	const shortQuota429 = `{"error":{"code":429,"message":"Individual quota reached. Resets in 45s.","status":"RESOURCE_EXHAUSTED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"QUOTA_EXHAUSTED","domain":"cloudcode-pa.googleapis.com","metadata":{"model":"gemini-3-flash","quotaResetDelay":"45s"}},{"@type":"type.googleapis.com/google.rpc.RetryInfo","retryDelay":"45s"}]}}`
	var mu sync.Mutex
	exhaustToken1 := false
	upstream := newFakeCloudCode(t, func(w http.ResponseWriter, call upstreamCall) {
		mu.Lock()
		exhaust := exhaustToken1
		mu.Unlock()
		if exhaust && call.Token == "token-1" && strings.HasSuffix(call.Path, ":generateContent") {
			answer429For(shortQuota429, "token-1")(w, call)
			return
		}
		answerOK(w, call)
	})
	rt := newRelayFixture(t, upstream, relayFixtureOptions{
		credentials: []*auth.Auth{
			withPriority(relayCredential("ag-1", "one@example.com", "token-1"), "10"),
			relayCredential("ag-2", "two@example.com", "token-2"),
		},
		configure: func(cfg *proxyconfig.Config) {
			cfg.Antigravity.Relay.SwitchoverCooldown = "5m"
		},
	})
	generate := relayRequest{path: "/agy/short/v1internal:generateContent", body: `{"model":"` + relayModel + `","request":{}}`}
	if resp, body := rt.agy(t, generate); resp.StatusCode != http.StatusOK || !strings.Contains(body, "ok from token-1") {
		t.Fatalf("initial call: %d %s", resp.StatusCode, body)
	}
	mu.Lock()
	exhaustToken1 = true
	mu.Unlock()

	resp, body := rt.agy(t, generate)
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("short reset call: %d %s, want 429", resp.StatusCode, body)
	}
	// Bound account recovers in ~45s (< 5m switchover cooldown), so wait <= 46s instead of 300s.
	if strings.Contains(body, `"quotaResetDelay":"300s"`) || !strings.Contains(body, `"reason":"QUOTA_EXHAUSTED"`) {
		t.Fatalf("expected shorter bound reset (~45s) instead of 300s: %s", body)
	}
}

func TestAntigravityRelayAllExhaustedUsesEarliestPoolRecoveryTime(t *testing.T) {
	const twentyMin429 = `{"error":{"code":429,"message":"Individual quota reached. Resets in 20m0s.","status":"RESOURCE_EXHAUSTED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"QUOTA_EXHAUSTED","domain":"cloudcode-pa.googleapis.com","metadata":{"model":"gemini-3-flash","quotaResetDelay":"1200s"}},{"@type":"type.googleapis.com/google.rpc.RetryInfo","retryDelay":"1200s"}]}}`
	upstream := newFakeCloudCode(t, func(w http.ResponseWriter, call upstreamCall) {
		if !strings.HasSuffix(call.Path, ":generateContent") {
			answerOK(w, call)
			return
		}
		if call.Token == "token-1" {
			answer429For(twentyMin429, "token-1")(w, call)
			return
		}
		// token-2 reports a much longer 3h reset than token-1's 20m reset.
		answer429For(relayQuota429, "token-2")(w, call)
	})
	rt := newRelayFixture(t, upstream, relayFixtureOptions{
		credentials: []*auth.Auth{
			withPriority(relayCredential("ag-1", "one@example.com", "token-1"), "10"),
			relayCredential("ag-2", "two@example.com", "token-2"),
		},
		configure: func(cfg *proxyconfig.Config) {
			cfg.Routing.RecoveryNotifications = true
		},
	})

	resp, body := rt.agy(t, relayRequest{
		path: "/agy/pool/v1internal:generateContent",
		body: `{"model":"` + relayModel + `","request":{}}`,
	})
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("all-exhausted call: %d %s, want 429", resp.StatusCode, body)
	}
	// Response must report token-1's ~20m earliest recovery, not token-2's 3h reset.
	if strings.Contains(body, "3h0m0s") || strings.Contains(body, "10800s") {
		t.Fatalf("all-exhausted 429 leaked slower 3h reset instead of earliest 20m pool recovery: %s", body)
	}
	if !strings.Contains(body, `"reason":"QUOTA_EXHAUSTED"`) || !strings.Contains(body, "[cliproxy-recovery:") {
		t.Fatalf("all-exhausted 429 missing QUOTA_EXHAUSTED or recovery ticket: %s", body)
	}
	if gotRetry, errParse := time.ParseDuration(resp.Header.Get("Retry-After") + "s"); errParse != nil || gotRetry < 19*time.Minute || gotRetry > 21*time.Minute {
		t.Fatalf("Retry-After = %q, want ~20m", resp.Header.Get("Retry-After"))
	}
}

func TestAntigravityRelayControlPlaneSkipsExhaustedAccountAndFreshSessionSkipsSwitchover(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	weeklyReset := now.Add(112 * time.Hour)
	weeklyResetStr := weeklyReset.Format(time.RFC3339)
	claudeResetStr := now.Add(5 * time.Hour).Format(time.RFC3339)

	var mu sync.Mutex
	token1Exhausted := false
	token1ModelsFrac := "0.00040963417"
	upstream := newFakeCloudCode(t, func(w http.ResponseWriter, call upstreamCall) {
		mu.Lock()
		exhaust := token1Exhausted
		frac := token1ModelsFrac
		mu.Unlock()
		if call.Token == "token-1" && strings.HasSuffix(call.Path, ":fetchAvailableModels") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"models":{`+
				`"gemini-4-neon-xhigh":{"displayName":"Gemini 4 Neon (XHigh)","quotaInfo":{"remainingFraction":`+frac+`,"resetTime":"`+weeklyResetStr+`"}},`+
				`"gemini-4-neon-high":{"displayName":"Gemini 4 Neon (High)","quotaInfo":{"remainingFraction":`+frac+`,"resetTime":"`+weeklyResetStr+`"}},`+
				`"claude-opus-5-5-high":{"displayName":"Claude Opus 5.5 (High)","quotaInfo":{"remainingFraction":1,"resetTime":"`+claudeResetStr+`"}}`+
				`}}`)
			return
		}
		if call.Token == "token-1" && strings.HasSuffix(call.Path, ":retrieveUserQuotaSummary") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"groups":[{"displayName":"Gemini Models","buckets":[`+
				`{"bucketId":"gemini-weekly","window":"weekly","remainingFraction":`+frac+`,"resetTime":"`+weeklyResetStr+`"},`+
				`{"bucketId":"gemini-5h","window":"5h","remainingFraction":0.97,"resetTime":"`+now.Add(2*time.Hour).Format(time.RFC3339)+`"}`+
				`]}]}`)
			return
		}
		if exhaust && call.Token == "token-1" && strings.HasSuffix(call.Path, ":generateContent") {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, `{"error":{"code":429,"message":"Individual quota reached. Resets in 112h0m0s.","status":"RESOURCE_EXHAUSTED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"QUOTA_EXHAUSTED","domain":"cloudcode-pa.googleapis.com","metadata":{"model":"gemini-4-neon-xhigh","quotaResetDelay":"403200s","quotaResetTimeStamp":"`+weeklyResetStr+`"}},{"@type":"type.googleapis.com/google.rpc.RetryInfo","retryDelay":"403200s"}]}}`)
			return
		}
		answerOK(w, call)
	})

	rt := newRelayFixture(t, upstream, relayFixtureOptions{
		credentials: []*auth.Auth{
			relayCredential("ag-1", "one@example.com", "token-1"),
			relayCredential("ag-2", "two@example.com", "token-2"),
		},
		configure: func(cfg *proxyconfig.Config) {
			cfg.Routing.Strategy = "weighted-round-robin"
			cfg.Antigravity.Relay.SwitchoverCooldown = "5m"
		},
	})
	antigravityrelay.SetQuotaRecoveryCallback(rt.manager.ClearAntigravityModelQuotaCooldowns)
	t.Cleanup(func() { antigravityrelay.SetQuotaRecoveryCallback(nil) })

	// 1. Bind a control-plane-only session "cp-only" to ag-1 (and populate ag-1's 0.04% / "1%" quota snapshot)
	// before ag-1 hits quota. Because cp-only never ran a generate call on ag-1, it must NOT incur a 5m
	// switchover cooldown when its first generate call runs after ag-1 exhausts.
	var cpOnlySession string
	for i := 0; i < 6; i++ {
		inst := "probe-" + strconv.Itoa(i)
		before := len(upstream.snapshot())
		if resp, body := rt.agy(t, relayRequest{path: "/agy/" + inst + "/v1internal:fetchAvailableModels", body: `{}`}); resp.StatusCode != http.StatusOK {
			t.Fatalf("fetchAvailableModels %s: %d %s", inst, resp.StatusCode, body)
		}
		calls := upstream.snapshot()
		if calls[before].Token == "token-1" {
			cpOnlySession = inst
			if resp, body := rt.agy(t, relayRequest{path: "/agy/" + inst + "/v1internal:retrieveUserQuotaSummary", body: `{}`}); resp.StatusCode != http.StatusOK {
				t.Fatalf("retrieveUserQuotaSummary: %d %s", resp.StatusCode, body)
			}
			break
		}
	}
	if cpOnlySession == "" {
		t.Fatal("failed to bind a control-plane probe session to ag-1")
	}

	// 2. Bind an active session "active-1" that actually generates on ag-1, then exhaust ag-1 on gemini-4-neon-xhigh.
	var activeOn1 string
	for i := 0; i < 6; i++ {
		inst := "active-" + strconv.Itoa(i)
		before := len(upstream.snapshot())
		resp, body := rt.agy(t, relayRequest{
			path: "/agy/" + inst + "/v1internal:generateContent",
			body: `{"model":"gemini-4-neon-xhigh","request":{"labels":{"cascade_id":"33333333-3333-4333-8333-33333333333` + strconv.Itoa(i) + `"}}}`,
		})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("seed generate %s: %d %s", inst, resp.StatusCode, body)
		}
		if upstream.snapshot()[before].Token == "token-1" {
			activeOn1 = inst
			break
		}
	}
	if activeOn1 == "" {
		t.Fatal("failed to seed an active generate session on ag-1")
	}

	mu.Lock()
	token1Exhausted = true
	mu.Unlock()

	// active-1 hits 429 on ag-1 -> because active-1 DID generate on ag-1, switchover cooldown (5m) applies.
	resp, body := rt.agy(t, relayRequest{
		path: "/agy/" + activeOn1 + "/v1internal:generateContent",
		body: `{"model":"gemini-4-neon-xhigh","request":{"labels":{"cascade_id":"33333333-3333-4333-8333-333333333339"}}}`,
	})
	if resp.StatusCode != http.StatusTooManyRequests || !strings.Contains(body, "switching to another account after cooldown") {
		t.Fatalf("active session expected 5m switchover cooldown 429, got %d %s", resp.StatusCode, body)
	}

	// 3. Management quota endpoint now clamps ag-1's exhausted Gemini models and gemini-weekly bucket to 0,
	// while keeping gemini-5h (0.97) and claude-opus-5-5-high (1) intact.
	quotaJSON := rt.management(t, "/v8/management/antigravity/quota")
	if !strings.Contains(quotaJSON, `"model":"gemini-4-neon-xhigh","display_name":"Gemini 4 Neon (XHigh)","remaining_fraction":0`) {
		t.Fatalf("expected exhausted gemini-4-neon-xhigh clamped to 0 in quota view: %s", quotaJSON)
	}
	if !strings.Contains(quotaJSON, `"bucket_id":"gemini-weekly","display_name":"","window":"weekly","remaining_fraction":0`) {
		t.Fatalf("expected exhausted gemini-weekly clamped to 0 in quota view: %s", quotaJSON)
	}
	if !strings.Contains(quotaJSON, `"model":"claude-opus-5-5-high","display_name":"Claude Opus 5.5 (High)","remaining_fraction":1`) {
		t.Fatalf("expected claude-opus-5-5-high to remain 1 in quota view: %s", quotaJSON)
	}

	// 4. cp-only (bound ONLY via control-plane calls, never generated on ag-1) sends its first generateContent
	// for sibling model gemini-4-neon-high: must NOT hit ag-1 and must NOT enter 5m switchover cooldown!
	beforeCP := len(upstream.snapshot())
	respCP, bodyCP := rt.agy(t, relayRequest{
		path: "/agy/" + cpOnlySession + "/v1internal:generateContent",
		body: `{"model":"gemini-4-neon-high","request":{"labels":{"cascade_id":"44444444-4444-4444-8444-444444444444"}}}`,
	})
	if respCP.StatusCode != http.StatusOK || !strings.Contains(bodyCP, "ok from token-2") {
		t.Fatalf("control-plane-only session first generate = %d %s, want immediate 200 from token-2", respCP.StatusCode, bodyCP)
	}
	for _, call := range upstream.snapshot()[beforeCP:] {
		if call.Token == "token-1" {
			t.Fatalf("sibling model gemini-4-neon-high should not have been sent to exhausted token-1")
		}
	}

	// 5. Multiple brand-new agy sessions starting with userinfo + loadCodeAssist (model == "")
	// must NEVER bind to exhausted ag-1 and must all succeed immediately on ag-2.
	beforeFresh := len(upstream.snapshot())
	for i := 0; i < 6; i++ {
		inst := "fresh-" + strconv.Itoa(i)
		if r, b := rt.agy(t, relayRequest{method: http.MethodGet, path: "/agy/" + inst + "/oauth2/v2/userinfo"}); r.StatusCode != http.StatusOK {
			t.Fatalf("fresh %s userinfo: %d %s", inst, r.StatusCode, b)
		}
		if r, b := rt.agy(t, relayRequest{path: "/agy/" + inst + "/v1internal:loadCodeAssist", body: `{}`}); r.StatusCode != http.StatusOK {
			t.Fatalf("fresh %s loadCodeAssist: %d %s", inst, r.StatusCode, b)
		}
		if r, b := rt.agy(t, relayRequest{
			path: "/agy/" + inst + "/v1internal:generateContent",
			body: `{"model":"gemini-4-neon-xhigh","request":{"labels":{"cascade_id":"55555555-5555-4555-8555-55555555555` + strconv.Itoa(i) + `"}}}`,
		}); r.StatusCode != http.StatusOK || !strings.Contains(b, "ok from token-2") {
			t.Fatalf("fresh %s generateContent: %d %s, want 200 from token-2", inst, r.StatusCode, b)
		}
	}
	for _, call := range upstream.snapshot()[beforeFresh:] {
		if call.Token == "token-1" {
			t.Fatalf("fresh session control-plane or generate call routed to exhausted token-1: %+v", call)
		}
	}

	// 6. When ag-1's passive quota later rises strictly above 1% (0.25), both durable exhaustion and
	// in-memory cooldown clear immediately and ag-1 serves gemini-4-neon-xhigh again.
	mu.Lock()
	token1Exhausted = false
	token1ModelsFrac = "0.25"
	mu.Unlock()
	if r, b := rt.agy(t, relayRequest{path: "/agy/" + activeOn1 + "/v1internal:fetchAvailableModels", body: `{}`}); r.StatusCode != http.StatusOK {
		t.Fatalf("ag-1 recovery fetchAvailableModels: %d %s", r.StatusCode, b)
	}
	if r, b := rt.agy(t, relayRequest{
		path: "/agy/" + activeOn1 + "/v1internal:generateContent",
		body: `{"model":"gemini-4-neon-xhigh","request":{"labels":{"cascade_id":"33333333-3333-4333-8333-333333333339"}}}`,
	}); r.StatusCode != http.StatusOK || !strings.Contains(b, "ok from token-1") {
		t.Fatalf("recovered ag-1 generateContent: %d %s, want 200 from token-1", r.StatusCode, b)
	}
}

func TestAntigravityRelaySwitchoverCooldownSkipsIdleSessionsAndUsesRemainingGap(t *testing.T) {
	var mu sync.Mutex
	exhaustToken1 := false
	upstream := newFakeCloudCode(t, func(w http.ResponseWriter, call upstreamCall) {
		mu.Lock()
		exhaust := exhaustToken1
		mu.Unlock()
		if exhaust && call.Token == "token-1" && strings.HasSuffix(call.Path, ":generateContent") {
			answer429For(relayQuota429, "token-1")(w, call)
			return
		}
		answerOK(w, call)
	})
	rt := newRelayFixture(t, upstream, relayFixtureOptions{
		credentials: []*auth.Auth{
			withPriority(relayCredential("ag-1", "one@example.com", "token-1"), "10"),
			relayCredential("ag-2", "two@example.com", "token-2"),
		},
		configure: func(cfg *proxyconfig.Config) {
			cfg.Antigravity.Relay.SwitchoverCooldown = "5m"
		},
	})

	base := time.Now().UTC().Truncate(time.Second)
	var clockMu sync.Mutex
	curNow := base
	t.Cleanup(auth.SetPassthroughNowForTest(func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curNow
	}))
	setNow := func(ts time.Time) {
		clockMu.Lock()
		curNow = ts
		clockMu.Unlock()
	}

	canaryReq := relayRequest{
		path: "/agy/canary/v1internal:generateContent",
		body: `{"model":"` + relayModel + `","request":{"labels":{"cascade_id":"66666666-6666-4666-8666-666666666661"}}}`,
	}
	idleReq := relayRequest{
		path: "/agy/idle/v1internal:generateContent",
		body: `{"model":"` + relayModel + `","request":{"labels":{"cascade_id":"66666666-6666-4666-8666-666666666662"}}}`,
	}
	recentReq := relayRequest{
		path: "/agy/recent/v1internal:generateContent",
		body: `{"model":"` + relayModel + `","request":{"labels":{"cascade_id":"66666666-6666-4666-8666-666666666663"}}}`,
	}

	// Bind canary and idle to ag-1 at t=0.
	for _, req := range []relayRequest{canaryReq, idleReq} {
		if r, b := rt.agy(t, req); r.StatusCode != http.StatusOK || !strings.Contains(b, "ok from token-1") {
			t.Fatalf("seed %s: %d %s", req.path, r.StatusCode, b)
		}
	}

	// Bind recent to ag-1 at t=8m.
	setNow(base.Add(8 * time.Minute))
	if r, b := rt.agy(t, recentReq); r.StatusCode != http.StatusOK || !strings.Contains(b, "ok from token-1") {
		t.Fatalf("seed recent: %d %s", r.StatusCode, b)
	}

	// At t=10m, ag-1 exhausts quota.
	setNow(base.Add(10 * time.Minute))
	mu.Lock()
	exhaustToken1 = true
	mu.Unlock()

	// canary directly hit ag-1 upstream at t=10m -> gets full 5m cooldown until t=15m.
	rCanary, bCanary := rt.agy(t, canaryReq)
	if rCanary.StatusCode != http.StatusTooManyRequests || !strings.Contains(bCanary, `"quotaResetDelay":"300s"`) {
		t.Fatalf("canary 429 = %d %s, want 300s switchover cooldown", rCanary.StatusCode, bCanary)
	}

	// recent last generated at t=8m (2m ago) and did not touch ag-1 at t=10m -> waits only remaining 3m (until t=13m).
	beforeRecent := len(upstream.snapshot())
	rRecent, bRecent := rt.agy(t, recentReq)
	if rRecent.StatusCode != http.StatusTooManyRequests || !strings.Contains(bRecent, `"quotaResetDelay":"180s"`) {
		t.Fatalf("recent 429 = %d %s, want 180s remaining switchover cooldown", rRecent.StatusCode, bRecent)
	}
	if len(upstream.snapshot()) != beforeRecent {
		t.Fatal("recent session should not have called exhausted ag-1 upstream")
	}

	// idle last generated at t=0 (10m ago, > 5m cooldown) -> switches immediately to ag-2 with zero 429!
	beforeIdle := len(upstream.snapshot())
	rIdle, bIdle := rt.agy(t, idleReq)
	if rIdle.StatusCode != http.StatusOK || !strings.Contains(bIdle, "ok from token-2") {
		t.Fatalf("idle session = %d %s, want immediate 200 from token-2", rIdle.StatusCode, bIdle)
	}
	for _, call := range upstream.snapshot()[beforeIdle:] {
		if call.Token == "token-1" {
			t.Fatal("idle session should not have called exhausted ag-1 upstream")
		}
	}

	// At t=13m, recent switches to ag-2 while canary still has 2m left.
	setNow(base.Add(13 * time.Minute))
	if r, b := rt.agy(t, recentReq); r.StatusCode != http.StatusOK || !strings.Contains(b, "ok from token-2") {
		t.Fatalf("recent at t=13m = %d %s, want 200 from token-2", r.StatusCode, b)
	}
	if r, b := rt.agy(t, canaryReq); r.StatusCode != http.StatusTooManyRequests || !strings.Contains(b, `"quotaResetDelay":"120s"`) {
		t.Fatalf("canary at t=13m = %d %s, want 120s remaining", r.StatusCode, b)
	}

	// At t=15m, canary switches to ag-2.
	setNow(base.Add(15 * time.Minute))
	if r, b := rt.agy(t, canaryReq); r.StatusCode != http.StatusOK || !strings.Contains(b, "ok from token-2") {
		t.Fatalf("canary at t=15m = %d %s, want 200 from token-2", r.StatusCode, b)
	}
}

func TestAntigravityRelayGenericNotFoundDoesNotCoolDownOrRotate(t *testing.T) {
	const generic404 = `{"error":{"code":404,"message":"Requested entity was not found.","status":"NOT_FOUND"}}`
	var mu sync.Mutex
	failOnce := false
	upstream := newFakeCloudCode(t, func(w http.ResponseWriter, call upstreamCall) {
		if strings.HasSuffix(call.Path, ":streamGenerateContent") {
			mu.Lock()
			shouldFail := failOnce
			if shouldFail {
				failOnce = false
			}
			mu.Unlock()
			if shouldFail {
				w.Header().Set("Content-Type", "application/json; charset=UTF-8")
				w.WriteHeader(http.StatusNotFound)
				_, _ = io.WriteString(w, generic404)
				return
			}
		}
		answerOK(w, call)
	})
	rt := newRelayFixture(t, upstream, relayFixtureOptions{
		credentials: []*auth.Auth{
			withPriority(relayCredential("ag-1", "one@example.com", "token-1"), "10"),
			relayCredential("ag-2", "two@example.com", "token-2"),
		},
	})

	req := relayRequest{
		path: "/agy/notfound-session/v1internal:streamGenerateContent?alt=sse",
		body: `{"model":"gemini-4-neon-high","request":{"labels":{"cascade_id":"notfound-1"}}}`,
	}
	if r, b := rt.agy(t, req); r.StatusCode != http.StatusOK {
		t.Fatalf("initial call = %d %s, want 200", r.StatusCode, b)
	}
	if got := upstream.snapshot(); len(got) != 1 || got[0].Token != "token-1" {
		t.Fatalf("initial upstream calls = %+v, want single call on token-1", got)
	}

	// Upstream returns a generic Cloud Code 404 on ag-1. Relay must pass the 404
	// through without failing over to ag-2 or imposing a 12h cooldown on ag-1.
	mu.Lock()
	failOnce = true
	mu.Unlock()
	if r, b := rt.agy(t, req); r.StatusCode != http.StatusNotFound || !strings.Contains(b, "Requested entity was not found.") {
		t.Fatalf("generic 404 call = %d %s, want upstream 404 passthrough", r.StatusCode, b)
	}

	// agy's immediate retry must still land on healthy ag-1 and succeed.
	if r, b := rt.agy(t, req); r.StatusCode != http.StatusOK {
		t.Fatalf("retry after generic 404 = %d %s, want 200", r.StatusCode, b)
	}
	calls := upstream.snapshot()
	if len(calls) != 3 {
		t.Fatalf("upstream call count = %d, want 3", len(calls))
	}
	for _, call := range calls {
		if call.Token != "token-1" {
			t.Fatalf("generic 404 rotated session to %q, want every call to stay on token-1", call.Token)
		}
	}
}

func TestAntigravityRelaySiblingModelExhaustionRebindsSessionAffinity(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	weeklyReset := now.Add(72 * time.Hour)
	exhausted429 := fmt.Sprintf(`{"error":{"code":429,"message":"You have exhausted your capacity on this model. Your quota will reset after 72h0m0s.","status":"RESOURCE_EXHAUSTED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"QUOTA_EXHAUSTED","domain":"cloudcode-pa.googleapis.com","metadata":{"model":"gemini-4-neon-high","quotaResetDelay":"259200s","quotaResetTimeStamp":%q}},{"@type":"type.googleapis.com/google.rpc.RetryInfo","retryDelay":"259200s"}]}}`, weeklyReset.Format(time.RFC3339))

	var mu sync.Mutex
	exhaustToken1 := false
	upstream := newFakeCloudCode(t, func(w http.ResponseWriter, call upstreamCall) {
		if strings.HasSuffix(call.Path, ":streamGenerateContent") && call.Token == "token-1" {
			mu.Lock()
			ex := exhaustToken1
			mu.Unlock()
			if ex {
				answer429For(exhausted429, "token-1")(w, call)
				return
			}
		}
		answerOK(w, call)
	})
	rt := newRelayFixture(t, upstream, relayFixtureOptions{
		credentials: []*auth.Auth{
			withPriority(relayCredential("ag-1", "one@example.com", "token-1"), "10"),
			relayCredential("ag-2", "two@example.com", "token-2"),
		},
		configure: func(cfg *proxyconfig.Config) {
			cfg.Routing.SessionAffinity = true
			cfg.Routing.SessionAffinityRebindOn = "quota"
		},
	})

	// Bind session to ag-1 on gemini-4-neon-high.
	if r, b := rt.agy(t, relayRequest{
		path: "/agy/sibling-rebind/v1internal:streamGenerateContent?alt=sse",
		body: `{"model":"gemini-4-neon-high","request":{"labels":{"cascade_id":"sibling-1"}}}`,
	}); r.StatusCode != http.StatusOK {
		t.Fatalf("bind call = %d %s, want 200", r.StatusCode, b)
	}
	if got := upstream.snapshot(); len(got) != 1 || got[0].Token != "token-1" {
		t.Fatalf("bind call tokens = %+v, want token-1", got)
	}

	// Exhaust ag-1 via a separate session on gemini-4-neon-high so ag-1's
	// ModelStates only records gemini-4-neon-high while the durable relay bucket
	// marks sibling gemini-4-neon-xhigh exhausted too.
	mu.Lock()
	exhaustToken1 = true
	mu.Unlock()
	if r, b := rt.agy(t, relayRequest{
		path: "/agy/other-session/v1internal:streamGenerateContent?alt=sse",
		body: `{"model":"gemini-4-neon-high","request":{"labels":{"cascade_id":"sibling-other"}}}`,
	}); r.StatusCode != http.StatusOK {
		t.Fatalf("exhaust trigger = %d %s, want failover 200", r.StatusCode, b)
	}

	// Original session now sends a sibling model (gemini-4-neon-xhigh). It must
	// fail over AND rebind its session affinity to ag-2 so subsequent
	// control-plane calls (model == "") also go to ag-2 instead of staying stuck
	// on exhausted ag-1.
	beforeSibling := len(upstream.snapshot())
	if r, b := rt.agy(t, relayRequest{
		path: "/agy/sibling-rebind/v1internal:streamGenerateContent?alt=sse",
		body: `{"model":"gemini-4-neon-xhigh","request":{"labels":{"cascade_id":"sibling-1"}}}`,
	}); r.StatusCode != http.StatusOK {
		t.Fatalf("sibling failover = %d %s, want 200", r.StatusCode, b)
	}
	if got := upstream.snapshot()[beforeSibling:]; len(got) != 1 || got[0].Token != "token-2" {
		t.Fatalf("sibling failover tokens = %+v, want direct failover to token-2", got)
	}

	beforeControl := len(upstream.snapshot())
	if r, b := rt.agy(t, relayRequest{
		method: http.MethodGet,
		path:   "/agy/sibling-rebind/v1alpha:fetchConfig",
	}); r.StatusCode != http.StatusOK {
		t.Fatalf("post-rebind fetchConfig = %d %s, want 200", r.StatusCode, b)
	}
	calls := upstream.snapshot()[beforeControl:]
	if len(calls) != 1 || calls[0].Token != "token-2" {
		t.Fatalf("post-rebind fetchConfig tokens = %+v, want single call on rebound token-2", calls)
	}
}

func TestAntigravityRelay_FetchConfigCacheAndControlPlaneMetrics(t *testing.T) {
	upstream := newFakeCloudCode(t, func(w http.ResponseWriter, call upstreamCall) {
		if strings.HasSuffix(call.Path, ":fetchConfig") {
			w.Header().Set("Content-Type", "application/json; charset=UTF-8")
			_, _ = io.WriteString(w, `{"configVersion":"1","owner":"`+call.Token+`"}`)
			return
		}
		answerOK(w, call)
	})
	rt := newRelayFixture(t, upstream, relayFixtureOptions{
		credentials: []*auth.Auth{relayCredential("ag-1", "one@example.com", "token-1")},
	})

	for _, inst := range []string{"inst-a", "inst-b", "inst-c"} {
		resp, body := rt.agy(t, relayRequest{
			method: http.MethodGet,
			path:   "/agy/" + inst + "/v1alpha:fetchConfig",
		})
		if resp.StatusCode != http.StatusOK || body != `{"configVersion":"1","owner":"token-1"}` {
			t.Fatalf("%s fetchConfig = %d %q, want 200 cached config", inst, resp.StatusCode, body)
		}
	}
	if got := len(upstream.snapshot()); got != 1 {
		t.Fatalf("upstream fetchConfig calls across 3 instances = %d, want 1 (per-account cache hit)", got)
	}

	cred, ok := rt.manager.GetByID("ag-1")
	if !ok || cred == nil {
		t.Fatal("credential ag-1 missing")
	}
	if cred.Success != 0 || cred.Failed != 0 {
		t.Fatalf("inference counters after fetchConfig = (success=%d, failed=%d), want (0, 0)", cred.Success, cred.Failed)
	}
	if cred.ControlPlaneSuccess != 3 || cred.ControlPlaneFailed != 0 {
		t.Fatalf("control-plane counters after 3 fetchConfigs = (success=%d, failed=%d), want (3, 0)", cred.ControlPlaneSuccess, cred.ControlPlaneFailed)
	}
}

func TestAntigravityRelay_StartupModelHintURLRoutesStartupToTargetBucket(t *testing.T) {
	upstream := newFakeCloudCode(t, nil)
	rt := newRelayFixture(t, upstream, relayFixtureOptions{
		credentials: []*auth.Auth{
			relayCredential("ag-exhausted", "exhausted@example.com", "token-exhausted"),
			relayCredential("ag-soon", "soon@example.com", "token-soon"),
			relayCredential("ag-late", "late@example.com", "token-late"),
		},
	})
	rt.manager.SetSelector(auth.NewSessionAffinitySelectorWithConfig(auth.SessionAffinityConfig{
		Fallback: auth.NewClaudeWeeklyResetFirstSelector(&auth.RoundRobinSelector{}),
		TTL:      time.Hour,
	}))

	now := time.Now().UTC()
	exhausted := now.Add(24 * time.Hour).Format(time.RFC3339)
	soon := now.Add(48 * time.Hour).Format(time.RFC3339)
	late := now.Add(144 * time.Hour).Format(time.RFC3339)

	antigravityrelay.CaptureQuota("ag-exhausted", antigravityrelay.MethodRetrieveUserQuotaSummary, []byte(
		`{"groups":[{"displayName":"Gemini","buckets":[{"bucketId":"gemini-weekly","remainingFraction":0,"resetTime":"`+exhausted+`"}]},{"displayName":"Claude","buckets":[{"bucketId":"3p-weekly","remainingFraction":0,"resetTime":"`+exhausted+`"}]}]}`,
	))
	antigravityrelay.CaptureQuota("ag-soon", antigravityrelay.MethodRetrieveUserQuotaSummary, []byte(
		`{"groups":[{"displayName":"Gemini","buckets":[{"bucketId":"gemini-weekly","remainingFraction":0,"resetTime":"`+soon+`"}]},{"displayName":"Claude","buckets":[{"bucketId":"3p-weekly","remainingFraction":0.74,"resetTime":"`+soon+`"}]}]}`,
	))
	antigravityrelay.CaptureQuota("ag-late", antigravityrelay.MethodRetrieveUserQuotaSummary, []byte(
		`{"groups":[{"displayName":"Gemini","buckets":[{"bucketId":"gemini-weekly","remainingFraction":0.5,"resetTime":"`+late+`"}]},{"displayName":"Claude","buckets":[{"bucketId":"3p-weekly","remainingFraction":0.82,"resetTime":"`+late+`"}]}]}`,
	))

	// Invalid model path segment must be rejected with 404.
	if resp, _ := rt.agy(t, relayRequest{
		method: http.MethodGet,
		path:   "/agy/hint-bad/model/bad$model/oauth2/v2/userinfo",
	}); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("invalid model segment status = %d, want 404", resp.StatusCode)
	}

	// Startup control-plane calls targeting claude-opus-5-5 select ag-soon immediately
	// (despite ag-soon's Gemini bucket being exhausted) and stay on ag-soon for Turn 1.
	for _, call := range []relayRequest{
		{method: http.MethodGet, path: "/agy/hint-claude/model/claude-opus-5-5/oauth2/v2/userinfo"},
		{method: http.MethodPost, path: "/agy/hint-claude/model/claude-opus-5-5/v1internal:loadCodeAssist", body: `{}`},
		{method: http.MethodGet, path: "/agy/hint-claude/model/claude-opus-5-5/v1alpha:fetchConfig"},
		{method: http.MethodPost, path: "/agy/hint-claude/model/claude-opus-5-5/v1internal:streamGenerateContent?alt=sse", body: `{"model":"claude-opus-5-5-high","request":{"contents":[]}}`},
	} {
		resp, body := rt.agy(t, call)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s %s = %d %s, want 200", call.method, call.path, resp.StatusCode, body)
		}
	}
	for idx, tok := range upstream.tokens() {
		if tok != "token-soon" {
			t.Fatalf("claude startup call[%d] used token %q, want token-soon (all tokens=%v)", idx, tok, upstream.tokens())
		}
	}

	// A second instance targeting gemini-4-neon selects ag-late immediately on userinfo
	// because ag-soon's Gemini bucket is exhausted.
	beforeGemini := len(upstream.snapshot())
	if resp, body := rt.agy(t, relayRequest{
		method: http.MethodGet,
		path:   "/agy/hint-gemini/model/gemini-4-neon/oauth2/v2/userinfo",
	}); resp.StatusCode != http.StatusOK {
		t.Fatalf("gemini userinfo = %d %s, want 200", resp.StatusCode, body)
	}
	geminiCalls := upstream.snapshot()[beforeGemini:]
	if len(geminiCalls) != 1 || geminiCalls[0].Token != "token-late" {
		t.Fatalf("gemini startup userinfo = %+v, want token-late", geminiCalls)
	}
}

func TestAntigravityRelay_SoftAccountAffinityURLAndOrderInsensitiveModelAndDiscovery(t *testing.T) {
	upstream := newFakeCloudCode(t, func(w http.ResponseWriter, call upstreamCall) {
		switch {
		case strings.HasSuffix(call.Path, ":fetchConfig"):
			w.Header().Set("Content-Type", "application/json; charset=UTF-8")
			_, _ = io.WriteString(w, `{"configVersion":"1","owner":"`+call.Token+`"}`)
		case strings.HasSuffix(call.Path, "/userinfo"):
			w.Header().Set("Content-Type", "application/json; charset=UTF-8")
			email := map[string]string{"token-1": "one@example.com", "token-2": "two+tag@example.com"}[call.Token]
			_, _ = io.WriteString(w, `{"email":"`+email+`"}`)
		default:
			answerOK(w, call)
		}
	})
	disabledCred := relayCredential("ag-disabled", "disabled@example.com", "token-disabled")
	disabledCred.Disabled = true
	disabledCred.Status = auth.StatusDisabled
	rt := newRelayFixture(t, upstream, relayFixtureOptions{
		credentials: []*auth.Auth{
			withPriority(relayCredential("ag-1", "one@example.com", "token-1"), "10"),
			relayCredential("ag-2", "two+tag@example.com", "token-2"),
			disabledCred,
		},
	})

	// 1. Unpreferred parent session binds to highest-priority ag-1 and exposes X-CLIProxy-Auth-ID on every call.
	respParent, bodyParent := rt.agy(t, relayRequest{
		path: "/agy/parent-inst/v1internal:generateContent",
		body: `{"model":"` + relayModel + `","request":{"labels":{"cascade_id":"77777777-7777-4777-8777-777777777771"}}}`,
	})
	if respParent.StatusCode != http.StatusOK || !strings.Contains(bodyParent, "ok from token-1") {
		t.Fatalf("parent generate = %d %s, want 200 from token-1", respParent.StatusCode, bodyParent)
	}
	if got := respParent.Header.Get("X-CLIProxy-Auth-ID"); got != "ag-1" {
		t.Fatalf("parent X-CLIProxy-Auth-ID = %q, want ag-1", got)
	}

	// 2. Discovery via GET /agy/<instance>/status makes zero upstream calls and returns bound auth metadata.
	beforeStatus := len(upstream.snapshot())
	respStatus, bodyStatus := rt.agy(t, relayRequest{
		method:    http.MethodGet,
		path:      "/agy/parent-inst/status",
		userAgent: "t3-code/1.0",
	})
	if respStatus.StatusCode != http.StatusOK {
		t.Fatalf("status = %d %s, want 200", respStatus.StatusCode, bodyStatus)
	}
	if got := respStatus.Header.Get("X-CLIProxy-Auth-ID"); got != "ag-1" {
		t.Fatalf("status X-CLIProxy-Auth-ID = %q, want ag-1", got)
	}
	if len(upstream.snapshot()) != beforeStatus {
		t.Fatalf("status endpoint made %d upstream calls, want 0", len(upstream.snapshot())-beforeStatus)
	}
	var statusPayload struct {
		Instance   string `json:"instance"`
		Bound      bool   `json:"bound"`
		AuthID     string `json:"auth_id"`
		AuthIndex  string `json:"auth_index"`
		AuthName   string `json:"auth_name"`
		Email      string `json:"email"`
		LastUsedAt string `json:"last_used_at"`
		ExpiresAt  string `json:"expires_at"`
	}
	if err := json.Unmarshal([]byte(bodyStatus), &statusPayload); err != nil {
		t.Fatalf("decode status JSON %q: %v", bodyStatus, err)
	}
	if !statusPayload.Bound || statusPayload.Instance != "parent-inst" || statusPayload.AuthID != "ag-1" || statusPayload.Email != "one@example.com" || statusPayload.AuthIndex == "" {
		t.Fatalf("status payload = %+v, want bound ag-1", statusPayload)
	}

	// 2b. Discovery via ?cascade_id= works even when caller doesn't know the parent instance UUID.
	respCascade, bodyCascade := rt.agy(t, relayRequest{
		method:    http.MethodGet,
		path:      "/agy/_/status?cascade_id=77777777-7777-4777-8777-777777777771",
		userAgent: "t3-code/1.0",
	})
	if respCascade.StatusCode != http.StatusOK || !strings.Contains(bodyCascade, `"auth_id":"ag-1"`) || respCascade.Header.Get("X-CLIProxy-Auth-ID") != "ag-1" {
		t.Fatalf("cascade status = %d header=%q body=%s, want bound ag-1", respCascade.StatusCode, respCascade.Header.Get("X-CLIProxy-Auth-ID"), bodyCascade)
	}

	// 2c. Unbound instance (even with /account/<acct> in URL) returns bound=false with zero upstream calls.
	respUnbound, bodyUnbound := rt.agy(t, relayRequest{
		method:    http.MethodGet,
		path:      "/agy/never-seen/account/ag-2/status",
		userAgent: "t3-code/1.0",
	})
	if respUnbound.StatusCode != http.StatusOK || !strings.Contains(bodyUnbound, `"bound":false`) || respUnbound.Header.Get("X-CLIProxy-Auth-ID") != "" {
		t.Fatalf("unbound status = %d header=%q body=%s, want bound=false", respUnbound.StatusCode, respUnbound.Header.Get("X-CLIProxy-Auth-ID"), bodyUnbound)
	}
	if len(upstream.snapshot()) != beforeStatus {
		t.Fatalf("status checks made upstream calls: %d", len(upstream.snapshot())-beforeStatus)
	}

	// 3. URL soft account affinity works by auth ID, raw email, percent-encoded email, and order-insensitive with /model/<model>.
	preferredCases := []struct {
		name     string
		req      relayRequest
		wantAuth string
		wantTok  string
	}{
		{
			name:     "account by auth ID",
			req:      relayRequest{path: "/agy/fork-1/account/ag-2/v1internal:generateContent", body: `{"model":"` + relayModel + `"}`},
			wantAuth: "ag-2",
			wantTok:  "token-2",
		},
		{
			name:     "account by raw email case-insensitive",
			req:      relayRequest{path: "/agy/fork-2/account/TWO+TAG@EXAMPLE.COM/v1internal:generateContent", body: `{"model":"` + relayModel + `"}`},
			wantAuth: "ag-2",
			wantTok:  "token-2",
		},
		{
			name:     "account by percent-encoded email",
			req:      relayRequest{path: "/agy/fork-3/account/two%2Btag%40example.com/v1internal:streamGenerateContent?alt=sse", body: `{"model":"` + relayModel + `"}`},
			wantAuth: "ag-2",
			wantTok:  "token-2",
		},
		{
			name:     "account then model order",
			req:      relayRequest{method: http.MethodGet, path: "/agy/fork-4/account/ag-2/model/claude-opus-5-5/oauth2/v2/userinfo", userAgent: "Go-http-client/1.1"},
			wantAuth: "ag-2",
			wantTok:  "token-2",
		},
		{
			name:     "model then account order",
			req:      relayRequest{method: http.MethodGet, path: "/agy/fork-5/model/claude-opus-5-5/account/two%2Btag%40example.com/v1alpha:fetchConfig"},
			wantAuth: "ag-2",
			wantTok:  "token-2",
		},
		{
			name:     "cached fetchConfig still emits X-CLIProxy-Auth-ID",
			req:      relayRequest{method: http.MethodGet, path: "/agy/fork-6/account/ag-2/v1alpha:fetchConfig"},
			wantAuth: "ag-2",
			wantTok:  "", // served from per-account control cache
		},
	}
	for _, tc := range preferredCases {
		t.Run(tc.name, func(t *testing.T) {
			before := len(upstream.snapshot())
			resp, body := rt.agy(t, tc.req)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("%s: status = %d body=%s, want 200", tc.name, resp.StatusCode, body)
			}
			if got := resp.Header.Get("X-CLIProxy-Auth-ID"); got != tc.wantAuth {
				t.Fatalf("%s: X-CLIProxy-Auth-ID = %q, want %q", tc.name, got, tc.wantAuth)
			}
			if tc.req.method == http.MethodGet && strings.HasSuffix(tc.req.path, "/userinfo") {
				if body != `{"email":"two+tag@example.com"}` {
					t.Fatalf("userinfo body modified = %q, want upstream body unchanged", body)
				}
			}
			newCalls := upstream.snapshot()[before:]
			if tc.wantTok == "" {
				if len(newCalls) != 0 {
					t.Fatalf("%s: expected cache hit (0 upstream calls), got %d", tc.name, len(newCalls))
				}
				return
			}
			if len(newCalls) != 1 || newCalls[0].Token != tc.wantTok {
				t.Fatalf("%s: upstream calls = %+v, want single call on %s", tc.name, newCalls, tc.wantTok)
			}
		})
	}

	// 4. Both X-CLIProxy-Preferred-Account and X-CLIProxy-Pin-Account headers work on relay and never leak upstream.
	for _, hdrName := range []string{"X-CLIProxy-Preferred-Account", "X-CLIProxy-Pin-Account"} {
		beforeHdr := len(upstream.snapshot())
		respHdr, _ := rt.agy(t, relayRequest{
			path:   "/agy/fork-hdr-" + strings.ToLower(hdrName) + "/v1internal:generateContent",
			body:   `{"model":"` + relayModel + `"}`,
			header: http.Header{hdrName: {"ag-2"}},
		})
		if respHdr.StatusCode != http.StatusOK || respHdr.Header.Get("X-CLIProxy-Auth-ID") != "ag-2" {
			t.Fatalf("%s = %d auth=%q, want 200 ag-2", hdrName, respHdr.StatusCode, respHdr.Header.Get("X-CLIProxy-Auth-ID"))
		}
		hdrCalls := upstream.snapshot()[beforeHdr:]
		if len(hdrCalls) != 1 || hdrCalls[0].Token != "token-2" {
			t.Fatalf("%s upstream calls = %+v, want token-2", hdrName, hdrCalls)
		}
		if leaked := hdrCalls[0].Header.Get(hdrName); leaked != "" {
			t.Fatalf("%s leaked upstream: %q", hdrName, leaked)
		}
	}

	// 5. Soft fallback cases: unknown account and disabled account fall back cleanly to healthy ag-1 (200, NOT 403/404!).
	// Malformed URL syntax still returns 404 without calling upstream.
	beforeSyntax := len(upstream.snapshot())
	if resp, _ := rt.agy(t, relayRequest{path: "/agy/bad-1/account/bad$acct/v1internal:loadCodeAssist", body: `{}`}); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("invalid account syntax = %d, want 404", resp.StatusCode)
	}
	if len(upstream.snapshot()) != beforeSyntax {
		t.Fatalf("invalid syntax reached upstream")
	}

	for _, tc := range []struct {
		name string
		path string
	}{
		{name: "unknown account falls back", path: "/agy/soft-unknown/account/nobody@example.com/v1internal:generateContent"},
		{name: "disabled account falls back", path: "/agy/soft-disabled/account/ag-disabled/v1internal:generateContent"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, body := rt.agy(t, relayRequest{path: tc.path, body: `{"model":"` + relayModel + `"}`})
			if resp.StatusCode != http.StatusOK || !strings.Contains(body, "ok from token-1") {
				t.Fatalf("%s = %d %s, want 200 fallback on token-1", tc.name, resp.StatusCode, body)
			}
			if got := resp.Header.Get("X-CLIProxy-Auth-ID"); got != "ag-1" {
				t.Fatalf("%s X-CLIProxy-Auth-ID = %q, want ag-1", tc.name, got)
			}
		})
	}
}

func TestAntigravityRelay_SoftAccountAffinitySwitchesOverOn429CooldownAndReportsActualAccount(t *testing.T) {
	const shortQuota429 = `{"error":{"code":429,"message":"You have exhausted your capacity on this model. Your quota will reset after 30s.","status":"RESOURCE_EXHAUSTED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"QUOTA_EXHAUSTED","domain":"cloudcode-pa.googleapis.com","metadata":{"model":"gemini-3-flash","quotaResetDelay":"30s"}},{"@type":"type.googleapis.com/google.rpc.RetryInfo","retryDelay":"30s"}]}}`
	upstream := newFakeCloudCode(t, func(w http.ResponseWriter, call upstreamCall) {
		if strings.HasSuffix(call.Path, ":generateContent") || strings.HasSuffix(call.Path, ":streamGenerateContent") {
			if call.Token == "token-1" {
				answer429For(relayQuota429, "token-1")(w, call)
				return
			}
		}
		answerOK(w, call)
	})
	rt := newRelayFixture(t, upstream, relayFixtureOptions{
		credentials: []*auth.Auth{
			relayCredential("ag-1", "one@example.com", "token-1"),
			relayCredential("ag-2", "two@example.com", "token-2"),
		},
		configure: func(cfg *proxyconfig.Config) {
			cfg.Routing.RecoveryNotifications = true
		},
	})

	// 1. Soft-preferred request to ag-1 hits live upstream 429 (3h reset); relay MUST switch over to healthy ag-2,
	// return 200, report actual serving account ag-2 in X-CLIProxy-Auth-ID, and report ag-2 in /status.
	forkReq := relayRequest{
		path: "/agy/fork-soft/account/ag-1/v1internal:generateContent",
		body: `{"model":"` + relayModel + `","request":{}}`,
	}
	resp1, body1 := rt.agy(t, forkReq)
	if resp1.StatusCode != http.StatusOK || !strings.Contains(body1, "ok from token-2") {
		t.Fatalf("first soft-affinity 429 switchover = %d %s, want 200 on token-2", resp1.StatusCode, body1)
	}
	if got := resp1.Header.Get("X-CLIProxy-Auth-ID"); got != "ag-2" {
		t.Fatalf("switchover X-CLIProxy-Auth-ID = %q, want ag-2", got)
	}
	if got := upstream.tokens(); strings.Join(got, ",") != "token-1,token-2" {
		t.Fatalf("upstream tokens = %v, want [token-1 token-2]", got)
	}

	// Status check on the fork URL reports the ACTUAL switched-over account (ag-2), not the URL hint (ag-1).
	respStatus, bodyStatus := rt.agy(t, relayRequest{
		method:    http.MethodGet,
		path:      "/agy/fork-soft/account/ag-1/status",
		userAgent: "t3-code/1.0",
	})
	if respStatus.StatusCode != http.StatusOK || !strings.Contains(bodyStatus, `"auth_id":"ag-2"`) || respStatus.Header.Get("X-CLIProxy-Auth-ID") != "ag-2" {
		t.Fatalf("post-switchover status = %d header=%q body=%s, want bound ag-2", respStatus.StatusCode, respStatus.Header.Get("X-CLIProxy-Auth-ID"), bodyStatus)
	}

	// 2. A fresh fork preferring cooling ag-1 skips ag-1 immediately (zero upstream calls to token-1) and serves on ag-2.
	beforeSecond := len(upstream.snapshot())
	resp2, body2 := rt.agy(t, relayRequest{
		path: "/agy/fork-soft-2/account/one@example.com/model/gemini-3-flash/v1internal:streamGenerateContent?alt=sse",
		body: `{"model":"` + relayModel + `","request":{}}`,
	})
	if resp2.StatusCode != http.StatusOK || !strings.Contains(body2, `"text":"ok"`) {
		t.Fatalf("cooling preferred second fork = %d %s, want 200 SSE", resp2.StatusCode, body2)
	}
	if got := resp2.Header.Get("X-CLIProxy-Auth-ID"); got != "ag-2" {
		t.Fatalf("cooling preferred second fork X-CLIProxy-Auth-ID = %q, want ag-2", got)
	}
	secondCalls := upstream.snapshot()[beforeSecond:]
	if len(secondCalls) != 1 || secondCalls[0].Token != "token-2" {
		t.Fatalf("cooling preferred second fork upstream calls = %+v, want only token-2", secondCalls)
	}

	// 3. Even after ag-1 recovers, fork-soft (already bound to ag-2) stays on ag-2 (no mid-session flapping),
	// whereas a brand-new fork-soft-3 preferring ag-1 routes to recovered ag-1.
	if _, _, err := rt.manager.ResetQuota(context.Background(), "ag-1"); err != nil {
		t.Fatal(err)
	}
	upstream.mu.Lock()
	upstream.answer = answerOK
	upstream.mu.Unlock()

	respStable, bodyStable := rt.agy(t, forkReq)
	if respStable.StatusCode != http.StatusOK || !strings.Contains(bodyStable, "ok from token-2") || respStable.Header.Get("X-CLIProxy-Auth-ID") != "ag-2" {
		t.Fatalf("fork-soft post-recovery stability = %d auth=%q body=%s, want ag-2", respStable.StatusCode, respStable.Header.Get("X-CLIProxy-Auth-ID"), bodyStable)
	}
	respFresh, bodyFresh := rt.agy(t, relayRequest{
		path: "/agy/fork-soft-3/account/ag-1/v1internal:generateContent",
		body: `{"model":"` + relayModel + `","request":{}}`,
	})
	if respFresh.StatusCode != http.StatusOK || !strings.Contains(bodyFresh, "ok from token-1") || respFresh.Header.Get("X-CLIProxy-Auth-ID") != "ag-1" {
		t.Fatalf("fresh fork after ag-1 recovery = %d auth=%q body=%s, want ag-1", respFresh.StatusCode, respFresh.Header.Get("X-CLIProxy-Auth-ID"), bodyFresh)
	}

	// 4. When EVERY credential is exhausted (ag-1 3h, ag-2 30s), normal pool-wide 429 + earliest reset + recovery ticket apply.
	upstream.mu.Lock()
	upstream.answer = func(w http.ResponseWriter, call upstreamCall) {
		if strings.HasSuffix(call.Path, ":generateContent") {
			if call.Token == "token-2" {
				answer429For(shortQuota429, "token-2")(w, call)
				return
			}
			if call.Token == "token-1" {
				answer429For(relayQuota429, "token-1")(w, call)
				return
			}
		}
		answerOK(w, call)
	}
	upstream.mu.Unlock()

	respExhausted, bodyExhausted := rt.agy(t, relayRequest{
		path: "/agy/fork-all-cool/account/ag-1/v1internal:generateContent",
		body: `{"model":"` + relayModel + `","request":{}}`,
	})
	if respExhausted.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("all-exhausted soft-affinity = %d %s, want 429", respExhausted.StatusCode, bodyExhausted)
	}
	if !strings.Contains(bodyExhausted, "[cliproxy-recovery:") {
		t.Fatalf("all-exhausted soft-affinity missing recovery marker: %s", bodyExhausted)
	}
}

func TestAntigravityRelay_ModelHintPreventsAuxiliaryFlashLiteFreeTierPingPong(t *testing.T) {
	upstream := newFakeCloudCode(t, nil)
	rt := newRelayFixture(t, upstream, relayFixtureOptions{
		credentials: []*auth.Auth{
			relayCredential("ag-paid", "paid@example.com", "token-paid"),
			relayCredential("ag-free", "free@example.com", "token-free"),
		},
	})
	weeklySel := auth.NewClaudeWeeklyResetFirstSelector(&auth.RoundRobinSelector{})
	affinity := auth.NewSessionAffinitySelectorWithConfig(auth.SessionAffinityConfig{
		Fallback: weeklySel,
		TTL:      time.Hour,
	})
	t.Cleanup(affinity.Stop)
	rt.manager.SetSelector(affinity)

	now := time.Now().UTC()
	r24 := now.Add(24 * time.Hour).Format(time.RFC3339)
	r100 := now.Add(100 * time.Hour).Format(time.RFC3339)
	r5h := now.Add(4 * time.Hour).Format(time.RFC3339)

	antigravityrelay.CaptureQuota("ag-paid", antigravityrelay.MethodLoadCodeAssist, []byte(`{"paidTier":{"id":"g1-pro-tier"}}`))
	antigravityrelay.CaptureQuota("ag-paid", antigravityrelay.MethodFetchAvailableModels, []byte(
		`{"models":{"gemini-4-neon-high":{"quotaInfo":{"remainingFraction":0.9,"resetTime":"`+r24+`"}},"gemini-3.5-flash-lite":{"quotaInfo":{"remainingFraction":0.9,"resetTime":"`+r24+`"}}}}`,
	))
	antigravityrelay.CaptureQuota("ag-paid", antigravityrelay.MethodRetrieveUserQuotaSummary, []byte(
		`{"groups":[{"displayName":"Gemini","buckets":[{"bucketId":"gemini-weekly","remainingFraction":0.9,"resetTime":"`+r24+`"},{"bucketId":"gemini-5h","remainingFraction":0.9,"resetTime":"`+r5h+`"}]}]}`,
	))

	antigravityrelay.CaptureQuota("ag-free", antigravityrelay.MethodLoadCodeAssist, []byte(`{"currentTier":{"id":"free-tier"}}`))
	antigravityrelay.CaptureQuota("ag-free", antigravityrelay.MethodFetchAvailableModels, []byte(
		`{"models":{"gemini-3.5-flash-lite":{"quotaInfo":{"remainingFraction":0.9,"resetTime":"`+r100+`"}}}}`,
	))
	antigravityrelay.CaptureQuota("ag-free", antigravityrelay.MethodRetrieveUserQuotaSummary, []byte(
		`{"groups":[{"displayName":"Gemini","buckets":[{"bucketId":"gemini-weekly","remainingFraction":0.9,"resetTime":"`+r100+`"},{"bucketId":"gemini-5h","remainingFraction":1.0}]}]}`,
	))

	// 1. Startup on /agy/<inst>/model/gemini-4-neon/... binds to ag-paid.
	respStart, bodyStart := rt.agy(t, relayRequest{
		path: "/agy/inst-hint-free-guard/model/gemini-4-neon/v1internal:loadCodeAssist",
		body: `{"metadata":{"ideType":"ANTIGRAVITY"}}`,
	})
	if respStart.StatusCode != http.StatusOK || respStart.Header.Get("X-CLIProxy-Auth-ID") != "ag-paid" {
		t.Fatalf("startup = %d auth=%q body=%s, want 200 ag-paid", respStart.StatusCode, respStart.Header.Get("X-CLIProxy-Auth-ID"), bodyStart)
	}

	// 2. Pre-gen auxiliary flash-lite call on the same /model/gemini-4-neon URL
	// must keep the startup model hint and stay on ag-paid (no free-tier hijack).
	respAux, bodyAux := rt.agy(t, relayRequest{
		path: "/agy/inst-hint-free-guard/model/gemini-4-neon/v1internal:streamGenerateContent?alt=sse",
		body: `{"model":"gemini-3.5-flash-lite","request":{}}`,
	})
	if respAux.StatusCode != http.StatusOK || respAux.Header.Get("X-CLIProxy-Auth-ID") != "ag-paid" {
		t.Fatalf("auxiliary flash-lite = %d auth=%q body=%s, want 200 ag-paid", respAux.StatusCode, respAux.Header.Get("X-CLIProxy-Auth-ID"), bodyAux)
	}

	// 3. Primary Turn 1 lands directly on ag-paid as well.
	respPrimary, bodyPrimary := rt.agy(t, relayRequest{
		path: "/agy/inst-hint-free-guard/model/gemini-4-neon/v1internal:streamGenerateContent?alt=sse",
		body: `{"model":"gemini-4-neon-high","request":{}}`,
	})
	if respPrimary.StatusCode != http.StatusOK || respPrimary.Header.Get("X-CLIProxy-Auth-ID") != "ag-paid" {
		t.Fatalf("primary Turn 1 = %d auth=%q body=%s, want 200 ag-paid", respPrimary.StatusCode, respPrimary.Header.Get("X-CLIProxy-Auth-ID"), bodyPrimary)
	}
	if got := upstream.tokens(); strings.Join(got, ",") != "token-paid,token-paid,token-paid" {
		t.Fatalf("upstream tokens = %v, want all three calls on token-paid", got)
	}
}

type relayResultBodyCheckHook struct {
	auth.NoopHook
	mu         sync.Mutex
	results    []auth.Result
	recordedCh chan auth.Result
}

func (h *relayResultBodyCheckHook) OnResult(_ context.Context, res auth.Result) {
	h.mu.Lock()
	h.results = append(h.results, res)
	h.mu.Unlock()
	select {
	case h.recordedCh <- res:
	default:
	}
}

func TestAntigravityRelayStreamReleasesRequestBodyAfter200WhilePreservingBindingsAndRetries(t *testing.T) {
	antigravityrelay.ResetIsolationForTest()
	t.Cleanup(antigravityrelay.ResetIsolationForTest)

	const (
		cascadeID     = "11111111-2222-4333-8444-555555555555"
		rootCascadeID = "22222222-3333-4444-8555-666666666666"
		sessionID     = "sess-release-test-123"
	)
	largePrompt := strings.Repeat("Z", 128<<10)
	reqBody := `{"model":"` + relayModel + `","request":{"contents":[{"role":"user","parts":[{"text":"` + largePrompt + `"}]}],"sessionId":"` + sessionID + `","labels":{"cascade_id":"` + cascadeID + `","root_cascade_id":"` + rootCascadeID + `"}}}`

	chunk1Sent := make(chan struct{})
	finishStream := make(chan struct{})
	var auth2Body atomic.Value

	upstream := newFakeCloudCode(t, func(w http.ResponseWriter, call upstreamCall) {
		if call.Token == "token-1" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, `{"error":{"code":500,"status":"INTERNAL","message":"transient upstream 500"}}`)
			return
		}
		auth2Body.Store(call.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "data: {\"response\":{\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"part1\"}]}}]}}\n\n")
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
		close(chunk1Sent)
		<-finishStream
		_, _ = io.WriteString(w, "data: {\"response\":{\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"part2\"}]},\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"promptTokenCount\":20,\"candidatesTokenCount\":10,\"totalTokenCount\":30}}}\n\n")
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
	})

	rt := newRelayFixture(t, upstream, relayFixtureOptions{
		credentials: []*auth.Auth{
			relayCredential("ag-1", "a1@example.com", "token-1"),
			relayCredential("ag-2", "a2@example.com", "token-2"),
		},
	})

	hook := &relayResultBodyCheckHook{recordedCh: make(chan auth.Result, 4)}
	unhook := rt.manager.AddHook(hook)
	t.Cleanup(unhook)

	req, errReq := http.NewRequest(http.MethodPost, rt.proxy.URL+"/agy/inst-body-release/v1internal:streamGenerateContent?alt=sse", strings.NewReader(reqBody))
	if errReq != nil {
		t.Fatal(errReq)
	}
	req.Header.Set("Authorization", "Bearer "+relayToken)
	req.Header.Set("User-Agent", relayUA165)
	req.Header.Set("Content-Type", "application/json")

	resp, errDo := http.DefaultClient.Do(req)
	if errDo != nil {
		t.Fatalf("stream request failed: %v", errDo)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		rawErr, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, want 200; body=%s", resp.StatusCode, string(rawErr))
	}

	// Wait until chunk 1 has been sent by Auth 2 and read by the client.
	select {
	case <-chunk1Sent:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for Auth 2 chunk 1")
	}
	reader := bufio.NewReader(resp.Body)
	firstLine, errRead := reader.ReadString('\n')
	if errRead != nil || !strings.Contains(firstLine, "part1") {
		t.Fatalf("first streamed line = %q err=%v, want part1", firstLine, errRead)
	}

	// Verify Auth 2 received the full original request body after Auth 1 failed with 500.
	gotAuth2Body, _ := auth2Body.Load().(string)
	if !strings.Contains(gotAuth2Body, largePrompt) {
		t.Fatalf("Auth 2 retry did not receive full request body (len=%d)", len(gotAuth2Body))
	}

	// Release stream EOF and drain to completion.
	close(finishStream)
	rest, errRest := io.ReadAll(reader)
	if errRest != nil {
		t.Fatalf("drain stream remainder: %v", errRest)
	}
	if !strings.Contains(string(rest), "part2") {
		t.Fatalf("missing part2 in stream remainder: %q", string(rest))
	}

	// Wait for the successful streaming Result hook for ag-2 and verify that
	// opts.Passthrough.Body was already nil while cached IDs were preserved.
	var successRes *auth.Result
	deadline := time.After(3 * time.Second)
	for successRes == nil {
		select {
		case res := <-hook.recordedCh:
			if res.AuthID == "ag-2" && res.Success {
				r := res
				successRes = &r
			}
		case <-deadline:
			t.Fatal("timed out waiting for ag-2 success OnResult hook")
		}
	}
	if successRes.Options.Passthrough == nil {
		t.Fatal("expected non-nil Passthrough metadata on streaming Result")
	}
	if len(successRes.Options.Passthrough.Body) != 0 {
		t.Fatalf("expected streaming Result Passthrough.Body to be released, got %d bytes", len(successRes.Options.Passthrough.Body))
	}
	if successRes.Options.Passthrough.CascadeID != cascadeID ||
		successRes.Options.Passthrough.RootCascadeID != rootCascadeID ||
		successRes.Options.Passthrough.SessionID != sessionID {
		t.Fatalf("unexpected cached IDs on Passthrough: cascade=%q root=%q session=%q",
			successRes.Options.Passthrough.CascadeID,
			successRes.Options.Passthrough.RootCascadeID,
			successRes.Options.Passthrough.SessionID)
	}

	// Verify conversation and generate bindings were still recorded accurately for ag-2!
	if gotBound := antigravityrelay.LookupConversationBindingByID(cascadeID); gotBound != "ag-2" {
		t.Fatalf("LookupConversationBindingByID(%s) = %q, want ag-2", cascadeID, gotBound)
	}
	if gotAuth, _, okGen := antigravityrelay.LookupLatestGenerateBinding("", []byte(reqBody)); !okGen || gotAuth != "ag-2" {
		t.Fatalf("LookupLatestGenerateBinding = (%q, %v), want (ag-2, true)", gotAuth, okGen)
	}
}

func TestAntigravityRelayEmptyBodySSEStreamNoDataRace(t *testing.T) {
	upstream := newFakeCloudCode(t, func(w http.ResponseWriter, call upstreamCall) {
		if call.Token == "token-1" && strings.HasSuffix(call.Path, ":streamGenerateContent") {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, `{"error":{"code":500,"status":"INTERNAL","message":"transient 500"}}`)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "data: {\"response\":{\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"ok\"}]}}]}}\n\n")
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
	})

	rt := newRelayFixture(t, upstream, relayFixtureOptions{
		credentials: []*auth.Auth{
			relayCredential("ag-1", "a1@example.com", "token-1"),
			relayCredential("ag-2", "a2@example.com", "token-2"),
		},
	})

	var hookResultsCh = make(chan auth.Result, 64)
	hook := &relayResultBodyCheckHook{recordedCh: hookResultsCh}
	unhook := rt.manager.AddHook(hook)
	t.Cleanup(unhook)

	// 1. Empty-body GET ?alt=sse passthrough streaming calls (exercises the
	// len(body) == 0 path where stream completion races with post-ExecuteStream).
	for i := range 10 {
		resp, body := rt.agy(t, relayRequest{
			method: http.MethodGet,
			path:   fmt.Sprintf("/agy/inst-empty-get-%d/v1alpha:watchSession?alt=sse", i),
			body:   "",
		})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET empty ?alt=sse iter %d: status=%d body=%s", i, resp.StatusCode, body)
		}
		if !strings.Contains(body, `"ok"`) {
			t.Fatalf("GET empty ?alt=sse iter %d: unexpected body %q", i, body)
		}
		select {
		case res := <-hookResultsCh:
			if !res.Success {
				t.Fatalf("iter %d: expected success result, got %+v", i, res)
			}
			if res.Options.Passthrough == nil {
				t.Fatalf("iter %d: expected non-nil Passthrough on Result", i)
			}
			if len(res.Options.Passthrough.Body) != 0 {
				t.Fatalf("iter %d: expected empty Passthrough.Body, got %d bytes", i, len(res.Options.Passthrough.Body))
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("iter %d: timed out waiting for OnResult hook", i)
		}
	}

	// 2. Empty-body POST ?alt=sse with a transient retry on ag-1 followed by
	// success on ag-2, reading Passthrough.Body on every hook result concurrently.
	resp, body := rt.agy(t, relayRequest{
		method: http.MethodPost,
		path:   "/agy/inst-empty-post/v1internal:streamGenerateContent?alt=sse",
		body:   "",
	})
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"ok"`) {
		t.Fatalf("POST empty ?alt=sse: status=%d body=%s", resp.StatusCode, body)
	}

	seenSuccess := false
	deadline := time.After(3 * time.Second)
	for !seenSuccess {
		select {
		case res := <-hookResultsCh:
			if res.Options.Passthrough != nil {
				_ = len(res.Options.Passthrough.Body)
				_ = res.Options.Passthrough.Call
			}
			if res.Success && res.AuthID == "ag-2" {
				seenSuccess = true
			}
		case <-deadline:
			t.Fatal("timed out waiting for ag-2 success OnResult hook on empty-body POST")
		}
	}

	// Verify hook snapshots remain readable without racing after all streams end.
	hook.mu.Lock()
	for idx, res := range hook.results {
		if res.Options.Passthrough != nil && len(res.Options.Passthrough.Body) != 0 {
			hook.mu.Unlock()
			t.Fatalf("hook result %d retained %d body bytes", idx, len(res.Options.Passthrough.Body))
		}
	}
	hook.mu.Unlock()
}
