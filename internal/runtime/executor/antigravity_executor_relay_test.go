package executor

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/antigravityrelay"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
)

const relayTestUserAgent = "antigravity/cli/1.5.18 (aidev_client; os_type=linux; arch=amd64; cl=1030252320; auth_method=consumer; host_path=t3-code/0.0.1)"

func enableAntigravityRelayForTest(t *testing.T) {
	t.Helper()
	antigravityrelay.Configure(antigravityrelay.Settings{Enabled: true, BlockOtherClients: true, SupportedClientVersions: []string{"1.5.18"}})
	t.Cleanup(func() { antigravityrelay.Configure(antigravityrelay.Settings{}) })
}

func relayTestAuth(token string) *cliproxyauth.Auth {
	return &cliproxyauth.Auth{
		ID:       "relay-auth",
		Provider: "antigravity",
		Metadata: map[string]any{
			"access_token":  token,
			"refresh_token": "real-refresh",
			"expired":       time.Now().Add(time.Hour).Format(time.RFC3339),
		},
	}
}

func relayTestHeader() http.Header {
	return http.Header{
		"Accept-Encoding": {"gzip"},
		"Authorization":   {"Bearer client-key"},
		"Content-Type":    {"application/json"},
		"User-Agent":      {relayTestUserAgent},
		"Connection":      {"keep-alive"},
		"X-Forwarded-For": {"10.0.0.7"},
	}
}

func TestAntigravityRelayForwardsBodyBytesAndSwapsOnlyAuthorization(t *testing.T) {
	enableAntigravityRelayForTest(t)
	body := []byte("{\"model\":\"gemini-3-pro-high\",  \"project\":\"p-1\",\n\"request\":{\"contents\":[{\"role\":\"user\",\"parts\":[{\"text\":\"h\\u00e9\"}]}]}}\n")
	var gotBody []byte
	var gotHeader http.Header
	var gotQuery string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotBody, _ = io.ReadAll(r.Body)
		gotHeader = r.Header.Clone()
		gotQuery = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Upstream", "yes")
		w.WriteHeader(http.StatusTeapot)
		_, _ = io.WriteString(w, `{"error":{"code":418}}`)
	}))
	defer upstream.Close()

	e := NewAntigravityExecutor(&config.Config{})
	resp, err := e.Relay(context.Background(), relayTestAuth("real-token"), cliproxyauth.RelayRequest{
		Method: http.MethodPost,
		URL:    upstream.URL + "/v1internal:generateContent?alt=json",
		Header: relayTestHeader(),
		Body:   body,
		RPC:    "generateContent",
		Model:  "gemini-3-pro-high",
	})
	if err != nil {
		t.Fatalf("Relay() error = %v", err)
	}
	respBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	if !bytes.Equal(gotBody, body) {
		t.Fatalf("upstream body = %q, want %q", gotBody, body)
	}
	if gotQuery != "alt=json" {
		t.Fatalf("upstream query = %q", gotQuery)
	}
	if got := gotHeader.Get("Authorization"); got != "Bearer real-token" {
		t.Fatalf("Authorization = %q, want the credential's token", got)
	}
	for name, want := range map[string]string{"User-Agent": relayTestUserAgent, "Content-Type": "application/json", "Accept-Encoding": "gzip"} {
		if got := gotHeader.Get(name); got != want {
			t.Fatalf("%s = %q, want %q", name, got, want)
		}
	}
	if gotHeader.Get("X-Forwarded-For") != "" {
		t.Fatalf("reverse-proxy header forwarded: %v", gotHeader)
	}
	if resp.StatusCode != http.StatusTeapot || string(respBody) != `{"error":{"code":418}}` || resp.Header.Get("X-Upstream") != "yes" {
		t.Fatalf("response = %d %q %v, want the upstream answer unchanged", resp.StatusCode, respBody, resp.Header)
	}
}

func TestAntigravityRelayReturnsOutagesAsErrorsAndOtherAnswersAsResponses(t *testing.T) {
	enableAntigravityRelayForTest(t)
	status := atomic.Int32{}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(int(status.Load()))
		_, _ = io.WriteString(w, `{"error":{"status":"X"}}`)
	}))
	defer upstream.Close()
	e := NewAntigravityExecutor(&config.Config{})
	send := func(code int) (*http.Response, error) {
		status.Store(int32(code))
		return e.Relay(context.Background(), relayTestAuth("real-token"), cliproxyauth.RelayRequest{
			Method: http.MethodPost, URL: upstream.URL + "/v1internal:listExperiments", Header: relayTestHeader(), Body: []byte(`{}`), RPC: "listExperiments",
		})
	}
	for _, code := range []int{http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout} {
		resp, err := send(code)
		var coder interface{ StatusCode() int }
		if resp != nil || !errors.As(err, &coder) || coder.StatusCode() != code {
			t.Fatalf("status %d: Relay() = %v, %v; want an outage error", code, resp, err)
		}
	}
	for _, code := range []int{http.StatusTooManyRequests, http.StatusBadRequest, http.StatusForbidden, http.StatusNotImplemented} {
		resp, err := send(code)
		if err != nil || resp.StatusCode != code {
			t.Fatalf("status %d: Relay() = %v, %v; want the answer", code, resp, err)
		}
		_ = resp.Body.Close()
	}
}

// relayTokenServer is a fake Cloud Code and OAuth token endpoint behind every
// dial of the Antigravity transports, so no request leaves the test.
type relayTokenServer struct {
	mu          sync.Mutex
	tokenCalls  int
	tokenStatus int
	calls       []string // Authorization of each Cloud Code call
	paths       []string
	reject      map[string]bool // tokens answered with 401
}

func (s *relayTokenServer) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.paths = append(s.paths, r.URL.Path)
		if r.URL.Path == "/token" {
			s.tokenCalls++
			if s.tokenStatus != 0 {
				w.WriteHeader(s.tokenStatus)
				_, _ = io.WriteString(w, `{"error":"invalid_grant"}`)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"new-token","refresh_token":"real-refresh","token_type":"Bearer","expires_in":3600}`)
			return
		}
		auth := r.Header.Get("Authorization")
		s.calls = append(s.calls, auth)
		if s.reject[auth] {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":{"code":401,"status":"UNAUTHENTICATED"}}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	})
}

func startRelayTokenServer(t *testing.T, s *relayTokenServer) {
	t.Helper()
	resetAntigravityRefreshGroupForTest()
	t.Cleanup(resetAntigravityRefreshGroupForTest)
	server := httptest.NewTLSServer(s.handler(t))
	t.Cleanup(server.Close)
	serverURL, errParse := url.Parse(server.URL)
	if errParse != nil {
		t.Fatalf("parse test server URL: %v", errParse)
	}
	useAntigravityRefreshTestTransport(t, serverURL.Host)
}

// The URL names the real endpoint, but the test transport dials the fake.
const relayTestUpstream = "https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist"

func TestAntigravityRelayRefreshesAndRetriesOnceOnUpstream401(t *testing.T) {
	enableAntigravityRelayForTest(t)
	fake := &relayTokenServer{reject: map[string]bool{"Bearer old-token": true}}
	startRelayTokenServer(t, fake)

	e := NewAntigravityExecutor(&config.Config{QuotaExceeded: config.QuotaExceeded{AntigravityCredits: true}})
	resp, err := e.Relay(context.Background(), relayTestAuth("old-token"), cliproxyauth.RelayRequest{
		Method: http.MethodPost, URL: relayTestUpstream, Header: relayTestHeader(), Body: []byte(`{"metadata":{}}`), RPC: "loadCodeAssist",
	})
	if err != nil {
		t.Fatalf("Relay() error = %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200 after the refresh", resp.StatusCode)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if fake.tokenCalls != 1 {
		t.Fatalf("token calls = %d, want 1", fake.tokenCalls)
	}
	if len(fake.calls) != 2 || fake.calls[0] != "Bearer old-token" || fake.calls[1] != "Bearer new-token" {
		t.Fatalf("Cloud Code calls = %v, want the old token then the refreshed one", fake.calls)
	}
}

func TestAntigravityRelayNeverAnswers401(t *testing.T) {
	enableAntigravityRelayForTest(t)
	for name, fake := range map[string]*relayTokenServer{
		"refresh refused":        {tokenStatus: http.StatusBadRequest, reject: map[string]bool{"Bearer old-token": true}},
		"rejected after refresh": {reject: map[string]bool{"Bearer old-token": true, "Bearer new-token": true}},
	} {
		t.Run(name, func(t *testing.T) {
			startRelayTokenServer(t, fake)
			e := NewAntigravityExecutor(&config.Config{})
			resp, err := e.Relay(context.Background(), relayTestAuth("old-token"), cliproxyauth.RelayRequest{
				Method: http.MethodPost, URL: relayTestUpstream, Header: relayTestHeader(), Body: []byte(`{}`), RPC: "loadCodeAssist",
			})
			var coder interface{ StatusCode() int }
			if resp != nil || !errors.As(err, &coder) || coder.StatusCode() != http.StatusForbidden {
				t.Fatalf("Relay() = %v, %v; want a 403 error", resp, err)
			}
			fake.mu.Lock()
			defer fake.mu.Unlock()
			if fake.tokenCalls != 1 {
				t.Fatalf("token calls = %d, want exactly one refresh", fake.tokenCalls)
			}
		})
	}
}

func TestAntigravityRelayCapturesQuotaFromCompressedAnswerWithoutAlteringIt(t *testing.T) {
	enableAntigravityRelayForTest(t)
	antigravityrelay.ResetQuotaForTest()
	t.Cleanup(antigravityrelay.ResetQuotaForTest)
	var compressed bytes.Buffer
	zw := gzip.NewWriter(&compressed)
	_, _ = zw.Write([]byte(`{"models":{"gemini-3-flash":{"displayName":"Gemini 3 Flash","quotaInfo":{"remainingFraction":0.4,"resetTime":"2026-11-28T12:00:00Z"}}}}`))
	_ = zw.Close()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write(compressed.Bytes())
	}))
	defer upstream.Close()

	e := NewAntigravityExecutor(&config.Config{})
	resp, err := e.Relay(context.Background(), relayTestAuth("real-token"), cliproxyauth.RelayRequest{
		Method: http.MethodPost, URL: upstream.URL + "/v1internal:fetchAvailableModels", Header: relayTestHeader(), Body: []byte(`{}`), RPC: "fetchAvailableModels",
	})
	if err != nil {
		t.Fatalf("Relay() error = %v", err)
	}
	got, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !bytes.Equal(got, compressed.Bytes()) || resp.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("relayed body changed: %d bytes, encoding %q", len(got), resp.Header.Get("Content-Encoding"))
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		quota := antigravityrelay.Quota("relay-auth")
		if quota.Models.QueriedAt != nil {
			if len(quota.Models.Items) != 1 || quota.Models.Items[0].Model != "gemini-3-flash" || *quota.Models.Items[0].RemainingFraction != 0.4 {
				t.Fatalf("captured models = %+v", quota.Models.Items)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("quota was not captured")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestAntigravityRelayEnabledMakesNoCallsOfItsOwn(t *testing.T) {
	enableAntigravityRelayForTest(t)
	resetAntigravityCreditsRetryState()
	t.Cleanup(resetAntigravityCreditsRetryState)
	fake := &relayTokenServer{}
	startRelayTokenServer(t, fake)

	e := NewAntigravityExecutor(&config.Config{QuotaExceeded: config.QuotaExceeded{AntigravityCredits: true}})
	auth := relayTestAuth("old-token")
	auth.Metadata["expired"] = time.Now().Add(-time.Minute).Format(time.RFC3339)

	// A token refresh asks for nothing else: no project discovery, no credits.
	refreshed, err := e.Refresh(context.Background(), auth)
	if err != nil {
		t.Fatalf("Refresh() error = %v", err)
	}
	token := metaStringValue(refreshed.Metadata, "access_token")
	e.maybeRefreshAntigravityCreditsHint(context.Background(), refreshed, token)
	e.queueAntigravityCreditsRefresh(context.Background(), refreshed, token, 0)
	e.updateAntigravityCreditsBalance(context.Background(), refreshed, token)
	if _, errProject := e.fetchAntigravityProjectID(context.Background(), refreshed, token); errProject == nil {
		t.Fatal("fetchAntigravityProjectID succeeded while the relay is on")
	}

	fake.mu.Lock()
	defer fake.mu.Unlock()
	for _, path := range fake.paths {
		if path != "/token" {
			t.Fatalf("upstream calls = %v, want only the token refresh", fake.paths)
		}
	}
	if fake.tokenCalls != 1 {
		t.Fatalf("token calls = %d, want 1", fake.tokenCalls)
	}
}

func TestAntigravityRelayRecordsStreamUsage(t *testing.T) {
	enableAntigravityRelayForTest(t)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: {\"response\":{\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"a\"}]}}]}}\n\n")
		_, _ = io.WriteString(w, "data: {\"response\":{\"candidates\":[{\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"promptTokenCount\":11,\"candidatesTokenCount\":4,\"totalTokenCount\":15}}}\n\n")
	}))
	defer upstream.Close()
	plugin := &captureAIStudioUsagePlugin{records: make(chan usage.Record, 16)}
	usage.RegisterPlugin(plugin)

	e := NewAntigravityExecutor(&config.Config{})
	resp, err := e.Relay(context.Background(), relayTestAuth("real-token"), cliproxyauth.RelayRequest{
		Method: http.MethodPost, URL: upstream.URL + "/v1internal:streamGenerateContent?alt=sse", Header: relayTestHeader(),
		Body: []byte(`{"model":"relay-usage-model"}`), RPC: "streamGenerateContent", Model: "relay-usage-model",
	})
	if err != nil {
		t.Fatalf("Relay() error = %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	var record usage.Record
	timeout := time.After(5 * time.Second)
	for record.Model != "relay-usage-model" {
		select {
		case record = <-plugin.records:
		case <-timeout:
			t.Fatal("no usage record for the relayed stream")
		}
	}
	if record.Detail.InputTokens != 11 || record.Detail.OutputTokens != 4 || record.Detail.TotalTokens != 15 || record.Provider != "antigravity" {
		t.Fatalf("usage record = %+v", record)
	}
}
