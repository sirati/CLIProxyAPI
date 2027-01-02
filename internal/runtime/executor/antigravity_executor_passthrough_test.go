package executor

import (
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/antigravityrelay"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/antigravity"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/logging"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	log "github.com/sirupsen/logrus"
)

func TestPassthroughInBandErrorLogsStructuredDetailsWithoutCandidateLeak(t *testing.T) {
	var buf bytes.Buffer
	logger := log.StandardLogger()
	prevOut := logger.Out
	prevLevel := logger.GetLevel()
	prevFormatter := logger.Formatter
	logger.SetOutput(&buf)
	logger.SetLevel(log.InfoLevel)
	logger.SetFormatter(&logging.LogFormatter{})
	t.Cleanup(func() {
		logger.SetOutput(prevOut)
		logger.SetLevel(prevLevel)
		logger.SetFormatter(prevFormatter)
	})

	exec := NewAntigravityExecutor(&config.Config{})
	call := &antigravityPassthroughCall{
		pt: &cliproxyexecutor.PassthroughRequest{
			API:  antigravityrelay.APICloudCode,
			Call: "streamGenerateContent",
		},
		auth: &cliproxyauth.Auth{
			ID:       "antigravity-test.json",
			FileName: "antigravity-test.json",
			Provider: "antigravity",
		},
		model:    "gemini-4-neon-xhigh",
		generate: true,
		stream:   true,
	}

	sseBody := strings.Join([]string{
		`data: {"response":{"candidates":[{"content":{"role":"model","parts":[{"thought":true,"text":"PRIVATE_THINKING_CONTENT"}]}}],"usageMetadata":{"promptTokenCount":410964,"cachedContentTokenCount":406932,"candidatesTokenCount":238,"totalTokenCount":411202}}}`,
		"",
		`data: {"error":{"code":400,"status":"INVALID_ARGUMENT","message":"Request contains an invalid argument.","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"BAD_PART"}]}}`,
		"",
	}, "\n")

	headers := http.Header{
		"X-Cloudaicompanion-Trace-Id": {"trace-123"},
		"X-Goog-Sherlog-Link":         {"https://sherlog/abc"},
	}
	failure := exec.passthroughInBandError(context.Background(), call, headers, []byte(sseBody), true)
	if failure == nil {
		t.Fatal("expected non-nil in-band statusErr")
	}
	if failure.code != http.StatusBadRequest {
		t.Fatalf("failure.code = %d, want 400", failure.code)
	}

	logged := buf.String()
	for _, want := range []string{
		"antigravity relay: upstream returned in-band error frame",
		"error_status=400",
		"rpc_status=INVALID_ARGUMENT",
		"model=gemini-4-neon-xhigh",
		"complete=true",
		"trace_id=trace-123",
		"sherlog_link=\"https://sherlog/abc\"",
		"BAD_PART",
		"output_tokens=238",
		"cached_tokens=406932",
	} {
		if !strings.Contains(logged, want) {
			t.Fatalf("expected %q in log output, got: %s", want, logged)
		}
	}
	if strings.Contains(logged, "PRIVATE_THINKING_CONTENT") {
		t.Fatalf("log output leaked private thinking text: %s", logged)
	}
}

func TestLogAntigravityRelayHTTPErrorUsesInfoFor429AndWarnFor400(t *testing.T) {
	var buf bytes.Buffer
	logger := log.StandardLogger()
	prevOut := logger.Out
	prevLevel := logger.GetLevel()
	prevFormatter := logger.Formatter
	logger.SetOutput(&buf)
	logger.SetLevel(log.InfoLevel)
	logger.SetFormatter(&logging.LogFormatter{})
	t.Cleanup(func() {
		logger.SetOutput(prevOut)
		logger.SetLevel(prevLevel)
		logger.SetFormatter(prevFormatter)
	})

	call := &antigravityPassthroughCall{
		pt: &cliproxyexecutor.PassthroughRequest{
			API:  antigravityrelay.APICloudCode,
			Call: "streamGenerateContent",
		},
		auth: &cliproxyauth.Auth{
			ID:       "antigravity-test.json",
			FileName: "antigravity-test.json",
			Provider: "antigravity",
		},
		model:  "gemini-4-neon-xhigh",
		stream: true,
	}

	headers := http.Header{"X-Cloudaicompanion-Trace-Id": {"trace-http-400"}}
	logAntigravityRelayHTTPError(call, http.StatusTooManyRequests, headers, []byte(`{"error":{"code":429,"status":"RESOURCE_EXHAUSTED","message":"quota"}}`), 68, true)
	logAntigravityRelayHTTPError(call, http.StatusBadRequest, headers, []byte(`{"error":{"code":400,"status":"INVALID_ARGUMENT","message":"bad request"}}`), 70, true)

	logged := buf.String()
	if !strings.Contains(logged, "[info ]") || !strings.Contains(logged, "antigravity relay: upstream returned HTTP 429") {
		t.Fatalf("expected info log for HTTP 429, got: %s", logged)
	}
	if !strings.Contains(logged, "[warn ]") || !strings.Contains(logged, "antigravity relay: upstream returned HTTP error") || !strings.Contains(logged, "rpc_status=INVALID_ARGUMENT") || !strings.Contains(logged, "trace_id=trace-http-400") || !strings.Contains(logged, "error_body=") {
		t.Fatalf("expected warning log for HTTP 400, got: %s", logged)
	}
}

func TestExecutePassthroughStreamLogsInBandErrorWhenClientCancelsBeforeEOF(t *testing.T) {
	var buf bytes.Buffer
	logger := log.StandardLogger()
	prevOut := logger.Out
	prevLevel := logger.GetLevel()
	prevFormatter := logger.Formatter
	logger.SetOutput(&buf)
	logger.SetLevel(log.InfoLevel)
	logger.SetFormatter(&logging.LogFormatter{})
	t.Cleanup(func() {
		logger.SetOutput(prevOut)
		logger.SetLevel(prevLevel)
		logger.SetFormatter(prevFormatter)
	})

	upstreamDone := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("X-Cloudaicompanion-Trace-Id", "trace-early-cancel")
		w.WriteHeader(http.StatusOK)

		gz := gzip.NewWriter(w)
		payload := strings.Join([]string{
			`data: {"response":{"candidates":[{"content":{"role":"model","parts":[{"thought":true,"text":"PRIVATE_THOUGHT"}]}}],"usageMetadata":{"promptTokenCount":6695,"cachedContentTokenCount":49214,"candidatesTokenCount":146,"totalTokenCount":56055}}}`,
			"",
			`data: {`,
			`data:   "error": {`,
			`data:     "code": 400,`,
			`data:     "status": "INVALID_ARGUMENT",`,
			`data:     "message": "Request contains an invalid argument."`,
			`data:   }`,
			`data: }`,
			"",
		}, "\n")
		_, _ = gz.Write([]byte(payload))
		_ = gz.Flush()
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		// Keep the stream open until the client disconnects so the proxy sees
		// !complete (just like agy aborting as soon as it parses the error frame).
		select {
		case <-r.Context().Done():
		case <-upstreamDone:
		}
	}))
	defer func() {
		close(upstreamDone)
		srv.Close()
	}()

	cfg := &config.Config{}
	cfg.Antigravity.Relay.UpstreamURL = srv.URL
	exec := NewAntigravityExecutor(cfg)
	auth := &cliproxyauth.Auth{
		ID:       "antigravity-early-cancel.json",
		FileName: "antigravity-early-cancel.json",
		Provider: "antigravity",
		Metadata: map[string]any{
			"access_token": "test-access-token",
			"expired":      "2099-01-01T00:00:00Z",
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	res, err := exec.executePassthroughStream(ctx, auth, cliproxyexecutor.Request{
		Model: "gemini-4-neon-xhigh",
	}, cliproxyexecutor.Options{
		Stream: true,
		Passthrough: &cliproxyexecutor.PassthroughRequest{
			Method:   http.MethodPost,
			API:      antigravityrelay.APICloudCode,
			Call:     "streamGenerateContent",
			RawQuery: "alt=sse",
			Header:   http.Header{"Accept-Encoding": {"gzip"}, "Content-Type": {"application/json"}},
			Body:     []byte(`{"model":"gemini-4-neon-xhigh","request":{"contents":[]}}`),
		},
	})
	if err != nil {
		t.Fatalf("executePassthroughStream() error = %v", err)
	}

	// Read the first flushed chunk containing the error frame and immediately
	// cancel ctx before upstream sends EOF.
	gotChunk := false
	for chunk := range res.Chunks {
		if len(chunk.Payload) > 0 {
			gotChunk = true
			cancel()
		}
	}
	if !gotChunk {
		t.Fatal("expected at least one streamed chunk before cancellation")
	}

	logged := buf.String()
	for _, want := range []string{
		"antigravity relay: upstream returned in-band error frame",
		"complete=false",
		"error_status=400",
		"rpc_status=INVALID_ARGUMENT",
		"trace_id=trace-early-cancel",
		"Request contains an invalid argument.",
		"output_tokens=146",
	} {
		if !strings.Contains(logged, want) {
			t.Fatalf("expected %q in log output, got: %s", want, logged)
		}
	}
	if strings.Contains(logged, "PRIVATE_THOUGHT") {
		t.Fatalf("log output leaked private thought text: %s", logged)
	}
}

func TestSendPassthroughReconcilesAccountTrackAndClearsTransientNotFoundBackoff(t *testing.T) {
	resetAntigravityCreditsRetryState()
	t.Cleanup(resetAntigravityCreditsRetryState)

	exec := NewAntigravityExecutor(&config.Config{})

	runCall := func(t *testing.T, auth *cliproxyauth.Auth, incomingTrack string, model string) string {
		t.Helper()
		var seenTrack string
		ctx := context.WithValue(context.Background(), "cliproxy.roundtripper", roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			seenTrack = req.Header.Get(antigravity.AccountTrackHeader)
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": {"application/json"}},
				Body:       http.NoBody,
			}, nil
		}))
		headers := http.Header{"Content-Type": {"application/json"}}
		if incomingTrack != "" {
			headers.Set(antigravity.AccountTrackHeader, incomingTrack)
		}
		call := &antigravityPassthroughCall{
			pt: &cliproxyexecutor.PassthroughRequest{
				Method: http.MethodPost,
				API:    antigravityrelay.APICloudCode,
				Call:   "generateContent",
				Header: headers,
				Body:   []byte(`{"model":"gemini-4-neon-xhigh","request":{"contents":[]}}`),
			},
			auth:  auth,
			model: model,
		}
		resp, err := exec.sendPassthrough(ctx, call)
		if err != nil {
			t.Fatalf("sendPassthrough() error = %v", err)
		}
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		return seenTrack
	}

	t.Run("unified OAuth adds credential account track and replaces stale incoming track", func(t *testing.T) {
		unifiedConsumer := &cliproxyauth.Auth{
			ID:       "ag-unified-consumer.json",
			Provider: "antigravity",
			Metadata: map[string]any{
				"access_token": "tok-unified-consumer",
				"expired":      "2099-01-01T00:00:00Z",
				"oauth_client": "unified",
			},
		}
		if got := runCall(t, unifiedConsumer, "", "gemini-4-neon-xhigh"); got != antigravity.AccountTrackConsumer {
			t.Fatalf("unified consumer %s = %q, want %q", antigravity.AccountTrackHeader, got, antigravity.AccountTrackConsumer)
		}

		unifiedBusiness := &cliproxyauth.Auth{
			ID:       "ag-unified-business.json",
			Provider: "antigravity",
			Metadata: map[string]any{
				"access_token":  "tok-unified-business",
				"expired":       "2099-01-01T00:00:00Z",
				"oauth_client":  "unified",
				"account_track": "business",
			},
		}
		if got := runCall(t, unifiedBusiness, antigravity.AccountTrackConsumer, "gemini-4-neon-xhigh"); got != antigravity.AccountTrackBusiness {
			t.Fatalf("unified business %s = %q, want %q", antigravity.AccountTrackHeader, got, antigravity.AccountTrackBusiness)
		}
	})

	t.Run("legacy consumer OAuth strips stale incoming account track", func(t *testing.T) {
		legacyAuth := &cliproxyauth.Auth{
			ID:       "ag-legacy-consumer.json",
			Provider: "antigravity",
			Metadata: map[string]any{
				"access_token": "tok-legacy",
				"expired":      "2099-01-01T00:00:00Z",
			},
		}
		if got := runCall(t, legacyAuth, antigravity.AccountTrackBusiness, "gemini-4-neon-xhigh"); got != "" {
			t.Fatalf("legacy consumer %s = %q, want empty (stripped)", antigravity.AccountTrackHeader, got)
		}
	})

	t.Run("HTTP 200 clears transient 404 backoff state", func(t *testing.T) {
		auth := &cliproxyauth.Auth{
			ID:       "ag-transient-404-clear.json",
			Provider: "antigravity",
			Metadata: map[string]any{
				"access_token": "tok-404-clear",
				"expired":      "2099-01-01T00:00:00Z",
			},
		}
		const model = "gemini-4-neon-xhigh"
		now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
		if d, ok := recordAntigravityTransientNotFoundBackoff(auth, model, now); !ok || d <= 0 {
			t.Fatalf("recordAntigravityTransientNotFoundBackoff() = (%s, %v), want positive duration", d, ok)
		}
		key, okKey := antigravityTransientNotFoundKey(auth, model)
		if !okKey {
			t.Fatal("expected valid transient not-found key")
		}
		if _, exists := antigravityTransientNotFoundBackoffByAuth.Load(key); !exists {
			t.Fatal("expected transient 404 backoff entry before 200 OK")
		}

		_ = runCall(t, auth, "", model)

		if _, stillPresent := antigravityTransientNotFoundBackoffByAuth.Load(key); stillPresent {
			t.Fatal("sendPassthrough() did not clear transient 404 backoff entry on HTTP 200 OK")
		}
	})
}
