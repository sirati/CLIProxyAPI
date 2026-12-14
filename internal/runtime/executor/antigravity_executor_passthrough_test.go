package executor

import (
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/antigravityrelay"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/logging"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor/helps"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	log "github.com/sirupsen/logrus"
)

func TestPassthroughInBandErrorLogsStructuredDetailsWithoutCandidateLeak(t *testing.T) {
	captureDir := t.TempDir()
	restoreCapture := helps.SetAntigravityRelay400CaptureDirForTest(captureDir)
	t.Cleanup(restoreCapture)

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
	failure := exec.passthroughInBandError(context.Background(), call, headers, nil, []byte(sseBody), true)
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
	captureDir := t.TempDir()
	restoreCapture := helps.SetAntigravityRelay400CaptureDirForTest(captureDir)
	t.Cleanup(restoreCapture)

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
	logAntigravityRelayHTTPError(call, http.StatusTooManyRequests, headers, nil, []byte(`{"error":{"code":429,"status":"RESOURCE_EXHAUSTED","message":"quota"}}`), 68, true)
	logAntigravityRelayHTTPError(call, http.StatusBadRequest, headers, nil, []byte(`{"error":{"code":400,"status":"INVALID_ARGUMENT","message":"bad request"}}`), 70, true)

	logged := buf.String()
	if !strings.Contains(logged, "[info ]") || !strings.Contains(logged, "antigravity relay: upstream returned HTTP 429") {
		t.Fatalf("expected info log for HTTP 429, got: %s", logged)
	}
	if !strings.Contains(logged, "[warn ]") || !strings.Contains(logged, "antigravity relay: upstream returned HTTP error") || !strings.Contains(logged, "rpc_status=INVALID_ARGUMENT") || !strings.Contains(logged, "trace_id=trace-http-400") || !strings.Contains(logged, "error_body=") {
		t.Fatalf("expected warning log for HTTP 400, got: %s", logged)
	}
}

func TestExecutePassthroughStreamLogsInBandErrorWhenClientCancelsBeforeEOF(t *testing.T) {
	captureDir := t.TempDir()
	restoreCapture := helps.SetAntigravityRelay400CaptureDirForTest(captureDir)
	t.Cleanup(restoreCapture)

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
		"capture_file=",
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
	entries, errDir := os.ReadDir(captureDir)
	if errDir != nil || len(entries) != 1 {
		t.Fatalf("expected 1 diagnostic capture file in %s, got %d (err=%v)", captureDir, len(entries), errDir)
	}
	capturedBytes, errRead := os.ReadFile(captureDir + "/" + entries[0].Name())
	if errRead != nil {
		t.Fatalf("ReadFile(capture) error = %v", errRead)
	}
	captured := string(capturedBytes)
	for _, want := range []string{`"request_body_prepared"`, `"response_body_decoded"`, `"error_frame"`, `"INVALID_ARGUMENT"`, `"trace-early-cancel"`} {
		if !strings.Contains(captured, want) {
			t.Fatalf("expected %q in capture file, got: %s", want, captured)
		}
	}
	if strings.Contains(captured, "test-access-token") {
		t.Fatalf("capture file leaked bearer token: %s", captured)
	}
}
