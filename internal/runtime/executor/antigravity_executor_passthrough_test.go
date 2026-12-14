package executor

import (
	"bytes"
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/antigravityrelay"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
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
	logger.SetFormatter(&log.TextFormatter{DisableColors: true})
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

	failure := exec.passthroughInBandError(context.Background(), call, []byte(sseBody))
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
	logger.SetFormatter(&log.TextFormatter{DisableColors: true})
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

	logAntigravityRelayHTTPError(call, http.StatusTooManyRequests, []byte(`{"error":{"code":429,"status":"RESOURCE_EXHAUSTED","message":"quota"}}`))
	logAntigravityRelayHTTPError(call, http.StatusBadRequest, []byte(`{"error":{"code":400,"status":"INVALID_ARGUMENT","message":"bad request"}}`))

	logged := buf.String()
	if !strings.Contains(logged, "level=info") || !strings.Contains(logged, "antigravity relay: upstream returned HTTP 429") {
		t.Fatalf("expected info log for HTTP 429, got: %s", logged)
	}
	if !strings.Contains(logged, "level=warning") || !strings.Contains(logged, "antigravity relay: upstream returned HTTP error") || !strings.Contains(logged, "rpc_status=INVALID_ARGUMENT") {
		t.Fatalf("expected warning log for HTTP 400, got: %s", logged)
	}
}
