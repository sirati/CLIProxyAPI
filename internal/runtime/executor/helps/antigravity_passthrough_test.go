package helps

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/antigravityrelay"
)

func TestRelayErrorFrame(t *testing.T) {
	const frame = `{"error":{"code":403,"status":"PERMISSION_DENIED"}}`
	const nestedFrame = `{"response":{"error":{"code":400,"status":"INVALID_ARGUMENT","message":"Request contains an invalid argument."}}}`
	const arrayWrapped = `[{"error":{"code":400,"status":"INVALID_ARGUMENT","message":"array wrapped"}}]`
	const arrayUnwrapped = `{"error":{"code":400,"status":"INVALID_ARGUMENT","message":"array wrapped"}}`
	multilineSSE := strings.Join([]string{
		`data: {"response":{"candidates":[]}}`,
		"",
		`data: {`,
		`data:   "error": {`,
		`data:     "code": 400,`,
		`data:     "status": "INVALID_ARGUMENT",`,
		`data:     "message": "multiline invalid argument"`,
		`data:   }`,
		`data: }`,
		"",
	}, "\n")
	rawTrailingSSE := "data: {\"response\":{}}\n\n{\"error\":{\"code\":400,\"status\":\"INVALID_ARGUMENT\",\"message\":\"raw trailing\"}}\n"
	flatEventSSE := "data: {\"response\":{}}\n\nevent: error\ndata: {\"code\":400,\"status\":\"INVALID_ARGUMENT\",\"message\":\"flat rpc error\"}\n\n"
	for _, tc := range []struct {
		name   string
		body   string
		stream bool
		want   string
	}{
		{"json error", frame, false, frame},
		{"json nested response error", nestedFrame, false, nestedFrame},
		{"json array wrapped error", arrayWrapped, false, arrayUnwrapped},
		{"json answer", `{"response":{"candidates":[]}}`, false, ""},
		{"json null error", `{"error":null,"response":{}}`, false, ""},
		{"stream error after text", "data: {\"response\":{}}\n\ndata: " + frame + "\n\n", true, frame},
		{"stream nested response error", "data: {\"response\":{}}\n\ndata: " + nestedFrame + "\n\n", true, nestedFrame},
		{"stream array wrapped error", "data: {\"response\":{}}\n\ndata: " + arrayWrapped + "\n\n", true, arrayUnwrapped},
		{"stream raw trailing json error", rawTrailingSSE, true, `{"error":{"code":400,"status":"INVALID_ARGUMENT","message":"raw trailing"}}`},
		{"stream flat rpc error event", flatEventSSE, true, `{"error":{"code":400,"status":"INVALID_ARGUMENT","message":"flat rpc error"}}`},
		{"stream without error", "data: {\"response\":{}}\n\n", true, ""},
		{"not json", "upstream said no", false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := string(RelayErrorFrame([]byte(tc.body), tc.stream)); got != tc.want {
				t.Fatalf("RelayErrorFrame() = %q, want %q", got, tc.want)
			}
		})
	}
	t.Run("stream multiline pretty-printed json error", func(t *testing.T) {
		got := string(RelayErrorFrame([]byte(multilineSSE), true))
		if !strings.Contains(got, `"INVALID_ARGUMENT"`) || !strings.Contains(got, `"multiline invalid argument"`) {
			t.Fatalf("RelayErrorFrame(multiline) = %q, want multiline INVALID_ARGUMENT frame", got)
		}
	})
}

func TestDecodeRelayBody(t *testing.T) {
	const sample = "data: {\"error\":{\"code\":400,\"status\":\"INVALID_ARGUMENT\",\"message\":\"bad\"}}\n\n"

	t.Run("gzip and x-gzip", func(t *testing.T) {
		var buf bytes.Buffer
		w := gzip.NewWriter(&buf)
		_, _ = w.Write([]byte(sample))
		_ = w.Close()
		for _, enc := range []string{"gzip", "x-gzip"} {
			got, ok := DecodeRelayBody(buf.Bytes(), enc)
			if !ok || string(got) != sample {
				t.Fatalf("DecodeRelayBody(%q) = (%q, %v), want (%q, true)", enc, string(got), ok, sample)
			}
		}
	})

	t.Run("truncated flushed gzip preserves flushed frame", func(t *testing.T) {
		var buf bytes.Buffer
		w := gzip.NewWriter(&buf)
		_, _ = w.Write([]byte(sample))
		if err := w.Flush(); err != nil {
			t.Fatalf("gzip Flush() error = %v", err)
		}
		// Intentionally do not close w so the gzip trailer is missing, mimicking
		// a client disconnecting immediately after receiving a flushed SSE error.
		got, ok := DecodeRelayBody(buf.Bytes(), "gzip")
		if !ok || string(got) != sample {
			t.Fatalf("DecodeRelayBody(truncated gzip) = (%q, %v), want (%q, true)", string(got), ok, sample)
		}
	})

	t.Run("deflate", func(t *testing.T) {
		var buf bytes.Buffer
		w := zlib.NewWriter(&buf)
		_, _ = w.Write([]byte(sample))
		_ = w.Close()
		got, ok := DecodeRelayBody(buf.Bytes(), "deflate")
		if !ok || string(got) != sample {
			t.Fatalf("DecodeRelayBody(deflate) = (%q, %v), want (%q, true)", string(got), ok, sample)
		}
	})

	t.Run("brotli", func(t *testing.T) {
		var buf bytes.Buffer
		w := brotli.NewWriter(&buf)
		_, _ = w.Write([]byte(sample))
		_ = w.Close()
		got, ok := DecodeRelayBody(buf.Bytes(), "br")
		if !ok || string(got) != sample {
			t.Fatalf("DecodeRelayBody(br) = (%q, %v), want (%q, true)", string(got), ok, sample)
		}
	})

	t.Run("zstd", func(t *testing.T) {
		var buf bytes.Buffer
		w, err := zstd.NewWriter(&buf)
		if err != nil {
			t.Fatalf("zstd.NewWriter error = %v", err)
		}
		_, _ = w.Write([]byte(sample))
		_ = w.Close()
		got, ok := DecodeRelayBody(buf.Bytes(), "zstd")
		if !ok || string(got) != sample {
			t.Fatalf("DecodeRelayBody(zstd) = (%q, %v), want (%q, true)", string(got), ok, sample)
		}
	})
}

func TestPrepareAntigravityRelayRequestStripsCredits(t *testing.T) {
	ctx := context.Background()

	t.Run("strips v1internal credit fields when disabled", func(t *testing.T) {
		in := []byte(`{"model":"gemini-4-neon-xhigh","enabledCreditTypes":["GOOGLE_ONE_AI"],"request":{"enabled_credit_types":["GOOGLE_ONE_AI"],"contents":[]}}`)
		out, mutated, err := PrepareAntigravityRelayRequest(ctx, in, AntigravityRelayPrepareParams{
			API:          antigravityrelay.APICloudCode,
			Call:         "streamGenerateContent",
			Generate:     true,
			StripCredits: true,
		})
		if err != nil {
			t.Fatalf("PrepareAntigravityRelayRequest() error = %v", err)
		}
		if !mutated {
			t.Fatal("expected mutated=true when credit fields were stripped")
		}
		got := string(out)
		if strings.Contains(got, "enabledCreditTypes") || strings.Contains(got, "enabled_credit_types") || strings.Contains(got, "GOOGLE_ONE_AI") {
			t.Fatalf("credit fields were not stripped: %s", got)
		}
		if !strings.Contains(got, `"model":"gemini-4-neon-xhigh"`) {
			t.Fatalf("request model lost after stripping: %s", got)
		}
	})

	t.Run("strips v1alpha credit fields when disabled", func(t *testing.T) {
		in := []byte(`{"enabledCredits":["GOOGLE_ONE_AI"],"useAiCredits":true,"request":{"enabled_credits":["GOOGLE_ONE_AI"],"enable_ai_credits":true}}`)
		out, mutated, err := PrepareAntigravityRelayRequest(ctx, in, AntigravityRelayPrepareParams{
			API:          antigravityrelay.APIAICode,
			Call:         "streamGenerateContent",
			Generate:     true,
			StripCredits: true,
		})
		if err != nil {
			t.Fatalf("PrepareAntigravityRelayRequest() error = %v", err)
		}
		if !mutated {
			t.Fatal("expected mutated=true when v1alpha credit fields were stripped")
		}
		got := string(out)
		for _, forbidden := range []string{"enabledCredits", "enabled_credits", "useAiCredits", "enable_ai_credits", "GOOGLE_ONE_AI"} {
			if strings.Contains(got, forbidden) {
				t.Fatalf("field %q was not stripped: %s", forbidden, got)
			}
		}
	})

	t.Run("preserves credit fields when explicitly allowed", func(t *testing.T) {
		in := []byte(`{"model":"gemini-4-neon-xhigh","enabledCreditTypes":["GOOGLE_ONE_AI"]}`)
		out, mutated, err := PrepareAntigravityRelayRequest(ctx, in, AntigravityRelayPrepareParams{
			API:          antigravityrelay.APICloudCode,
			Call:         "generateContent",
			Generate:     true,
			StripCredits: false,
		})
		if err != nil {
			t.Fatalf("PrepareAntigravityRelayRequest() error = %v", err)
		}
		if mutated || string(out) != string(in) {
			t.Fatalf("expected untouched body when StripCredits=false, mutated=%v out=%s", mutated, string(out))
		}
	})

	t.Run("leaves ordinary requests untouched without re-serialization", func(t *testing.T) {
		in := []byte(`{"model":"gemini-4-neon-xhigh", "request": {"contents": []}}`)
		out, mutated, err := PrepareAntigravityRelayRequest(ctx, in, AntigravityRelayPrepareParams{
			API:          antigravityrelay.APICloudCode,
			Call:         "streamGenerateContent",
			Generate:     true,
			StripCredits: true,
		})
		if err != nil {
			t.Fatalf("PrepareAntigravityRelayRequest() error = %v", err)
		}
		if mutated || string(out) != string(in) {
			t.Fatalf("expected untouched bytes when no credit fields exist, mutated=%v out=%s", mutated, string(out))
		}
	})
}

func TestCompactRelayErrorSummary(t *testing.T) {
	t.Run("extracts only error object and hides sibling candidate text", func(t *testing.T) {
		raw := []byte(`{"response":{"candidates":[{"content":{"parts":[{"text":"SECRET_THINKING_TEXT"}]}}]},"error":{"code":400,"status":"INVALID_ARGUMENT","message":"Request contains an invalid argument.","details":[{"@type":"type.googleapis.com/google.rpc.BadRequest","fieldViolations":[{"field":"contents[2]","description":"bad arg"}]}]}}`)
		rpcStatus, summary := CompactRelayErrorSummary(raw, 2048)
		if rpcStatus != "INVALID_ARGUMENT" {
			t.Fatalf("rpcStatus = %q, want INVALID_ARGUMENT", rpcStatus)
		}
		if strings.Contains(summary, "SECRET_THINKING_TEXT") {
			t.Fatalf("summary leaked sibling candidate content: %s", summary)
		}
		if !strings.Contains(summary, "fieldViolations") || !strings.Contains(summary, "contents[2]") {
			t.Fatalf("summary dropped error details: %s", summary)
		}
	})

	t.Run("extracts nested response.error object", func(t *testing.T) {
		raw := []byte(`{"response":{"error":{"code":400,"status":"INVALID_ARGUMENT","message":"nested failure"}}}`)
		rpcStatus, summary := CompactRelayErrorSummary(raw, 2048)
		if rpcStatus != "INVALID_ARGUMENT" || !strings.Contains(summary, "nested failure") {
			t.Fatalf("unexpected nested extraction: status=%q summary=%q", rpcStatus, summary)
		}
	})

	t.Run("extracts array-wrapped error object", func(t *testing.T) {
		raw := []byte(`[{"error":{"code":400,"status":"INVALID_ARGUMENT","message":"array error"}}]`)
		rpcStatus, summary := CompactRelayErrorSummary(raw, 2048)
		if rpcStatus != "INVALID_ARGUMENT" || !strings.Contains(summary, "array error") {
			t.Fatalf("unexpected array extraction: status=%q summary=%q", rpcStatus, summary)
		}
	})

	t.Run("truncates oversized payloads cleanly", func(t *testing.T) {
		raw := []byte(`{"error":{"code":400,"status":"INVALID_ARGUMENT","message":"` + strings.Repeat("a", 500) + `"}}`)
		_, summary := CompactRelayErrorSummary(raw, 64)
		if !strings.HasSuffix(summary, "...(truncated)") || len(summary) > 64+len("...(truncated)") {
			t.Fatalf("unexpected truncation: len=%d summary=%q", len(summary), summary)
		}
	})
}

func TestWriteAntigravityRelay400CaptureRedactsSecretsAndPrunesOldFiles(t *testing.T) {
	dir := t.TempDir()
	restore := SetAntigravityRelay400CaptureDirForTest(dir)
	t.Cleanup(restore)

	var lastPath string
	for i := 0; i < 12; i++ {
		path, err := WriteAntigravityRelay400Capture(AntigravityRelay400Capture{
			AuthID:      "antigravity-test.json",
			API:         antigravityrelay.APICloudCode,
			Call:        "streamGenerateContent",
			Model:       "gemini-4-neon-xhigh",
			Stream:      true,
			HTTPStatus:  http.StatusOK,
			ErrorStatus: http.StatusBadRequest,
			RPCStatus:   "INVALID_ARGUMENT",
			ErrorFrame:  `{"error":{"code":400,"status":"INVALID_ARGUMENT"}}`,
			RequestHeaders: SanitizeRelayDiagnosticHeaders(http.Header{
				"Authorization": {"Bearer super-secret-token"},
				"Cookie":        {"sid=secret-cookie"},
				"Content-Type":  {"application/json"},
			}),
			RequestBodyPrepared: `{"model":"gemini-4-neon-xhigh"}`,
			ResponseBodyDecoded: `data: {"error":{"code":400,"status":"INVALID_ARGUMENT"}}`,
		})
		if err != nil {
			t.Fatalf("WriteAntigravityRelay400Capture(%d) error = %v", i, err)
		}
		lastPath = path
	}

	entries, errReadDir := os.ReadDir(dir)
	if errReadDir != nil {
		t.Fatalf("ReadDir() error = %v", errReadDir)
	}
	if len(entries) != antigravityRelay400CaptureMaxFiles {
		t.Fatalf("capture file count = %d, want %d", len(entries), antigravityRelay400CaptureMaxFiles)
	}
	raw, errRead := os.ReadFile(lastPath)
	if errRead != nil {
		t.Fatalf("ReadFile() error = %v", errRead)
	}
	text := string(raw)
	if strings.Contains(text, "super-secret-token") || strings.Contains(text, "secret-cookie") {
		t.Fatalf("capture file leaked secret header: %s", text)
	}
	if !strings.Contains(text, "[REDACTED]") || !strings.Contains(text, "application/json") {
		t.Fatalf("capture file missing redacted/preserved headers: %s", text)
	}
}
