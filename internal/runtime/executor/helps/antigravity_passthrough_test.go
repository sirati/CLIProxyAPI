package helps

import (
	"context"
	"strings"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/antigravityrelay"
)

func TestRelayErrorFrame(t *testing.T) {
	const frame = `{"error":{"code":403,"status":"PERMISSION_DENIED"}}`
	const nestedFrame = `{"response":{"error":{"code":400,"status":"INVALID_ARGUMENT","message":"Request contains an invalid argument."}}}`
	for _, tc := range []struct {
		name   string
		body   string
		stream bool
		want   string
	}{
		{"json error", frame, false, frame},
		{"json nested response error", nestedFrame, false, nestedFrame},
		{"json answer", `{"response":{"candidates":[]}}`, false, ""},
		{"json null error", `{"error":null,"response":{}}`, false, ""},
		{"stream error after text", "data: {\"response\":{}}\n\ndata: " + frame + "\n\n", true, frame},
		{"stream nested response error", "data: {\"response\":{}}\n\ndata: " + nestedFrame + "\n\n", true, nestedFrame},
		{"stream without error", "data: {\"response\":{}}\n\n", true, ""},
		{"not json", "upstream said no", false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := string(RelayErrorFrame([]byte(tc.body), tc.stream)); got != tc.want {
				t.Fatalf("RelayErrorFrame() = %q, want %q", got, tc.want)
			}
		})
	}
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

	t.Run("truncates oversized payloads cleanly", func(t *testing.T) {
		raw := []byte(`{"error":{"code":400,"status":"INVALID_ARGUMENT","message":"` + strings.Repeat("a", 500) + `"}}`)
		_, summary := CompactRelayErrorSummary(raw, 64)
		if !strings.HasSuffix(summary, "...(truncated)") || len(summary) > 64+len("...(truncated)") {
			t.Fatalf("unexpected truncation: len=%d summary=%q", len(summary), summary)
		}
	})
}
