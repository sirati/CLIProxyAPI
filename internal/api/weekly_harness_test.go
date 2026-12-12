package api

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	coreexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

func TestWeeklyRelayPin(t *testing.T) {
	upstream := newFakeCloudCode(t, nil)
	f := newRelayFixture(t, upstream, relayFixtureOptions{credentials: []*auth.Auth{relayCredential("one", "a@example.com", "one"), relayCredential("two", "b@example.com", "two")}})
	a := f.credential(t, "two")
	var answered atomic.Int32
	h := f.server.weeklyHandler(a, relayModel, "fixture", &answered)
	send := func(path, model string) int {
		r := httptest.NewRequest("POST", "/agy/unit/v1internal:"+path, strings.NewReader(`{"model":"`+model+`","request":{}}`))
		r.Header.Set("Authorization", "Bearer fixture")
		r.Header.Set("User-Agent", relayUA1529)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	if send("generateContent", "wrong") != 403 || send("generateContent", relayModel) != 200 {
		t.Fatal("model gate failed")
	}
	if got := upstream.tokens(); len(got) != 1 || got[0] != "two" {
		t.Fatalf("pin failed %v", got)
	}
	a.Disabled = true
	if _, err := f.manager.Update(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	if send("generateContent", relayModel) != 409 || len(upstream.tokens()) != 1 {
		t.Fatal("disabled pin failed over")
	}
}

// Set WEEKLY_CLI_TEST to exercise installed CLIs against a loopback fixture.
func TestWeeklyInstalledCLI(t *testing.T) {
	if os.Getenv("WEEKLY_CLI_TEST") == "" {
		t.Skip("requires installed clients")
	}
	for _, tc := range []struct{ provider, model string }{{"codex", "gpt-6.3-astra"}, {"antigravity", ""}, {"antigravity", "gemini-4-neon-high"}} {
		t.Run(tc.provider+tc.model, func(t *testing.T) {
			var answered atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				raw, _ := io.ReadAll(r.Body)
				path := r.URL.Path
				t.Log(r.Method, path, ojson.GetBytes(raw, "model").String(), r.Header.Get("Authorization") == "Bearer fixture")
				if r.Header.Get("Authorization") != "Bearer fixture" {
					w.WriteHeader(403)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				switch {
				case strings.HasSuffix(path, "/responses"):
					n := answered.Add(1)
					w.Header().Set("Content-Type", "text/event-stream")
					fmt.Fprintf(w, "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_%d\",\"status\":\"in_progress\"}}\n\n", n)
					fmt.Fprint(w, `data: {"type":"response.output_item.done","output_index":0,"item":{"id":"msg_a","type":"message","role":"assistant","content":[{"type":"output_text","text":"Hello!"}]}}

data: {"type":"response.completed","response":{"id":"resp_a","status":"completed","output":[],"usage":{"input_tokens":10,"output_tokens":2,"total_tokens":12}}}

`)
				case strings.HasSuffix(path, "userinfo"):
					fmt.Fprint(w, `{"id":"test","email":"test@example.com"}`)
				case strings.HasSuffix(path, "loadCodeAssist"):
					fmt.Fprint(w, `{"cloudaicompanionProject":"test","currentTier":{"id":"free-tier"}}`)
				case strings.HasSuffix(path, "retrieveUserQuotaSummary") || strings.HasSuffix(path, "fetchQuotaStatus"):
					fmt.Fprint(w, `{"groups":[{"displayName":"Gemini Models","buckets":[{"bucketId":"gemini-weekly","window":"weekly","remainingFraction":1,"resetTime":"1970-01-01T00:00:00Z"}]}]}`)
				case strings.HasSuffix(path, "fetchAvailableModels"):
					fmt.Fprint(w, `{"agentModelSorts":[{"displayName":"Recommended","groups":[{"modelIds":["gemini-4-neon-high","gemini-4-neon-low"]}]}],"models":{"gemini-4-neon-low":{"model":"MODEL_PLACEHOLDER_M534","thinkingLevel":1,"displayName":"Gemini 4 Neon (Low)"},"gemini-4-neon-high":{"model":"MODEL_PLACEHOLDER_M532","thinkingLevel":3,"supportsThinking":true,"displayName":"Gemini 4 Neon (High)","quotaInfo":{"remainingFraction":1}}}}`)
				case strings.HasSuffix(path, "streamGenerateContent"):
					answered.Add(1)
					w.Header().Set("Content-Type", "text/event-stream")
					fmt.Fprint(w, "data: "+`{"response":{"candidates":[{"content":{"role":"model","parts":[{"text":"Hello!"}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":3,"candidatesTokenCount":2,"totalTokenCount":5}}}`+"\n\n")
				default:
					fmt.Fprint(w, "{}")
				}
			}))
			defer srv.Close()
			if err := weeklyCLI(t.Context(), tc.provider, tc.model, srv.URL, "fixture", &answered); err != nil {
				t.Fatal(err)
			}
		})
	}
}

type weeklyCodexCapture struct {
	serverResponsesWebsocketCaptureExecutor
	selected string
}

func (e *weeklyCodexCapture) ExecuteStream(ctx context.Context, a *auth.Auth, req coreexecutor.Request, opts coreexecutor.Options) (*coreexecutor.StreamResult, error) {
	e.selected = a.ID
	ch := make(chan coreexecutor.StreamChunk, 1)
	ch <- coreexecutor.StreamChunk{Payload: []byte("data: " + `{"type":"response.completed","response":{"id":"resp-test","status":"completed","output":[]}}` + "\n\n")}
	close(ch)
	return &coreexecutor.StreamResult{Chunks: ch}, nil
}

func TestWeeklyCodexPin(t *testing.T) {
	s := newTestServer(t)
	m := s.handlers.AuthManager
	e := &weeklyCodexCapture{}
	m.RegisterExecutor(e)
	const model = "gpt-6.3-astra"
	var target *auth.Auth
	for _, id := range []string{"weekly-first", "weekly-second"} {
		a, err := m.Register(t.Context(), &auth.Auth{ID: id, Provider: "codex", Status: auth.StatusActive})
		if err != nil {
			t.Fatal(err)
		}
		registry.GetGlobalRegistry().RegisterClient(id, "codex", []*registry.ModelInfo{{ID: model}})
		t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(id) })
		m.RefreshSchedulerEntry(id)
		target = a
	}
	var answers atomic.Int32
	h := s.weeklyHandler(target, model, "fixture", &answers)
	req := httptest.NewRequest("POST", "/v1/responses", strings.NewReader(`{"model":"gpt-6.3-astra","stream":true,"input":"Hi"}`))
	req.Header.Set("Authorization", "Bearer fixture")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 || e.selected != target.ID || answers.Load() != 1 {
		t.Fatalf("status=%d selected=%q %s", rec.Code, e.selected, rec.Body.String())
	}
}
