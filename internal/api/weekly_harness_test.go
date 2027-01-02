package api

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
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

// A weekly starter turn is CLIProxy's own call, so it counts in the general
// recent-request bucket even though its model belongs to gemini-weekly. A
// client turn on the same model counts against gemini-weekly.
func TestWeeklyRelayTurnCountsAsGeneral(t *testing.T) {
	upstream := newFakeCloudCode(t, nil)
	f := newRelayFixture(t, upstream, relayFixtureOptions{credentials: []*auth.Auth{relayCredential("one", "a@example.com", "one")}})
	a := f.credential(t, "one")
	var answered atomic.Int32
	h := f.server.weeklyHandler(a, relayModel, "fixture", &answered)
	r := httptest.NewRequest("POST", "/agy/unit/v1internal:generateContent", strings.NewReader(`{"model":"`+relayModel+`","request":{}}`))
	r.Header.Set("Authorization", "Bearer fixture")
	r.Header.Set("User-Agent", relayUA1529)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("weekly generateContent = %d, want 200", w.Code)
	}
	if resp, _ := f.agy(t, relayRequest{path: "/agy/client/v1internal:generateContent", body: `{"model":"` + relayModel + `","request":{}}`}); resp.StatusCode != 200 {
		t.Fatalf("client generateContent = %d, want 200", resp.StatusCode)
	}

	got, ok := f.manager.GetByID("one")
	if !ok || got == nil {
		t.Fatal("credential one missing")
	}
	var general, gemini int64
	for _, bucket := range got.RecentRequestsSnapshot(time.Now()) {
		if bucket.QuotaBuckets == nil {
			t.Fatalf("bucket %q has no quota_buckets", bucket.Time)
		}
		general += bucket.QuotaBuckets.General.Success
		gemini += bucket.QuotaBuckets.Gemini.Success
	}
	if general != 1 || gemini != 1 {
		t.Fatalf("recent successes (general=%d, gemini=%d), want (1, 1)", general, gemini)
	}
}

// Set WEEKLY_CLI_TEST to exercise installed CLIs against a loopback fixture.
func TestWeeklyInstalledCLI(t *testing.T) {
	if os.Getenv("WEEKLY_CLI_TEST") == "" {
		t.Skip("requires installed clients")
	}
	for _, tc := range []struct{ provider, model string }{
		{"codex", "gpt-6.3-astra"},
		{"antigravity", ""},
		{"antigravity", "gemini-4-neon-high"},
		{"antigravity", "claude-sonnet-5-5-low"},
	} {
		t.Run(tc.provider+tc.model, func(t *testing.T) {
			var answered atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				raw, _ := io.ReadAll(r.Body)
				path := r.URL.Path
				reqModel := ojson.GetBytes(raw, "model").String()
				reqType := ojson.GetBytes(raw, "requestType").String()
				t.Log(r.Method, path, reqModel, reqType, r.Header.Get("Authorization") == "Bearer fixture")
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
					fmt.Fprint(w, `{"agentModelSorts":[{"displayName":"Recommended","groups":[{"modelIds":["gemini-4-neon-high","gemini-4-neon-low","claude-sonnet-5-5-low"]}]}],"models":{"gemini-4-neon-low":{"model":"MODEL_PLACEHOLDER_M534","thinkingLevel":1,"displayName":"Gemini 4 Neon (Low)"},"gemini-4-neon-high":{"model":"MODEL_PLACEHOLDER_M532","thinkingLevel":3,"supportsThinking":true,"displayName":"Gemini 4 Neon (High)","quotaInfo":{"remainingFraction":1}},"claude-sonnet-5-5-low":{"model":"MODEL_PLACEHOLDER_M540","thinkingLevel":1,"supportsThinking":true,"displayName":"Claude Sonnet 5.5 (Low)","quotaInfo":{"remainingFraction":1}}}}`)
				case strings.HasSuffix(path, "streamGenerateContent") || strings.HasSuffix(path, "generateContent"):
					if tc.model == "" || reqModel != tc.model {
						w.WriteHeader(403)
						fmt.Fprint(w, `{"error":{"code":403,"message":"model not pinned","status":"PERMISSION_DENIED"}}`)
						return
					}
					answered.Add(1)
					w.Header().Set("Content-Type", "text/event-stream")
					fmt.Fprint(w, "data: "+`{"response":{"candidates":[{"content":{"role":"model","parts":[{"text":"Hello!"}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":3,"candidatesTokenCount":2,"totalTokenCount":5}}}`+"\n\n")
				default:
					fmt.Fprint(w, "{}")
				}
			}))
			defer srv.Close()
			if err := weeklyCLI(t.Context(), nil, tc.provider, tc.model, srv.URL, "fixture", &answered); err != nil {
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

func TestWeeklyACPHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_WEEKLY_ACP_HELPER") != "1" {
		return
	}
	args := os.Args
	sep := -1
	for i, arg := range args {
		if arg == "--" {
			sep = i
			break
		}
	}
	var acpArgs []string
	if sep >= 0 {
		acpArgs = args[sep+1:]
	}
	if len(acpArgs) != 2 || acpArgs[0] != "acp" || acpArgs[1] != "--disable-telemetry" {
		fmt.Fprintf(os.Stderr, "unexpected args: %v\n", acpArgs)
		os.Exit(2)
	}
	mode := os.Getenv("WEEKLY_ACP_HELPER_MODE")
	reader := bufio.NewReader(os.Stdin)
	writeJSON := func(v any) {
		raw, err := json.Marshal(v)
		if err != nil {
			os.Exit(3)
		}
		raw = append(raw, '\n')
		if _, err := os.Stdout.Write(raw); err != nil {
			os.Exit(4)
		}
	}
	wantModel := os.Getenv("WEEKLY_ACP_HELPER_MODEL")
	var seq []string
	for {
		line, err := reader.ReadBytes('\n')
		if err != nil && len(bytes.TrimSpace(line)) == 0 {
			break
		}
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 {
			continue
		}
		msg := ojson.ParseBytes(trimmed)
		id := msg.Get("id").Value()
		method := msg.Get("method").String()
		if method == "" {
			continue
		}
		seq = append(seq, method)
		switch method {
		case "initialize":
			// Emit a harmless non-JSON line before the response to test parser resilience.
			_, _ = os.Stdout.WriteString("agy acp ready\n")
			writeJSON(map[string]any{
				"jsonrpc": "2.0",
				"id":      id,
				"result": map[string]any{
					"protocolVersion": 1,
					"agentInfo":       map[string]any{"name": "antigravity", "version": "1.5.29"},
					"authMethods":     []map[string]any{{"id": "oauth-personal", "name": "Google"}},
				},
			})
		case "authenticate":
			if msg.Get("params.methodId").String() != "oauth-personal" {
				writeJSON(map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": -32602, "message": "bad auth method"}})
				continue
			}
			writeJSON(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{}})
		case "session/new":
			writeJSON(map[string]any{
				"jsonrpc": "2.0",
				"id":      id,
				"result": map[string]any{
					"sessionId": "11111111-2222-4333-8444-555555555555",
					"configOptions": []map[string]any{
						{"id": "model", "category": "model", "type": "select", "currentValue": "gemini-4-neon"},
					},
				},
			})
		case "session/set_config_option":
			if msg.Get("params.sessionId").String() != "11111111-2222-4333-8444-555555555555" ||
				msg.Get("params.configId").String() != "model" ||
				msg.Get("params.value").String() != wantModel {
				writeJSON(map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": -32602, "message": "unexpected model option"}})
				continue
			}
			writeJSON(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{}})
		case "session/prompt":
			if msg.Get("params.sessionId").String() != "11111111-2222-4333-8444-555555555555" {
				writeJSON(map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": -32602, "message": "bad sessionId"}})
				continue
			}
			if mode == "permission" {
				// Simulate an unexpected server-to-client permission request and verify client cancels it.
				writeJSON(map[string]any{
					"jsonrpc": "2.0",
					"id":      99,
					"method":  "session/request_permission",
					"params":  map[string]any{"sessionId": "11111111-2222-4333-8444-555555555555"},
				})
				permLine, permErr := reader.ReadBytes('\n')
				if permErr != nil {
					os.Exit(5)
				}
				permResp := ojson.ParseBytes(bytes.TrimSpace(permLine))
				if permResp.Get("id").Int() != 99 || permResp.Get("result.outcome.outcome").String() != "cancelled" {
					os.Exit(6)
				}
			}
			if mode != "empty_reply" {
				writeJSON(map[string]any{
					"jsonrpc": "2.0",
					"method":  "session/update",
					"params": map[string]any{
						"sessionId": "11111111-2222-4333-8444-555555555555",
						"update": map[string]any{
							"sessionUpdate": "agent_message_chunk",
							"content":       map[string]any{"type": "text", "text": "Hello!"},
						},
					},
				})
			}
			writeJSON(map[string]any{
				"jsonrpc": "2.0",
				"id":      id,
				"result":  map[string]any{"stopReason": "end_turn"},
			})
		default:
			writeJSON(map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": -32601, "message": "unknown method"}})
		}
	}
	wantSeq := []string{"initialize", "authenticate", "session/new", "session/set_config_option", "session/prompt", "session/prompt"}
	if mode != "empty_reply" && strings.Join(seq, ",") != strings.Join(wantSeq, ",") {
		fmt.Fprintf(os.Stderr, "unexpected sequence: got %v want %v\n", seq, wantSeq)
		os.Exit(7)
	}
	os.Exit(0)
}

func TestWeeklyAGYACPProtocol(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	wrapper := t.TempDir() + "/fake-agy.sh"
	script := fmt.Sprintf("#!/bin/sh\nexec %q -test.run=^TestWeeklyACPHelperProcess$ -- \"$@\"\n", exe)
	if err := os.WriteFile(wrapper, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}

	t.Run("completes two turns over ACP JSON-RPC", func(t *testing.T) {
		var answered atomic.Int32
		answered.Store(2)
		env := append(os.Environ(),
			"GO_WANT_WEEKLY_ACP_HELPER=1",
			"WEEKLY_ACP_HELPER_MODEL=gemini-4-neon-high",
			"WEEKLY_ACP_HELPER_MODE=permission",
		)
		if err := runWeeklyAGYACP(t.Context(), wrapper, t.TempDir(), env, "gemini-4-neon-high", &answered); err != nil {
			t.Fatalf("runWeeklyAGYACP failed: %v", err)
		}
	})

	t.Run("fails when assistant emits no text", func(t *testing.T) {
		var answered atomic.Int32
		answered.Store(2)
		env := append(os.Environ(),
			"GO_WANT_WEEKLY_ACP_HELPER=1",
			"WEEKLY_ACP_HELPER_MODEL=gemini-4-neon-high",
			"WEEKLY_ACP_HELPER_MODE=empty_reply",
		)
		if err := runWeeklyAGYACP(t.Context(), wrapper, t.TempDir(), env, "gemini-4-neon-high", &answered); err == nil {
			t.Fatal("expected error for empty ACP reply")
		}
	})
}
