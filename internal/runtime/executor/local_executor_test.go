package executor

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/constant"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/localmodels"
	_ "github.com/router-for-me/CLIProxyAPI/v8/internal/translator"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

func TestLocalExecutorAnthropicDelegationAliasAndPayloadBarrier(t *testing.T) {
	var (
		mu              sync.Mutex
		gotPath         string
		gotBody         []byte
		gotAuthHeader   string
		gotAPIKeyHeader string
	)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/models":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"object": "list",
				"data": [{
					"id": "qwen3_8_27b_quasar.ninfer",
					"display_name": "Qwen 3.8 27B Quasar",
					"aliases": ["local"],
					"api_formats": ["anthropic"],
					"serving_state": "serving"
				}]
			}`))
		case "/v1/messages":
			body, _ := io.ReadAll(r.Body)
			mu.Lock()
			gotPath = r.URL.Path
			gotBody = body
			gotAuthHeader = r.Header.Get("Authorization")
			gotAPIKeyHeader = r.Header.Get("X-Api-Key")
			mu.Unlock()
			if ojson.GetBytes(body, "stream").Bool() {
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = w.Write([]byte(
					"event: message_start\n" +
						`data: {"type":"message_start","message":{"id":"msg_local_1","type":"message","role":"assistant","model":"qwen3_8_27b_quasar.ninfer","content":[],"usage":{"input_tokens":5,"output_tokens":0}}}` + "\n\n" +
						"event: content_block_start\n" +
						`data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}` + "\n\n" +
						"event: content_block_delta\n" +
						`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"hello from local anthropic"}}` + "\n\n" +
						"event: content_block_stop\n" +
						`data: {"type":"content_block_stop","index":0}` + "\n\n" +
						"event: message_delta\n" +
						`data: {"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{"output_tokens":4}}` + "\n\n" +
						"event: message_stop\n" +
						`data: {"type":"message_stop"}` + "\n\n",
				))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"id": "msg_local_1",
				"type": "message",
				"role": "assistant",
				"model": "qwen3_8_27b_quasar.ninfer",
				"content": [{"type": "text", "text": "hello from local anthropic"}],
				"stop_reason": "end_turn",
				"usage": {"input_tokens": 5, "output_tokens": 4}
			}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	cfg := &config.Config{
		Payload: config.PayloadConfig{
			Override: []config.PayloadRule{
				{
					Models: []config.PayloadModelRule{
						{Name: "qwen3_8_27b_quasar.ninfer", Protocol: "claude"},
					},
					Params: map[string]any{
						"temperature": 0.25,
					},
				},
			},
		},
		LocalProviders: []config.LocalProviderConfig{
			{
				Name:      "ninfer",
				BaseURL:   upstream.URL + "/v1",
				APIFormat: "anthropic",
				APIKey:    "local-secret",
				Harnesses: []string{"antigravity", "claude-code"},
			},
		},
	}

	mgr := localmodels.NewManager(upstream.Client())
	mgr.ApplyConfig(cfg.LocalProviders)
	if err := mgr.FetchOnce(context.Background(), "ninfer"); err != nil {
		t.Fatalf("FetchOnce() error = %v", err)
	}

	exec := NewLocalExecutor(cfg, mgr)
	if exec.Identifier() != constant.Local {
		t.Fatalf("Identifier() = %q, want %q", exec.Identifier(), constant.Local)
	}
	if got := exec.RequestToFormat(cliproxyexecutor.Request{Model: "local"}, cliproxyexecutor.Options{}); got != sdktranslator.FormatClaude {
		t.Fatalf("RequestToFormat(local) = %q, want %q", got, sdktranslator.FormatClaude)
	}

	auth := &cliproxyauth.Auth{
		ID:       "local:ninfer",
		Provider: constant.Local,
		Label:    "ninfer",
		Attributes: map[string]string{
			"api_key":          "local-secret",
			"base_url":         upstream.URL + "/v1",
			"local_provider":   "ninfer",
			"local_api_format": "anthropic",
			"cloak_mode":       "never",
		},
	}

	geminiReq := []byte(`{"contents":[{"role":"user","parts":[{"text":"hi"}]}],"generationConfig":{"temperature":0.9}}`)
	resp, err := exec.Execute(context.Background(), auth, cliproxyexecutor.Request{
		Model:   "local",
		Payload: geminiReq,
	}, cliproxyexecutor.Options{
		SourceFormat:    sdktranslator.FormatGemini,
		ResponseFormat:  sdktranslator.FormatGemini,
		OriginalRequest: geminiReq,
	})
	if err != nil {
		t.Fatalf("Execute() error = %v", err)
	}

	mu.Lock()
	path := gotPath
	body := append([]byte(nil), gotBody...)
	apiKeyHdr := gotAPIKeyHeader
	authHdr := gotAuthHeader
	mu.Unlock()

	if path != "/v1/messages" {
		t.Fatalf("upstream path = %q, want /v1/messages (trailing /v1 must be stripped)", path)
	}
	if apiKeyHdr != "local-secret" && authHdr != "Bearer local-secret" {
		t.Fatalf("expected api key header, got x-api-key=%q authorization=%q", apiKeyHdr, authHdr)
	}
	if gotModel := ojson.GetBytes(body, "model").String(); gotModel != "qwen3_8_27b_quasar.ninfer" {
		t.Fatalf("upstream model = %q, want qwen3_8_27b_quasar.ninfer", gotModel)
	}
	if temp := ojson.GetBytes(body, "temperature").Float(); temp != 0.25 {
		t.Fatalf("payload override barrier not enforced: upstream temperature = %v, want 0.25", temp)
	}
	if !strings.Contains(string(resp.Payload), "hello from local anthropic") {
		t.Fatalf("translated Gemini response missing assistant text: %s", string(resp.Payload))
	}
}

func TestLocalExecutorOpenAIDelegationAndBaseURLNormalization(t *testing.T) {
	var (
		mu      sync.Mutex
		gotPath string
		gotBody []byte
	)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/models":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"object": "list",
				"data": [{
					"id": "llama-local-8b",
					"api_formats": ["openai"],
					"serving_state": "serving"
				}]
			}`))
		case "/v1/chat/completions":
			body, _ := io.ReadAll(r.Body)
			mu.Lock()
			gotPath = r.URL.Path
			gotBody = body
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"id": "chatcmpl_1",
				"object": "chat.completion",
				"created": 1700000000,
				"model": "llama-local-8b",
				"choices": [{
					"index": 0,
					"message": {"role": "assistant", "content": "hello from local openai"},
					"finish_reason": "stop"
				}],
				"usage": {"prompt_tokens": 3, "completion_tokens": 4, "total_tokens": 7}
			}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	cfg := &config.Config{
		LocalProviders: []config.LocalProviderConfig{
			{
				Name:      "ollama",
				BaseURL:   upstream.URL,
				APIFormat: "openai",
				Harnesses: []string{"*"},
			},
		},
	}

	mgr := localmodels.NewManager(upstream.Client())
	mgr.ApplyConfig(cfg.LocalProviders)
	if err := mgr.FetchOnce(context.Background(), "ollama"); err != nil {
		t.Fatalf("FetchOnce() error = %v", err)
	}

	exec := NewLocalExecutor(cfg, mgr)
	if got := exec.RequestToFormat(cliproxyexecutor.Request{Model: "llama-local-8b"}, cliproxyexecutor.Options{}); got != sdktranslator.FormatOpenAI {
		t.Fatalf("RequestToFormat(llama-local-8b) = %q, want %q", got, sdktranslator.FormatOpenAI)
	}

	auth := &cliproxyauth.Auth{
		ID:       "local:ollama",
		Provider: constant.Local,
		Label:    "ollama",
		Attributes: map[string]string{
			"api_key":          "local",
			"base_url":         upstream.URL,
			"local_provider":   "ollama",
			"local_api_format": "openai",
		},
	}

	reqBody := []byte(`{"model":"llama-local-8b","messages":[{"role":"user","content":"ping"}]}`)
	resp, err := exec.Execute(context.Background(), auth, cliproxyexecutor.Request{
		Model:   "llama-local-8b",
		Payload: reqBody,
	}, cliproxyexecutor.Options{
		SourceFormat:    sdktranslator.FormatOpenAI,
		ResponseFormat:  sdktranslator.FormatOpenAI,
		OriginalRequest: reqBody,
	})
	if err != nil {
		t.Fatalf("Execute() error = %v", err)
	}

	mu.Lock()
	path := gotPath
	body := append([]byte(nil), gotBody...)
	mu.Unlock()

	if path != "/v1/chat/completions" {
		t.Fatalf("upstream path = %q, want /v1/chat/completions (/v1 should be appended)", path)
	}
	if gotModel := ojson.GetBytes(body, "model").String(); gotModel != "llama-local-8b" {
		t.Fatalf("upstream model = %q, want llama-local-8b", gotModel)
	}
	if !strings.Contains(string(resp.Payload), "hello from local openai") {
		t.Fatalf("response missing assistant text: %s", string(resp.Payload))
	}
}
