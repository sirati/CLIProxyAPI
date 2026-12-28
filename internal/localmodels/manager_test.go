package localmodels

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

func TestManagerSSEWatchAndStateTransitions(t *testing.T) {
	t.Parallel()

	eventCh := make(chan string, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/models" {
			http.NotFound(w, r)
			return
		}
		if r.URL.Query().Get("watch") == "true" {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			flusher := w.(http.Flusher)
			// Initial catalog: two models, both inactive.
			_, _ = fmt.Fprintf(w, "event: catalog\ndata: %s\n\n", `{"object":"list","data":[{"id":"qwen3.8-27b-quasar","display_name":"Qwen 3.8 27B Quasar","context_length":262144,"max_output_tokens":32768,"api_formats":["anthropic"],"capabilities":{"thinking":true,"tool_search":false,"vision":false,"reasoning_efforts":["low","high"]},"serving_state":"inactive","serving_detail":{"phase":"OFF","reason":"Idle"}},{"id":"qwen3.8-27b-nvfp4","display_name":"Qwen 3.8 27B NVFP4","context_length":131072,"api_formats":["anthropic","openai"],"serving_state":"inactive"}]}`)
			flusher.Flush()
			for {
				select {
				case <-r.Context().Done():
					return
				case payload := <-eventCh:
					_, _ = fmt.Fprintf(w, "event: catalog\ndata: %s\n\n", payload)
					flusher.Flush()
				}
			}
		}
		http.Error(w, "unexpected non-watch request", http.StatusBadRequest)
	}))
	defer srv.Close()

	mgr := NewManager(srv.Client())
	var (
		catMu        sync.Mutex
		catalogCalls int
	)
	catalogUpdated := make(chan struct{}, 4)
	mgr.SetOnCatalogChanged(func(_ string) {
		catMu.Lock()
		catalogCalls++
		catMu.Unlock()
		select {
		case catalogUpdated <- struct{}{}:
		default:
		}
	})

	watchCh, unwatch := mgr.Watch()
	defer unwatch()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	mgr.Start(ctx, []config.LocalProviderConfig{
		{
			Name:      "ninfer",
			BaseURL:   srv.URL,
			Harnesses: []string{config.LocalHarnessAntigravity, config.LocalHarnessClaudeCode},
			Models: []config.LocalProviderModelOverride{
				{
					Name:      "qwen3.8-27b-nvfp4",
					Harnesses: []string{config.LocalHarnessCodex},
				},
			},
		},
	})
	defer mgr.Stop()

	waitFor := func(desc string, pred func(Snapshot) bool) Snapshot {
		t.Helper()
		deadline := time.NewTimer(5 * time.Second)
		defer deadline.Stop()
		for {
			snap := mgr.Snapshot("", "cpa-local-agy-secret")
			if pred(snap) {
				return snap
			}
			select {
			case <-watchCh:
			case <-deadline.C:
				t.Fatalf("timed out waiting for %s; last snapshot = %+v", desc, snap)
			}
		}
	}

	snap := waitFor("initial SSE catalog", func(s Snapshot) bool {
		return len(s.Models) == 2 && s.Models[0].Reachable
	})
	if snap.Revision == 0 {
		t.Fatalf("Revision = %d, want > 0", snap.Revision)
	}
	m0 := snap.Models[0]
	if m0.ID != "qwen3.8-27b-quasar" || m0.ServingState != ServingStateInactive {
		t.Fatalf("unexpected model 0: %+v", m0)
	}
	if m0.Launch.Antigravity == nil || m0.Launch.Antigravity.APIKey != "cpa-local-agy-secret" || m0.Launch.Antigravity.GatewayURLPath != "/local/agy" {
		t.Fatalf("unexpected antigravity launch: %+v", m0.Launch.Antigravity)
	}
	if m0.Launch.ClaudeCode == nil || m0.Launch.ClaudeCode.ProxyProvider != "local" || !m0.Launch.ClaudeCode.DisableToolSearch || m0.Launch.ClaudeCode.MaxContextTokens != 262144 {
		t.Fatalf("unexpected claude-code launch: %+v", m0.Launch.ClaudeCode)
	}
	if m0.Launch.Codex != nil {
		t.Fatalf("expected codex launch nil for quasar, got %+v", m0.Launch.Codex)
	}
	if !slices.Equal(m0.Capabilities.ReasoningEfforts, []string{"low", "high"}) {
		t.Fatalf("reasoning_efforts = %v, want [low high]", m0.Capabilities.ReasoningEfforts)
	}

	// Verify client-mirror snapshot omits antigravity api_key.
	clientSnap := mgr.Snapshot("antigravity", "")
	if len(clientSnap.Models) != 1 || clientSnap.Models[0].ID != "qwen3.8-27b-quasar" {
		t.Fatalf("antigravity-filtered models = %+v, want only quasar", clientSnap.Models)
	}
	if clientSnap.Models[0].Launch.Antigravity.APIKey != "" {
		t.Fatalf("expected empty api_key on client mirror, got %q", clientSnap.Models[0].Launch.Antigravity.APIKey)
	}

	// Verify per-model harness override exposed nvfp4 only to codex.
	codexSnap := mgr.Snapshot("codex", "")
	if len(codexSnap.Models) != 1 || codexSnap.Models[0].ID != "qwen3.8-27b-nvfp4" {
		t.Fatalf("codex-filtered models = %+v, want only nvfp4", codexSnap.Models)
	}

	catMu.Lock()
	callsBeforeStateChange := catalogCalls
	catMu.Unlock()

	// Push pure state transition inactive -> queued (must bump revision without churning catalog callback).
	prevRev := snap.Revision
	eventCh <- `{"object":"list","data":[{"id":"qwen3.8-27b-quasar","display_name":"Qwen 3.8 27B Quasar","context_length":262144,"max_output_tokens":32768,"api_formats":["anthropic"],"capabilities":{"thinking":true,"tool_search":false,"vision":false,"reasoning_efforts":["low","high"]},"serving_state":"queued","serving_detail":{"phase":"WAITING_GPU","reason":"Waiting behind 1 job","queue_position":2,"held_requests":1}},{"id":"qwen3.8-27b-nvfp4","display_name":"Qwen 3.8 27B NVFP4","context_length":131072,"api_formats":["anthropic","openai"],"serving_state":"inactive"}]}`

	snap2 := waitFor("queued state transition", func(s Snapshot) bool {
		return s.Revision > prevRev && len(s.Models) == 2 && s.Models[0].ServingState == ServingStateQueued
	})
	if snap2.Models[0].ServingDetail == nil || snap2.Models[0].ServingDetail.QueuePosition == nil || *snap2.Models[0].ServingDetail.QueuePosition != 2 {
		t.Fatalf("unexpected serving_detail: %+v", snap2.Models[0].ServingDetail)
	}
	catMu.Lock()
	callsAfterStateChange := catalogCalls
	catMu.Unlock()
	if callsAfterStateChange != callsBeforeStateChange {
		t.Fatalf("pure serving_state transition triggered catalog callback (%d -> %d)", callsBeforeStateChange, callsAfterStateChange)
	}
}

func TestManagerFallbackJSONPollingDefaultsToServing(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"object":"list","data":[{"id":"llama3.3-70b","object":"model"}]}`))
	}))
	defer srv.Close()

	mgr := NewManager(srv.Client())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	mgr.ApplyConfig([]config.LocalProviderConfig{
		{
			Name:      "ollama",
			BaseURL:   srv.URL,
			APIFormat: "openai",
			Harnesses: []string{config.LocalHarnessOpenAI},
		},
	})
	if err := mgr.FetchOnce(ctx, "ollama"); err != nil {
		t.Fatalf("FetchOnce failed: %v", err)
	}
	snap := mgr.Snapshot("", "")
	if len(snap.Models) != 1 {
		t.Fatalf("len(Models) = %d, want 1", len(snap.Models))
	}
	if snap.Models[0].ServingState != ServingStateServing {
		t.Fatalf("ServingState = %q, want serving for generic server omitting serving_state", snap.Models[0].ServingState)
	}
	if snap.Models[0].APIFormat != "openai" {
		t.Fatalf("APIFormat = %q, want openai", snap.Models[0].APIFormat)
	}
}
