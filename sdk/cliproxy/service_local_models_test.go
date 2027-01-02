package cliproxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/constant"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/localmodels"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestServiceLocalProvidersSynthesisAndDynamicModelRegistration(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/models" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"object": "list",
			"data": [
				{
					"id": "qwen3_8_27b_quasar.ninfer",
					"display_name": "Qwen 3.8 27B Quasar",
					"context_length": 262144,
					"max_output_tokens": 32768,
					"aliases": ["local"],
					"api_formats": ["anthropic"],
					"serving_state": "inactive"
				}
			]
		}`))
	}))
	defer upstream.Close()

	cfg := &internalconfig.Config{
		LocalProviders: []internalconfig.LocalProviderConfig{
			{
				Name:      "ninfer",
				BaseURL:   upstream.URL,
				APIFormat: "anthropic",
				Harnesses: []string{"antigravity", "claude-code"},
			},
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	coreMgr := coreauth.NewManager(nil, nil, nil)
	localMgr := localmodels.NewManager(upstream.Client())
	defer localMgr.Stop()

	svc := &Service{
		cfg:         cfg,
		coreManager: coreMgr,
		localModels: localMgr,
	}
	t.Cleanup(func() {
		registry.GetGlobalRegistry().UnregisterClient("local:ninfer")
	})

	localMgr.Start(ctx, cfg.LocalProviders)
	localMgr.WaitInitialSync(ctx, 2*time.Second)

	svc.registerConfigAPIKeyAuths(coreauth.WithSkipPersist(ctx), cfg)
	svc.registerAvailableExecutors(ctx, executorRegistrationOptions{
		includeBaseline: true,
		auths:           coreMgr.List(),
	})

	auth, ok := coreMgr.GetByID("local:ninfer")
	if !ok || auth == nil {
		t.Fatal("expected synthesized auth local:ninfer in coreManager")
	}
	if auth.Provider != constant.Local {
		t.Fatalf("auth.Provider = %q, want %q", auth.Provider, constant.Local)
	}
	if !coreauth.IsConfigAPIKeyAuth(auth) {
		t.Fatalf("expected IsConfigAPIKeyAuth(local:ninfer) == true")
	}
	if auth.Attributes["cloak_mode"] != "never" {
		t.Fatalf("cloak_mode = %q, want never", auth.Attributes["cloak_mode"])
	}
	if _, hasExec := coreMgr.Executor(constant.Local); !hasExec {
		t.Fatal("expected LocalExecutor to be registered on coreManager")
	}

	reg := registry.GetGlobalRegistry()
	if !reg.ModelExposedToHarness("qwen3_8_27b_quasar.ninfer", constant.Local, "antigravity") {
		t.Fatal("expected qwen3_8_27b_quasar.ninfer exposed to antigravity")
	}
	if !reg.ModelExposedToHarness("qwen3_8_27b_quasar.ninfer", constant.Local, "claude-code") {
		t.Fatal("expected qwen3_8_27b_quasar.ninfer exposed to claude-code")
	}
	if reg.ModelExposedToHarness("qwen3_8_27b_quasar.ninfer", constant.Local, "codex") {
		t.Fatal("expected qwen3_8_27b_quasar.ninfer NOT exposed to codex")
	}
	if !reg.ModelExposedToHarness("local", constant.Local, "claude-code") {
		t.Fatal("expected alias 'local' exposed to claude-code")
	}
	// AliasOnly entries must not clutter /v1/models listings.
	for _, m := range reg.GetAvailableModels("claude") {
		if id, _ := m["id"].(string); id == "local" {
			t.Fatal("AliasOnly model 'local' should not appear in GetAvailableModels('claude')")
		}
	}
}
