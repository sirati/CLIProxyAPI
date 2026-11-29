package cliproxy

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/antigravityrelay"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/misc"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/config"
)

func TestAntigravityRelayStopsModelProbes(t *testing.T) {
	resetAntigravityCapabilityCache()
	t.Cleanup(resetAntigravityCapabilityCache)
	t.Cleanup(func() {
		antigravityrelay.Configure(antigravityrelay.Settings{})
		misc.SetAntigravityVersionFetchPaused(false)
	})
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"models":{"gemini-3-flash":{"model":"MODEL_X"}}}`))
	}))
	t.Cleanup(server.Close)

	on := &config.Config{}
	on.Antigravity.Relay.Enabled = true
	svc := &Service{cfg: on, coreManager: coreauth.NewManager(nil, nil, nil)}
	svc.applyAntigravityRelayConfig(on)
	if !antigravityrelay.Enabled() || !antigravityrelay.BlocksOtherClients() {
		t.Fatal("relay settings were not published")
	}
	ctx := t.Context()
	auth, _ := svc.coreManager.Register(ctx, antigravityTestAuth("relay-no-probe", server.URL))
	t.Cleanup(func() { GlobalModelRegistry().UnregisterClient(auth.ID) })

	svc.registerModelsForAuth(ctx, auth)
	svc.refreshAntigravityModels(ctx)
	svc.queueAntigravityModelRefresh(ctx, auth, "antigravity")
	svc.WaitAntigravityProbes()
	if got := calls.Load(); got != 0 {
		t.Fatalf("fetchAvailableModels calls with the relay on = %d, want 0", got)
	}

	// The same service probes once the relay is off, so the fake is reachable.
	off := &config.Config{}
	svc.cfgMu.Lock()
	svc.cfg = off
	svc.cfgMu.Unlock()
	svc.applyAntigravityRelayConfig(off)
	svc.registerModelsForAuth(ctx, auth)
	svc.WaitAntigravityProbes()
	if calls.Load() == 0 {
		t.Fatal("no probe with the relay off; the test does not reach its fake")
	}
}
