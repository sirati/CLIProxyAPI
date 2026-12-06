package cliproxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/antigravityrelay"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/misc"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/config"
)

// While the relay is on, registering an Antigravity credential and refreshing
// its models must not make the proxy call Cloud Code itself.
func TestAntigravityRelayStopsProxyOwnModelProbes(t *testing.T) {
	resetAntigravityCapabilityCache()
	t.Cleanup(resetAntigravityCapabilityCache)
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)

	cfg := &config.Config{}
	cfg.Antigravity.Relay.Enabled = true
	cfg.Antigravity.RefreshMode = "lazy"
	svc := &Service{cfg: cfg, coreManager: coreauth.NewManager(nil, nil, nil)}
	svc.applyAntigravityRelayConfig(cfg)
	t.Cleanup(func() {
		svc.applyAntigravityRelayConfig(&config.Config{})
		antigravityrelay.Configure(antigravityrelay.Settings{})
	})
	if !antigravityrelay.Enabled() || !antigravityrelay.BlocksOtherClients() || !misc.AntigravityVersionFetchPaused() {
		t.Fatal("the relay settings were not published")
	}

	ctx := context.Background()
	auth, errRegister := svc.coreManager.Register(ctx, antigravityTestAuth("relay-probe", server.URL))
	if errRegister != nil {
		t.Fatal(errRegister)
	}
	t.Cleanup(func() { GlobalModelRegistry().UnregisterClient(auth.ID) })
	svc.registerModelsForAuth(ctx, auth)
	svc.queueAntigravityModelRefresh(ctx, auth, "antigravity")
	svc.scheduleAntigravityModelRefresh(ctx, auth)
	svc.ensureLazyAntigravityCatalog(ctx, "gemini-3-flash")
	svc.WaitAntigravityProbes()
	if got := calls.Load(); got != 0 {
		t.Fatalf("Cloud Code calls = %d, want none while the relay is on", got)
	}
}
