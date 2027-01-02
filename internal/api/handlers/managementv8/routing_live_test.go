package managementv8

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestGetLiveRoutingEndpoint(t *testing.T) {
	gin.SetMode(gin.TestMode)

	mgr := coreauth.NewManager(nil, coreauth.NewClaudeWeeklyResetFirstSelector(&coreauth.WeightedRoundRobinSelector{}), nil)
	_, err := mgr.Register(context.Background(), &coreauth.Auth{
		ID:       "codex-a.json",
		FileName: "codex-a.json",
		Provider: "codex",
		Status:   coreauth.StatusActive,
	})
	if err != nil {
		t.Fatalf("register: %v", err)
	}

	h := NewHandler(mgr)
	engine := gin.New()
	engine.GET("/v8/management/routing/live", h.GetLiveRouting)

	rec := httptest.NewRecorder()
	engine.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v8/management/routing/live", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("expected Cache-Control: no-store, got %q", cc)
	}

	var resp coreauth.LiveRoutingSnapshot
	if errUnmarshal := json.Unmarshal(rec.Body.Bytes(), &resp); errUnmarshal != nil {
		t.Fatalf("unmarshal response: %v", errUnmarshal)
	}
	if !resp.Policy.ClaudeWeeklyResetFirst {
		t.Fatalf("expected claude_weekly_reset_first=true")
	}
	if resp.Policy.Strategy != "weighted-round-robin" {
		t.Fatalf("expected weighted-round-robin, got %q", resp.Policy.Strategy)
	}
	if len(resp.Pools) != 1 || resp.Pools[0].ID != "codex" {
		t.Fatalf("expected 1 codex pool, got %+v", resp.Pools)
	}
}
