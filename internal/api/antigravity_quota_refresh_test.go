package api

import (
	"context"
	"errors"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestAntigravityManualQuotaRefresh(t *testing.T) {
	disabled := relayCredential("disabled", "disabled@example.com", "d")
	disabled.Disabled = true
	f := newRelayFixture(t, newFakeCloudCode(t, nil), relayFixtureOptions{credentials: []*auth.Auth{relayCredential("one", "a@example.com", "a"), relayCredential("two", "b@example.com", "b"), disabled}})
	const path = "/v8/management/antigravity/quota/refresh"
	w := httptest.NewRecorder()
	f.server.engine.ServeHTTP(w, httptest.NewRequest("POST", path, nil))
	if w.Code != 401 && w.Code != 403 {
		t.Fatalf("unprotected refresh: %d", w.Code)
	}
	var mu sync.Mutex
	calls := map[string]int{}
	handler := f.server.antigravityQuotaRefresh(func(_ context.Context, a *auth.Auth, model string) error {
		mu.Lock()
		defer mu.Unlock()
		if model != "" {
			t.Error("unexpected model request")
		}
		calls[a.ID]++
		if a.ID == "two" {
			return errors.New("private CLI error")
		}
		return nil
	})
	w = httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest("POST", path, nil)
	handler(c)
	if len(calls) != 2 || calls["one"] != 1 || calls["two"] != 1 || w.Body.String() != `{"failed":1,"refreshed":1}` {
		t.Fatalf("calls=%v response=%s", calls, w.Body.String())
	}
}
