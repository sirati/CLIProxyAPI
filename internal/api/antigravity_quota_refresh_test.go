package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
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

func TestAntigravityManualQuotaRefreshSingleAccount(t *testing.T) {
	one := relayCredential("one", "a@example.com", "a")
	one.FileName = "antigravity-a.json"
	two := relayCredential("two", "b@example.com", "b")
	two.FileName = "antigravity-b.json"
	disabled := relayCredential("disabled", "disabled@example.com", "d")
	disabled.FileName = "antigravity-disabled.json"
	disabled.Disabled = true

	f := newRelayFixture(t, newFakeCloudCode(t, nil), relayFixtureOptions{credentials: []*auth.Auth{one, two, disabled}})
	const path = "/v8/management/antigravity/quota/refresh"

	var mu sync.Mutex
	calls := map[string]int{}
	handler := f.server.antigravityQuotaRefresh(func(_ context.Context, a *auth.Auth, model string) error {
		mu.Lock()
		defer mu.Unlock()
		if model != "" {
			t.Errorf("unexpected model %q", model)
		}
		calls[a.ID]++
		if a.ID == "two" {
			return errors.New("cli failed")
		}
		return nil
	})

	invoke := func(body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		c.Request.Header.Set("Content-Type", "application/json")
		handler(c)
		return w
	}

	// Targeting by auth_index refreshes only that account.
	w := invoke(`{"auth_index":"` + one.EnsureIndex() + `","name":"antigravity-a.json"}`)
	if w.Code != http.StatusOK || w.Body.String() != `{"failed":0,"refreshed":1}` {
		t.Fatalf("single refresh by auth_index: %d %s", w.Code, w.Body.String())
	}
	if calls["one"] != 1 || calls["two"] != 0 {
		t.Fatalf("unexpected calls after auth_index refresh: %v", calls)
	}

	// Targeting by file name also works and surfaces CLI failure as 502.
	w = invoke(`{"name":"antigravity-b.json"}`)
	if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), `"failed":1`) {
		t.Fatalf("single refresh failure: %d %s", w.Code, w.Body.String())
	}
	if calls["one"] != 1 || calls["two"] != 1 {
		t.Fatalf("unexpected calls after name refresh: %v", calls)
	}

	// Unknown credential -> 404; disabled credential -> 409; invalid JSON -> 400.
	if w = invoke(`{"name":"antigravity-missing.json"}`); w.Code != http.StatusNotFound {
		t.Fatalf("missing credential status = %d, want 404", w.Code)
	}
	if w = invoke(`{"name":"antigravity-disabled.json"}`); w.Code != http.StatusConflict {
		t.Fatalf("disabled credential status = %d, want 409", w.Code)
	}
	if w = invoke(`not-json`); w.Code != http.StatusBadRequest {
		t.Fatalf("invalid json status = %d, want 400", w.Code)
	}
}

func TestAntigravityManualQuotaRefreshPerAccountConcurrency(t *testing.T) {
	one := relayCredential("one", "a@example.com", "a")
	two := relayCredential("two", "b@example.com", "b")
	f := newRelayFixture(t, newFakeCloudCode(t, nil), relayFixtureOptions{credentials: []*auth.Auth{one, two}})
	const path = "/v8/management/antigravity/quota/refresh"

	startedOne := make(chan struct{})
	releaseOne := make(chan struct{})
	handler := f.server.antigravityQuotaRefresh(func(_ context.Context, a *auth.Auth, _ string) error {
		if a.ID == "one" {
			close(startedOne)
			<-releaseOne
		}
		return nil
	})

	invoke := func(body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		handler(c)
		return w
	}

	doneOne := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		doneOne <- invoke(`{"id":"one"}`)
	}()
	<-startedOne

	// Duplicate concurrent refresh on the same account returns 409.
	if w := invoke(`{"id":"one"}`); w.Code != http.StatusConflict {
		t.Fatalf("duplicate concurrent refresh status = %d, want 409", w.Code)
	}

	// Different account can refresh concurrently without waiting on account one.
	if w := invoke(`{"id":"two"}`); w.Code != http.StatusOK {
		t.Fatalf("independent account refresh status = %d, want 200", w.Code)
	}

	close(releaseOne)
	if w := <-doneOne; w.Code != http.StatusOK {
		t.Fatalf("first account refresh status = %d, want 200", w.Code)
	}
}
