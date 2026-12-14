package management

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	coreexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

type outageMgmtTestErr struct {
	status int
	msg    string
}

func (e outageMgmtTestErr) Error() string   { return e.msg }
func (e outageMgmtTestErr) StatusCode() int { return e.status }

type outageMgmtTestExecutor struct {
	provider string
	err      error
}

func (e *outageMgmtTestExecutor) Identifier() string { return e.provider }
func (e *outageMgmtTestExecutor) Execute(context.Context, *coreauth.Auth, coreexecutor.Request, coreexecutor.Options) (coreexecutor.Response, error) {
	return coreexecutor.Response{}, e.err
}
func (e *outageMgmtTestExecutor) ExecuteStream(context.Context, *coreauth.Auth, coreexecutor.Request, coreexecutor.Options) (*coreexecutor.StreamResult, error) {
	return nil, e.err
}
func (e *outageMgmtTestExecutor) Refresh(_ context.Context, auth *coreauth.Auth) (*coreauth.Auth, error) {
	return auth, nil
}
func (e *outageMgmtTestExecutor) CountTokens(context.Context, *coreauth.Auth, coreexecutor.Request, coreexecutor.Options) (coreexecutor.Response, error) {
	return coreexecutor.Response{}, nil
}
func (e *outageMgmtTestExecutor) HttpRequest(context.Context, *coreauth.Auth, *http.Request) (*http.Response, error) {
	return nil, nil
}

func seedOutageBackoffForTest(t *testing.T, manager *coreauth.Manager, auth *coreauth.Auth, model string) {
	t.Helper()
	ctx, cancel := context.WithCancel(coreauth.WithOutageHold(context.Background()))
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = manager.Execute(ctx, []string{auth.Provider}, coreexecutor.Request{Model: model, Payload: []byte(`{}`)}, coreexecutor.Options{
			Metadata: map[string]any{
				coreexecutor.RequestedModelMetadataKey: model,
				coreexecutor.PinnedAuthMetadataKey:     auth.ID,
			},
		})
	}()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		for _, v := range manager.OutageBackoffs(time.Now()) {
			if v.AuthIndex == auth.EnsureIndex() && v.Model == model {
				cancel()
				<-done
				return
			}
		}
		time.Sleep(2 * time.Millisecond)
	}
	cancel()
	<-done
	t.Fatalf("timed out waiting for outage backoff to appear for auth=%s model=%s", auth.ID, model)
}

func TestResetOutageBackoffsEndpoint(t *testing.T) {
	gin.SetMode(gin.TestMode)
	restore := coreauth.SetOutageGateTimingForTest(time.Hour, time.Hour)
	defer restore()

	manager := coreauth.NewManager(nil, nil, nil)
	manager.RegisterExecutor(&outageMgmtTestExecutor{
		provider: "codex",
		err:      outageMgmtTestErr{status: http.StatusServiceUnavailable, msg: "server_is_overloaded"},
	})
	authA, errA := manager.Register(coreauth.WithSkipPersist(context.Background()), &coreauth.Auth{
		ID:       "codex-backoff-a",
		Provider: "codex",
		Status:   coreauth.StatusActive,
	})
	if errA != nil {
		t.Fatalf("register authA: %v", errA)
	}
	authB, errB := manager.Register(coreauth.WithSkipPersist(context.Background()), &coreauth.Auth{
		ID:       "codex-backoff-b",
		Provider: "codex",
		Status:   coreauth.StatusActive,
	})
	if errB != nil {
		t.Fatalf("register authB: %v", errB)
	}
	models := []*registry.ModelInfo{{ID: "gpt-6.1-sol"}, {ID: "gpt-6.2-sol"}}
	registry.GetGlobalRegistry().RegisterClient(authA.ID, authA.Provider, models)
	registry.GetGlobalRegistry().RegisterClient(authB.ID, authB.Provider, models)
	t.Cleanup(func() {
		registry.GetGlobalRegistry().UnregisterClient(authA.ID)
		registry.GetGlobalRegistry().UnregisterClient(authB.ID)
	})

	seedOutageBackoffForTest(t, manager, authA, "gpt-6.1-sol")
	seedOutageBackoffForTest(t, manager, authA, "gpt-6.2-sol")
	seedOutageBackoffForTest(t, manager, authB, "gpt-6.1-sol")

	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: t.TempDir()}, manager)

	// Unknown auth_index returns 404.
	rec := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(rec)
	ctx.Request = httptest.NewRequest(http.MethodDelete, "/v8/management/routing/outage-backoff?auth_index=does-not-exist", nil)
	h.ResetOutageBackoffs(ctx)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown auth_index status = %d, want 404 (body=%s)", rec.Code, rec.Body.String())
	}

	// Invalid JSON returns 400.
	rec = httptest.NewRecorder()
	ctx, _ = gin.CreateTestContext(rec)
	ctx.Request = httptest.NewRequest(http.MethodDelete, "/v8/management/routing/outage-backoff", strings.NewReader(`{invalid`))
	h.ResetOutageBackoffs(ctx)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid json status = %d, want 400", rec.Code)
	}

	// Filter by auth_index and model in JSON body clears only that gate.
	rec = httptest.NewRecorder()
	ctx, _ = gin.CreateTestContext(rec)
	ctx.Request = httptest.NewRequest(http.MethodDelete, "/v8/management/routing/outage-backoff",
		strings.NewReader(`{"auth_index":"`+authA.EnsureIndex()+`","model":"gpt-6.1-sol"}`))
	h.ResetOutageBackoffs(ctx)
	if rec.Code != http.StatusOK {
		t.Fatalf("filtered delete status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var payload map[string]any
	if errUnmarshal := json.Unmarshal(rec.Body.Bytes(), &payload); errUnmarshal != nil {
		t.Fatalf("decode response: %v", errUnmarshal)
	}
	if payload["cleared"] != float64(1) {
		t.Fatalf("cleared = %#v, want 1", payload["cleared"])
	}
	if got := manager.OutageBackoffs(time.Now()); len(got) != 2 {
		t.Fatalf("remaining backoffs = %+v, want 2", got)
	}

	// POST /routing/cooldown/reset clears remaining outage backoffs for authA only.
	rec = httptest.NewRecorder()
	ctx, _ = gin.CreateTestContext(rec)
	ctx.Request = httptest.NewRequest(http.MethodPost, "/v8/management/routing/cooldown/reset",
		strings.NewReader(`{"auth_index":"`+authA.EnsureIndex()+`"}`))
	ctx.Request.Header.Set("Content-Type", "application/json")
	h.ResetQuota(ctx)
	if rec.Code != http.StatusOK {
		t.Fatalf("ResetQuota status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if got := manager.OutageBackoffs(time.Now()); len(got) != 1 || got[0].AuthIndex != authB.EnsureIndex() {
		t.Fatalf("after ResetQuota(authA) backoffs = %+v, want only authB", got)
	}

	// DELETE without filters clears all remaining gates.
	rec = httptest.NewRecorder()
	ctx, _ = gin.CreateTestContext(rec)
	ctx.Request = httptest.NewRequest(http.MethodDelete, "/v8/management/routing/outage-backoff", nil)
	h.ResetOutageBackoffs(ctx)
	if rec.Code != http.StatusOK {
		t.Fatalf("clear-all delete status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if got := manager.OutageBackoffs(time.Now()); len(got) != 0 {
		t.Fatalf("after clear-all backoffs = %+v, want none", got)
	}
}
