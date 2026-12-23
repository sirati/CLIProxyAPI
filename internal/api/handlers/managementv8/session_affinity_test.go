package managementv8

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/antigravityrelay"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

func TestDeleteSessionAffinityHandler(t *testing.T) {
	gin.SetMode(gin.TestMode)

	selector := coreauth.NewSessionAffinitySelectorWithConfig(coreauth.SessionAffinityConfig{
		Fallback: &coreauth.FillFirstSelector{},
		TTL:      time.Hour,
	})
	defer selector.Stop()

	manager := coreauth.NewManager(nil, selector, nil)
	authA := &coreauth.Auth{ID: "claude-a.json", FileName: "claude-a.json", Provider: "claude", Status: coreauth.StatusActive}
	if _, errReg := manager.Register(context.Background(), authA); errReg != nil {
		t.Fatal(errReg)
	}
	authA.EnsureIndex()

	h := NewHandler(manager)
	engine := gin.New()
	engine.DELETE("/v8/management/routing/session-affinity", h.DeleteSessionAffinity)

	doDelete := func(query string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodDelete, "/v8/management/routing/session-affinity"+query, nil)
		rec := httptest.NewRecorder()
		engine.ServeHTTP(rec, req)
		return rec
	}

	// Missing parameters -> 400.
	if rec := doDelete(""); rec.Code != http.StatusBadRequest {
		t.Fatalf("empty query status = %d, want 400; body=%s", rec.Code, rec.Body.String())
	}
	// Empty session_id -> 400.
	if rec := doDelete("?session_id="); rec.Code != http.StatusBadRequest {
		t.Fatalf("empty session_id status = %d, want 400; body=%s", rec.Code, rec.Body.String())
	}
	// Control characters or oversized session_id -> 400.
	if rec := doDelete("?session_id=%0a"); rec.Code != http.StatusBadRequest {
		t.Fatalf("control-char session_id status = %d, want 400; body=%s", rec.Code, rec.Body.String())
	}
	if rec := doDelete("?session_id=" + strings.Repeat("a", 257)); rec.Code != http.StatusBadRequest {
		t.Fatalf("oversized session_id status = %d, want 400; body=%s", rec.Code, rec.Body.String())
	}
	// Empty auth_index -> 400.
	if rec := doDelete("?auth_index="); rec.Code != http.StatusBadRequest {
		t.Fatalf("empty auth_index status = %d, want 400; body=%s", rec.Code, rec.Body.String())
	}
	// Mutually exclusive parameters -> 400.
	if rec := doDelete("?session_id=abc&auth_index=" + authA.Index); rec.Code != http.StatusBadRequest {
		t.Fatalf("both session_id and auth_index status = %d, want 400; body=%s", rec.Code, rec.Body.String())
	}
	if rec := doDelete("?session_id=abc&name=claude-a.json"); rec.Code != http.StatusBadRequest {
		t.Fatalf("both session_id and name status = %d, want 400; body=%s", rec.Code, rec.Body.String())
	}
	// Unknown credential -> 404.
	if rec := doDelete("?auth_index=missing"); rec.Code != http.StatusNotFound {
		t.Fatalf("missing auth_index status = %d, want 404; body=%s", rec.Code, rec.Body.String())
	}
	if rec := doDelete("?name=missing.json"); rec.Code != http.StatusNotFound {
		t.Fatalf("missing name status = %d, want 404; body=%s", rec.Code, rec.Body.String())
	}

	// Idempotent 200 when session_id has no binding.
	rec := doDelete("?session_id=unbound-session")
	if rec.Code != http.StatusOK {
		t.Fatalf("unbound session status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	var payload map[string]any
	if errUnmarshal := json.Unmarshal(rec.Body.Bytes(), &payload); errUnmarshal != nil {
		t.Fatalf("unmarshal response failed: %v", errUnmarshal)
	}
	if payload["status"] != "ok" || payload["active"] != true || payload["removed"] != float64(0) {
		t.Fatalf("unexpected unbound response: %#v", payload)
	}

	// Bind a session and release via credential name.
	opts := cliproxyexecutor.Options{
		OriginalRequest: []byte(`{"metadata":{"user_id":"user_1_session_aaaaaaaa-1111-2222-3333-444444444444"}}`),
	}
	if _, errPick := selector.Pick(context.Background(), "claude", "claude-opus-5-5", opts, []*coreauth.Auth{authA}); errPick != nil {
		t.Fatalf("Pick failed: %v", errPick)
	}
	rec = doDelete("?name=claude-a.json")
	if rec.Code != http.StatusOK {
		t.Fatalf("release by name status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	payload = nil
	if errUnmarshal := json.Unmarshal(rec.Body.Bytes(), &payload); errUnmarshal != nil {
		t.Fatalf("unmarshal response failed: %v", errUnmarshal)
	}
	if payload["status"] != "ok" || payload["auth_index"] != authA.Index || payload["removed"] != float64(1) {
		t.Fatalf("unexpected release-by-name response: %#v", payload)
	}

	// When session affinity is inactive (bare FillFirstSelector), returns 200 with active=false.
	manager.SetSelector(&coreauth.FillFirstSelector{})
	rec = doDelete("?session_id=any-session")
	if rec.Code != http.StatusOK {
		t.Fatalf("inactive selector status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	payload = nil
	if errUnmarshal := json.Unmarshal(rec.Body.Bytes(), &payload); errUnmarshal != nil {
		t.Fatalf("unmarshal response failed: %v", errUnmarshal)
	}
	if payload["active"] != false || payload["removed"] != float64(0) {
		t.Fatalf("unexpected inactive selector response: %#v", payload)
	}

	// Nil auth manager -> 503.
	hNil := NewHandler(nil)
	engineNil := gin.New()
	engineNil.DELETE("/v8/management/routing/session-affinity", hNil.DeleteSessionAffinity)
	reqNil := httptest.NewRequest(http.MethodDelete, "/v8/management/routing/session-affinity?session_id=abc", nil)
	recNil := httptest.NewRecorder()
	engineNil.ServeHTTP(recNil, reqNil)
	if recNil.Code != http.StatusServiceUnavailable {
		t.Fatalf("nil authManager status = %d, want 503; body=%s", recNil.Code, recNil.Body.String())
	}
}

func TestGetSessionAffinityHandler(t *testing.T) {
	gin.SetMode(gin.TestMode)
	antigravityrelay.ResetIsolationForTest()
	t.Cleanup(antigravityrelay.ResetIsolationForTest)

	selector := coreauth.NewSessionAffinitySelectorWithConfig(coreauth.SessionAffinityConfig{
		Fallback: &coreauth.FillFirstSelector{},
		TTL:      time.Hour,
	})
	defer selector.Stop()

	manager := coreauth.NewManager(nil, selector, nil)
	claudeAuth := &coreauth.Auth{
		ID: "claude-a.json", FileName: "claude-a.json", Provider: "claude", Status: coreauth.StatusActive,
		Metadata: map[string]any{"email": "claude@example.com"},
	}
	codexAuth := &coreauth.Auth{
		ID: "codex-b.json", FileName: "codex-b.json", Provider: "codex", Status: coreauth.StatusActive,
		Metadata: map[string]any{"email": "codex@example.com"},
	}
	agAuth := &coreauth.Auth{
		ID: "ag-c.json", FileName: "ag-c.json", Provider: "antigravity", Status: coreauth.StatusActive,
		Metadata: map[string]any{"email": "ag@example.com"},
	}
	for _, a := range []*coreauth.Auth{claudeAuth, codexAuth, agAuth} {
		if _, errReg := manager.Register(coreauth.WithSkipPersist(context.Background()), a); errReg != nil {
			t.Fatal(errReg)
		}
		a.EnsureIndex()
	}

	// Bind Claude session via metadata.user_id, Codex via X-Session-Id, and Antigravity via relay instance + persisted cascade_id.
	claudeUUID := "aaaaaaaa-1111-2222-3333-444444444444"
	if _, errPick := selector.Pick(context.Background(), "claude", "claude-opus-5-5", cliproxyexecutor.Options{
		OriginalRequest: []byte(`{"metadata":{"user_id":"user_1_session_` + claudeUUID + `"}}`),
	}, []*coreauth.Auth{claudeAuth}); errPick != nil {
		t.Fatalf("claude Pick: %v", errPick)
	}
	codexTID := "codex-thread-99"
	if _, errPick := selector.Pick(context.Background(), "codex", "gpt-5", cliproxyexecutor.Options{
		Headers: http.Header{"X-Session-Id": {codexTID}},
	}, []*coreauth.Auth{codexAuth}); errPick != nil {
		t.Fatalf("codex Pick: %v", errPick)
	}
	agInst := "ag-inst-42"
	if _, errPick := selector.Pick(context.Background(), "antigravity", "gemini-4-neon", cliproxyexecutor.Options{
		Headers:     http.Header{"X-Session-Id": {antigravityrelay.SessionKey("scope1234567", agInst)}},
		Passthrough: &cliproxyexecutor.PassthroughRequest{API: antigravityrelay.APICloudCode, Call: "streamGenerateContent"},
	}, []*coreauth.Auth{agAuth}); errPick != nil {
		t.Fatalf("ag Pick: %v", errPick)
	}
	antigravityrelay.RecordConversationBinding([]byte(`{"request":{"labels":{"cascade_id":"cascade-persisted-77"}}}`), agAuth.ID)

	h := NewHandler(manager)
	engine := gin.New()
	engine.GET("/v8/management/routing/session-affinity", h.GetSessionAffinity)

	doGet := func(query string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/v8/management/routing/session-affinity"+query, nil)
		rec := httptest.NewRecorder()
		engine.ServeHTTP(rec, req)
		return rec
	}

	if rec := doGet(""); rec.Code != http.StatusBadRequest {
		t.Fatalf("missing session_id status = %d, want 400", rec.Code)
	}

	for _, tc := range []struct {
		name      string
		query     string
		wantBound bool
		wantAuth  string
		wantEmail string
		wantProv  string
	}{
		{name: "claude uuid", query: "?session_id=" + claudeUUID, wantBound: true, wantAuth: claudeAuth.ID, wantEmail: "claude@example.com", wantProv: "claude"},
		{name: "claude provider mismatch", query: "?session_id=" + claudeUUID + "&provider=codex", wantBound: false},
		{name: "codex thread id", query: "?session_id=" + codexTID + "&provider=codex", wantBound: true, wantAuth: codexAuth.ID, wantEmail: "codex@example.com", wantProv: "codex"},
		{name: "ag relay instance", query: "?session_id=" + agInst + "&provider=antigravity", wantBound: true, wantAuth: agAuth.ID, wantEmail: "ag@example.com", wantProv: "antigravity"},
		{name: "ag persisted cascade_id", query: "?session_id=cascade-persisted-77&provider=antigravity", wantBound: true, wantAuth: agAuth.ID, wantEmail: "ag@example.com", wantProv: "antigravity"},
		{name: "unbound session", query: "?session_id=does-not-exist", wantBound: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := doGet(tc.query)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
			}
			var payload map[string]any
			if errUnmarshal := json.Unmarshal(rec.Body.Bytes(), &payload); errUnmarshal != nil {
				t.Fatalf("unmarshal: %v", errUnmarshal)
			}
			if payload["bound"] != tc.wantBound {
				t.Fatalf("bound = %#v, want %v; payload=%#v", payload["bound"], tc.wantBound, payload)
			}
			if tc.wantBound {
				if payload["auth_id"] != tc.wantAuth || payload["email"] != tc.wantEmail || payload["provider"] != tc.wantProv {
					t.Fatalf("unexpected payload: %#v", payload)
				}
			}
		})
	}
}
