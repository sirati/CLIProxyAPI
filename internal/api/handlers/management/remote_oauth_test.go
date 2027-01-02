package management

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func newTestRemoteOAuthHandler(t *testing.T) (*Handler, *gin.Engine, http.Handler, *time.Time) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	authDir := t.TempDir()
	cfg := &config.Config{
		Port:    8317,
		AuthDir: authDir,
		RemoteOAuth: config.RemoteOAuthConfig{
			Enabled:       true,
			Listen:        "127.0.0.1:8319",
			PublicBaseURL: "https://cliproxy.tail.ts.net",
			TTL:           "1h",
		},
	}
	h := NewHandlerWithoutConfigFilePath(cfg, nil)
	now := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	h.remoteOAuthMgr().nowFunc = func() time.Time { return now }
	h.SetRemoteOAuthStatusProvider(func() RemoteOAuthRuntimeStatus {
		return RemoteOAuthRuntimeStatus{
			Enabled:         true,
			Listen:          "127.0.0.1:8319",
			ListenerActive:  true,
			PublicBaseURL:   "https://cliproxy.tail.ts.net",
			TailscaleFunnel: true,
			FunnelActive:    true,
			Ready:           true,
		}
	})

	mgmt := gin.New()
	mgmt.GET("/v8/management/oauth/remote-invites/status", h.GetRemoteOAuthStatus)
	mgmt.GET("/v8/management/oauth/remote-invites", h.ListRemoteOAuthInvites)
	mgmt.POST("/v8/management/oauth/remote-invites", h.CreateRemoteOAuthInvite)
	mgmt.GET("/v8/management/oauth/remote-invites/:id", h.GetRemoteOAuthInvite)
	mgmt.DELETE("/v8/management/oauth/remote-invites/:id", h.CancelRemoteOAuthInvite)

	return h, mgmt, h.RemoteOAuthPublicHandler(), &now
}

func TestRemoteOAuthPublicHandlerDefaultsTo404(t *testing.T) {
	_, _, pub, _ := newTestRemoteOAuthHandler(t)

	for _, path := range []string{
		"/",
		"/robots.txt",
		"/management.html",
		"/v1/models",
		"/v8/management/config",
		"/not-a-uuid",
		"/12345678-1234-4123-8123-123456789abc",
		"/12345678-1234-4123-8123-123456789abc/verify",
		"/12345678-1234-4123-8123-123456789abc/extra/segment",
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		pub.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Errorf("GET %s status = %d, want 404", path, rec.Code)
		}
		if got := rec.Header().Get("X-Robots-Tag"); got == "" {
			t.Errorf("GET %s missing X-Robots-Tag security header", path)
		}
	}
}

func TestRemoteOAuthLifecycleReusableUntilCompleted(t *testing.T) {
	h, mgmt, pub, now := newTestRemoteOAuthHandler(t)

	// 1. Create invite for Claude (browser OAuth). No upstream OAuth session is started yet.
	createRec := httptest.NewRecorder()
	createReq := httptest.NewRequest(http.MethodPost, "/v8/management/oauth/remote-invites", bytes.NewBufferString(`{
		"provider": "claude",
		"note": "Work Claude account"
	}`))
	createReq.Header.Set("Content-Type", "application/json")
	mgmt.ServeHTTP(createRec, createReq)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create status = %d body = %s", createRec.Code, createRec.Body.String())
	}

	var createResp struct {
		Invite remoteOAuthInviteView `json:"invite"`
	}
	if err := json.Unmarshal(createRec.Body.Bytes(), &createResp); err != nil {
		t.Fatalf("decode create response: %v", err)
	}
	invID := createResp.Invite.ID
	code := createResp.Invite.Code
	if !isValidRemoteOAuthUUID(invID) {
		t.Fatalf("invalid invite uuid %q", invID)
	}
	if len(code) != 6 {
		t.Fatalf("expected 6-digit code, got %q", code)
	}
	if createResp.Invite.URL != "https://cliproxy.tail.ts.net/"+invID {
		t.Fatalf("invite URL = %q", createResp.Invite.URL)
	}
	if createResp.Invite.Attempts != 0 {
		t.Fatalf("expected deferred OAuth start (attempts=0), got %d", createResp.Invite.Attempts)
	}

	// 2. GET /<uuid> renders minimal page without leaking provider or note.
	pageRec := httptest.NewRecorder()
	pub.ServeHTTP(pageRec, httptest.NewRequest(http.MethodGet, "/"+invID, nil))
	if pageRec.Code != http.StatusOK {
		t.Fatalf("GET /%s status = %d, want 200", invID, pageRec.Code)
	}
	if strings.Contains(pageRec.Body.String(), "Work Claude account") || strings.Contains(pageRec.Body.String(), "anthropic") {
		t.Fatal("locked verification page leaked provider or note before 6-digit code entry")
	}

	// 3. Unauthenticated GET /<uuid>/session returns 401.
	unauthRec := httptest.NewRecorder()
	pub.ServeHTTP(unauthRec, httptest.NewRequest(http.MethodGet, "/"+invID+"/session", nil))
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth session status = %d, want 401", unauthRec.Code)
	}

	// 4. Wrong 6-digit codes do NOT invalidate the invite; 6th wrong attempt triggers gentle rate limit.
	wrongCode := "000000"
	if code == wrongCode {
		wrongCode = "999999"
	}
	for i := 1; i <= 5; i++ {
		rec := httptest.NewRecorder()
		pub.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/"+invID+"/verify", bytes.NewBufferString(`{"code":"`+wrongCode+`"}`)))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("wrong attempt %d status = %d, want 401", i, rec.Code)
		}
	}
	// 6th wrong guess triggers 2s backoff, still not invalidating the invite.
	rec6 := httptest.NewRecorder()
	pub.ServeHTTP(rec6, httptest.NewRequest(http.MethodPost, "/"+invID+"/verify", bytes.NewBufferString(`{"code":"`+wrongCode+`"}`)))
	if rec6.Code != http.StatusTooManyRequests {
		t.Fatalf("6th wrong attempt status = %d, want 429", rec6.Code)
	}
	// Advance mock clock past backoff; valid code still works!
	*now = now.Add(3 * time.Second)

	// 5. Device 1 enters valid 6-digit code -> lazily starts Claude OAuth session.
	verifyRec1 := httptest.NewRecorder()
	verifyReq1 := httptest.NewRequest(http.MethodPost, "/"+invID+"/verify", bytes.NewBufferString(`{"code":"`+code+`"}`))
	verifyReq1.Header.Set("X-Forwarded-Proto", "https")
	pub.ServeHTTP(verifyRec1, verifyReq1)
	if verifyRec1.Code != http.StatusOK {
		t.Fatalf("verify device 1 status = %d body = %s", verifyRec1.Code, verifyRec1.Body.String())
	}
	cookies1 := verifyRec1.Result().Cookies()
	if len(cookies1) != 1 || cookies1[0].Name != remoteOAuthCookieName || !cookies1[0].HttpOnly || !cookies1[0].Secure {
		t.Fatalf("unexpected verification cookies: %#v", cookies1)
	}
	var sess1 remoteOAuthPublicSessionView
	if err := json.Unmarshal(verifyRec1.Body.Bytes(), &sess1); err != nil {
		t.Fatalf("decode verify response: %v", err)
	}
	if sess1.AuthURL == "" || sess1.Attempt != 1 || sess1.Flow != "browser" || !sess1.SupportsCallback {
		t.Fatalf("unexpected session 1 payload: %#v", sess1)
	}
	if sess1.Note != "Work Claude account" {
		t.Fatalf("expected note after unlock, got %q", sess1.Note)
	}

	// Capture active state and clean it up on exit.
	h.remoteOAuthMgr().mu.Lock()
	state1 := h.remoteOAuthMgr().invites[invID].ActiveState
	h.remoteOAuthMgr().mu.Unlock()
	if state1 == "" {
		t.Fatal("expected non-empty ActiveState after unlock")
	}
	defer CancelOAuthSession(state1)

	// 6. Browser reload on Device 1 (with cookie) restores same session without re-entering code.
	reloadRec := httptest.NewRecorder()
	reloadReq := httptest.NewRequest(http.MethodGet, "/"+invID+"/session", nil)
	reloadReq.AddCookie(cookies1[0])
	pub.ServeHTTP(reloadRec, reloadReq)
	if reloadRec.Code != http.StatusOK {
		t.Fatalf("reload status = %d body = %s", reloadRec.Code, reloadRec.Body.String())
	}
	var reloaded remoteOAuthPublicSessionView
	_ = json.Unmarshal(reloadRec.Body.Bytes(), &reloaded)
	if reloaded.AuthURL != sess1.AuthURL || reloaded.Attempt != 1 {
		t.Fatalf("reload changed active session: got %#v want %#v", reloaded, sess1)
	}

	// 7. Device 2 (no cookie) enters the SAME 6-digit code and gets its own valid cookie.
	verifyRec2 := httptest.NewRecorder()
	pub.ServeHTTP(verifyRec2, httptest.NewRequest(http.MethodPost, "/"+invID+"/verify", bytes.NewBufferString(`{"code":"`+code+`"}`)))
	if verifyRec2.Code != http.StatusOK {
		t.Fatalf("verify device 2 status = %d body = %s", verifyRec2.Code, verifyRec2.Body.String())
	}
	cookies2 := verifyRec2.Result().Cookies()
	if len(cookies2) != 1 || cookies2[0].Value == cookies1[0].Value {
		t.Fatalf("expected distinct cookie for device 2: %#v", cookies2)
	}

	// 8. Submitting a callback with a mismatched state is rejected without burning the invite.
	badCbRec := httptest.NewRecorder()
	badCbReq := httptest.NewRequest(http.MethodPost, "/"+invID+"/callback", bytes.NewBufferString(`{"redirect_url":"http://localhost:54545/callback?code=abc&state=wrong-state"}`))
	badCbReq.AddCookie(cookies2[0])
	pub.ServeHTTP(badCbRec, badCbReq)
	if badCbRec.Code != http.StatusBadRequest {
		t.Fatalf("mismatched callback status = %d, want 400", badCbRec.Code)
	}

	// 9. Simulate an upstream failure on attempt #1 -> status returns error with can_restart=true,
	//    invite stays open, and POST /restart starts attempt #2 cleanly.
	SetOAuthSessionError(state1, "token exchange failed")
	errStatusRec := httptest.NewRecorder()
	errStatusReq := httptest.NewRequest(http.MethodGet, "/"+invID+"/status", nil)
	errStatusReq.AddCookie(cookies2[0])
	pub.ServeHTTP(errStatusRec, errStatusReq)
	if errStatusRec.Code != http.StatusOK {
		t.Fatalf("error status poll HTTP = %d", errStatusRec.Code)
	}
	var errStatusBody map[string]any
	_ = json.Unmarshal(errStatusRec.Body.Bytes(), &errStatusBody)
	if errStatusBody["status"] != "error" || errStatusBody["can_restart"] != true {
		t.Fatalf("unexpected error status poll body: %#v", errStatusBody)
	}

	restartRec := httptest.NewRecorder()
	restartReq := httptest.NewRequest(http.MethodPost, "/"+invID+"/restart", nil)
	restartReq.AddCookie(cookies2[0])
	pub.ServeHTTP(restartRec, restartReq)
	if restartRec.Code != http.StatusOK {
		t.Fatalf("restart status = %d body = %s", restartRec.Code, restartRec.Body.String())
	}
	var sess2 remoteOAuthPublicSessionView
	_ = json.Unmarshal(restartRec.Body.Bytes(), &sess2)
	if sess2.Attempt != 2 || sess2.AuthURL == "" {
		t.Fatalf("expected attempt 2 with fresh auth URL, got %#v", sess2)
	}
	h.remoteOAuthMgr().mu.Lock()
	state2 := h.remoteOAuthMgr().invites[invID].ActiveState
	h.remoteOAuthMgr().mu.Unlock()
	if state2 == "" || state2 == state1 {
		t.Fatalf("expected fresh state2 != state1, got %q", state2)
	}
	defer CancelOAuthSession(state2)

	// 10. Simulate successful completion of attempt #2.
	CompleteOAuthSessionWithAuth(state2, "claude-user@example.com.json")

	// Device 2 polling /status sees completed.
	doneRec := httptest.NewRecorder()
	doneReq := httptest.NewRequest(http.MethodGet, "/"+invID+"/status", nil)
	doneReq.AddCookie(cookies2[0])
	pub.ServeHTTP(doneRec, doneReq)
	if doneRec.Code != http.StatusOK || !strings.Contains(doneRec.Body.String(), `"completed"`) {
		t.Fatalf("completing tab poll got %d %s, want 200 completed", doneRec.Code, doneRec.Body.String())
	}

	// Device 1 polling /status within grace period also sees completed cleanly.
	doneRec1 := httptest.NewRecorder()
	doneReq1 := httptest.NewRequest(http.MethodGet, "/"+invID+"/status", nil)
	doneReq1.AddCookie(cookies1[0])
	pub.ServeHTTP(doneRec1, doneReq1)
	if doneRec1.Code != http.StatusOK || !strings.Contains(doneRec1.Body.String(), `"completed"`) {
		t.Fatalf("second verified tab poll got %d %s, want 200 completed", doneRec1.Code, doneRec1.Body.String())
	}

	// Every future visit to /<uuid> or /<uuid>/verify now returns 404.
	afterPageRec := httptest.NewRecorder()
	pub.ServeHTTP(afterPageRec, httptest.NewRequest(http.MethodGet, "/"+invID, nil))
	if afterPageRec.Code != http.StatusNotFound {
		t.Fatalf("GET /%s after completion = %d, want 404", invID, afterPageRec.Code)
	}
	afterVerifyRec := httptest.NewRecorder()
	pub.ServeHTTP(afterVerifyRec, httptest.NewRequest(http.MethodPost, "/"+invID+"/verify", bytes.NewBufferString(`{"code":"`+code+`"}`)))
	if afterVerifyRec.Code != http.StatusNotFound {
		t.Fatalf("POST /%s/verify after completion = %d, want 404", invID, afterVerifyRec.Code)
	}

	// Management API sees status=completed and code cleared.
	getRec := httptest.NewRecorder()
	mgmt.ServeHTTP(getRec, httptest.NewRequest(http.MethodGet, "/v8/management/oauth/remote-invites/"+invID, nil))
	if getRec.Code != http.StatusOK {
		t.Fatalf("management GET invite = %d %s", getRec.Code, getRec.Body.String())
	}
	var getResp struct {
		Invite remoteOAuthInviteView `json:"invite"`
	}
	_ = json.Unmarshal(getRec.Body.Bytes(), &getResp)
	if getResp.Invite.Status != remoteOAuthStatusCompleted || getResp.Invite.Code != "" || getResp.Invite.CompletedAuthID != "claude-user@example.com.json" {
		t.Fatalf("unexpected completed management invite view: %#v", getResp.Invite)
	}
}

func TestRemoteOAuthTargetedReloginAndCancel(t *testing.T) {
	h, mgmt, pub, _ := newTestRemoteOAuthHandler(t)
	mgr := coreauth.NewManager(nil, nil, nil)
	_, errReg := mgr.Register(t.Context(), &coreauth.Auth{
		ID:       "antigravity-alice@example.com.json",
		Provider: "antigravity",
		FileName: "antigravity-alice@example.com.json",
		Metadata: map[string]any{"email": "alice@example.com"},
	})
	if errReg != nil {
		t.Fatalf("register auth: %v", errReg)
	}
	h.SetAuthManager(mgr)

	createRec := httptest.NewRecorder()
	createReq := httptest.NewRequest(http.MethodPost, "/v8/management/oauth/remote-invites", bytes.NewBufferString(`{
		"target_auth_id": "antigravity-alice@example.com.json"
	}`))
	createReq.Header.Set("Content-Type", "application/json")
	mgmt.ServeHTTP(createRec, createReq)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create relogin invite status = %d body = %s", createRec.Code, createRec.Body.String())
	}
	var createResp struct {
		Invite remoteOAuthInviteView `json:"invite"`
	}
	_ = json.Unmarshal(createRec.Body.Bytes(), &createResp)
	if createResp.Invite.Provider != "antigravity" || createResp.Invite.Mode != remoteOAuthModeRelogin || createResp.Invite.TargetHint != "alice@example.com" {
		t.Fatalf("unexpected relogin invite: %#v", createResp.Invite)
	}

	// Cancel invite immediately returns 404 on public listener.
	delRec := httptest.NewRecorder()
	mgmt.ServeHTTP(delRec, httptest.NewRequest(http.MethodDelete, "/v8/management/oauth/remote-invites/"+createResp.Invite.ID, nil))
	if delRec.Code != http.StatusOK {
		t.Fatalf("delete invite status = %d body = %s", delRec.Code, delRec.Body.String())
	}
	pubRec := httptest.NewRecorder()
	pub.ServeHTTP(pubRec, httptest.NewRequest(http.MethodGet, "/"+createResp.Invite.ID, nil))
	if pubRec.Code != http.StatusNotFound {
		t.Fatalf("cancelled invite public GET = %d, want 404", pubRec.Code)
	}
}

func TestParseRemoteOAuthCallbackInput(t *testing.T) {
	code, state, errMsg, err := parseRemoteOAuthCallbackInput("http://localhost:51121/oauth-callback?code=abc123&state=s1", "", "", "", "s1")
	if err != nil || code != "abc123" || state != "s1" || errMsg != "" {
		t.Fatalf("url parse got (%q,%q,%q,%v)", code, state, errMsg, err)
	}

	code, state, _, err = parseRemoteOAuthCallbackInput("claude-code-xyz#s1", "", "", "", "s1")
	if err != nil || code != "claude-code-xyz" || state != "s1" {
		t.Fatalf("claude hash format got (%q,%q,%v)", code, state, err)
	}

	code, state, _, err = parseRemoteOAuthCallbackInput("bare-auth-code", "", "", "", "s1")
	if err != nil || code != "bare-auth-code" || state != "s1" {
		t.Fatalf("bare code got (%q,%q,%v)", code, state, err)
	}

	if _, _, _, errMismatch := parseRemoteOAuthCallbackInput("http://localhost:51121/oauth-callback?code=abc&state=other", "", "", "", "s1"); errMismatch == nil {
		t.Fatal("expected error on mismatched state")
	}
}
