package management

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestStartUseOnceRestartsWithoutChangingMinimumOrUpstreamCooldown(t *testing.T) {
	gin.SetMode(gin.TestMode)
	m := coreauth.NewManager(nil, nil, nil)
	retry := time.Now().Add(time.Hour)
	auth := &coreauth.Auth{ID: "once.json", FileName: "once.json", Provider: "claude", Status: coreauth.StatusActive,
		Unavailable: true, NextRetryAfter: retry, Quota: coreauth.QuotaState{Exceeded: true, Reason: "credential_quota", NextRecoverAt: retry},
		Metadata: map[string]any{"use_once": true, "use_once_retired": "stopped", "use_once_last_remaining": 60.0, "min_remaining": 25.0}}
	if _, err := m.Register(context.Background(), auth); err != nil {
		t.Fatal(err)
	}
	h := NewHandlerWithoutConfigFilePath(&config.Config{}, m)
	request := func(body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequest(http.MethodPost, "/v8/management/credentials/use-once", strings.NewReader(body))
		c.Request.Header.Set("Content-Type", "application/json")
		h.StartUseOnce(c)
		return rec
	}
	for _, target := range []string{"-1", "101", "\"bad\""} {
		if rec := request(`{"name":"once.json","target":` + target + `}`); rec.Code != 400 {
			t.Fatalf("invalid target accepted: %s", rec.Body.String())
		}
	}
	if rec := request(`{"name":"once.json","target":0}`); rec.Code != 200 {
		t.Fatalf("restart: %d %s", rec.Code, rec.Body.String())
	}
	updated, _ := m.GetByID(auth.ID)
	if coreauth.UseOnceStopped(updated) || updated.Disabled || updated.Metadata["min_remaining"] != 25.0 || updated.Metadata["use_once_target"] != 0.0 {
		t.Fatalf("bad restart: %+v", updated)
	}
	if !updated.Unavailable || !updated.NextRetryAfter.Equal(retry) || updated.Quota.Reason != "credential_quota" {
		t.Fatal("upstream cooldown was erased")
	}
	if _, ok := updated.Metadata["use_once_last_remaining"]; ok {
		t.Fatal("old baseline retained")
	}
	if rec := request(`{"name":"once.json"}`); rec.Code != 200 {
		t.Fatalf("saved target: %s", rec.Body.String())
	}
	updated, _ = m.GetByID(auth.ID)
	if _, ok := updated.Metadata["use_once_target"]; ok {
		t.Fatal("override retained instead of saved target")
	}
}

func TestStoppedUseOnceCredentialRemainsVisibleInV8(t *testing.T) {
	h := NewHandlerWithoutConfigFilePath(&config.Config{}, nil)
	auth := &coreauth.Auth{ID: "stopped.json", FileName: "stopped.json", Provider: "claude", Status: coreauth.StatusActive,
		Attributes: map[string]string{"path": "/auths/stopped.json"},
		Metadata:   map[string]any{"use_once": true, "use_once_retired": "stopped", "min_remaining": 25.0}}
	entry := h.buildAuthFileEntry(auth, authFileQuotaContext{v8: true})
	if entry == nil || entry["disabled"] != false || entry["routing_stopped"] != true || entry["use_once"] != true || entry["min_remaining"] != 25.0 {
		t.Fatalf("stopped credential not visible/enabled: %+v", entry)
	}
}

func useOnceRequest(t *testing.T, handler gin.HandlerFunc, method, body string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(method, "/v8/management/credentials/use-once", strings.NewReader(body))
	c.Request.Header.Set("Content-Type", "application/json")
	handler(c)
	return rec
}

func TestStartUseOncePlanAndCancel(t *testing.T) {
	gin.SetMode(gin.TestMode)
	m := coreauth.NewManager(nil, nil, nil)
	auth := &coreauth.Auth{ID: "plan.json", FileName: "plan.json", Provider: "codex", Status: coreauth.StatusActive, Attributes: map[string]string{"path": "/auths/plan.json"},
		Metadata: map[string]any{"use_once": true, "use_once_retired": "stopped", "use_once_reset_request_id": "old", "min_remaining": 25.0}}
	if _, err := m.Register(context.Background(), auth); err != nil {
		t.Fatal(err)
	}
	h := NewHandlerWithoutConfigFilePath(&config.Config{}, m)
	for _, plan := range []string{
		`[{"action":"use","target":10},{"action":"reset"},{"action":"use","target":0}]`,
		`[{"action":"use","target":0},{"action":"reset"}]`,
		`[{"action":"spend"}]`,
		`[]`,
	} {
		if rec := useOnceRequest(t, h.StartUseOnce, http.MethodPost, `{"name":"plan.json","plan":`+plan+`}`); rec.Code != http.StatusBadRequest {
			t.Fatalf("invalid plan %s accepted: %d", plan, rec.Code)
		}
	}
	rec := useOnceRequest(t, h.StartUseOnce, http.MethodPost, `{"name":"plan.json","plan":[{"action":"use","target":0},{"action":"RESET"},{"action":"use","target":10}]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("start plan: %d %s", rec.Code, rec.Body.String())
	}
	updated, _ := m.GetByID(auth.ID)
	steps, step, ok := coreauth.UseOncePlanState(updated)
	if !ok || step != 0 || len(steps) != 3 || steps[1].Action != coreauth.UseOnceStepReset || steps[2].Target != 10 {
		t.Fatalf("plan not stored: %v %d %v (%v)", steps, step, ok, updated.Metadata)
	}
	if coreauth.UseOnceStopped(updated) || updated.Metadata["use_once_target"] != 0.0 || updated.Metadata["min_remaining"] != 25.0 {
		t.Fatalf("bad plan start: %v", updated.Metadata)
	}
	if _, stale := updated.Metadata["use_once_reset_request_id"]; stale {
		t.Fatal("old reset request id kept")
	}
	entry := h.buildAuthFileEntry(updated, authFileQuotaContext{v8: true})
	if entry["use_once_phase"] != "use" || entry["use_once_step"] != 0 || entry["allow_credit_usage"] != false || entry["credit_gate_held"] != false {
		t.Fatalf("entry fields: %+v", entry)
	}
	if _, ok := entry["use_once_plan"].([]coreauth.UseOncePlanStep); !ok {
		t.Fatalf("entry plan: %#v", entry["use_once_plan"])
	}

	// A plain target replaces the plan with the one-step behaviour.
	if rec := useOnceRequest(t, h.StartUseOnce, http.MethodPost, `{"name":"plan.json","target":5}`); rec.Code != http.StatusOK {
		t.Fatalf("target restart: %d", rec.Code)
	}
	updated, _ = m.GetByID(auth.ID)
	if _, _, ok := coreauth.UseOncePlanState(updated); ok || updated.Metadata["use_once_target"] != 5.0 {
		t.Fatalf("target did not replace the plan: %v", updated.Metadata)
	}

	if rec := useOnceRequest(t, h.CancelUseOnce, http.MethodDelete, `{"name":"plan.json"}`); rec.Code != http.StatusOK {
		t.Fatalf("cancel: %d %s", rec.Code, rec.Body.String())
	}
	updated, _ = m.GetByID(auth.ID)
	if _, ok := updated.Metadata["use_once"]; ok || coreauth.UseOncePhase(updated) != "" || updated.Metadata["min_remaining"] != 25.0 {
		t.Fatalf("cancel left use-once state: %v", updated.Metadata)
	}
}

func TestSetCodexCreditUsage(t *testing.T) {
	gin.SetMode(gin.TestMode)
	m := coreauth.NewManager(nil, nil, nil)
	codexAuth := &coreauth.Auth{ID: "credits.json", FileName: "credits.json", Provider: "codex", Status: coreauth.StatusActive, Attributes: map[string]string{"path": "/auths/credits.json"},
		Metadata: map[string]any{}, Quota: coreauth.QuotaState{Signals: map[string]string{
			"X-Codex-Secondary-Used-Percent":   "100",
			"X-Codex-Secondary-Window-Minutes": "10080",
			"X-Codex-Credits-Has-Credits":      "true",
			"X-Codex-Credits-Balance":          "58682.79",
		}}}
	claudeAuth := &coreauth.Auth{ID: "claude.json", FileName: "claude.json", Provider: "claude", Status: coreauth.StatusActive}
	for _, a := range []*coreauth.Auth{codexAuth, claudeAuth} {
		if _, err := m.Register(context.Background(), a); err != nil {
			t.Fatal(err)
		}
	}
	h := NewHandlerWithoutConfigFilePath(&config.Config{}, m)
	if rec := useOnceRequest(t, h.SetCodexCreditUsage, http.MethodPut, `{"name":"claude.json","allow":true}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("claude accepted: %d", rec.Code)
	}
	rec := useOnceRequest(t, h.SetCodexCreditUsage, http.MethodPut, `{"name":"credits.json","allow":false}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"credit_gate_held":true`) {
		t.Fatalf("off: %d %s", rec.Code, rec.Body.String())
	}
	updated, _ := m.GetByID(codexAuth.ID)
	if updated.Metadata[coreauth.MetadataAllowCreditUsage] != false || !updated.Unavailable {
		t.Fatalf("off not applied: %v unavailable=%v", updated.Metadata, updated.Unavailable)
	}
	rec = useOnceRequest(t, h.SetCodexCreditUsage, http.MethodPut, `{"name":"credits.json","allow":true}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"allow_credit_usage":true`) || !strings.Contains(rec.Body.String(), `"credit_gate_held":false`) {
		t.Fatalf("on: %d %s", rec.Code, rec.Body.String())
	}
	updated, _ = m.GetByID(codexAuth.ID)
	if updated.Unavailable || updated.Quota.Exceeded {
		t.Fatal("turning credit usage on kept the hold")
	}
	entry := h.buildAuthFileEntry(updated, authFileQuotaContext{v8: true})
	if entry["allow_credit_usage"] != true {
		t.Fatalf("entry: %+v", entry)
	}
	// null falls back to the config default.
	if rec := useOnceRequest(t, h.SetCodexCreditUsage, http.MethodPut, `{"name":"credits.json","allow":null}`); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"allow_credit_usage":false`) {
		t.Fatalf("null: %d %s", rec.Code, rec.Body.String())
	}
}
