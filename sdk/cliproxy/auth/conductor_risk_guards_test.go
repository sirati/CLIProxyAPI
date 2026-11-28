package auth

import (
	"context"
	"net/http"
	"testing"
	"time"

	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
)

func newTerminalTestAuth(id string) *Auth {
	return &Auth{
		ID:       id,
		Provider: "antigravity",
		Status:   StatusActive,
		Metadata: map[string]any{
			"access_token":  "expired-token",
			"refresh_token": "refresh-" + id,
			"expired":       time.Now().Add(-time.Minute).Format(time.RFC3339),
		},
	}
}

func markValidationRequired(t *testing.T, m *Manager, id string) {
	t.Helper()
	m.MarkResult(context.Background(), Result{
		AuthID:          id,
		Provider:        "antigravity",
		Model:           "gemini-3-flash",
		Success:         false,
		CredentialScope: true,
		Error: &Error{
			HTTPStatus: http.StatusForbidden,
			Code:       "validation_required",
			Message:    "VALIDATION_REQUIRED",
			Metadata: map[string]string{
				"terminal_reason":   "validation_required",
				"validation_url":    "https://accounts.google.com/signin/continue",
				"terminal_trace_id": "trace-1",
			},
		},
	})
}

// TestTerminalValidationRequiredIsDurableAndSkipsBackgroundRefresh covers
// issues #7768, #7715 and #7668: a VALIDATION_REQUIRED 403 disables the
// credential like TOS_VIOLATION, persists its link and trace, survives
// reconciliation, and stops background OAuth refresh unless configured.
func TestTerminalValidationRequiredIsDurableAndSkipsBackgroundRefresh(t *testing.T) {
	ctx := context.Background()
	reg := registry.GetGlobalRegistry()
	m := NewManager(nil, nil, nil)
	authID := "risk-guard-validation-cred"
	reg.RegisterClient(authID, "antigravity", []*registry.ModelInfo{{ID: "gemini-3-flash"}})
	t.Cleanup(func() { reg.UnregisterClient(authID) })
	if _, errRegister := m.Register(ctx, newTerminalTestAuth(authID)); errRegister != nil {
		t.Fatalf("Register error = %v", errRegister)
	}
	before, _ := m.GetByID(authID)
	if !m.shouldRefresh(before, time.Now()) {
		t.Fatal("precondition: an expiring active credential must be due for refresh")
	}

	markValidationRequired(t, m, authID)
	got, _ := m.GetByID(authID)
	if !got.Disabled || got.Status != StatusDisabled || got.StatusMessage != "validation_required" || !got.Unavailable || !got.NextRetryAfter.IsZero() {
		t.Fatalf("validation_required state disabled=%v status=%q msg=%q unavailable=%v next=%v, want durable disable",
			got.Disabled, got.Status, got.StatusMessage, got.Unavailable, got.NextRetryAfter)
	}
	for key, want := range map[string]string{
		TerminalReasonMetadataKey: "validation_required",
		"validation_url":          "https://accounts.google.com/signin/continue",
		"terminal_trace_id":       "trace-1",
	} {
		if value, _ := got.Metadata[key].(string); value != want {
			t.Fatalf("metadata[%s] = %q, want %q", key, value, want)
		}
	}
	if value, _ := got.Metadata[terminalAtMetadataKey].(string); value == "" {
		t.Fatal("metadata terminal_at missing")
	}

	now := time.Now()
	if m.shouldRefresh(got, now) {
		t.Fatal("shouldRefresh = true for a terminally suspended credential")
	}
	if _, scheduled := m.nextRefreshCheckAt(now, got, time.Minute); scheduled {
		t.Fatal("nextRefreshCheckAt scheduled a terminally suspended credential")
	}
	if job := m.markRefreshPending(nil, authID, got.RegistrationEpoch, now); job != nil {
		t.Fatal("markRefreshPending queued a terminally suspended credential")
	}

	// Registry reconciliation must not revive the credential.
	reg.RegisterClient(authID, "antigravity", []*registry.ModelInfo{{ID: "gemini-3-pro"}})
	m.ReconcileRegistryModelStates(ctx, authID)
	afterReconcile, _ := m.GetByID(authID)
	if !afterReconcile.Disabled || afterReconcile.Status != StatusDisabled || !hasTerminalAccountSuspension(afterReconcile) {
		t.Fatalf("reconcile revived the credential: disabled=%v status=%q msg=%q", afterReconcile.Disabled, afterReconcile.Status, afterReconcile.StatusMessage)
	}

	// Operators may opt back into refreshing suspended credentials.
	cfg := &internalconfig.Config{}
	cfg.Antigravity.RiskGuards.RefreshSuspendedCredentials = true
	m.SetConfig(cfg)
	if !m.shouldRefresh(afterReconcile, now) {
		t.Fatal("refresh-suspended-credentials: true did not restore background refresh")
	}
}

// TestPlainDisabledCredentialStillRefreshes keeps the intentional #3290
// behavior: an operator-disabled credential without a terminal reason keeps
// its OAuth token fresh.
func TestPlainDisabledCredentialStillRefreshes(t *testing.T) {
	m := NewManager(nil, nil, nil)
	auth := newTerminalTestAuth("risk-guard-plain-disabled")
	auth.Disabled = true
	auth.Status = StatusDisabled
	if _, errRegister := m.Register(context.Background(), auth); errRegister != nil {
		t.Fatalf("Register error = %v", errRegister)
	}
	got, _ := m.GetByID(auth.ID)
	if hasTerminalAccountSuspension(got) {
		t.Fatal("plain disabled credential classified as terminal")
	}
	if !m.shouldRefresh(got, time.Now()) {
		t.Fatal("plain disabled credential stopped refreshing")
	}
}

// TestTerminalSuspensionSurvivesRestartAndClearsOnReenable checks the
// persisted marker: a reloaded auth file (disabled + terminal_reason, no
// LastError) still counts as suspended, and an operator re-enable clears it.
func TestTerminalSuspensionSurvivesRestartAndClearsOnReenable(t *testing.T) {
	reloaded := newTerminalTestAuth("risk-guard-reloaded")
	reloaded.Disabled = true
	reloaded.Status = StatusDisabled
	reloaded.Metadata[TerminalReasonMetadataKey] = "tos_violation"
	if !HasTerminalAccountSuspension(reloaded) {
		t.Fatal("reloaded terminal credential not recognized from metadata")
	}
	m := NewManager(nil, nil, nil)
	if m.skipBackgroundRefreshForTerminalSuspension(reloaded) != true {
		t.Fatal("reloaded terminal credential would still refresh")
	}
	ClearTerminalAccountState(reloaded)
	reloaded.Disabled = false
	reloaded.Status = StatusActive
	if HasTerminalAccountSuspension(reloaded) {
		t.Fatal("re-enabled credential still counts as suspended")
	}
}

// TestTerminalSuspensionFeedsUpstreamRefreshSkip checks the fit with
// upstream's skip-refresh-on-tos-violation: the refresh loop drops a
// VALIDATION_REQUIRED credential by default, hot-reloading
// refresh-suspended-credentials reschedules it, and upstream's re-enable
// cleanup removes our terminal markers.
func TestTerminalSuspensionFeedsUpstreamRefreshSkip(t *testing.T) {
	now := time.Now()
	m := NewManager(nil, nil, nil)
	m.SetConfigSnapshot(&internalconfig.Config{})
	auth := newTerminalTestAuth("risk-guard-upstream-skip")
	auth.Metadata["expired"] = now.Add(2 * time.Hour).UTC().Format(time.RFC3339)
	auth.Disabled = true
	auth.Status = StatusDisabled
	auth.StatusMessage = "validation_required"
	auth.Metadata[TerminalReasonMetadataKey] = "validation_required"
	auth.Metadata[terminalAtMetadataKey] = now.UTC().Format(time.RFC3339)
	if _, errRegister := m.Register(context.Background(), auth); errRegister != nil {
		t.Fatalf("Register error = %v", errRegister)
	}
	if !m.shouldSkipAntigravityTOSRefresh(auth) {
		t.Fatal("upstream refresh skip ignores a VALIDATION_REQUIRED suspension")
	}
	loop := newAuthAutoRefreshLoop(m, 15*time.Minute, 1)
	m.mu.Lock()
	m.refreshLoop = loop
	m.mu.Unlock()
	loop.rebuild(now)
	scheduled := func() bool {
		loop.mu.Lock()
		defer loop.mu.Unlock()
		_, ok := loop.index[auth.ID]
		return ok
	}
	if scheduled() {
		t.Fatal("refresh loop scheduled a terminally suspended credential")
	}
	cfg := &internalconfig.Config{}
	cfg.Antigravity.RiskGuards.RefreshSuspendedCredentials = true
	m.SetConfigSnapshot(cfg)
	loop.applyDirty(now)
	if !scheduled() {
		t.Fatal("hot-reloading refresh-suspended-credentials did not reschedule the credential")
	}

	if !clearTOSViolationMetadata(auth) {
		t.Fatal("clearTOSViolationMetadata kept the terminal markers")
	}
	if _, ok := auth.Metadata[TerminalReasonMetadataKey]; ok {
		t.Fatal("terminal_reason survived the re-enable cleanup")
	}
	if _, ok := auth.Metadata[terminalAtMetadataKey]; ok {
		t.Fatal("terminal_at survived the re-enable cleanup")
	}
}

// TestFingerprintStopResultDoesNotCool verifies the conductor side of a
// fingerprint-like 429 stop: a request-scoped result leaves the credential
// and model selectable.
func TestFingerprintStopResultDoesNotCool(t *testing.T) {
	m := NewManager(nil, nil, nil)
	auth := &Auth{ID: "risk-guard-fingerprint", Provider: "antigravity", Status: StatusActive}
	if _, errRegister := m.Register(context.Background(), auth); errRegister != nil {
		t.Fatalf("Register error = %v", errRegister)
	}
	err := resultErrorFromError(fingerprintStopTestError{})
	if err.Code != requestScopedErrorCode {
		t.Fatalf("result code = %q, want %q", err.Code, requestScopedErrorCode)
	}
	m.MarkResult(context.Background(), Result{AuthID: auth.ID, Provider: "antigravity", Model: "gemini-3-flash", Error: err})
	got, _ := m.GetByID(auth.ID)
	if got.Unavailable || !got.NextRetryAfter.IsZero() || got.Quota.Exceeded || !IsAuthAvailableForModel(got, "gemini-3-flash", time.Now()) {
		t.Fatalf("fingerprint stop cooled the credential: %+v", got)
	}
	if !isTerminalRequestStopError(fingerprintStopTestError{}) {
		t.Fatal("fingerprint stop is not a terminal request stop")
	}
}

type fingerprintStopTestError struct{}

func (fingerprintStopTestError) Error() string {
	return `{"error":{"code":429,"message":"Resource has been exhausted (e.g. check quota).","status":"RESOURCE_EXHAUSTED"}}`
}
func (fingerprintStopTestError) StatusCode() int       { return http.StatusTooManyRequests }
func (fingerprintStopTestError) IsRequestScoped() bool { return true }
func (fingerprintStopTestError) IsRequestStop() bool   { return true }
