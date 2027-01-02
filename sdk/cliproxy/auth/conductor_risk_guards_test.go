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
				"terminal_reason":       "validation_required",
				"validation_url":        "https://accounts.google.com/signin/continue",
				"validation_url_text":   "Verify your account",
				"terminal_error_domain": "cloudcode-pa.googleapis.com",
				"terminal_trace_id":     "trace-1",
				"terminal_request_id":   "req-1",
			},
		},
	})
}

// TestTerminalValidationRequiredIsDurableAndSkipsBackgroundRefresh covers
// issues #7768, #7715 and #7668: a first VALIDATION_REQUIRED 403 cools the
// credential for 5m +/- 120s (ignoring concurrent burst hits during that window),
// and a second failure after the cooldown expires durably disables the
// credential, persists its link and trace, survives reconciliation, and stops
// background OAuth refresh unless configured.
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

	// Strike 1: cools the credential for 5m +/- 120s without disabling it.
	start := time.Now()
	markValidationRequired(t, m, authID)
	first, _ := m.GetByID(authID)
	if first.Disabled || first.Status != StatusError || first.StatusMessage != "validation_required" || !first.Unavailable {
		t.Fatalf("strike 1 state disabled=%v status=%q msg=%q unavailable=%v, want cooled error",
			first.Disabled, first.Status, first.StatusMessage, first.Unavailable)
	}
	delay := first.NextRetryAfter.Sub(start)
	if delay < 179*time.Second || delay > 421*time.Second {
		t.Fatalf("strike 1 cooldown delay = %v, want within [3m, 7m]", delay)
	}
	if _, ok := first.Metadata["validation_url"]; ok {
		t.Fatal("strike 1 cooldown unexpectedly persisted validation_url")
	}
	if !m.shouldRefresh(first, time.Now()) {
		t.Fatal("strike 1 cooldown stopped background OAuth refresh")
	}

	// Concurrent burst hit during the active strike-1 cooldown must not disable.
	firstDeadline := first.NextRetryAfter
	markValidationRequired(t, m, authID)
	burst, _ := m.GetByID(authID)
	if burst.Disabled || burst.Status == StatusDisabled || !burst.NextRetryAfter.Equal(firstDeadline) {
		t.Fatalf("concurrent burst during strike-1 cooldown disabled=%v status=%q next=%v (want unchanged %v)",
			burst.Disabled, burst.Status, burst.NextRetryAfter, firstDeadline)
	}

	// Expire the strike-1 cooldown and trigger Strike 2: now durably disabled.
	m.ExpireValidationRequiredCooldownForTest(authID)
	markValidationRequired(t, m, authID)
	got, _ := m.GetByID(authID)
	if !got.Disabled || got.Status != StatusDisabled || got.StatusMessage != "validation_required" || !got.Unavailable || !got.NextRetryAfter.IsZero() {
		t.Fatalf("validation_required strike 2 state disabled=%v status=%q msg=%q unavailable=%v next=%v, want durable disable",
			got.Disabled, got.Status, got.StatusMessage, got.Unavailable, got.NextRetryAfter)
	}
	for key, want := range map[string]string{
		TerminalReasonMetadataKey: "validation_required",
		"validation_url":          "https://accounts.google.com/signin/continue",
		"validation_url_text":     "Verify your account",
		"terminal_error_domain":   "cloudcode-pa.googleapis.com",
		"terminal_trace_id":       "trace-1",
		"terminal_request_id":     "req-1",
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

func TestValidationRequiredCooldownBoundsAndPrecision(t *testing.T) {
	const (
		minDelay = validationRequiredCooldownBase - validationRequiredCooldownJitter
		maxDelay = validationRequiredCooldownBase + validationRequiredCooldownJitter
	)
	var sawSubSecond bool
	seen := make(map[time.Duration]struct{})
	for i := 0; i < 200; i++ {
		d := defaultValidationRequiredCooldown()
		if d < minDelay || d > maxDelay {
			t.Fatalf("defaultValidationRequiredCooldown() = %v, want within [%v, %v]", d, minDelay, maxDelay)
		}
		if d%time.Millisecond != 0 {
			t.Fatalf("defaultValidationRequiredCooldown() = %v, want millisecond precision", d)
		}
		if d%time.Second != 0 {
			sawSubSecond = true
		}
		seen[d] = struct{}{}
	}
	if !sawSubSecond {
		t.Fatal("expected millisecond-precision non-integer-second jitter across 200 samples")
	}
	if len(seen) < 10 {
		t.Fatalf("expected varied cooldown samples, got only %d distinct values", len(seen))
	}
}

func TestValidationRequiredRecoveryResetsStrikeAndClearsStaleMetadata(t *testing.T) {
	ctx := context.Background()
	m := NewManager(nil, nil, nil)
	authID := "risk-guard-validation-recovery"
	cred := newTerminalTestAuth(authID)
	cred.Metadata["validation_url"] = "https://accounts.google.com/stale"
	cred.Metadata["validation_url_text"] = "Verify your account"
	cred.Metadata["terminal_error_domain"] = "cloudcode-pa.googleapis.com"
	cred.Metadata["terminal_trace_id"] = "trace-stale"
	cred.Metadata["terminal_request_id"] = "req-stale"
	if _, errRegister := m.Register(ctx, cred); errRegister != nil {
		t.Fatalf("Register error = %v", errRegister)
	}

	// Strike 1 cools the credential.
	markValidationRequired(t, m, authID)
	m.ExpireValidationRequiredCooldownForTest(authID)

	// A successful request after cooldown expires resets strike count and clears stale metadata.
	m.MarkResult(ctx, Result{
		AuthID:   authID,
		Provider: "antigravity",
		Model:    "gemini-3-flash",
		Success:  true,
	})
	recovered, _ := m.GetByID(authID)
	if recovered.Disabled || recovered.Unavailable || recovered.Status != StatusActive {
		t.Fatalf("after recovery disabled=%v unavailable=%v status=%q, want active",
			recovered.Disabled, recovered.Unavailable, recovered.Status)
	}
	for _, key := range terminalAccountMetadataKeys {
		if _, exists := recovered.Metadata[key]; exists {
			t.Fatalf("stale metadata key %q survived recovery", key)
		}
	}

	// Because recovery reset strike count, a later VALIDATION_REQUIRED cools again instead of disabling.
	markValidationRequired(t, m, authID)
	nextStrike, _ := m.GetByID(authID)
	if nextStrike.Disabled || nextStrike.Status == StatusDisabled || !nextStrike.Unavailable || nextStrike.NextRetryAfter.IsZero() {
		t.Fatalf("post-recovery VALIDATION_REQUIRED disabled=%v status=%q unavailable=%v next=%v, want fresh cooldown",
			nextStrike.Disabled, nextStrike.Status, nextStrike.Unavailable, nextStrike.NextRetryAfter)
	}
}

func TestValidationRequiredAuthLevelTwoStrike(t *testing.T) {
	ctx := context.Background()
	m := NewManager(nil, nil, nil)
	authID := "risk-guard-validation-auth-level"
	if _, errRegister := m.Register(ctx, newTerminalTestAuth(authID)); errRegister != nil {
		t.Fatalf("Register error = %v", errRegister)
	}
	markAuthValidation := func() {
		m.MarkResult(ctx, Result{
			AuthID:   authID,
			Provider: "antigravity",
			Success:  false,
			Error: &Error{
				HTTPStatus: http.StatusForbidden,
				Code:       "validation_required",
				Message:    "VALIDATION_REQUIRED",
				Metadata: map[string]string{
					"terminal_reason": "validation_required",
					"validation_url":  "https://accounts.google.com/signin/continue",
				},
			},
		})
	}

	markAuthValidation()
	first, _ := m.GetByID(authID)
	if first.Disabled || !first.Unavailable || first.NextRetryAfter.IsZero() || first.StatusMessage != "validation_required" {
		t.Fatalf("auth-level strike 1: disabled=%v unavail=%v next=%v msg=%q", first.Disabled, first.Unavailable, first.NextRetryAfter, first.StatusMessage)
	}
	if IsAuthAvailableForModel(first, "claude-sonnet-5-5", time.Now()) {
		t.Fatal("auth-level strike 1 did not block sibling model")
	}

	// Concurrent burst stays cooled.
	markAuthValidation()
	burst, _ := m.GetByID(authID)
	if burst.Disabled || !burst.NextRetryAfter.Equal(first.NextRetryAfter) {
		t.Fatalf("auth-level burst disabled=%v next=%v, want unchanged %v", burst.Disabled, burst.NextRetryAfter, first.NextRetryAfter)
	}

	// Post-cooldown strike 2 disables durably.
	m.ExpireValidationRequiredCooldownForTest(authID)
	markAuthValidation()
	second, _ := m.GetByID(authID)
	if !second.Disabled || second.Status != StatusDisabled || !second.NextRetryAfter.IsZero() {
		t.Fatalf("auth-level strike 2: disabled=%v status=%q next=%v, want durable disable", second.Disabled, second.Status, second.NextRetryAfter)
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
	reloaded.Metadata[validationURLMetadataKey] = "https://accounts.google.com/signin/continue"
	reloaded.Metadata[validationURLTextMetadataKey] = "Verify your account"
	reloaded.Metadata[terminalErrorDomainMetadataKey] = "cloudcode-pa.googleapis.com"
	reloaded.Metadata[terminalTraceIDMetadataKey] = "trace-reloaded"
	reloaded.Metadata[terminalRequestIDMetadataKey] = "req-reloaded"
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
	for _, key := range terminalAccountMetadataKeys {
		if _, exists := reloaded.Metadata[key]; exists {
			t.Fatalf("ClearTerminalAccountState left stale key %q", key)
		}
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
