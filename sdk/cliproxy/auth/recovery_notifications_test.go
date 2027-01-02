package auth

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/antigravityrelay"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
)

func TestRecoveryTracksModelAndCredentialAvailability(t *testing.T) {
	const model = "recovery-test-model"
	a, _ := guardedPair("claude", map[string]any{MetadataUseOnce: true, metadataUseOnceRetired: "stopped"})
	a.Quota.Signals = map[string]string{
		"Anthropic-Ratelimit-Unified-5h-Status":      "allowed",
		"Anthropic-Ratelimit-Unified-5h-Utilization": "0.10",
		"Anthropic-Ratelimit-Unified-7d-Status":      "allowed",
		"Anthropic-Ratelimit-Unified-7d-Utilization": "0.20",
	}
	m, _, _ := newUsageGuardManager(t, "claude", model, a)
	original := &Error{Code: "auth_unavailable", HTTPStatus: 503, Message: `{"error":{"message":"unavailable","type":"rate_limit_error"}}`}
	tracked := m.TrackRecovery(original, []string{"claude"}, model)
	marker := RecoveryMarker(tracked)
	if marker == "" || !errors.Is(tracked, original) {
		t.Fatalf("lost marker, error identity or JSON: %v", tracked)
	}
	if !ojson.Valid(appendRecoveryMarker(original.Message, "test")) {
		t.Fatal("structured error was corrupted")
	}
	id := strings.TrimSuffix(strings.TrimPrefix(marker, " [cliproxy-recovery:"), "]")
	now := time.Now()
	status, ok := m.Recovery(id, now)
	if !ok || status.State != "waiting" || status.RetryAt != nil {
		t.Fatalf("stopped status: %+v %v", status, ok)
	}
	// Another provider and an unsupported model cannot wake this route.
	b := &Auth{ID: "recovery-other-provider", Provider: "codex", Status: StatusActive}
	if _, err := m.Register(context.Background(), b); err != nil {
		t.Fatal(err)
	}
	registry.GetGlobalRegistry().RegisterClient(b.ID, "codex", []*registry.ModelInfo{{ID: model}})
	t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(b.ID) })
	if status, _ := m.Recovery(id, now); status.State != "waiting" {
		t.Fatal("wrong provider woke route")
	}
	retry := now.Add(time.Hour)
	if err := m.mutateAuthAvailability(context.Background(), a.ID, func(auth *Auth, _ time.Time) bool {
		delete(auth.Metadata, metadataUseOnceRetired)
		auth.Unavailable = true
		auth.NextRetryAfter = retry
		return true
	}); err != nil {
		t.Fatal(err)
	}
	status, _ = m.Recovery(id, now)
	if status.State != "waiting" || status.RetryAt == nil || !status.RetryAt.Equal(retry) {
		t.Fatalf("cooldown status: %+v", status)
	}
	status, _ = m.Recovery(id, retry.Add(time.Second))
	if status.State != "available" || !status.BudgetConfirmed {
		t.Fatalf("expired cooldown: %+v", status)
	}
	if _, ok := m.Recovery(id, now.Add(recoveryTicketTTL+time.Minute)); ok {
		t.Fatal("expired ticket remained available")
	}
	if _, ok := m.Recovery("unknown", now); ok {
		t.Fatal("unknown ticket accepted")
	}
	if trackedAgain := m.TrackRecovery(tracked, []string{"claude"}, model); trackedAgain != tracked {
		t.Fatal("duplicate ticket")
	}
}

func TestRecoverySkipsAvailableAndTerminalErrors(t *testing.T) {
	a, _ := guardedPair("claude", nil)
	a.Quota.Signals = map[string]string{
		"Anthropic-Ratelimit-Unified-5h-Status":      "allowed",
		"Anthropic-Ratelimit-Unified-5h-Utilization": "0.10",
		"Anthropic-Ratelimit-Unified-7d-Status":      "allowed",
		"Anthropic-Ratelimit-Unified-7d-Utilization": "0.20",
	}
	m, _, _ := newUsageGuardManager(t, "claude", "recovery-ready-model", a)
	err := &Error{HTTPStatus: 429, Message: "quota"}
	if got := m.TrackRecovery(err, []string{"claude"}, "recovery-ready-model"); got != err {
		t.Fatal("available route got ticket")
	}
	terminal := NewTerminalAuthError(&Error{Code: "auth_unavailable", HTTPStatus: 503}, errors.New("revoked"))
	if got := m.TrackRecovery(terminal, []string{"claude"}, "missing"); got != terminal {
		t.Fatal("terminal error got ticket")
	}
	bad := &Error{HTTPStatus: 400, Message: "invalid request"}
	if got := m.TrackRecovery(bad, []string{"claude"}, "missing"); got != bad {
		t.Fatal("invalid request got ticket")
	}
	if m.RecoveryNotificationsEnabled() {
		t.Fatal("enabled by default")
	}
	cfg := &config.Config{Routing: config.RoutingConfig{RecoveryNotifications: true}}
	m.SetConfig(cfg)
	if !m.RecoveryNotificationsEnabled() {
		t.Fatal("opt in ignored")
	}
	cfg.Home.Enabled = true
	m.SetConfig(cfg)
	if m.RecoveryNotificationsEnabled() {
		t.Fatal("Home local ticket enabled")
	}
}

func TestUseOnceTargetZeroPreservesSavedMinimum(t *testing.T) {
	auth := &Auth{Provider: "codex", Metadata: map[string]any{MetadataUseOnce: true, MetadataMinRemaining: 25.0, MetadataUseOnceTarget: 0.0}}
	settings, _ := usageGuardSettingsOf(auth)
	if got := decideUsageGuard(settings, 10); got.action != usageGuardAllow {
		t.Fatalf("zero target held at saved minimum: %+v", got)
	}
	if got := decideUsageGuard(settings, 0); got.action != usageGuardRetire {
		t.Fatal("zero target failed to stop at zero")
	}
	delete(auth.Metadata, MetadataUseOnceTarget)
	settings, _ = usageGuardSettingsOf(auth)
	if got := decideUsageGuard(settings, 25); got.action != usageGuardRetire {
		t.Fatal("saved target failed to stop at threshold")
	}
}

func TestRecoveryTicketCapacityAndCleanup(t *testing.T) {
	m := NewManager(nil, nil, nil)
	now := time.Now()
	m.recoveryTickets = make(map[string]recoveryTicket, maxRecoveryTickets)
	for i := 0; i < maxRecoveryTickets; i++ {
		m.recoveryTickets[fmt.Sprint(i)] = recoveryTicket{expires: now.Add(time.Hour)}
	}
	err := &Error{Code: "auth_unavailable", HTTPStatus: 503, Message: "unavailable"}
	if got := m.TrackRecovery(err, []string{"claude"}, "missing"); got != err {
		t.Fatal("ticket limit exceeded")
	}
	m.recoveryTickets["0"] = recoveryTicket{expires: now.Add(-time.Second)}
	got := m.TrackRecovery(err, []string{"claude"}, "missing")
	if RecoveryMarker(got) == "" || len(m.recoveryTickets) != maxRecoveryTickets {
		t.Fatal("expired ticket did not free capacity")
	}
}

func TestTrackPassthroughRecoveryWithoutModelRegistry(t *testing.T) {
	antigravityrelay.ResetQuotaForTest()
	t.Cleanup(antigravityrelay.ResetQuotaForTest)
	const model = "gemini-3-pro-high"
	m := NewManager(nil, nil, nil)
	now := time.Now()
	retry := now.Add(30 * time.Minute)
	auth := &Auth{
		ID:       "ag-passthrough-1",
		Provider: "antigravity",
		Status:   StatusActive,
		ModelStates: map[string]*ModelState{
			model: {
				Status:         StatusActive,
				Unavailable:    true,
				NextRetryAfter: retry,
				Quota: QuotaState{
					Exceeded:      true,
					Reason:        "quota",
					NextRecoverAt: retry,
				},
			},
		},
	}
	if _, err := m.Register(context.Background(), auth); err != nil {
		t.Fatal(err)
	}
	antigravityrelay.CaptureQuota(auth.ID, antigravityrelay.MethodFetchAvailableModels, []byte(`{"models":{
		"gemini-3-pro-high":{"displayName":"Gemini 3 Pro High","quotaInfo":{"remainingFraction":0.8}},
		"other-unregistered-model":{"displayName":"Other","quotaInfo":{"remainingFraction":0.8}}
	}}`))
	original := NewModelCooldownError(model, "antigravity", 30*time.Minute)
	tracked := m.TrackPassthroughRecovery(original, []string{"antigravity"}, model)
	marker := RecoveryMarker(tracked)
	if marker == "" {
		t.Fatal("expected recovery ticket for exhausted passthrough route")
	}
	id := strings.TrimSuffix(strings.TrimPrefix(marker, " [cliproxy-recovery:"), "]")
	status, ok := m.Recovery(id, now)
	if !ok || status.State != "waiting" || status.BudgetConfirmed || status.RetryAt == nil || !status.RetryAt.Equal(retry) {
		t.Fatalf("cooldown status = %+v (ok=%v), want waiting until %v", status, ok, retry)
	}
	status, ok = m.Recovery(id, retry.Add(time.Second))
	if !ok || status.State != "available" || !status.BudgetConfirmed {
		t.Fatalf("post-cooldown status = %+v (ok=%v), want available+confirmed", status, ok)
	}
	// Once a credential has confirmed budget for another model (even without ModelRegistry entries),
	// passthrough recovery skips issuing a ticket.
	if got := m.TrackPassthroughRecovery(&Error{HTTPStatus: 429, Message: "quota"}, []string{"antigravity"}, "other-unregistered-model"); got != nil && RecoveryMarker(got) != "" {
		t.Fatalf("available passthrough route should not receive ticket, got %v", got)
	}
}

type stubDelayedRecoveryError struct {
	notBefore  time.Time
	fromAuthID string
}

func (e stubDelayedRecoveryError) Error() string                { return "switchover cooldown" }
func (e stubDelayedRecoveryError) StatusCode() int              { return 429 }
func (e stubDelayedRecoveryError) RecoveryNotBefore() time.Time { return e.notBefore }
func (e stubDelayedRecoveryError) RecoverySourceAuthID() string { return e.fromAuthID }

func TestTrackPassthroughRecoveryHonorsNotBeforeAndSourceRecovery(t *testing.T) {
	antigravityrelay.ResetQuotaForTest()
	t.Cleanup(antigravityrelay.ResetQuotaForTest)
	const model = "gemini-4-neon-xhigh"
	m := NewManager(nil, nil, nil)
	now := time.Now().Truncate(time.Second)
	boundReset := now.Add(2 * time.Hour)
	switchAt := now.Add(5 * time.Minute)

	bound := &Auth{
		ID:       "ag-bound",
		Provider: "antigravity",
		Status:   StatusActive,
		ModelStates: map[string]*ModelState{
			model: {
				Status:         StatusActive,
				Unavailable:    true,
				NextRetryAfter: boundReset,
				Quota: QuotaState{
					Exceeded:      true,
					Reason:        "quota",
					NextRecoverAt: boundReset,
				},
			},
		},
	}
	alternate := &Auth{
		ID:       "ag-alt",
		Provider: "antigravity",
		Status:   StatusActive,
	}
	if _, err := m.Register(context.Background(), bound); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Register(context.Background(), alternate); err != nil {
		t.Fatal(err)
	}
	modelsJSON := []byte(`{"models":{"gemini-4-neon-xhigh":{"displayName":"Neon","quotaInfo":{"remainingFraction":0.8}}}}`)
	antigravityrelay.CaptureQuota(bound.ID, antigravityrelay.MethodFetchAvailableModels, modelsJSON)
	antigravityrelay.CaptureQuota(alternate.ID, antigravityrelay.MethodFetchAvailableModels, modelsJSON)

	tracked := m.TrackPassthroughRecovery(stubDelayedRecoveryError{
		notBefore:  switchAt,
		fromAuthID: bound.ID,
	}, []string{"antigravity"}, model)
	id := RecoveryTicketID(tracked)
	if id == "" {
		t.Fatal("expected recovery ticket when notBefore is in the future")
	}

	// Before switchAt, the ticket waits for switchAt even though ag-alt is healthy.
	status, ok := m.Recovery(id, now.Add(time.Minute))
	if !ok || status.State != "waiting" || status.RetryAt == nil || !status.RetryAt.Equal(switchAt) {
		t.Fatalf("mid-cooldown status = %+v (ok=%v), want waiting until %v", status, ok, switchAt)
	}

	// At switchAt, ag-alt is healthy so the ticket becomes available.
	status, ok = m.Recovery(id, switchAt)
	if !ok || status.State != "available" {
		t.Fatalf("at-switchover status = %+v (ok=%v), want available", status, ok)
	}

	// If ag-alt also cools down past switchAt, the ticket waits for ag-alt's recovery.
	altReset := now.Add(20 * time.Minute)
	if err := m.mutateAuthAvailability(context.Background(), alternate.ID, func(auth *Auth, _ time.Time) bool {
		auth.ModelStates = map[string]*ModelState{
			model: {
				Status:         StatusActive,
				Unavailable:    true,
				NextRetryAfter: altReset,
				Quota:          QuotaState{Exceeded: true, Reason: "quota", NextRecoverAt: altReset},
			},
		}
		return true
	}); err != nil {
		t.Fatal(err)
	}
	status, ok = m.Recovery(id, now.Add(time.Minute))
	if !ok || status.State != "waiting" || status.RetryAt == nil || !status.RetryAt.Equal(altReset) {
		t.Fatalf("all-cooling status = %+v (ok=%v), want waiting until %v", status, ok, altReset)
	}
	earliest, hasEarliest := m.EarliestPassthroughRecovery([]string{"antigravity"}, model, now)
	if !hasEarliest || !earliest.Equal(altReset) {
		t.Fatalf("EarliestPassthroughRecovery = (%v, %v), want (%v, true)", earliest, hasEarliest, altReset)
	}

	// If the original bound credential recovers early, the ticket becomes available immediately.
	if err := m.mutateAuthAvailability(context.Background(), bound.ID, func(auth *Auth, _ time.Time) bool {
		auth.ModelStates = nil
		return true
	}); err != nil {
		t.Fatal(err)
	}
	status, ok = m.Recovery(id, now.Add(2*time.Minute))
	if !ok || status.State != "available" || !status.BudgetConfirmed {
		t.Fatalf("source-recovered status = %+v (ok=%v), want available+confirmed", status, ok)
	}
}

func TestRecovery_FailClosedUnverifiedAndFreeTierCredentials(t *testing.T) {
	antigravityrelay.ResetQuotaForTest()
	t.Cleanup(antigravityrelay.ResetQuotaForTest)

	const model = "gemini-4-neon-xhigh"
	m := NewManager(nil, nil, nil)
	now := time.Now().UTC().Truncate(time.Second)
	resetAt := now.Add(3 * time.Hour)

	paid := &Auth{ID: "ag-paid-rec", Provider: "antigravity", Status: StatusActive}
	if _, err := m.Register(context.Background(), paid); err != nil {
		t.Fatal(err)
	}
	antigravityrelay.CaptureQuota(paid.ID, antigravityrelay.MethodFetchAvailableModels, []byte(`{"models":{
		"gemini-4-neon-xhigh":{"displayName":"Neon","quotaInfo":{"remainingFraction":0,"resetTime":"`+resetAt.Format(time.RFC3339)+`"}}
	}}`))

	tracked := m.TrackPassthroughRecovery(NewModelCooldownError(model, "antigravity", 3*time.Hour), []string{"antigravity"}, model)
	id := RecoveryTicketID(tracked)
	if id == "" {
		t.Fatal("expected recovery ticket when paid credential is exhausted")
	}

	// Registering an unprobed credential must NOT wake the waiting recovery ticket.
	unprobed := &Auth{ID: "ag-unprobed-rec", Provider: "antigravity", Status: StatusActive}
	if _, err := m.Register(context.Background(), unprobed); err != nil {
		t.Fatal(err)
	}
	status, ok := m.Recovery(id, now)
	if !ok || status.State != "waiting" || status.BudgetConfirmed || status.Reason != "quota_exhausted" || status.RetryAt == nil || !status.RetryAt.Equal(resetAt) {
		t.Fatalf("unprobed credential woke recovery: %+v (ok=%v)", status, ok)
	}

	// Probing it as free-tier (without neon) still must NOT wake the ticket.
	antigravityrelay.CaptureQuota(unprobed.ID, antigravityrelay.MethodFetchAvailableModels, []byte(`{"models":{
		"gemini-helium":{"displayName":"Helium","quotaInfo":{"remainingFraction":1.0}}
	}}`))
	status, ok = m.Recovery(id, now)
	if !ok || status.State != "waiting" || status.BudgetConfirmed || status.Reason != "quota_exhausted" {
		t.Fatalf("free-tier credential woke recovery: %+v (ok=%v)", status, ok)
	}

	// Probing a second paid credential with positive remainingFraction wakes it with budget_confirmed=true.
	paid2 := &Auth{ID: "ag-paid2-rec", Provider: "antigravity", Status: StatusActive}
	if _, err := m.Register(context.Background(), paid2); err != nil {
		t.Fatal(err)
	}
	antigravityrelay.CaptureQuota(paid2.ID, antigravityrelay.MethodFetchAvailableModels, []byte(`{"models":{
		"gemini-4-neon-xhigh":{"displayName":"Neon","quotaInfo":{"remainingFraction":0.75}}
	}}`))
	status, ok = m.Recovery(id, now)
	if !ok || status.State != "available" || !status.BudgetConfirmed || status.Reason != "ready" {
		t.Fatalf("confirmed paid credential failed to wake recovery: %+v (ok=%v)", status, ok)
	}
}
