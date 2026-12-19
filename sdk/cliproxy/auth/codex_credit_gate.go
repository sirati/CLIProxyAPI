package auth

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	log "github.com/sirupsen/logrus"
)

// MetadataAllowCreditUsage lets a Codex credential keep serving requests after
// its 5-hour or weekly window is used up. Codex then bills the account's credit
// balance. Unset falls back to codex.allow-credit-usage in the config, which
// defaults to false: the proxy stops routing to the credential until the
// window resets, as it does for a credential without credits.
const MetadataAllowCreditUsage = "allow_credit_usage"

// creditGateStatusPrefix marks the status message of a credit gate hold.
const creditGateStatusPrefix = "credit gate: "

// codexCreditView is what Codex quota signals (response headers or a
// /wham/usage snapshot) say about base windows and the credit balance.
type codexCreditView struct {
	// exhausted is set when the 5-hour or the weekly window is used up.
	exhausted bool
	window    string
	resetAt   time.Time

	creditsKnown bool
	hasCredits   bool
	unlimited    bool
	balance      float64
	hasBalance   bool
}

// creditsAbsent reports an account known to have no credits, so Codex itself
// rejects requests once a window is used up. Unknown credits count as
// present: holding a used-up credential costs nothing Codex would not refuse.
func (v codexCreditView) creditsAbsent() bool {
	return v.creditsKnown && !v.hasCredits && !v.unlimited && (!v.hasBalance || v.balance <= 0)
}

// withCreditsFrom fills missing credit fields from an earlier view, since not
// every response repeats the x-codex-credits-* headers.
func (v codexCreditView) withCreditsFrom(earlier codexCreditView) codexCreditView {
	if !v.creditsKnown && earlier.creditsKnown {
		v.creditsKnown, v.hasCredits, v.unlimited = true, earlier.hasCredits, earlier.unlimited
		v.balance, v.hasBalance = earlier.balance, earlier.hasBalance
	}
	return v
}

func codexCreditViewOf(signals map[string]string, now time.Time) codexCreditView {
	var view codexCreditView
	for _, window := range []string{"primary", "secondary"} {
		prefix := "x-codex-" + window + "-"
		used, errUsed := strconv.ParseFloat(usageSignal(signals, prefix+"used-percent"), 64)
		if errUsed != nil || used < 100 {
			continue
		}
		view.exhausted = true
		reset := codexSignalReset(signals, prefix, now)
		if view.window == "" || reset.After(view.resetAt) {
			view.resetAt = reset
			view.window = codexWindowName(signals, prefix, window)
		}
	}
	if raw := usageSignal(signals, "x-codex-credits-has-credits"); raw != "" {
		view.creditsKnown = true
		view.hasCredits, _ = strconv.ParseBool(raw)
	}
	if raw := usageSignal(signals, "x-codex-credits-unlimited"); raw != "" {
		view.creditsKnown = true
		view.unlimited, _ = strconv.ParseBool(raw)
	}
	if raw := usageSignal(signals, "x-codex-credits-balance"); raw != "" {
		view.creditsKnown = true
		if balance, errBalance := strconv.ParseFloat(raw, 64); errBalance == nil {
			view.balance, view.hasBalance = balance, true
		}
	}
	return view
}

func codexSignalReset(signals map[string]string, prefix string, now time.Time) time.Time {
	if at, errAt := strconv.ParseInt(usageSignal(signals, prefix+"reset-at"), 10, 64); errAt == nil && at > 0 {
		return time.Unix(at, 0)
	}
	if after, errAfter := strconv.ParseInt(usageSignal(signals, prefix+"reset-after-seconds"), 10, 64); errAfter == nil && after >= 0 {
		return now.Add(time.Duration(after) * time.Second)
	}
	return time.Time{}
}

func codexWindowName(signals map[string]string, prefix, fallback string) string {
	switch usageSignal(signals, prefix+"window-minutes") {
	case "300":
		return "5-hour"
	case "10080":
		return "weekly"
	}
	if fallback == "secondary" {
		return "weekly"
	}
	return "5-hour"
}

// codexCreditUsageAllowed reports whether auth may spend Codex credits.
func (m *Manager) codexCreditUsageAllowed(auth *Auth) bool {
	if auth != nil && auth.Metadata != nil {
		if allowed, ok := metadataBool(auth.Metadata[MetadataAllowCreditUsage]); ok {
			return allowed
		}
	}
	if m == nil {
		return false
	}
	cfg, _ := m.runtimeConfig.Load().(*internalconfig.Config)
	return cfg != nil && cfg.Codex.AllowCreditUsage
}

// CodexCreditUsageAllowed is the effective credit setting of auth, for the
// management API.
func (m *Manager) CodexCreditUsageAllowed(auth *Auth) bool {
	return m.codexCreditUsageAllowed(auth)
}

// CodexCreditGateHolding reports a hold set by the credit gate that is still
// in effect.
func CodexCreditGateHolding(auth *Auth, now time.Time) bool {
	return auth != nil && strings.HasPrefix(auth.StatusMessage, creditGateStatusPrefix) &&
		auth.Quota.Exceeded && auth.Quota.Reason == "credential_quota" && auth.Quota.NextRecoverAt.After(now)
}

// codexCreditGateReason returns why the gate must hold auth, or "" when it
// may keep serving. previous are the quota signals before the current
// observation; a falling balance means the last request was billed to credits.
func (m *Manager) codexCreditGateReason(auth *Auth, previous map[string]string, view codexCreditView, now time.Time) string {
	if auth == nil || !strings.EqualFold(auth.Provider, "codex") || m.codexCreditUsageAllowed(auth) {
		return ""
	}
	before := codexCreditViewOf(previous, now)
	if merged := view.withCreditsFrom(before); merged.exhausted && !merged.creditsAbsent() {
		return fmt.Sprintf("%s window used up, credit usage is off", view.window)
	}
	if before.hasBalance && view.hasBalance && view.balance < before.balance {
		return fmt.Sprintf("credit balance fell from %s to %s, credit usage is off",
			strconv.FormatFloat(before.balance, 'f', -1, 64), strconv.FormatFloat(view.balance, 'f', -1, 64))
	}
	return ""
}

// applyCodexCreditGate holds auth like a usage limit until the used-up window
// resets. It runs under the manager lock and reports whether auth changed.
func applyCodexCreditGate(auth *Auth, view codexCreditView, reason string, now time.Time) bool {
	until := view.resetAt
	if !until.After(now) {
		// Unknown reset: the next usage check decides again.
		until = now.Add(usageRecoveryInterval)
	}
	if auth.Quota.Exceeded && auth.Quota.Reason == "credential_quota" && auth.Quota.NextRecoverAt.After(until) {
		until = auth.Quota.NextRecoverAt
	}
	status := creditGateStatusPrefix + reason
	if auth.Quota.Exceeded && auth.Quota.Reason == "credential_quota" && auth.Quota.NextRecoverAt.Equal(until) &&
		auth.Unavailable && auth.StatusMessage == status {
		return false
	}
	applyCooldownFields(&auth.Quota, QuotaState{Exceeded: true, Reason: "credential_quota", NextRecoverAt: until})
	auth.Unavailable = true
	if auth.NextRetryAfter.Before(until) {
		auth.NextRetryAfter = until
	}
	auth.StatusMessage = status
	return true
}

// releaseCodexCreditGate lifts a credit gate hold once the windows have room
// again or credit usage was turned on.
func releaseCodexCreditGate(auth *Auth) bool {
	if !strings.HasPrefix(auth.StatusMessage, creditGateStatusPrefix) {
		return false
	}
	auth.StatusMessage = ""
	if auth.Quota.Reason == "credential_quota" {
		until := auth.Quota.NextRecoverAt
		applyCooldownFields(&auth.Quota, QuotaState{})
		auth.Unavailable = false
		if auth.NextRetryAfter.Equal(until) || !auth.NextRetryAfter.After(time.Now()) {
			auth.NextRetryAfter = time.Time{}
		}
	}
	return true
}

// checkCodexCreditGate applies the gate to a fresh usage snapshot.
func (m *Manager) checkCodexCreditGate(ctx context.Context, before *Auth, observation usageObservation) {
	if before == nil || !strings.EqualFold(before.Provider, "codex") || len(observation.signals) == 0 {
		return
	}
	errMutate := m.mutateAuthAvailability(ctx, before.ID, func(auth *Auth, now time.Time) bool {
		if auth.Disabled || auth.Status == StatusDisabled {
			return false
		}
		view := codexCreditViewOf(observation.signals, now)
		// A falling balance between polls may come from other clients of the
		// account, so only exhaustion counts here; requests check the balance.
		if reason := m.codexCreditGateReason(auth, nil, view, now); reason != "" {
			if applyCodexCreditGate(auth, view, reason, now) {
				log.Infof("credit gate: holding %s until %s: %s", auth.ID, auth.Quota.NextRecoverAt.Format(time.RFC3339), reason)
				return true
			}
			return false
		}
		if !view.exhausted && observation.available && releaseCodexCreditGate(auth) {
			log.Infof("credit gate: releasing %s: windows have room again", auth.ID)
			return true
		}
		return false
	})
	if errMutate != nil {
		log.Warnf("credit gate: %s: %v", before.ID, errMutate)
	}
}

// SetCodexCreditUsage stores the per-credential credit setting. Turning it on
// lifts a credit gate hold; turning it off applies the gate to the latest
// quota signals right away.
func (m *Manager) SetCodexCreditUsage(ctx context.Context, authID string, allow *bool) (*Auth, error) {
	if m == nil {
		return nil, fmt.Errorf("manager unavailable")
	}
	errMutate := m.mutateAuthAvailability(ctx, authID, func(auth *Auth, now time.Time) bool {
		if !strings.EqualFold(auth.Provider, "codex") {
			return false
		}
		if auth.Metadata == nil {
			auth.Metadata = make(map[string]any)
		}
		if allow == nil {
			delete(auth.Metadata, MetadataAllowCreditUsage)
		} else {
			auth.Metadata[MetadataAllowCreditUsage] = *allow
		}
		if m.codexCreditUsageAllowed(auth) {
			releaseCodexCreditGate(auth)
			return true
		}
		view := codexCreditViewOf(auth.Quota.Signals, now)
		if view.exhausted && !view.creditsAbsent() {
			applyCodexCreditGate(auth, view, fmt.Sprintf("%s window used up, credit usage is off", view.window), now)
		}
		return true
	})
	if errMutate != nil {
		return nil, errMutate
	}
	updated, ok := m.GetByID(authID)
	if !ok {
		return nil, fmt.Errorf("auth %s not found", authID)
	}
	return updated, nil
}
