package auth

import (
	"context"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/google/uuid"
	log "github.com/sirupsen/logrus"
)

// A use-once plan extends use_once to an ordered list of steps, for example
// "use down to 0%, redeem a weekly reset, use down to 10%". Use steps work like
// use_once with use_once_target; a reset step stops routing, waits until the
// weekly window is used up and redeems one of the account's weekly resets.
// When the window resets on its own first, the reset step ends without
// redeeming anything. Codex credits are never spent: the credit gate keeps
// holding a used-up credential unless allow_credit_usage is on.
const (
	// MetadataUseOncePlan holds the ordered steps of a use-once plan.
	MetadataUseOncePlan = "use_once_plan"
	// MetadataUseOnceStep is the index of the current plan step.
	MetadataUseOnceStep = "use_once_step"
	// metadataUseOnceResetRequest is the request id of the pending reset
	// redemption. It is stored before the request is sent, so a retry after a
	// crash repeats the same claim and the provider deduplicates it.
	metadataUseOnceResetRequest = "use_once_reset_request_id"

	// UseOnceStepUse routes requests until the weekly remainder reaches Target.
	UseOnceStepUse = "use"
	// UseOnceStepReset redeems one weekly reset once the window is used up.
	UseOnceStepReset = "reset"

	maxUseOncePlanSteps  = 32
	codexResetConsumeURL = "https://chatgpt.com/backend-api/wham/rate-limit-reset-credits/consume"
)

// UseOncePlanStep is one step of a use-once plan.
type UseOncePlanStep struct {
	Action string  `json:"action"`
	Target float64 `json:"target"`
}

// ValidateUseOncePlan checks the plan shape: at most one reset between use
// steps, a use step as the last step, and a 0% target before every reset,
// because a reset can only be redeemed on a used-up weekly window.
func ValidateUseOncePlan(steps []UseOncePlanStep) error {
	if len(steps) == 0 || len(steps) > maxUseOncePlanSteps {
		return fmt.Errorf("a plan needs 1 to %d steps", maxUseOncePlanSteps)
	}
	for i, step := range steps {
		switch step.Action {
		case UseOnceStepUse:
			if math.IsNaN(step.Target) || step.Target < 0 || step.Target > 100 {
				return fmt.Errorf("step %d: target must be from 0 to 100", i+1)
			}
			if i > 0 && steps[i-1].Action == UseOnceStepUse {
				return fmt.Errorf("step %d: two use steps need a reset step between them", i+1)
			}
		case UseOnceStepReset:
			if i == len(steps)-1 {
				return fmt.Errorf("step %d: a plan must end with a use step", i+1)
			}
			if i > 0 && (steps[i-1].Action != UseOnceStepUse || steps[i-1].Target != 0) {
				return fmt.Errorf("step %d: the step before a reset must use the window down to 0%%", i+1)
			}
		default:
			return fmt.Errorf("step %d: unknown action %q", i+1, step.Action)
		}
	}
	return nil
}

// UseOncePlanMetadata converts steps to the JSON shape stored in auth files.
func UseOncePlanMetadata(steps []UseOncePlanStep) []any {
	out := make([]any, 0, len(steps))
	for _, step := range steps {
		entry := map[string]any{"action": step.Action}
		if step.Action == UseOnceStepUse {
			entry["target"] = step.Target
		}
		out = append(out, entry)
	}
	return out
}

func parseUseOncePlan(value any) ([]UseOncePlanStep, bool) {
	var steps []UseOncePlanStep
	switch typed := value.(type) {
	case nil:
		return nil, false
	case []UseOncePlanStep:
		steps = append(steps, typed...)
	case []any:
		for _, raw := range typed {
			entry, ok := raw.(map[string]any)
			if !ok {
				return nil, false
			}
			action, _ := entry["action"].(string)
			target, _ := metadataNumber(entry["target"])
			steps = append(steps, UseOncePlanStep{Action: strings.ToLower(strings.TrimSpace(action)), Target: target})
		}
	case []map[string]any:
		items := make([]any, 0, len(typed))
		for _, entry := range typed {
			items = append(items, entry)
		}
		return parseUseOncePlan(items)
	default:
		return nil, false
	}
	return steps, ValidateUseOncePlan(steps) == nil
}

// useOncePlanOf returns the plan of a use_once credential and its current step.
func useOncePlanOf(auth *Auth) ([]UseOncePlanStep, int, bool) {
	if auth == nil || auth.Metadata == nil {
		return nil, 0, false
	}
	steps, ok := parseUseOncePlan(auth.Metadata[MetadataUseOncePlan])
	if !ok {
		return nil, 0, false
	}
	index := 0
	if raw, found := metadataNumber(auth.Metadata[MetadataUseOnceStep]); found {
		index = int(raw)
	}
	if index < 0 || index >= len(steps) {
		return nil, 0, false
	}
	return steps, index, true
}

// UseOncePlanState exposes the plan and the current step for the management API.
func UseOncePlanState(auth *Auth) ([]UseOncePlanStep, int, bool) {
	if settings, _ := usageGuardSettingsOf(auth); !settings.useOnce {
		return nil, 0, false
	}
	return useOncePlanOf(auth)
}

// UseOncePhase names the use-once state of auth: "" without use_once,
// "stopped" after the last step, "reset" while waiting on a weekly reset and
// "use" while requests are routed.
func UseOncePhase(auth *Auth) string {
	settings, _ := usageGuardSettingsOf(auth)
	switch {
	case !settings.useOnce:
		return ""
	case settings.retired:
		return "stopped"
	case settings.resetStep:
		return UseOnceStepReset
	default:
		return UseOnceStepUse
	}
}

// ClearUseOnceProgress removes the run state of use_once and its plan from
// metadata, leaving the saved minimum.
func ClearUseOnceProgress(metadata map[string]any) {
	for _, key := range []string{metadataUseOnceRetired, metadataUseOnceLastRemaining, metadataUseOnceOldBaseline,
		MetadataUseOnceTarget, MetadataUseOnceStep, MetadataUseOncePlan, metadataUseOnceResetRequest} {
		delete(metadata, key)
	}
}

// setUseOncePlanStep moves auth to step index of steps.
func setUseOncePlanStep(auth *Auth, steps []UseOncePlanStep, index int) {
	if auth.Metadata == nil {
		auth.Metadata = make(map[string]any)
	}
	auth.Metadata[MetadataUseOnceStep] = index
	delete(auth.Metadata, metadataUseOnceResetRequest)
	// A reset raises the remainder; the next use step compares from its own
	// first check, not from the reading before the reset.
	delete(auth.Metadata, metadataUseOnceLastRemaining)
	if steps[index].Action == UseOnceStepUse {
		auth.Metadata[MetadataUseOnceTarget] = steps[index].Target
	}
}

// advanceUseOncePlan moves a plan past a finished use step. It reports false
// when no step follows, so the caller retires the credential as before.
func (m *Manager) advanceUseOncePlan(ctx context.Context, guard *usageGuard, authID, reason string, remaining float64) bool {
	current, ok := m.GetByID(authID)
	if !ok {
		return false
	}
	steps, index, ok := useOncePlanOf(current)
	if !ok || index+1 >= len(steps) || steps[index].Action != UseOnceStepUse {
		return false
	}
	if until, held := guard.held(authID); held {
		m.releaseUsageHold(ctx, guard, authID, until)
	}
	guard.forget(authID)
	next := index + 1
	errMutate := m.mutateAuthAvailability(ctx, authID, func(auth *Auth, _ time.Time) bool {
		setUseOncePlanStep(auth, steps, next)
		switch {
		case strings.HasPrefix(auth.StatusMessage, creditGateStatusPrefix):
			// Keep showing the credit gate hold until the reset lifts it.
		case steps[next].Action == UseOnceStepReset:
			auth.StatusMessage = fmt.Sprintf("use once: step %d done (%s), waiting to redeem a weekly reset", index+1, reason)
		case strings.HasPrefix(auth.StatusMessage, "use once: "):
			auth.StatusMessage = ""
		}
		return true
	})
	if errMutate != nil {
		log.Warnf("usage guard: advancing use-once plan of %s: %v", authID, errMutate)
		return false
	}
	log.Infof("usage guard: use-once plan of %s finished step %d (%s), now on step %d (%s)", authID, index+1, reason, next+1, steps[next].Action)
	if steps[next].Action == UseOnceStepReset {
		m.runUseOnceResetStep(ctx, guard, authID, remaining)
	}
	return true
}

// runUseOnceResetStep acts on a fresh weekly remainder while the plan is on a
// reset step: a window with room ends the step without a redemption, a
// used-up window redeems one weekly reset.
func (m *Manager) runUseOnceResetStep(ctx context.Context, guard *usageGuard, authID string, remaining float64) {
	current, ok := m.GetByID(authID)
	if !ok {
		return
	}
	steps, index, ok := useOncePlanOf(current)
	if !ok || steps[index].Action != UseOnceStepReset {
		return
	}
	if remaining > 0 {
		m.finishUseOnceReset(ctx, guard, authID, steps, index, "the weekly window has room again", false)
		return
	}
	if _, busy := guard.planResets.LoadOrStore(authID, struct{}{}); busy {
		return
	}
	defer guard.planResets.Delete(authID)
	outcome, detail := m.redeemUseOnceReset(ctx, current)
	switch outcome {
	case planResetDone:
		if latest, found := m.GetByID(authID); found {
			m.applyUsageObservation(ctx, latest, usageObservation{available: true})
		}
		m.finishUseOnceReset(ctx, guard, authID, steps, index, "redeemed a weekly reset ("+detail+")", true)
	case planResetDeclined:
		m.retireUseOnce(ctx, guard, authID, "weekly reset not redeemed: "+detail)
	default:
		log.Infof("usage guard: use-once plan of %s waits to redeem a weekly reset: %s", authID, detail)
	}
}

func (m *Manager) finishUseOnceReset(ctx context.Context, guard *usageGuard, authID string, steps []UseOncePlanStep, index int, why string, redeemed bool) {
	next := index + 1
	if next >= len(steps) {
		m.retireUseOnce(ctx, guard, authID, "use-once plan finished: "+why)
		return
	}
	errMutate := m.mutateAuthAvailability(ctx, authID, func(auth *Auth, _ time.Time) bool {
		setUseOncePlanStep(auth, steps, next)
		if redeemed {
			releaseCodexCreditGate(auth)
		}
		if strings.HasPrefix(auth.StatusMessage, "use once: ") {
			auth.StatusMessage = ""
		}
		return true
	})
	if errMutate != nil {
		log.Warnf("usage guard: advancing use-once plan of %s: %v", authID, errMutate)
		return
	}
	log.Infof("usage guard: use-once plan of %s: %s, now on step %d (use down to %.1f%%)", authID, why, next+1, steps[next].Target)
}

type planResetOutcome int

const (
	planResetPending planResetOutcome = iota
	planResetDone
	planResetDeclined
)

func (u codexResetUsage) weeklyEmpty(now time.Time) bool {
	for _, w := range []*codexResetWindow{u.Rate.Primary, u.Rate.Secondary} {
		if w != nil && w.Seconds == codexWeekSeconds && w.Used >= 100 && (w.ResetAt == nil || *w.ResetAt > now.Unix()) {
			return true
		}
	}
	return false
}

// redeemUseOnceReset redeems one weekly reset for a plan's reset step. The
// plan itself is the operator's permission, so no banked-reset queue is
// needed. Weekly reset credits are separate from the credit balance.
func (m *Manager) redeemUseOnceReset(ctx context.Context, a *Auth) (planResetOutcome, string) {
	if resetKey(a) == "" || !automaticUsageEligible(a, time.Now()) || handoffFrozen(ctx) != nil {
		return planResetPending, "account unavailable for a reset"
	}
	requestID := authMetadataString(a, metadataUseOnceResetRequest)
	if requestID == "" {
		requestID = uuid.NewString()
		errMutate := m.mutateAuthAvailability(ctx, a.ID, func(auth *Auth, _ time.Time) bool {
			if auth.Metadata == nil {
				auth.Metadata = make(map[string]any)
			}
			auth.Metadata[metadataUseOnceResetRequest] = requestID
			return true
		})
		if errMutate != nil {
			return planResetPending, "could not store the reset request"
		}
	}
	now := time.Now()
	if a.Provider == "codex" {
		var usage codexResetUsage
		if !m.resetRequest(ctx, a, codexUsageURL, nil, &usage) {
			return planResetPending, "usage check failed"
		}
		if c := usage.Credits; c.Available != nil && *c.Available <= 0 || c.Applicable != nil && *c.Applicable <= 0 {
			return planResetDeclined, "no weekly reset left"
		}
		if !usage.weeklyEmpty(now) {
			return planResetPending, "weekly window is not used up"
		}
		data, errMarshal := json.Marshal(map[string]string{"redeem_request_id": requestID})
		if errMarshal != nil {
			return planResetPending, "could not build the reset request"
		}
		var result struct {
			Code string `json:"code"`
		}
		if !m.resetRequest(ctx, a, codexResetConsumeURL, data, &result) {
			return planResetPending, "reset request failed"
		}
		switch result.Code {
		case "reset", "already_redeemed":
			return planResetDone, result.Code
		case "":
			return planResetPending, "empty reset answer"
		default:
			return planResetDeclined, result.Code
		}
	}
	var status resetStatus
	if !m.resetRequest(ctx, a, claudeUsageURL+"?cedar_ember=1&skip_spend=1", nil, &status) {
		return planResetPending, "usage check failed"
	}
	if status.Long.Used == nil || *status.Long.Used < 100 {
		return planResetPending, "weekly window is not used up"
	}
	if status.Program.Cooldown != nil && status.Program.Cooldown.After(now) {
		return planResetPending, "resets are cooling down"
	}
	queue := make([]string, 0, len(status.Program.Grants))
	for _, grant := range status.Program.Grants {
		queue = append(queue, grant.ID)
	}
	i := status.selectGrant(queue, now)
	if i < 0 {
		return planResetDeclined, "no usable weekly reset"
	}
	data, errMarshal := json.Marshal(map[string]string{"program": "cedar_ember", "grant_id": queue[i], "request_id": requestID})
	if errMarshal != nil {
		return planResetPending, "could not build the reset request"
	}
	var result struct {
		Result string `json:"result"`
	}
	endpoint := "https://api.anthropic.com/api/organizations/" + authMetadataString(a, "organization_uuid") + "/reset_rate_limits"
	if !m.resetRequest(ctx, a, endpoint, data, &result) {
		return planResetPending, "reset request failed"
	}
	switch result.Result {
	case "reset":
		return planResetDone, queue[i]
	case "":
		return planResetPending, "empty reset answer"
	default:
		return planResetDeclined, result.Result
	}
}
