package auth

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/MoeForge/moego/ojson"
	log "github.com/sirupsen/logrus"
)

const (
	// metadataUsagePollingBlocked marks a Claude login whose subscription has
	// lapsed. The key predates the routing stop and is kept for existing files.
	metadataUsagePollingBlocked = "usage_polling_blocked"
	// metadataSubscriptionCheckedAt is when a lapsed subscription was last
	// confirmed or probed, so restarts keep the slow probe schedule.
	metadataSubscriptionCheckedAt = "subscription_checked_at"

	claudeOrganizationOAuthBlocked = "oauth_not_allowed_for_organization"
	claudeOrganizationOAuthMessage = "OAuth authentication is currently not allowed for this organization."

	// lapsedSubscriptionInterval spaces usage probes of lapsed subscriptions.
	// Probing them often only earns rate limits.
	lapsedSubscriptionInterval = 6 * time.Hour
)

type usageObservation struct {
	week       *weeklyReading
	exhausted  bool
	weeklyUsed float64
	available  bool
	signals    map[string]string
	planType   string
}

type usageEndpointError struct {
	status              int
	organizationBlocked bool
	retryAfter          time.Duration
}

func (e *usageEndpointError) Error() string {
	if e.organizationBlocked {
		return "usage endpoint: " + claudeOrganizationOAuthBlocked
	}
	return fmt.Sprintf("usage endpoint returned HTTP %d", e.status)
}

func credentialUsageInterval(auth *Auth) time.Duration {
	if ClaudeSubscriptionLapsed(auth) {
		return lapsedSubscriptionInterval
	}
	if _, guarded := usageGuardSettingsOf(auth); guarded {
		return usageGuardInterval
	}
	return usageRecoveryInterval
}

// ClaudeSubscriptionLapsed reports a Claude login whose subscription has
// lapsed. The credential stays enabled for refresh and usage checks, but no
// request is routed to it until a usage check or a request succeeds again.
func ClaudeSubscriptionLapsed(auth *Auth) bool {
	return auth != nil && strings.EqualFold(auth.Provider, "claude") && auth.Metadata[metadataUsagePollingBlocked] == claudeOrganizationOAuthBlocked
}

// RoutingStopped reports an enabled credential that must not receive requests.
func RoutingStopped(auth *Auth) bool {
	return UseOnceStopped(auth) || ClaudeSubscriptionLapsed(auth) || PeerRoutingStopped(auth)
}

func claudeSubscriptionLapseText(text string) bool {
	return strings.Contains(text, claudeOrganizationOAuthBlocked) || strings.Contains(text, claudeOrganizationOAuthMessage)
}

func isClaudeSubscriptionLapseError(provider string, err *Error) bool {
	return strings.EqualFold(provider, "claude") && err != nil && claudeSubscriptionLapseText(err.Message)
}

func markClaudeSubscriptionLapsed(auth *Auth, now time.Time) {
	if auth.Metadata == nil {
		auth.Metadata = make(map[string]any)
	}
	auth.Metadata[metadataUsagePollingBlocked] = claudeOrganizationOAuthBlocked
	auth.Metadata[metadataSubscriptionCheckedAt] = now.UTC().Format(time.RFC3339)
}

// clearClaudeSubscriptionLapse lifts the routing stop and the failures the
// lapse recorded once the subscription works again.
func clearClaudeSubscriptionLapse(auth *Auth, now time.Time) bool {
	if !ClaudeSubscriptionLapsed(auth) {
		return false
	}
	delete(auth.Metadata, metadataUsagePollingBlocked)
	delete(auth.Metadata, metadataSubscriptionCheckedAt)
	reset := false
	for _, state := range auth.ModelStates {
		if state != nil && state.LastError != nil && claudeSubscriptionLapseText(state.LastError.Message) {
			resetModelState(state, now)
			reset = true
		}
	}
	if auth.LastError != nil && claudeSubscriptionLapseText(auth.LastError.Message) {
		auth.LastError = nil
		auth.StatusMessage = ""
		auth.Status = StatusActive
		reset = true
	}
	if reset {
		updateAggregatedAvailability(auth, now)
	}
	return true
}

func lapsedSubscriptionCheckDue(auth *Auth, now time.Time) bool {
	raw, _ := auth.Metadata[metadataSubscriptionCheckedAt].(string)
	checked, err := time.Parse(time.RFC3339, raw)
	return err != nil || !checked.Add(lapsedSubscriptionInterval).After(now)
}

func automaticUsageEligible(auth *Auth, now time.Time) bool {
	return auth != nil && !auth.IsPeer() && usageGuardProviders[strings.ToLower(auth.Provider)] && !auth.Disabled && auth.Status != StatusDisabled &&
		auth.AuthKind() != AuthKindAPIKey && !hasUnauthorizedAuthFailure(auth) && auth.HasValidAccessToken(now)
}

// Usage failures affect polling only. A usage-endpoint 401 need not mean that
// inference is forbidden, so it must not reject the credential for routing.
type usageProbeFailure struct {
	credentialVersion uint64
	registrationEpoch uint64
	unauthorized      bool
	retryAt           time.Time
	failures          int
}

func (u *usageGuard) usageProbeAllowed(auth *Auth, now time.Time) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	failure, ok := u.probeFailures[auth.ID]
	if !ok {
		return true
	}
	if failure.unauthorized && (failure.credentialVersion != auth.CredentialVersion || failure.registrationEpoch != auth.RegistrationEpoch) {
		delete(u.probeFailures, auth.ID)
		return true
	}
	return !failure.unauthorized && !failure.retryAt.After(now)
}

func (u *usageGuard) recordUsageFailure(auth *Auth, err error, now time.Time) {
	var endpoint *usageEndpointError
	if !errors.As(err, &endpoint) || (endpoint.status != http.StatusUnauthorized && endpoint.status != http.StatusTooManyRequests) {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.probeFailures == nil {
		u.probeFailures = make(map[string]usageProbeFailure)
	}
	failure := u.probeFailures[auth.ID]
	if failure.unauthorized && (failure.credentialVersion != auth.CredentialVersion || failure.registrationEpoch != auth.RegistrationEpoch) {
		failure = usageProbeFailure{}
	}
	failure.credentialVersion = auth.CredentialVersion
	failure.registrationEpoch = auth.RegistrationEpoch
	failure.failures++
	failure.unauthorized = endpoint.status == http.StatusUnauthorized
	backoff := usageRecoveryInterval * time.Duration(1<<min(failure.failures-1, 5))
	backoff = min(backoff, lapsedSubscriptionInterval)
	failure.retryAt = now.Add(max(backoff, endpoint.retryAfter))
	u.probeFailures[auth.ID] = failure
}

func (u *usageGuard) clearUsageFailure(authID string) {
	u.mu.Lock()
	delete(u.probeFailures, authID)
	u.mu.Unlock()
}

func usageRetryAfter(header http.Header, now time.Time) time.Duration {
	raw := strings.TrimSpace(header.Get("Retry-After"))
	if seconds, err := strconv.ParseInt(raw, 10, 32); err == nil && seconds > 0 {
		return time.Duration(seconds) * time.Second
	}
	if retryAt, err := http.ParseTime(raw); err == nil && retryAt.After(now) {
		return retryAt.Sub(now)
	}
	return 0
}

func blockedUsageError(provider string, err error) bool {
	var endpoint *usageEndpointError
	return strings.EqualFold(provider, "claude") && errors.As(err, &endpoint) && endpoint.organizationBlocked
}

func (m *Manager) setClaudeSubscriptionLapse(ctx context.Context, authID string, lapsed bool) {
	err := m.mutateAuthAvailability(ctx, authID, func(auth *Auth, now time.Time) bool {
		if !lapsed {
			return clearClaudeSubscriptionLapse(auth, now)
		}
		if !strings.EqualFold(auth.Provider, "claude") {
			return false
		}
		markClaudeSubscriptionLapsed(auth, now)
		return true
	})
	if err != nil {
		log.Warnf("usage guard: recording subscription state for %s: %v", authID, err)
	}
}

// ObserveUsageCheck applies a usage response fetched outside the poller, such
// as the management panel's usage refresh, as a poller check would: usage that
// is back lifts the quota cooldown, which also releases recovery waits, and a
// Claude subscription lapse is recorded or cleared. before is the credential
// as it was when the usage request was sent, so a failure recorded after that
// request is not lifted by the older observation.
func (m *Manager) ObserveUsageCheck(ctx context.Context, before *Auth, target *url.URL, status int, body []byte) {
	if m == nil || before == nil || !IsUsageURL(before.Provider, target) {
		return
	}
	if status == http.StatusForbidden && strings.EqualFold(before.Provider, "claude") && claudeUsageOrganizationBlocked(body) {
		m.setClaudeSubscriptionLapse(ctx, before.ID, true)
		return
	}
	now := time.Now()
	if status < 200 || status >= 300 || !automaticUsageEligible(before, now) {
		return
	}
	observation, errParse := parseUsageObservation(before.Provider, body)
	if errParse != nil {
		return
	}
	m.mu.RLock()
	guard := m.usageGuard
	m.mu.RUnlock()
	if guard == nil {
		return // Not running locally, for example during a handoff.
	}
	guard.recordUsageCheck(before, now)
	settings, _ := usageGuardSettingsOf(before)
	if m.applyUsageCheck(ctx, guard, before, settings, observation) {
		m.wakeCodexUsagePeers(before.ID)
	}
}

// IsUsageURL reports whether u is the OAuth usage endpoint of provider.
func IsUsageURL(provider string, u *url.URL) bool {
	if u == nil {
		return false
	}
	want := claudeUsageURL
	if strings.EqualFold(provider, "codex") {
		want = codexUsageURL
	} else if !strings.EqualFold(provider, "claude") {
		return false
	}
	usage, _ := url.Parse(want)
	return strings.EqualFold(u.Scheme, "https") && strings.EqualFold(u.Hostname(), usage.Hostname()) &&
		strings.TrimSuffix(u.Path, "/") == usage.Path
}

func claudeUsageOrganizationBlocked(body []byte) bool {
	return ojson.GetBytes(body, "error.details.error_code").String() == claudeOrganizationOAuthBlocked ||
		ojson.GetBytes(body, "error.message").String() == claudeOrganizationOAuthMessage
}

func (m *Manager) fetchUsageObservation(ctx context.Context, auth *Auth) (usageObservation, error) {
	isCodex := strings.EqualFold(strings.TrimSpace(auth.Provider), "codex")
	usageURL := claudeUsageURL
	if isCodex {
		usageURL = codexUsageURL
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, usageURL, nil)
	if err != nil {
		return usageObservation{}, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	if isCodex {
		req.Header.Set("User-Agent", codexUsageUserAgent)
		req.Header.Set("Originator", "codex-tui")
		if accountID, ok := auth.Metadata["account_id"].(string); ok && strings.TrimSpace(accountID) != "" {
			req.Header.Set("Chatgpt-Account-Id", accountID)
		}
	} else {
		req.Header.Set("Anthropic-Beta", "oauth-2025-04-20")
		req.Header.Set("User-Agent", "claude-cli/2.1.280 (external, cli)")
	}
	resp, err := m.HttpRequest(ctx, auth, req)
	if err != nil {
		return usageObservation{}, err
	}
	defer func() {
		if errClose := resp.Body.Close(); errClose != nil {
			log.Warnf("usage guard: close usage response: %v", errClose)
		}
	}()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return usageObservation{}, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		blocked := !isCodex && resp.StatusCode == http.StatusForbidden && claudeUsageOrganizationBlocked(body)
		return usageObservation{}, &usageEndpointError{status: resp.StatusCode, organizationBlocked: blocked, retryAfter: usageRetryAfter(resp.Header, time.Now())}
	}
	return parseUsageObservation(auth.Provider, body)
}

func parseClaudeUsageWindowSignals(body []byte) map[string]string {
	root := ojson.ParseBytes(body)
	if !root.IsObject() {
		return nil
	}
	signals := make(map[string]string)
	for _, entry := range []struct {
		jsonKey string
		winKey  string
	}{
		{"five_hour", "5h"},
		{"seven_day", "7d"},
		{"seven_day_sonnet", "7d_sonnet"},
		{"seven_day_opus", "7d_opus"},
		{"seven_day_overage_included", "7d_oi"},
	} {
		window := root.Get(entry.jsonKey)
		if !window.IsObject() {
			continue
		}
		used := window.Get("utilization")
		if used.Type == ojson.Number {
			pct := min(max(used.Float(), 0), 100)
			frac := pct / 100.0
			signals[http.CanonicalHeaderKey("anthropic-ratelimit-unified-"+entry.winKey+"-utilization")] = strconv.FormatFloat(frac, 'f', 4, 64)
			if pct >= 100 {
				signals[http.CanonicalHeaderKey("anthropic-ratelimit-unified-"+entry.winKey+"-status")] = "rejected"
			} else {
				signals[http.CanonicalHeaderKey("anthropic-ratelimit-unified-"+entry.winKey+"-status")] = "allowed"
			}
		}
		if resetsAt := strings.TrimSpace(window.Get("resets_at").String()); resetsAt != "" {
			if parsed, errParse := time.Parse(time.RFC3339Nano, resetsAt); errParse == nil && parsed.Unix() > 0 {
				signals[http.CanonicalHeaderKey("anthropic-ratelimit-unified-"+entry.winKey+"-reset")] = strconv.FormatInt(parsed.Unix(), 10)
			}
		}
	}
	if len(signals) == 0 {
		return nil
	}
	return signals
}

func parseUsageObservation(provider string, body []byte) (usageObservation, error) {
	observation := usageObservation{}
	var err error
	if !strings.EqualFold(provider, "codex") {
		observation.weeklyUsed, err = parseClaudeWeeklyUsage(body)
		if err != nil {
			return observation, err
		}
		// Require both base windows; absent or malformed data cannot release a hold.
		short := ojson.GetBytes(body, "five_hour.utilization")
		long := ojson.GetBytes(body, "seven_day.utilization")
		observation.exhausted = short.Type == ojson.Number && long.Type == ojson.Number && (short.Float() >= 100 || long.Float() >= 100)
		observation.available = short.Type == ojson.Number && short.Float() >= 0 && short.Float() < 100 && long.Type == ojson.Number && long.Float() >= 0 && long.Float() < 100
		observation.signals = parseClaudeUsageWindowSignals(body)
		return observation, nil
	}
	observation.weeklyUsed, err = parseCodexWeeklyUsage(body)
	if err != nil {
		return observation, err
	}
	root := ojson.ParseBytes(body)
	rate := firstGJSON(root, "rate_limit", "rateLimit")
	observation.exhausted = observation.weeklyUsed >= 100
	observation.signals = make(map[string]string)
	observation.available = true
	if plan := firstGJSON(root, "plan_type", "planType"); plan.Type == ojson.String {
		if text := strings.TrimSpace(plan.String()); validQuotaSignalValue(text) {
			observation.planType = text
			observation.signals["X-Codex-Plan-Type"] = text
		}
	}
	// Some Codex accounts have just a weekly primary window.
	primary := firstGJSON(rate, "primary_window", "primaryWindow")
	weeklyOnly := firstGJSON(primary, "limit_window_seconds", "limitWindowSeconds").Int() == codexWeekSeconds &&
		firstGJSON(rate, "secondary_window", "secondaryWindow").Type == ojson.Null
	for _, entry := range []struct {
		name string
		keys []string
	}{{"primary", []string{"primary_window", "primaryWindow"}}, {"secondary", []string{"secondary_window", "secondaryWindow"}}} {
		window := firstGJSON(rate, entry.keys...)
		if weeklyOnly && entry.name == "secondary" {
			continue
		}
		used := firstGJSON(window, "used_percent", "usedPercent")
		if used.Type != ojson.Number || used.Float() < 0 || used.Float() >= 100 {
			observation.available = false
		}
		if used.Type == ojson.Number && firstGJSON(window, "limit_window_seconds", "limitWindowSeconds").Int() == codexWeekSeconds {
			observation.week = &weeklyReading{Used: used.Float(), Reset: firstGJSON(window, "reset_at", "resetAt").Int()}
		}
		if used.Type == ojson.Number {
			observation.signals[http.CanonicalHeaderKey("x-codex-"+entry.name+"-used-percent")] = used.Raw
		}
		if reset := firstGJSON(window, "reset_at", "resetAt"); reset.Type == ojson.Number {
			observation.signals[http.CanonicalHeaderKey("x-codex-"+entry.name+"-reset-at")] = reset.Raw
		}
		if seconds := firstGJSON(window, "limit_window_seconds", "limitWindowSeconds"); seconds.Type == ojson.Number && seconds.Int() > 0 {
			observation.signals[http.CanonicalHeaderKey("x-codex-"+entry.name+"-window-minutes")] = strconv.FormatInt(seconds.Int()/60, 10)
		}
	}
	// The credit balance feeds the credit gate like the x-codex-credits-*
	// response headers do.
	if credits := root.Get("credits"); credits.IsObject() {
		for _, entry := range []struct {
			header string
			keys   []string
		}{{"X-Codex-Credits-Has-Credits", []string{"has_credits", "hasCredits"}}, {"X-Codex-Credits-Unlimited", []string{"unlimited"}}, {"X-Codex-Credits-Balance", []string{"balance"}}} {
			value := firstGJSON(credits, entry.keys...)
			switch value.Type {
			case ojson.True, ojson.False, ojson.Number:
				observation.signals[entry.header] = value.Raw
			case ojson.String:
				if text := strings.TrimSpace(value.String()); validQuotaSignalValue(text) {
					observation.signals[entry.header] = text
				}
			}
		}
	}
	if allowed := firstGJSON(rate, "allowed"); allowed.Type == ojson.True || allowed.Type == ojson.False {
		observation.signals["X-Codex-Allowed"] = allowed.Raw
		if allowed.Type == ojson.False {
			observation.available = false
		}
	}
	if reached := firstGJSON(rate, "limit_reached", "limitReached"); reached.Type == ojson.True || reached.Type == ojson.False {
		observation.signals["X-Codex-Limit-Reached"] = reached.Raw
		if reached.Type == ojson.True {
			observation.available = false
		}
	}
	return observation, nil
}

func usageSignal(signals map[string]string, name string) string {
	for key, value := range signals {
		if strings.EqualFold(key, name) {
			return value
		}
	}
	return ""
}

func codexUsageReset(previous, current map[string]string) bool {
	// A reset must show replenished usage. Advancing a rolling reset timestamp
	// alone is insufficient evidence and would create polling storms.
	for _, window := range []string{"primary", "secondary"} {
		key := "x-codex-" + window + "-used-percent"
		before, errBefore := strconv.ParseFloat(usageSignal(previous, key), 64)
		after, errAfter := strconv.ParseFloat(usageSignal(current, key), 64)
		if errBefore == nil && errAfter == nil && before <= 100 && after >= 0 && before > after {
			return true
		}
	}
	return false
}

func (u *usageGuard) observeCodexUsage(auth *Auth, signals map[string]string) bool {
	if auth.Provider != "codex" || len(signals) == 0 {
		return false
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.codexUsage == nil {
		u.codexUsage = make(map[string]map[string]string)
	}
	previous := u.codexUsage[auth.ID]
	if previous == nil {
		previous = auth.Quota.Signals
	}
	reset := codexUsageReset(previous, signals)
	u.codexUsage[auth.ID] = signals
	return reset
}

func (u *usageGuard) usageCheckDue(auth *Auth, now time.Time) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	d, ok := u.schedule[auth.ID]
	base := credentialUsageInterval(auth)
	if !ok {
		// Check guards immediately so the initial threshold is enforced before use.
		if u.jitter == nil || base != usageRecoveryInterval {
			return true
		}
		u.setDeadline(auth.ID, now, base)
		return false
	}
	if d.interval != base {
		u.setDeadline(auth.ID, d.last, base)
	}
	return !u.schedule[auth.ID].next.After(now)
}
func (u *usageGuard) setDeadline(id string, now time.Time, base time.Duration) {
	if u.schedule == nil {
		u.schedule = make(map[string]usageDeadline)
	}
	wait := base
	if u.jitter != nil {
		wait = u.jitter(base)
	}
	u.schedule[id] = usageDeadline{last: now, next: now.Add(wait), interval: base}
}
func (u *usageGuard) recordUsageCheck(a *Auth, now time.Time) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.setDeadline(a.ID, now, credentialUsageInterval(a))
}

// wakeCodexUsagePeers is nonblocking on the request path. The single usage
// worker coalesces reset notifications and performs the peer checks.
func (m *Manager) wakeCodexUsagePeers(authID string) {
	m.mu.RLock()
	guard := m.usageGuard
	m.mu.RUnlock()
	if guard != nil {
		select {
		case guard.wake <- authID:
		default:
		}
	}
}

// applyUsageObservation only releases quota state confirmed by this fresh
// observation. A concurrent result, disabled credential, or auth failure wins.
func (m *Manager) applyUsageObservation(ctx context.Context, before *Auth, observation usageObservation) {
	err := m.mutateAuthAvailability(ctx, before.ID, func(auth *Auth, now time.Time) bool {
		if auth.Generation != before.Generation || auth.RegistrationEpoch != before.RegistrationEpoch || auth.Disabled || auth.Status == StatusDisabled {
			return false
		}
		changed := false
		if len(observation.signals) > 0 {
			merged := make(map[string]string, len(observation.signals)+4)
			for k, v := range observation.signals {
				merged[k] = v
			}
			// Preserve previously observed Claude 7d_oi (Fable) signals if
			// /api/oauth/usage did not include them and they have not expired.
			if strings.EqualFold(auth.Provider, "claude") && len(auth.Quota.Signals) > 0 {
				hasOI := false
				for k := range merged {
					if strings.HasPrefix(strings.ToLower(k), claudeUnifiedSignalPrefix+"7d_oi-") {
						hasOI = true
						break
					}
				}
				if !hasOI {
					for k, v := range auth.Quota.Signals {
						if strings.HasPrefix(strings.ToLower(k), claudeUnifiedSignalPrefix+"7d_oi-") {
							merged[k] = v
						}
					}
				}
			}
			auth.Quota.Signals = merged
			auth.Quota.ObservedAt = now
			changed = true
		}
		if strings.EqualFold(auth.Provider, "codex") && observation.planType != "" {
			if auth.Attributes == nil {
				auth.Attributes = make(map[string]string)
			}
			if strings.TrimSpace(auth.Attributes["plan_type"]) == "" {
				auth.Attributes["plan_type"] = observation.planType
				changed = true
			}
		}
		if !observation.available || hasUnauthorizedAuthFailure(auth) || strings.HasPrefix(auth.StatusMessage, "usage guard: ") {
			return changed
		}
		if len(observation.signals) == 0 && len(auth.Quota.Signals) > 0 {
			for k, v := range auth.Quota.Signals {
				if strings.HasSuffix(strings.ToLower(k), "-status") && strings.EqualFold(strings.TrimSpace(v), "rejected") {
					delete(auth.Quota.Signals, k)
					changed = true
				}
			}
		}
		credentialQuota := auth.Quota.Exceeded && auth.Quota.Reason == "credential_quota"
		authQuota := auth.Quota.Exceeded && explicitUsageExhaustion(auth.LastError)
		released := false
		for _, state := range auth.ModelStates {
			if state == nil || state.Status == StatusDisabled || !state.Quota.Exceeded {
				continue
			}
			wrapped := state.credentialQuotaPropagated || state.Quota.Reason == "credential_quota"
			// Base-window usage cannot prove a model-specific quota recovered.
			if !wrapped && (!credentialQuota || state.Quota.Reason != "quota") {
				continue
			}
			if shadow := state.credentialQuotaShadow; shadow != nil && isModelStateActiveCooldown(shadow, now) {
				*state = *shadow.cloneShallow()
				state.UpdatedAt = now
			} else {
				resetModelState(state, now)
			}
			released = true
		}
		if credentialQuota || authQuota || (released && auth.Quota.Reason == "quota") {
			applyCooldownFields(&auth.Quota, QuotaState{})
			auth.Unavailable = false
			auth.NextRetryAfter = time.Time{}
			if auth.LastError == nil || statusCodeFromResult(auth.LastError) == http.StatusTooManyRequests {
				auth.LastError = nil
				auth.StatusMessage = ""
				auth.Status = StatusActive
			}
			updateAggregatedAvailability(auth, now)
			released = true
		}
		return changed || released
	})
	if err != nil {
		log.Warnf("usage guard: applying quota observation for %s: %v", before.ID, err)
	}
}

func explicitUsageExhaustion(err *Error) bool {
	if err == nil || statusCodeFromResult(err) != http.StatusTooManyRequests {
		return false
	}
	return err.Code == "usage_limit_reached" || strings.Contains(err.Message, "usage_limit_reached") || strings.Contains(strings.ToLower(err.Message), "weekly quota")
}
