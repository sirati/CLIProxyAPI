package auth

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/regexp"
	"github.com/google/uuid"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/kvstore"
	log "github.com/sirupsen/logrus"
)

// Each queue entry authorizes exactly one use, even for multi-use grants.
type BankedResetPlan struct {
	Grants   []string   `json:"grants"`
	Until    *time.Time `json:"until,omitempty"`
	State    string     `json:"state"`
	Revision string     `json:"revision"`
}

var grantIDPattern = regexp.MustCompile(`^[a-z0-9_-]{1,40}$`)

func resetKey(a *Auth) string {
	if a == nil || a.AuthKind() != AuthKindOAuth {
		return ""
	}
	if a.Provider == "codex" {
		account := authMetadataString(a, "account_id")
		if account == "" {
			return ""
		}
		return "codex-reset:" + kvstore.HashKeyPart(a.ID+"/"+account)
	}
	if a.Provider != "claude" {
		return ""
	}
	org := authMetadataString(a, "organization_uuid")
	account := authMetadataString(a, "account_uuid")
	if len(org) != 36 || uuid.Validate(org) != nil {
		return ""
	}
	if account == "" {
		return ""
	}
	return "claude-reset:" + kvstore.HashKeyPart(a.ID+"/"+account+"/"+org)
}

type resetRecord struct {
	BankedResetPlan
	client kvstore.KVClient
	key    string
	raw    []byte
}

func readReset(ctx context.Context, a *Auth) (resetRecord, error) {
	r := resetRecord{key: resetKey(a), BankedResetPlan: BankedResetPlan{State: "off", Grants: []string{}}}
	client, ok := kvstore.LocalKVClient()
	if !ok || r.key == "" {
		return r, errors.New("reset storage or account unavailable")
	}
	r.client = client
	raw, found, err := client.KVGet(ctx, r.key)
	if err != nil || !found {
		return r, err
	}
	r.raw = raw
	if err := json.Unmarshal(raw, &r.BankedResetPlan); err != nil {
		return r, err
	}
	if r.Until != nil && !r.Until.After(time.Now()) && (r.State == "armed" || r.State == "waiting") {
		r.State = "expired"
	}
	return r, nil
}

func (r *resetRecord) save(ctx context.Context) error {
	r.Revision = uuid.NewString()
	raw, err := json.Marshal(r.BankedResetPlan)
	if err != nil {
		return err
	}
	ok, err := r.client.KVCompareAndSwap(ctx, r.key, r.raw, r.raw != nil, raw, 0)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("reset permission changed")
	}
	r.raw = raw
	return nil
}

// ConfigureBankedReset reads the plan, or replaces it using the revision the operator saw.
func (m *Manager) ConfigureBankedReset(ctx context.Context, a *Auth, edit *BankedResetPlan) (BankedResetPlan, error) {
	r, err := readReset(ctx, a)
	if err != nil || edit == nil {
		return r.BankedResetPlan, err
	}
	if r.Revision != edit.Revision || len(edit.Grants) > 64 || edit.Grants == nil {
		return r.BankedResetPlan, errors.New("invalid or stale permission")
	}
	r.BankedResetPlan = BankedResetPlan{Grants: edit.Grants, State: "off"}
	if len(edit.Grants) > 0 {
		if !canReset(a) || (edit.Until != nil && !edit.Until.After(time.Now())) {
			return r.BankedResetPlan, errors.New("account or permission unavailable")
		}
		for _, id := range edit.Grants {
			if !grantIDPattern.MatchString(id) || (a.Provider == "codex" && id != "codex_rate_limits") {
				return r.BankedResetPlan, errors.New("invalid grant")
			}
		}
		r.State = "armed"
		r.Until = edit.Until
	}
	if err := r.save(ctx); err != nil {
		return r.BankedResetPlan, err
	}
	if r.State == "armed" {
		m.scheduleBankedReset(a)
	}
	return r.BankedResetPlan, nil
}

func canReset(a *Auth) bool {
	return resetKey(a) != "" && automaticUsageEligible(a, time.Now()) && !RoutingStopped(a) && !strings.HasPrefix(a.StatusMessage, "usage guard:")
}

// Use a fresh provider response even when the trigger was a credential-wide 429.
// Model-only rejections, ambiguous limits and missing windows cannot spend a grant.
type resetStatus struct {
	Short struct {
		Used *float64 `json:"utilization"`
	} `json:"five_hour"`
	Long struct {
		Used *float64 `json:"utilization"`
	} `json:"seven_day"`
	Program struct {
		Eligible bool       `json:"eligible"`
		Limited  bool       `json:"at_limit"`
		Cooldown *time.Time `json:"cooldown_until"`
		Grants   []struct {
			ID     string     `json:"id"`
			Left   int        `json:"resets_left"`
			Total  int        `json:"resets_total"`
			Usable bool       `json:"usable_now"`
			Paused bool       `json:"paused"`
			Starts *time.Time `json:"starts_at"`
			Ends   *time.Time `json:"ends_at"`
			Clears []string   `json:"clears"`
		} `json:"grants"`
	} `json:"cedar_ember"`
}

func (s resetStatus) selectGrant(queue []string, now time.Time) int {
	p := s.Program
	short, long := s.Short.Used, s.Long.Used
	if short == nil || long == nil || *short < 0 || *long < 0 || (*short < 100 && *long < 100) || !p.Eligible || !p.Limited || (p.Cooldown != nil && p.Cooldown.After(now)) {
		return -1
	}
	seen := map[string]bool{}
	for _, g := range p.Grants {
		if seen[g.ID] || !grantIDPattern.MatchString(g.ID) || g.Left < 0 || g.Left > g.Total {
			return -1
		}
		seen[g.ID] = true
	}
	for i, id := range queue {
		for _, g := range p.Grants {
			if g.ID != id || g.Left == 0 || g.Paused || !g.Usable || (g.Starts != nil && g.Starts.After(now)) || (g.Ends != nil && !g.Ends.After(now)) {
				continue
			}
			// A combined grant is a weekly reset even when it also clears five hours.
			if *long < 100 && (len(g.Clears) != 1 || g.Clears[0] != "five_hour") {
				continue
			}
			if *short >= 100 && !slices.Contains(g.Clears, "five_hour") || *long >= 100 && !slices.Contains(g.Clears, "seven_day") {
				continue
			}
			return i
		}
	}
	return -1
}

func (m *Manager) resetRequest(ctx context.Context, a *Auth, path string, data []byte, out any) bool {
	method := http.MethodGet
	if data != nil {
		method = http.MethodPost
	}
	req, err := http.NewRequestWithContext(ctx, method, path, bytes.NewReader(data))
	if err != nil {
		return false
	}
	req.Header.Set("Content-Type", "application/json")
	if a.Provider == "codex" {
		req.Header.Set("Chatgpt-Account-Id", authMetadataString(a, "account_id"))
		req.Header.Set("User-Agent", codexUsageUserAgent)
		req.Header.Set("Originator", "codex-tui")
		req.Header.Set("Accept", "application/json")
	} else {
		req.Header.Set("Anthropic-Beta", "oauth-2025-04-20")
		req.Header.Set("User-Agent", "claude-cli/2.1.280 (external, cli)")
	}
	resp, err := m.HttpRequest(ctx, a, req)
	if err != nil {
		return false
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			log.Warn("banked reset: failed to close response")
		}
	}()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return false
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return err == nil && json.Unmarshal(raw, out) == nil
}

func claudeSharedLimit(headers http.Header) bool {
	for key, values := range headers {
		switch strings.ToLower(key) {
		case "anthropic-ratelimit-unified-5h-status", "anthropic-ratelimit-unified-7d-status":
			if len(values) > 0 && strings.EqualFold(values[0], "rejected") {
				return true
			}
		case "anthropic-ratelimit-unified-5h-utilization", "anthropic-ratelimit-unified-7d-utilization":
			if len(values) > 0 {
				if used, err := strconv.ParseFloat(values[0], 64); err == nil && used >= 1 {
					return true
				}
			}
		}
	}
	return false
}

func (m *Manager) scheduleBankedReset(a *Auth) {
	if !canReset(a) {
		return
	}
	m.mu.RLock()
	guard := m.usageGuard
	m.mu.RUnlock()
	if guard == nil || guard.ctx == nil || !guard.usageProbeAllowed(a, time.Now()) {
		return
	}
	if _, busy := guard.resetting.LoadOrStore(a.ID, true); busy {
		return
	}
	go func() {
		defer guard.resetting.Delete(a.ID)
		m.tryBankedReset(guard.ctx, a)
	}()
}

func (m *Manager) tryBankedReset(ctx context.Context, a *Auth) {
	r, err := readReset(ctx, a)
	if err != nil || r.State != "armed" || len(r.Grants) == 0 || !canReset(a) {
		return
	}
	var i int
	var endpoint string
	var payload map[string]string
	if a.Provider == "codex" {
		var usage codexResetUsage
		if !m.resetRequest(ctx, a, codexUsageURL, nil, &usage) || !usage.canSpend(time.Now()) {
			return
		}
		endpoint = "https://chatgpt.com/backend-api/wham/rate-limit-reset-credits/consume"
		payload = map[string]string{"redeem_request_id": uuid.NewString()}
	} else {
		var status resetStatus
		if !m.resetRequest(ctx, a, claudeUsageURL+"?cedar_ember=1&skip_spend=1", nil, &status) {
			return
		}
		i = status.selectGrant(r.Grants, time.Now())
		if i < 0 {
			return
		}
		endpoint = "https://api.anthropic.com/api/organizations/" + authMetadataString(a, "organization_uuid") + "/reset_rate_limits"
		payload = map[string]string{"program": "cedar_ember", "grant_id": r.Grants[i], "request_id": uuid.NewString()}
	}
	current, _ := m.GetByID(a.ID)
	if !canReset(current) || resetKey(current) != r.key || current.RegistrationEpoch != a.RegistrationEpoch || current.CredentialVersion != a.CredentialVersion || handoffFrozen(ctx) != nil {
		return
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return
	}
	// Reserve durably before POST. An interrupted or uncertain claim cannot replay.
	r.State = "unknown"
	if r.Until != nil && !r.Until.After(time.Now()) || r.save(ctx) != nil {
		return
	}
	var result struct {
		Result string `json:"result"`
		Code   string `json:"code"`
	}
	if r.Until != nil && !r.Until.After(time.Now()) {
		return
	}
	if !m.resetRequest(ctx, current, endpoint, data, &result) {
		return
	}
	if a.Provider == "codex" {
		result.Result = result.Code
		if result.Code == "already_redeemed" {
			result.Result = "reset"
		}
	}
	if result.Result == "" {
		return
	}
	if result.Result != "reset" {
		r.State = "declined"
	} else {
		r.Grants = slices.Delete(r.Grants, i, i+1)
		r.State = "used"
		if len(r.Grants) > 0 {
			r.State = "waiting"
		}
	}
	if err := r.save(ctx); err != nil {
		log.Warn("banked reset: could not record claim result")
	}
	if result.Result == "reset" {
		m.applyUsageObservation(ctx, current, usageObservation{available: true})
	}
}

// A second grant needs fresh evidence that the first exhaustion ended.
func (m *Manager) rearmBankedReset(ctx context.Context, a *Auth) {
	if !canReset(a) {
		return
	}
	r, err := readReset(ctx, a)
	if err != nil || r.State != "waiting" {
		return
	}
	r.State = "armed"
	if err := r.save(ctx); err != nil {
		log.Warn("banked reset: failed to resume queue")
	}
}

// Codex chooses the credit. Only an explicitly identified account-wide week
// can authorize the consume endpoint, never a short or additional model window.
type codexResetWindow struct {
	Seconds int64   `json:"limit_window_seconds"`
	Used    float64 `json:"used_percent"`
	ResetAt *int64  `json:"reset_at"`
}
type codexResetUsage struct {
	Rate struct {
		Primary   *codexResetWindow `json:"primary_window"`
		Secondary *codexResetWindow `json:"secondary_window"`
		Allowed   *bool             `json:"allowed"`
		Reached   *bool             `json:"limit_reached"`
	} `json:"rate_limit"`
	Credits struct {
		Available  *int `json:"available_count"`
		Applicable *int `json:"applicable_available_count"`
	} `json:"rate_limit_reset_credits"`
}

func (u codexResetUsage) canSpend(now time.Time) bool {
	r, c := u.Rate, u.Credits
	if r.Reached == nil || !*r.Reached || (r.Allowed != nil && *r.Allowed) {
		return false
	}
	if c.Available != nil && *c.Available <= 0 || c.Applicable != nil && *c.Applicable <= 0 {
		return false
	}
	for _, w := range []*codexResetWindow{r.Primary, r.Secondary} {
		if w != nil && w.Seconds == codexWeekSeconds && w.Used == 100 && (w.ResetAt == nil || *w.ResetAt > now.Unix()) {
			return true
		}
	}
	return false
}

func codexWeeklyLimit(headers http.Header) bool {
	for _, prefix := range []string{"X-Codex-Primary-", "X-Codex-Secondary-"} {
		if headers.Get(prefix+"Window-Minutes") == "10080" {
			if used, err := strconv.ParseFloat(headers.Get(prefix+"Used-Percent"), 64); err == nil && used >= 100 {
				return true
			}
		}
	}
	return false
}
