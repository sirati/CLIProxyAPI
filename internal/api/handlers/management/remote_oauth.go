package management

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/clienterror"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/kvstore"
	sdkAuth "github.com/router-for-me/CLIProxyAPI/v8/sdk/auth"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
)

const (
	remoteOAuthStatusPending   = "pending"
	remoteOAuthStatusActive    = "active"
	remoteOAuthStatusCompleted = "completed"
	remoteOAuthStatusCancelled = "cancelled"
	remoteOAuthStatusExpired   = "expired"

	remoteOAuthModeCreate  = "create"
	remoteOAuthModeRelogin = "relogin"

	remoteOAuthCookieName       = "cpa_roauth"
	remoteOAuthKVIndexKey       = "cpa:remote-oauth:v1:index"
	remoteOAuthKVInvitePrefix   = "cpa:remote-oauth:v1:invite:"
	remoteOAuthCompletedRetain  = 2 * time.Hour
	remoteOAuthStatusGrace      = 2 * time.Minute
	remoteOAuthMaxSessionTokens = 32
	remoteOAuthMaxPendingCount  = 200
)

// RemoteOAuthSetupLink describes an actionable confirmation or admin link
// surfaced to the operator when Tailscale login, HTTPS, or Funnel needs approval.
type RemoteOAuthSetupLink struct {
	Label string `json:"label"`
	URL   string `json:"url"`
}

// RemoteOAuthRuntimeStatus describes the isolated remote OAuth listener and
// optional Tailscale Funnel status reported by the API server.
type RemoteOAuthRuntimeStatus struct {
	Enabled             bool                   `json:"enabled"`
	Listen              string                 `json:"listen"`
	ListenerActive      bool                   `json:"listener_active"`
	ListenerAddr        string                 `json:"listener_addr,omitempty"`
	ListenerError       string                 `json:"listener_error,omitempty"`
	PublicBaseURL       string                 `json:"public_base_url,omitempty"`
	TailscaleFunnel     bool                   `json:"tailscale_funnel"`
	TailscaleFunnelPort int                    `json:"tailscale_funnel_port,omitempty"`
	TailscaleState      string                 `json:"tailscale_state,omitempty"`
	DNSName             string                 `json:"dns_name,omitempty"`
	NodeID              string                 `json:"node_id,omitempty"`
	HTTPSReady          bool                   `json:"https_ready"`
	FunnelCapable       bool                   `json:"funnel_capable"`
	FunnelActive        bool                   `json:"funnel_active"`
	CertReady           bool                   `json:"cert_ready"`
	CertProvisioning    bool                   `json:"cert_provisioning"`
	CertError           string                 `json:"cert_error,omitempty"`
	FunnelError         string                 `json:"funnel_error,omitempty"`
	SetupLinks          []RemoteOAuthSetupLink `json:"setup_links,omitempty"`
	Ready               bool                   `json:"ready"`
}

type remoteOAuthInvite struct {
	ID               string         `json:"id"`
	Code             string         `json:"code,omitempty"`
	CodeSalt         string         `json:"code_salt,omitempty"`
	CodeHash         string         `json:"code_hash,omitempty"`
	Provider         string         `json:"provider"`
	Domain           string         `json:"domain,omitempty"`
	ProxyURL         string         `json:"proxy_url,omitempty"`
	Mode             string         `json:"mode"`
	TargetAuthID     string         `json:"target_auth_id,omitempty"`
	TargetAuthIndex  string         `json:"target_auth_index,omitempty"`
	TargetHint       string         `json:"target_hint,omitempty"`
	VerifyAfterLogin bool           `json:"verify_after_login,omitempty"`
	VerifyModel      string         `json:"verify_model,omitempty"`
	ExtraMetadata    map[string]any `json:"extra_metadata,omitempty"`
	Note             string         `json:"note,omitempty"`
	Status           string         `json:"status"`
	CreatedAt        time.Time      `json:"created_at"`
	ExpiresAt        time.Time      `json:"expires_at"`
	VerifiedAt       time.Time      `json:"verified_at,omitempty"`
	CompletedAt      time.Time      `json:"completed_at,omitempty"`
	CancelledAt      time.Time      `json:"cancelled_at,omitempty"`
	Attempts         int            `json:"attempts"`
	VerifiedCount    int            `json:"verified_count"`
	LastError        string         `json:"last_error,omitempty"`
	CompletedAuthID  string         `json:"completed_auth_id,omitempty"`

	// Runtime-only state (not persisted across process restarts because
	// upstream OAuth PKCE/state sessions live only in process memory).
	ActiveState            string               `json:"-"`
	ActiveFlow             string               `json:"-"`
	ActiveAuthURL          string               `json:"-"`
	ActiveUserCode         string               `json:"-"`
	ActiveExpiresIn        int                  `json:"-"`
	ActiveSupportsCallback bool                 `json:"-"`
	ActiveStartedAt        time.Time            `json:"-"`
	SessionTokens          map[string]time.Time `json:"-"`
	FailedVerifyAt         []time.Time          `json:"-"`
	NextVerifyAllowed      time.Time            `json:"-"`
}

type remoteOAuthInviteView struct {
	ID              string     `json:"id"`
	Path            string     `json:"path"`
	URL             string     `json:"url,omitempty"`
	Code            string     `json:"code,omitempty"`
	Provider        string     `json:"provider"`
	ProviderLabel   string     `json:"provider_label"`
	Domain          string     `json:"domain,omitempty"`
	Mode            string     `json:"mode"`
	TargetAuthID    string     `json:"target_auth_id,omitempty"`
	TargetHint      string     `json:"target_hint,omitempty"`
	Note            string     `json:"note,omitempty"`
	Status          string     `json:"status"`
	CreatedAt       time.Time  `json:"created_at"`
	ExpiresAt       time.Time  `json:"expires_at"`
	VerifiedAt      *time.Time `json:"verified_at,omitempty"`
	CompletedAt     *time.Time `json:"completed_at,omitempty"`
	CancelledAt     *time.Time `json:"cancelled_at,omitempty"`
	Attempts        int        `json:"attempts"`
	VerifiedCount   int        `json:"verified_count"`
	LastError       string     `json:"last_error,omitempty"`
	CompletedAuthID string     `json:"completed_auth_id,omitempty"`
	OAuthFlow       string     `json:"oauth_flow,omitempty"`
}

type remoteOAuthPublicSessionView struct {
	Status           string    `json:"status"`
	Provider         string    `json:"provider"`
	ProviderLabel    string    `json:"provider_label"`
	Mode             string    `json:"mode"`
	TargetHint       string    `json:"target_hint,omitempty"`
	Note             string    `json:"note,omitempty"`
	ExpiresAt        time.Time `json:"expires_at"`
	Attempt          int       `json:"attempt"`
	Flow             string    `json:"flow"`
	AuthURL          string    `json:"auth_url"`
	UserCode         string    `json:"user_code,omitempty"`
	ExpiresIn        int       `json:"expires_in,omitempty"`
	SupportsCallback bool      `json:"supports_callback"`
	OAuthStatus      string    `json:"oauth_status"`
	OAuthError       string    `json:"oauth_error,omitempty"`
}

type remoteOAuthManager struct {
	mu      sync.Mutex
	invites map[string]*remoteOAuthInvite
	loaded  bool
	nowFunc func() time.Time
}

func newRemoteOAuthManager() *remoteOAuthManager {
	return &remoteOAuthManager{
		invites: make(map[string]*remoteOAuthInvite),
		nowFunc: time.Now,
	}
}

func (m *remoteOAuthManager) now() time.Time {
	if m != nil && m.nowFunc != nil {
		return m.nowFunc()
	}
	return time.Now()
}

func (h *Handler) remoteOAuthMgr() *remoteOAuthManager {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.remoteOAuth == nil {
		h.remoteOAuth = newRemoteOAuthManager()
	}
	return h.remoteOAuth
}

// SetRemoteOAuthStatusProvider installs the runtime listener/Funnel status callback.
func (h *Handler) SetRemoteOAuthStatusProvider(fn func() RemoteOAuthRuntimeStatus) {
	if h == nil {
		return
	}
	h.mu.Lock()
	h.remoteOAuthStatusFn = fn
	h.mu.Unlock()
}

func (h *Handler) currentRemoteOAuthStatus() RemoteOAuthRuntimeStatus {
	if h == nil {
		return RemoteOAuthRuntimeStatus{}
	}
	h.mu.Lock()
	fn := h.remoteOAuthStatusFn
	h.mu.Unlock()
	if fn != nil {
		return fn()
	}
	cfg := h.configSnapshot()
	if cfg == nil {
		return RemoteOAuthRuntimeStatus{}
	}
	return RemoteOAuthRuntimeStatus{
		Enabled:             cfg.RemoteOAuth.Enabled,
		Listen:              cfg.RemoteOAuth.EffectiveListen(),
		PublicBaseURL:       strings.TrimRight(strings.TrimSpace(cfg.RemoteOAuth.PublicBaseURL), "/"),
		TailscaleFunnel:     cfg.RemoteOAuth.TailscaleFunnel,
		TailscaleFunnelPort: cfg.RemoteOAuth.EffectiveTailscaleFunnelPort(),
		Ready:               cfg.RemoteOAuth.Enabled && strings.TrimSpace(cfg.RemoteOAuth.PublicBaseURL) != "",
	}
}

func generateRemoteOAuthUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

func generateRemoteOAuthCode() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1000000))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%06d", n.Int64()), nil
}

func generateRemoteOAuthToken(byteLen int) (string, error) {
	buf := make([]byte, byteLen)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func hashRemoteOAuthCode(salt, code string) string {
	sum := sha256.Sum256([]byte(salt + ":" + code))
	return hex.EncodeToString(sum[:])
}

func isValidRemoteOAuthUUID(id string) bool {
	if len(id) != 36 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
			continue
		}
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func remoteOAuthProviderLabel(provider string) string {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "claude", "anthropic":
		return "Claude"
	case "codex":
		return "Codex (OpenAI)"
	case "antigravity":
		return "Antigravity (Google)"
	case "google-ultra":
		return "Google AI Ultra"
	case "devin":
		return "Devin"
	case "kimi":
		return "Kimi (kimi.com)"
	case "kimi-ai":
		return "Kimi (kimi.ai)"
	case "xai":
		return "xAI (Grok)"
	case "copilot":
		return "GitHub Copilot"
	case "meta":
		return "Meta (Muse Code)"
	default:
		trimmed := strings.TrimSpace(provider)
		if trimmed == "" {
			return "OAuth"
		}
		return trimmed
	}
}

func (m *remoteOAuthManager) loadFromKVLocked() {
	if m.loaded {
		return
	}
	client, ok := kvstore.LocalKVClient()
	if !ok || client == nil {
		return
	}
	m.loaded = true
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	rawIdx, found, errGet := client.KVGet(ctx, remoteOAuthKVIndexKey)
	if errGet != nil || !found || len(rawIdx) == 0 {
		return
	}
	var ids []string
	if errUnmarshal := json.Unmarshal(rawIdx, &ids); errUnmarshal != nil {
		return
	}
	now := m.now()
	for _, id := range ids {
		if !isValidRemoteOAuthUUID(id) {
			continue
		}
		if _, exists := m.invites[id]; exists {
			continue
		}
		rawInv, foundInv, errInv := client.KVGet(ctx, remoteOAuthKVInvitePrefix+id)
		if errInv != nil || !foundInv || len(rawInv) == 0 {
			continue
		}
		var inv remoteOAuthInvite
		if errDec := json.Unmarshal(rawInv, &inv); errDec != nil || !isValidRemoteOAuthUUID(inv.ID) {
			continue
		}
		// Keep still-usable invites and recently completed/cancelled invites.
		if (inv.Status == remoteOAuthStatusPending || inv.Status == remoteOAuthStatusActive) && now.After(inv.ExpiresAt) {
			inv.Status = remoteOAuthStatusExpired
			inv.Code = ""
			inv.CodeHash = ""
			inv.CodeSalt = ""
		}
		if inv.Status == remoteOAuthStatusActive && inv.ActiveState == "" {
			// Process restarted while invite was active; recipient can reload or re-enter
			// the same 6-digit code to launch a fresh upstream OAuth attempt.
			inv.Status = remoteOAuthStatusPending
		}
		if inv.Status == remoteOAuthStatusCompleted || inv.Status == remoteOAuthStatusCancelled || inv.Status == remoteOAuthStatusExpired {
			ref := inv.CompletedAt
			if ref.IsZero() {
				ref = inv.CancelledAt
			}
			if ref.IsZero() {
				ref = inv.ExpiresAt
			}
			if !ref.IsZero() && now.Sub(ref) > remoteOAuthCompletedRetain {
				continue
			}
		}
		m.invites[inv.ID] = &inv
	}
}

func (m *remoteOAuthManager) persistInviteLocked(inv *remoteOAuthInvite) {
	client, ok := kvstore.LocalKVClient()
	if !ok || client == nil || inv == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	ttl := time.Until(inv.ExpiresAt) + remoteOAuthCompletedRetain
	if inv.Status == remoteOAuthStatusCompleted || inv.Status == remoteOAuthStatusCancelled || inv.Status == remoteOAuthStatusExpired {
		ttl = remoteOAuthCompletedRetain
	}
	if ttl < time.Minute {
		ttl = time.Minute
	}
	raw, errMarshal := json.Marshal(inv)
	if errMarshal != nil {
		return
	}
	if _, errSet := client.KVSet(ctx, remoteOAuthKVInvitePrefix+inv.ID, raw, kvstore.KVSetOptions{EX: ttl}); errSet != nil {
		log.WithError(errSet).Warn("remote oauth: failed to persist invite to local kv")
	}
	m.persistIndexLocked(ctx, client)
}

func (m *remoteOAuthManager) persistIndexLocked(ctx context.Context, client kvstore.KVClient) {
	ids := make([]string, 0, len(m.invites))
	for id := range m.invites {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	rawIdx, errMarshal := json.Marshal(ids)
	if errMarshal != nil {
		return
	}
	_, _ = client.KVSet(ctx, remoteOAuthKVIndexKey, rawIdx, kvstore.KVSetOptions{EX: config.MaxRemoteOAuthTTL + remoteOAuthCompletedRetain})
}

func (m *remoteOAuthManager) purgeLocked(now time.Time) {
	for id, inv := range m.invites {
		if (inv.Status == remoteOAuthStatusPending || inv.Status == remoteOAuthStatusActive) && !inv.ExpiresAt.IsZero() && now.After(inv.ExpiresAt) {
			if inv.ActiveState != "" {
				CancelOAuthSession(inv.ActiveState)
				inv.ActiveState = ""
			}
			inv.Status = remoteOAuthStatusExpired
			inv.Code = ""
			inv.CodeHash = ""
			inv.CodeSalt = ""
			inv.SessionTokens = nil
			m.persistInviteLocked(inv)
		}
		if inv.Status == remoteOAuthStatusCompleted || inv.Status == remoteOAuthStatusCancelled || inv.Status == remoteOAuthStatusExpired {
			ref := inv.CompletedAt
			if ref.IsZero() {
				ref = inv.CancelledAt
			}
			if ref.IsZero() {
				ref = inv.ExpiresAt
			}
			if !ref.IsZero() && now.Sub(ref) > remoteOAuthCompletedRetain {
				delete(m.invites, id)
			}
		}
	}
}

func (inv *remoteOAuthInvite) isUsableAt(now time.Time) bool {
	if inv == nil {
		return false
	}
	if inv.Status != remoteOAuthStatusPending && inv.Status != remoteOAuthStatusActive {
		return false
	}
	return inv.ExpiresAt.IsZero() || !now.After(inv.ExpiresAt)
}

func (inv *remoteOAuthInvite) hasValidCookie(token string, now time.Time) bool {
	if inv == nil || token == "" || len(inv.SessionTokens) == 0 {
		return false
	}
	exp, ok := inv.SessionTokens[token]
	if !ok {
		return false
	}
	if !exp.IsZero() && now.After(exp) {
		delete(inv.SessionTokens, token)
		return false
	}
	return true
}

func (inv *remoteOAuthInvite) issueCookieToken(now time.Time) (string, error) {
	token, err := generateRemoteOAuthToken(32)
	if err != nil {
		return "", err
	}
	if inv.SessionTokens == nil {
		inv.SessionTokens = make(map[string]time.Time)
	}
	for k, exp := range inv.SessionTokens {
		if !exp.IsZero() && now.After(exp) {
			delete(inv.SessionTokens, k)
		}
	}
	if len(inv.SessionTokens) >= remoteOAuthMaxSessionTokens {
		var oldestKey string
		var oldestTime time.Time
		for k, exp := range inv.SessionTokens {
			if oldestKey == "" || exp.Before(oldestTime) {
				oldestKey = k
				oldestTime = exp
			}
		}
		if oldestKey != "" {
			delete(inv.SessionTokens, oldestKey)
		}
	}
	tokenExp := inv.ExpiresAt
	if tokenExp.IsZero() {
		tokenExp = now.Add(config.DefaultRemoteOAuthTTL)
	}
	inv.SessionTokens[token] = tokenExp
	return token, nil
}

func (inv *remoteOAuthInvite) checkAndRecordVerifyAttempt(code string, now time.Time) (ok bool, retryAfterSec int) {
	if !inv.NextVerifyAllowed.IsZero() && now.Before(inv.NextVerifyAllowed) {
		secs := int(inv.NextVerifyAllowed.Sub(now).Seconds()) + 1
		if secs < 1 {
			secs = 1
		}
		return false, secs
	}
	expected := hashRemoteOAuthCode(inv.CodeSalt, code)
	if inv.CodeHash != "" && len(expected) == len(inv.CodeHash) &&
		subtle.ConstantTimeCompare([]byte(expected), []byte(inv.CodeHash)) == 1 {
		inv.NextVerifyAllowed = time.Time{}
		return true, 0
	}

	// Prune failed guesses older than 1 hour and count recent bursts.
	cutoffHour := now.Add(-time.Hour)
	cutoffBurst := now.Add(-10 * time.Minute)
	kept := inv.FailedVerifyAt[:0]
	recentBurst := 0
	for _, ts := range inv.FailedVerifyAt {
		if ts.After(cutoffHour) {
			kept = append(kept, ts)
			if ts.After(cutoffBurst) {
				recentBurst++
			}
		}
	}
	kept = append(kept, now)
	recentBurst++
	inv.FailedVerifyAt = kept

	var delay time.Duration
	switch {
	case len(kept) >= 30 || recentBurst >= 10:
		delay = 60 * time.Second
	case recentBurst == 9:
		delay = 30 * time.Second
	case recentBurst == 8:
		delay = 15 * time.Second
	case recentBurst == 7:
		delay = 5 * time.Second
	case recentBurst == 6:
		delay = 2 * time.Second
	}
	if delay > 0 {
		inv.NextVerifyAllowed = now.Add(delay)
		return false, int(delay.Seconds())
	}
	return false, 0
}

func (h *Handler) toRemoteOAuthInviteView(inv *remoteOAuthInvite, baseURL string) remoteOAuthInviteView {
	path := "/" + inv.ID
	fullURL := ""
	if trimmed := strings.TrimRight(strings.TrimSpace(baseURL), "/"); trimmed != "" {
		fullURL = trimmed + path
	}
	view := remoteOAuthInviteView{
		ID:              inv.ID,
		Path:            path,
		URL:             fullURL,
		Provider:        inv.Provider,
		ProviderLabel:   remoteOAuthProviderLabel(inv.Provider),
		Domain:          inv.Domain,
		Mode:            inv.Mode,
		TargetAuthID:    inv.TargetAuthID,
		TargetHint:      inv.TargetHint,
		Note:            inv.Note,
		Status:          inv.Status,
		CreatedAt:       inv.CreatedAt,
		ExpiresAt:       inv.ExpiresAt,
		Attempts:        inv.Attempts,
		VerifiedCount:   inv.VerifiedCount,
		LastError:       inv.LastError,
		CompletedAuthID: inv.CompletedAuthID,
		OAuthFlow:       inv.ActiveFlow,
	}
	if inv.Status == remoteOAuthStatusPending || inv.Status == remoteOAuthStatusActive {
		view.Code = inv.Code
	}
	if !inv.VerifiedAt.IsZero() {
		ts := inv.VerifiedAt
		view.VerifiedAt = &ts
	}
	if !inv.CompletedAt.IsZero() {
		ts := inv.CompletedAt
		view.CompletedAt = &ts
	}
	if !inv.CancelledAt.IsZero() {
		ts := inv.CancelledAt
		view.CancelledAt = &ts
	}
	return view
}

func (h *Handler) buildPublicSessionView(inv *remoteOAuthInvite, oauthStatus, oauthErr string) remoteOAuthPublicSessionView {
	flow := inv.ActiveFlow
	if flow == "" {
		flow = "browser"
	}
	return remoteOAuthPublicSessionView{
		Status:           inv.Status,
		Provider:         inv.Provider,
		ProviderLabel:    remoteOAuthProviderLabel(inv.Provider),
		Mode:             inv.Mode,
		TargetHint:       inv.TargetHint,
		Note:             inv.Note,
		ExpiresAt:        inv.ExpiresAt,
		Attempt:          inv.Attempts,
		Flow:             flow,
		AuthURL:          inv.ActiveAuthURL,
		UserCode:         inv.ActiveUserCode,
		ExpiresIn:        inv.ActiveExpiresIn,
		SupportsCallback: inv.ActiveSupportsCallback,
		OAuthStatus:      oauthStatus,
		OAuthError:       oauthErr,
	}
}

type internalAuthStatusResp struct {
	Status            string `json:"status"`
	Error             string `json:"error"`
	AuthID            string `json:"auth_id"`
	VerificationError string `json:"verification_error"`
	AdoptionError     string `json:"adoption_error"`
}

func (h *Handler) pollInternalOAuthStatus(state string) (internalAuthStatusResp, bool) {
	if strings.TrimSpace(state) == "" {
		return internalAuthStatusResp{}, false
	}
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	req := httptest.NewRequest(http.MethodGet, "/v8/management/oauth/status?state="+url.QueryEscape(state), nil)
	c.Request = req
	h.GetAuthStatus(c)
	var out internalAuthStatusResp
	if errUnmarshal := json.Unmarshal(rec.Body.Bytes(), &out); errUnmarshal != nil {
		return internalAuthStatusResp{}, false
	}
	return out, true
}

func (h *Handler) syncInviteStatus(mgr *remoteOAuthManager, inv *remoteOAuthInvite, now time.Time) (oauthStatus string, oauthErr string) {
	if inv == nil {
		return "", ""
	}
	if (inv.Status == remoteOAuthStatusPending || inv.Status == remoteOAuthStatusActive) && !inv.ExpiresAt.IsZero() && now.After(inv.ExpiresAt) {
		if inv.ActiveState != "" {
			CancelOAuthSession(inv.ActiveState)
			inv.ActiveState = ""
		}
		inv.Status = remoteOAuthStatusExpired
		inv.Code = ""
		inv.CodeHash = ""
		inv.CodeSalt = ""
		inv.SessionTokens = nil
		mgr.persistInviteLocked(inv)
		return "expired", ""
	}
	if inv.Status == remoteOAuthStatusCompleted {
		return "completed", ""
	}
	if inv.Status != remoteOAuthStatusActive || inv.ActiveState == "" {
		return "pending", inv.LastError
	}

	// Poll status outside the lock because plugin PollLogin can perform network I/O.
	activeState := inv.ActiveState
	mgr.mu.Unlock()
	statusResp, ok := h.pollInternalOAuthStatus(activeState)
	mgr.mu.Lock()

	// Re-check whether the invite state changed while unlocked.
	if inv.Status != remoteOAuthStatusActive || inv.ActiveState != activeState {
		if inv.Status == remoteOAuthStatusCompleted {
			return "completed", ""
		}
		return "wait", inv.LastError
	}
	if !ok {
		return "wait", inv.LastError
	}

	switch statusResp.Status {
	case "ok":
		inv.Status = remoteOAuthStatusCompleted
		inv.CompletedAt = mgr.now()
		inv.CompletedAuthID = strings.TrimSpace(statusResp.AuthID)
		inv.LastError = ""
		inv.ActiveState = ""
		inv.ActiveAuthURL = ""
		inv.ActiveUserCode = ""
		// Clear the verification code immediately so no new device can verify it.
		// Existing verified cookies retain brief read-only access on /status so the
		// completing browser tab reliably displays the success message.
		inv.Code = ""
		inv.CodeHash = ""
		inv.CodeSalt = ""
		mgr.persistInviteLocked(inv)
		return "completed", ""
	case "error":
		errMsg := strings.TrimSpace(statusResp.Error)
		if errMsg == "" {
			errMsg = "Authentication failed"
		}
		// Keep the invite active and reusable; only clear the dead upstream state.
		inv.LastError = errMsg
		inv.ActiveState = ""
		mgr.persistInviteLocked(inv)
		return "error", errMsg
	default:
		return "wait", ""
	}
}

type internalOAuthStartResult struct {
	State            string
	Flow             string
	AuthURL          string
	UserCode         string
	ExpiresIn        int
	SupportsCallback bool
}

func (h *Handler) launchInternalOAuthAttempt(inv *remoteOAuthInvite) (internalOAuthStartResult, error) {
	body := map[string]any{
		"provider": inv.Provider,
		"is_webui": false,
	}
	if inv.ProxyURL != "" {
		body["proxy_url"] = inv.ProxyURL
	}
	if inv.Domain != "" {
		body["domain"] = inv.Domain
	}
	if inv.TargetAuthID != "" {
		body["target_auth_id"] = inv.TargetAuthID
	}
	if inv.TargetAuthIndex != "" {
		body["auth_index"] = inv.TargetAuthIndex
	}
	if inv.VerifyAfterLogin {
		body["verify"] = true
	}
	if inv.VerifyModel != "" {
		body["verify_model"] = inv.VerifyModel
	}
	for k, v := range inv.ExtraMetadata {
		if _, exists := body[k]; !exists {
			body[k] = v
		}
	}

	rawBody, errMarshal := json.Marshal(body)
	if errMarshal != nil {
		return internalOAuthStartResult{}, fmt.Errorf("encode oauth start request: %w", errMarshal)
	}
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	req := httptest.NewRequest(http.MethodPost, "/v8/management/oauth/auth-url", bytes.NewReader(rawBody))
	req.Header.Set("Content-Type", "application/json")
	c.Request = req

	h.StartOAuthV8(c)

	var resp map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if rec.Code < 200 || rec.Code >= 300 {
		errText := "failed to start OAuth flow"
		if rawErr, ok := resp["error"].(string); ok && strings.TrimSpace(rawErr) != "" {
			errText = strings.TrimSpace(rawErr)
		}
		return internalOAuthStartResult{}, fmt.Errorf("%s", errText)
	}

	state, _ := resp["state"].(string)
	authURL, _ := resp["url"].(string)
	flow, _ := resp["flow"].(string)
	userCode, _ := resp["user_code"].(string)
	var expiresIn int
	if rawExp, ok := resp["expires_in"].(float64); ok && rawExp > 0 {
		expiresIn = int(rawExp)
	}
	state = strings.TrimSpace(state)
	authURL = strings.TrimSpace(authURL)
	flow = strings.ToLower(strings.TrimSpace(flow))
	userCode = strings.TrimSpace(userCode)
	if state == "" || authURL == "" {
		return internalOAuthStartResult{}, fmt.Errorf("provider did not return an OAuth authorization URL and state")
	}
	isDevice := flow == "device" || userCode != ""
	if isDevice {
		flow = "device"
	} else {
		flow = "browser"
	}
	return internalOAuthStartResult{
		State:            state,
		Flow:             flow,
		AuthURL:          authURL,
		UserCode:         userCode,
		ExpiresIn:        expiresIn,
		SupportsCallback: !isDevice,
	}, nil
}

func (h *Handler) ensureInviteOAuthAttemptLocked(mgr *remoteOAuthManager, inv *remoteOAuthInvite, forceRestart bool) (remoteOAuthPublicSessionView, error) {
	now := mgr.now()
	if !forceRestart && inv.ActiveState != "" {
		oauthStatus, oauthErr := h.syncInviteStatus(mgr, inv, now)
		if inv.Status == remoteOAuthStatusCompleted {
			return h.buildPublicSessionView(inv, "completed", ""), nil
		}
		if oauthStatus == "wait" && inv.ActiveAuthURL != "" {
			return h.buildPublicSessionView(inv, "wait", ""), nil
		}
		if oauthStatus == "error" {
			// If the caller explicitly unlocked with the 6-digit code or restarted,
			// we launch a fresh attempt below; otherwise return the error so the UI
			// can show what failed and offer "Start fresh attempt".
			if inv.ActiveAuthURL != "" {
				return h.buildPublicSessionView(inv, "error", oauthErr), nil
			}
		}
	}

	if forceRestart && inv.ActiveState != "" {
		CancelOAuthSession(inv.ActiveState)
		inv.ActiveState = ""
	}

	// Copy immutable launch fields so we can call StartOAuthV8 without holding mgr.mu.
	snapshot := *inv
	mgr.mu.Unlock()
	launched, errLaunch := h.launchInternalOAuthAttempt(&snapshot)
	mgr.mu.Lock()
	if errLaunch != nil {
		inv.LastError = errLaunch.Error()
		mgr.persistInviteLocked(inv)
		return remoteOAuthPublicSessionView{}, errLaunch
	}

	// If the invite was cancelled or completed while StartOAuthV8 was running, cancel the new session.
	if !inv.isUsableAt(mgr.now()) {
		CancelOAuthSession(launched.State)
		return remoteOAuthPublicSessionView{}, fmt.Errorf("invite is no longer active")
	}
	// If another goroutine already started a session while we were unlocked and this wasn't a forced restart,
	// keep the winner and cancel the duplicate.
	if !forceRestart && inv.ActiveState != "" && IsOAuthSessionPending(inv.ActiveState, "") {
		CancelOAuthSession(launched.State)
		return h.buildPublicSessionView(inv, "wait", ""), nil
	}

	inv.ActiveState = launched.State
	inv.ActiveFlow = launched.Flow
	inv.ActiveAuthURL = launched.AuthURL
	inv.ActiveUserCode = launched.UserCode
	inv.ActiveExpiresIn = launched.ExpiresIn
	inv.ActiveSupportsCallback = launched.SupportsCallback
	inv.ActiveStartedAt = mgr.now()
	inv.Attempts++
	inv.LastError = ""
	inv.Status = remoteOAuthStatusActive
	mgr.persistInviteLocked(inv)
	return h.buildPublicSessionView(inv, "wait", ""), nil
}

func (h *Handler) isSupportedRemoteOAuthProvider(provider string) bool {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "claude", "codex", "antigravity", "kimi", "kimi-ai", "xai", "devin", "copilot", "meta", "google-ultra":
		return true
	}
	host := h.pluginHostSnapshot()
	if host == nil {
		return false
	}
	normalized, errNorm := NormalizePluginOAuthCallbackProvider(provider)
	return errNorm == nil && host.HasAuthProvider(normalized)
}

func safeRemoteOAuthTargetHint(targetAuth *coreauth.Auth) string {
	if targetAuth == nil {
		return ""
	}
	identity := sdkAuth.ResolveOAuthIdentity(targetAuth, sdkAuth.OAuthFileCompatibility)
	if strings.TrimSpace(identity.Email) != "" {
		return strings.TrimSpace(identity.Email)
	}
	if label := strings.TrimSpace(targetAuth.Label); label != "" {
		return label
	}
	return ""
}

// --- Management v8 endpoints (loopback / management-key authenticated only) ---

// GetRemoteOAuthStatus returns the isolated remote OAuth listener and Tailscale Funnel readiness.
func (h *Handler) GetRemoteOAuthStatus(c *gin.Context) {
	status := h.currentRemoteOAuthStatus()
	payload, _ := json.Marshal(status)
	c.Data(http.StatusOK, "application/json; charset=utf-8", payload)
}

// ListRemoteOAuthInvites returns active and recently completed/cancelled remote OAuth invites.
func (h *Handler) ListRemoteOAuthInvites(c *gin.Context) {
	status := h.currentRemoteOAuthStatus()
	mgr := h.remoteOAuthMgr()
	mgr.mu.Lock()
	mgr.loadFromKVLocked()
	now := mgr.now()
	mgr.purgeLocked(now)
	list := make([]*remoteOAuthInvite, 0, len(mgr.invites))
	for _, inv := range mgr.invites {
		list = append(list, inv)
	}
	for _, inv := range list {
		if inv.Status == remoteOAuthStatusActive && inv.ActiveState != "" {
			_, _ = h.syncInviteStatus(mgr, inv, now)
		}
	}
	views := make([]remoteOAuthInviteView, 0, len(list))
	for _, inv := range list {
		views = append(views, h.toRemoteOAuthInviteView(inv, status.PublicBaseURL))
	}
	mgr.mu.Unlock()

	sort.Slice(views, func(i, j int) bool {
		return views[i].CreatedAt.After(views[j].CreatedAt)
	})
	payload, _ := json.Marshal(map[string]any{
		"status":  status,
		"invites": views,
	})
	c.Data(http.StatusOK, "application/json; charset=utf-8", payload)
}

type createRemoteOAuthInviteRequest struct {
	Provider      string         `json:"provider"`
	Domain        string         `json:"domain"`
	Channel       string         `json:"channel"`
	ProxyURL      string         `json:"proxy_url"`
	ProxyURLKebab string         `json:"proxy-url"`
	Name          string         `json:"name"`
	TargetAuthID  string         `json:"target_auth_id"`
	AuthID        string         `json:"auth_id"`
	AuthIndex     string         `json:"auth_index"`
	Verify        bool           `json:"verify"`
	VerifyModel   string         `json:"verify_model"`
	TTLSeconds    int            `json:"ttl_seconds"`
	Note          string         `json:"note"`
	ExtraMetadata map[string]any `json:"metadata"`
}

// CreateRemoteOAuthInvite creates a deferred, 6-digit-code-protected async OAuth invite.
func (h *Handler) CreateRemoteOAuthInvite(c *gin.Context) {
	cfg := h.configSnapshot()
	if cfg == nil || !cfg.RemoteOAuth.Enabled {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": "remote OAuth handoff listener is disabled (enable oauth.remote-handoff.enabled in config)",
		})
		return
	}

	rawBody, errRead := io.ReadAll(io.LimitReader(c.Request.Body, 64*1024))
	if errRead != nil {
		c.JSON(clienterror.HTTPStatusFromErrorOr(errRead, http.StatusBadRequest), gin.H{"error": "invalid request body"})
		return
	}
	var req createRemoteOAuthInviteRequest
	if len(bytes.TrimSpace(rawBody)) > 0 {
		if errUnmarshal := json.Unmarshal(rawBody, &req); errUnmarshal != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body"})
			return
		}
	}

	provider := strings.TrimSpace(req.Provider)
	domain := firstNonEmpty(req.Domain, req.Channel)
	if provider != "" {
		normalizedProvider, okProvider := sdkAuth.NormalizeOAuthProviderWithDomain(provider, domain)
		if !okProvider {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid domain"})
			return
		}
		provider = normalizedProvider
	}

	rawProxy := strings.TrimSpace(req.ProxyURL)
	if kebab := strings.TrimSpace(req.ProxyURLKebab); kebab != "" {
		if rawProxy != "" && rawProxy != kebab {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid proxy_url"})
			return
		}
		rawProxy = kebab
	}
	validatedProxy, errProxy := validateOAuthSessionProxyURL(rawProxy)
	if errProxy != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid proxy_url"})
		return
	}

	targetName := firstNonEmpty(req.TargetAuthID, req.Name, req.AuthID)
	targetAuthIndex := strings.TrimSpace(req.AuthIndex)
	mode := remoteOAuthModeCreate
	resolvedTargetAuthID := ""
	targetHint := ""

	if targetName != "" || targetAuthIndex != "" {
		targetAuth, okTarget := h.lookupAuthFile(targetName, targetAuthIndex)
		if !okTarget || targetAuth == nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "auth file not found"})
			return
		}
		targetProvider := sdkAuth.ResolveOAuthIdentity(targetAuth, sdkAuth.OAuthFileCompatibility).Provider
		portals := oauthTargetPortals(targetAuth)
		if host := h.pluginHostSnapshot(); host != nil {
			for _, portal := range portals {
				if host.HasAuthProvider(portal) {
					targetProvider = portal
					break
				}
			}
		}
		if provider == "" {
			provider = targetProvider
			if domain != "" {
				normalizedProvider, okProvider := sdkAuth.NormalizeOAuthProviderWithDomain(provider, domain)
				if !okProvider {
					c.JSON(http.StatusBadRequest, gin.H{"error": "provider does not match target credential"})
					return
				}
				provider = normalizedProvider
			}
		}
		if provider != "" && !h.oauthTargetAuthMatches(targetProvider, portals, provider) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "provider does not match target credential"})
			return
		}
		mode = remoteOAuthModeRelogin
		resolvedTargetAuthID = firstNonEmpty(strings.TrimSpace(targetAuth.ID), strings.TrimSpace(targetAuth.FileName))
		targetHint = safeRemoteOAuthTargetHint(targetAuth)
	}

	if provider == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "provider is required"})
		return
	}
	if !h.isSupportedRemoteOAuthProvider(provider) {
		c.JSON(http.StatusNotFound, gin.H{"error": "provider_not_found"})
		return
	}

	ttl := cfg.RemoteOAuth.EffectiveTTL()
	if req.TTLSeconds > 0 {
		ttl = time.Duration(req.TTLSeconds) * time.Second
		if ttl < config.MinRemoteOAuthTTL {
			ttl = config.MinRemoteOAuthTTL
		}
		if ttl > config.MaxRemoteOAuthTTL {
			ttl = config.MaxRemoteOAuthTTL
		}
	}

	id, errID := generateRemoteOAuthUUID()
	if errID != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to generate invite id"})
		return
	}
	code, errCode := generateRemoteOAuthCode()
	if errCode != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to generate verification code"})
		return
	}
	salt, errSalt := generateRemoteOAuthToken(16)
	if errSalt != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to generate verification salt"})
		return
	}

	note := strings.TrimSpace(req.Note)
	if len(note) > 200 {
		note = note[:200]
	}

	mgr := h.remoteOAuthMgr()
	mgr.mu.Lock()
	mgr.loadFromKVLocked()
	now := mgr.now()
	mgr.purgeLocked(now)

	activeCount := 0
	for _, existing := range mgr.invites {
		if existing.isUsableAt(now) {
			activeCount++
		}
	}
	if activeCount >= remoteOAuthMaxPendingCount {
		mgr.mu.Unlock()
		c.JSON(http.StatusTooManyRequests, gin.H{"error": "too many active remote OAuth invites"})
		return
	}

	inv := &remoteOAuthInvite{
		ID:               id,
		Code:             code,
		CodeSalt:         salt,
		CodeHash:         hashRemoteOAuthCode(salt, code),
		Provider:         strings.ToLower(strings.TrimSpace(provider)),
		Domain:           domain,
		ProxyURL:         validatedProxy,
		Mode:             mode,
		TargetAuthID:     resolvedTargetAuthID,
		TargetAuthIndex:  targetAuthIndex,
		TargetHint:       targetHint,
		VerifyAfterLogin: req.Verify,
		VerifyModel:      strings.TrimSpace(req.VerifyModel),
		ExtraMetadata:    cloneOAuthSessionMetadata(req.ExtraMetadata),
		Note:             note,
		Status:           remoteOAuthStatusPending,
		CreatedAt:        now,
		ExpiresAt:        now.Add(ttl),
	}
	mgr.invites[inv.ID] = inv
	mgr.persistInviteLocked(inv)
	status := h.currentRemoteOAuthStatus()
	view := h.toRemoteOAuthInviteView(inv, status.PublicBaseURL)
	mgr.mu.Unlock()

	payload, _ := json.Marshal(map[string]any{
		"invite": view,
		"status": status,
	})
	c.Data(http.StatusCreated, "application/json; charset=utf-8", payload)
}

// GetRemoteOAuthInvite returns the current state of one remote OAuth invite.
func (h *Handler) GetRemoteOAuthInvite(c *gin.Context) {
	id := strings.TrimSpace(c.Param("id"))
	if !isValidRemoteOAuthUUID(id) {
		c.JSON(http.StatusNotFound, gin.H{"error": "invite not found"})
		return
	}
	status := h.currentRemoteOAuthStatus()
	mgr := h.remoteOAuthMgr()
	mgr.mu.Lock()
	mgr.loadFromKVLocked()
	now := mgr.now()
	mgr.purgeLocked(now)
	inv, ok := mgr.invites[id]
	if !ok || inv == nil {
		mgr.mu.Unlock()
		c.JSON(http.StatusNotFound, gin.H{"error": "invite not found"})
		return
	}
	if inv.Status == remoteOAuthStatusActive && inv.ActiveState != "" {
		_, _ = h.syncInviteStatus(mgr, inv, now)
	}
	view := h.toRemoteOAuthInviteView(inv, status.PublicBaseURL)
	mgr.mu.Unlock()

	payload, _ := json.Marshal(map[string]any{
		"invite": view,
		"status": status,
	})
	c.Data(http.StatusOK, "application/json; charset=utf-8", payload)
}

// CancelRemoteOAuthInvite revokes an invite and cancels any active upstream OAuth attempt.
func (h *Handler) CancelRemoteOAuthInvite(c *gin.Context) {
	id := strings.TrimSpace(c.Param("id"))
	if !isValidRemoteOAuthUUID(id) {
		c.JSON(http.StatusNotFound, gin.H{"error": "invite not found"})
		return
	}
	mgr := h.remoteOAuthMgr()
	mgr.mu.Lock()
	mgr.loadFromKVLocked()
	inv, ok := mgr.invites[id]
	if !ok || inv == nil {
		mgr.mu.Unlock()
		c.JSON(http.StatusNotFound, gin.H{"error": "invite not found"})
		return
	}
	if inv.ActiveState != "" {
		CancelOAuthSession(inv.ActiveState)
		inv.ActiveState = ""
	}
	if inv.Status != remoteOAuthStatusCompleted {
		inv.Status = remoteOAuthStatusCancelled
		inv.CancelledAt = mgr.now()
		inv.Code = ""
		inv.CodeHash = ""
		inv.CodeSalt = ""
		inv.SessionTokens = nil
		mgr.persistInviteLocked(inv)
	}
	status := h.currentRemoteOAuthStatus()
	view := h.toRemoteOAuthInviteView(inv, status.PublicBaseURL)
	mgr.mu.Unlock()

	payload, _ := json.Marshal(map[string]any{
		"status": "ok",
		"invite": view,
	})
	c.Data(http.StatusOK, "application/json; charset=utf-8", payload)
}

// --- Public isolated Funnel HTTP handler (404 by default) ---

func setRemoteOAuthSecurityHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Cache-Control", "no-store, max-age=0")
	h.Set("Pragma", "no-cache")
	h.Set("X-Robots-Tag", "noindex, nofollow, noarchive")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
}

func writeRemoteOAuthPlain404(w http.ResponseWriter) {
	setRemoteOAuthSecurityHeaders(w)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write([]byte("404 page not found\n"))
}

func writeRemoteOAuthJSON(w http.ResponseWriter, statusCode int, payload any) {
	setRemoteOAuthSecurityHeaders(w)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	raw, _ := json.Marshal(payload)
	w.WriteHeader(statusCode)
	_, _ = w.Write(raw)
}

func extractRemoteOAuthCookie(r *http.Request) string {
	if r == nil {
		return ""
	}
	cookie, err := r.Cookie(remoteOAuthCookieName)
	if err != nil || cookie == nil {
		return ""
	}
	return strings.TrimSpace(cookie.Value)
}

func isRemoteOAuthRequestHTTPS(r *http.Request) bool {
	if r == nil {
		return false
	}
	if r.TLS != nil {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")
}

// RemoteOAuthPublicHandler returns the isolated HTTP handler mounted on the
// dedicated remote OAuth / Tailscale Funnel port. Every path except active
// invite UUIDs returns plain HTTP 404.
func (h *Handler) RemoteOAuthPublicHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h == nil || r == nil || r.URL == nil {
			writeRemoteOAuthPlain404(w)
			return
		}

		rawPath := r.URL.Path
		if !strings.HasPrefix(rawPath, "/") {
			writeRemoteOAuthPlain404(w)
			return
		}
		trimmed := strings.TrimPrefix(rawPath, "/")
		if trimmed == "" {
			writeRemoteOAuthPlain404(w)
			return
		}
		// Allow at most /<uuid> or /<uuid>/<action>. Reject trailing slashes on actions or extra segments.
		trimmed = strings.TrimSuffix(trimmed, "/")
		parts := strings.Split(trimmed, "/")
		if len(parts) > 2 {
			writeRemoteOAuthPlain404(w)
			return
		}
		id := parts[0]
		if !isValidRemoteOAuthUUID(id) {
			writeRemoteOAuthPlain404(w)
			return
		}
		action := ""
		if len(parts) == 2 {
			action = parts[1]
		}

		switch action {
		case "":
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				writeRemoteOAuthPlain404(w)
				return
			}
			h.handleRemoteOAuthPage(w, r, id)
		case "verify":
			if r.Method != http.MethodPost {
				writeRemoteOAuthPlain404(w)
				return
			}
			h.handleRemoteOAuthVerify(w, r, id)
		case "session":
			if r.Method != http.MethodGet {
				writeRemoteOAuthPlain404(w)
				return
			}
			h.handleRemoteOAuthSession(w, r, id)
		case "status":
			if r.Method != http.MethodGet {
				writeRemoteOAuthPlain404(w)
				return
			}
			h.handleRemoteOAuthStatus(w, r, id)
		case "callback":
			if r.Method != http.MethodPost {
				writeRemoteOAuthPlain404(w)
				return
			}
			h.handleRemoteOAuthCallback(w, r, id)
		case "restart":
			if r.Method != http.MethodPost {
				writeRemoteOAuthPlain404(w)
				return
			}
			h.handleRemoteOAuthRestart(w, r, id)
		default:
			writeRemoteOAuthPlain404(w)
		}
	})
}

func (h *Handler) handleRemoteOAuthPage(w http.ResponseWriter, r *http.Request, id string) {
	mgr := h.remoteOAuthMgr()
	mgr.mu.Lock()
	mgr.loadFromKVLocked()
	now := mgr.now()
	mgr.purgeLocked(now)
	inv, ok := mgr.invites[id]
	if ok && inv != nil && inv.Status == remoteOAuthStatusActive && inv.ActiveState != "" {
		_, _ = h.syncInviteStatus(mgr, inv, now)
	}
	usable := ok && inv.isUsableAt(now)
	mgr.mu.Unlock()

	if !usable {
		writeRemoteOAuthPlain404(w)
		return
	}
	setRemoteOAuthSecurityHeaders(w)
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write([]byte(remoteOAuthPageHTML))
	}
}

func normalizeSixDigitInput(raw string) string {
	var b strings.Builder
	for _, r := range raw {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func (h *Handler) handleRemoteOAuthVerify(w http.ResponseWriter, r *http.Request, id string) {
	body, errRead := io.ReadAll(io.LimitReader(r.Body, 4096))
	if errRead != nil {
		writeRemoteOAuthJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid request"})
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	if errUnmarshal := json.Unmarshal(body, &req); errUnmarshal != nil {
		writeRemoteOAuthJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid request"})
		return
	}
	code := normalizeSixDigitInput(req.Code)
	if len(code) != 6 {
		writeRemoteOAuthJSON(w, http.StatusBadRequest, map[string]any{"error": "Please enter the 6-digit verification code."})
		return
	}

	mgr := h.remoteOAuthMgr()
	mgr.mu.Lock()
	mgr.loadFromKVLocked()
	now := mgr.now()
	mgr.purgeLocked(now)
	inv, ok := mgr.invites[id]
	if ok && inv != nil && inv.Status == remoteOAuthStatusActive && inv.ActiveState != "" {
		_, _ = h.syncInviteStatus(mgr, inv, now)
	}
	if !ok || !inv.isUsableAt(now) {
		mgr.mu.Unlock()
		writeRemoteOAuthPlain404(w)
		return
	}

	verified, retryAfter := inv.checkAndRecordVerifyAttempt(code, now)
	if !verified {
		mgr.mu.Unlock()
		if retryAfter > 0 {
			w.Header().Set("Retry-After", fmt.Sprintf("%d", retryAfter))
			writeRemoteOAuthJSON(w, http.StatusTooManyRequests, map[string]any{
				"error":               fmt.Sprintf("Too many incorrect attempts. Please wait %d seconds and try again.", retryAfter),
				"retry_after_seconds": retryAfter,
			})
			return
		}
		writeRemoteOAuthJSON(w, http.StatusUnauthorized, map[string]any{
			"error": "Incorrect 6-digit code. Please check the code and try again.",
		})
		return
	}

	cookieToken, errTok := inv.issueCookieToken(now)
	if errTok != nil {
		mgr.mu.Unlock()
		writeRemoteOAuthJSON(w, http.StatusInternalServerError, map[string]any{"error": "failed to establish session"})
		return
	}
	if inv.VerifiedAt.IsZero() {
		inv.VerifiedAt = now
	}
	inv.VerifiedCount++

	// If the previous attempt failed with an error, re-entering the code starts a clean attempt.
	forceRestart := inv.ActiveState == ""
	sessionView, errStart := h.ensureInviteOAuthAttemptLocked(mgr, inv, forceRestart)
	remainingSec := int(inv.ExpiresAt.Sub(mgr.now()).Seconds())
	if remainingSec < 60 {
		remainingSec = 60
	}
	mgr.mu.Unlock()

	if errStart != nil {
		writeRemoteOAuthJSON(w, http.StatusBadGateway, map[string]any{
			"error": "Unable to start OAuth sign-in: " + errStart.Error(),
		})
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     remoteOAuthCookieName,
		Value:    cookieToken,
		Path:     "/" + id,
		MaxAge:   remainingSec,
		HttpOnly: true,
		Secure:   isRemoteOAuthRequestHTTPS(r),
		SameSite: http.SameSiteStrictMode,
	})
	writeRemoteOAuthJSON(w, http.StatusOK, sessionView)
}

func (h *Handler) handleRemoteOAuthSession(w http.ResponseWriter, r *http.Request, id string) {
	cookieToken := extractRemoteOAuthCookie(r)

	mgr := h.remoteOAuthMgr()
	mgr.mu.Lock()
	mgr.loadFromKVLocked()
	now := mgr.now()
	mgr.purgeLocked(now)
	inv, ok := mgr.invites[id]
	if ok && inv != nil && inv.Status == remoteOAuthStatusActive && inv.ActiveState != "" {
		_, _ = h.syncInviteStatus(mgr, inv, now)
	}
	if !ok || !inv.isUsableAt(now) {
		mgr.mu.Unlock()
		writeRemoteOAuthPlain404(w)
		return
	}
	if !inv.hasValidCookie(cookieToken, now) {
		mgr.mu.Unlock()
		writeRemoteOAuthJSON(w, http.StatusUnauthorized, map[string]any{"verified": false})
		return
	}

	sessionView, errStart := h.ensureInviteOAuthAttemptLocked(mgr, inv, false)
	mgr.mu.Unlock()
	if errStart != nil {
		writeRemoteOAuthJSON(w, http.StatusBadGateway, map[string]any{
			"error": "Unable to restore OAuth sign-in: " + errStart.Error(),
		})
		return
	}
	writeRemoteOAuthJSON(w, http.StatusOK, sessionView)
}

func (h *Handler) handleRemoteOAuthStatus(w http.ResponseWriter, r *http.Request, id string) {
	cookieToken := extractRemoteOAuthCookie(r)

	mgr := h.remoteOAuthMgr()
	mgr.mu.Lock()
	mgr.loadFromKVLocked()
	now := mgr.now()
	mgr.purgeLocked(now)
	inv, ok := mgr.invites[id]
	if !ok || inv == nil {
		mgr.mu.Unlock()
		writeRemoteOAuthPlain404(w)
		return
	}

	// Allow already-verified browser tabs a short grace period on /status right after
	// completion so they reliably render the success confirmation even if another tab
	// or the operator polled first.
	if inv.Status == remoteOAuthStatusCompleted {
		graceOK := inv.hasValidCookie(cookieToken, now) && !inv.CompletedAt.IsZero() && now.Sub(inv.CompletedAt) <= remoteOAuthStatusGrace
		mgr.mu.Unlock()
		if graceOK {
			writeRemoteOAuthJSON(w, http.StatusOK, map[string]any{"status": "completed"})
			return
		}
		writeRemoteOAuthPlain404(w)
		return
	}

	if !inv.isUsableAt(now) {
		mgr.mu.Unlock()
		writeRemoteOAuthPlain404(w)
		return
	}
	if !inv.hasValidCookie(cookieToken, now) {
		mgr.mu.Unlock()
		writeRemoteOAuthJSON(w, http.StatusUnauthorized, map[string]any{"verified": false})
		return
	}

	oauthStatus, oauthErr := h.syncInviteStatus(mgr, inv, now)
	mgr.mu.Unlock()

	switch oauthStatus {
	case "completed":
		writeRemoteOAuthJSON(w, http.StatusOK, map[string]any{"status": "completed"})
	case "error":
		writeRemoteOAuthJSON(w, http.StatusOK, map[string]any{
			"status":      "error",
			"error":       oauthErr,
			"can_restart": true,
		})
	default:
		writeRemoteOAuthJSON(w, http.StatusOK, map[string]any{"status": "wait"})
	}
}

func (h *Handler) handleRemoteOAuthRestart(w http.ResponseWriter, r *http.Request, id string) {
	cookieToken := extractRemoteOAuthCookie(r)

	mgr := h.remoteOAuthMgr()
	mgr.mu.Lock()
	mgr.loadFromKVLocked()
	now := mgr.now()
	mgr.purgeLocked(now)
	inv, ok := mgr.invites[id]
	if ok && inv != nil && inv.Status == remoteOAuthStatusActive && inv.ActiveState != "" {
		_, _ = h.syncInviteStatus(mgr, inv, now)
	}
	if !ok || !inv.isUsableAt(now) {
		mgr.mu.Unlock()
		writeRemoteOAuthPlain404(w)
		return
	}
	if !inv.hasValidCookie(cookieToken, now) {
		mgr.mu.Unlock()
		writeRemoteOAuthJSON(w, http.StatusUnauthorized, map[string]any{"verified": false})
		return
	}

	sessionView, errStart := h.ensureInviteOAuthAttemptLocked(mgr, inv, true)
	mgr.mu.Unlock()
	if errStart != nil {
		writeRemoteOAuthJSON(w, http.StatusBadGateway, map[string]any{
			"error": "Unable to start a fresh OAuth attempt: " + errStart.Error(),
		})
		return
	}
	writeRemoteOAuthJSON(w, http.StatusOK, sessionView)
}

func parseRemoteOAuthCallbackInput(rawRedirect, rawCode, rawState, rawErr, activeState string) (code, state, errMsg string, err error) {
	code = strings.TrimSpace(rawCode)
	state = strings.TrimSpace(rawState)
	errMsg = strings.TrimSpace(rawErr)
	trimmedRedirect := strings.TrimSpace(rawRedirect)

	if trimmedRedirect != "" {
		switch {
		case strings.Contains(trimmedRedirect, "://"):
			parsed, errParse := url.Parse(trimmedRedirect)
			if errParse != nil {
				return "", "", "", fmt.Errorf("invalid redirect URL")
			}
			q := parsed.Query()
			if state == "" {
				state = strings.TrimSpace(q.Get("state"))
			}
			if code == "" {
				code = strings.TrimSpace(q.Get("code"))
			}
			if errMsg == "" {
				errMsg = firstNonEmpty(q.Get("error"), q.Get("error_description"))
			}
			// Some providers return parameters in the URL fragment.
			if code == "" && state == "" && parsed.Fragment != "" {
				if fq, errFQ := url.ParseQuery(parsed.Fragment); errFQ == nil {
					if state == "" {
						state = strings.TrimSpace(fq.Get("state"))
					}
					if code == "" {
						code = strings.TrimSpace(fq.Get("code"))
					}
					if errMsg == "" {
						errMsg = firstNonEmpty(fq.Get("error"), fq.Get("error_description"))
					}
				}
			}
		case strings.Contains(trimmedRedirect, "code=") || strings.Contains(trimmedRedirect, "error="):
			qStr := strings.TrimPrefix(trimmedRedirect, "?")
			q, errParse := url.ParseQuery(qStr)
			if errParse != nil {
				return "", "", "", fmt.Errorf("invalid callback query string")
			}
			if state == "" {
				state = strings.TrimSpace(q.Get("state"))
			}
			if code == "" {
				code = strings.TrimSpace(q.Get("code"))
			}
			if errMsg == "" {
				errMsg = firstNonEmpty(q.Get("error"), q.Get("error_description"))
			}
		case strings.Contains(trimmedRedirect, "#"):
			// Anthropic/Claude manual code copy format: "<code>#<state>"
			left, right, _ := strings.Cut(trimmedRedirect, "#")
			if code == "" {
				code = strings.TrimSpace(left)
			}
			if state == "" {
				state = strings.TrimSpace(right)
			}
		default:
			if code == "" {
				code = trimmedRedirect
			}
		}
	}

	if state != "" && state != activeState {
		return "", "", "", fmt.Errorf("this callback belongs to a different or older sign-in attempt; please open the current sign-in link and paste the new redirect URL")
	}
	if state == "" {
		state = activeState
	}
	if code == "" && errMsg == "" {
		return "", "", "", fmt.Errorf("authorization code was not found in the pasted URL")
	}
	return code, state, errMsg, nil
}

func (h *Handler) handleRemoteOAuthCallback(w http.ResponseWriter, r *http.Request, id string) {
	cookieToken := extractRemoteOAuthCookie(r)
	body, errRead := io.ReadAll(io.LimitReader(r.Body, 16*1024))
	if errRead != nil {
		writeRemoteOAuthJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid request body"})
		return
	}
	var req struct {
		RedirectURL string `json:"redirect_url"`
		Code        string `json:"code"`
		State       string `json:"state"`
		Error       string `json:"error"`
	}
	if errUnmarshal := json.Unmarshal(body, &req); errUnmarshal != nil {
		writeRemoteOAuthJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid request body"})
		return
	}

	mgr := h.remoteOAuthMgr()
	mgr.mu.Lock()
	mgr.loadFromKVLocked()
	now := mgr.now()
	mgr.purgeLocked(now)
	inv, ok := mgr.invites[id]
	if !ok || !inv.isUsableAt(now) {
		mgr.mu.Unlock()
		writeRemoteOAuthPlain404(w)
		return
	}
	if !inv.hasValidCookie(cookieToken, now) {
		mgr.mu.Unlock()
		writeRemoteOAuthJSON(w, http.StatusUnauthorized, map[string]any{"verified": false})
		return
	}
	activeState := strings.TrimSpace(inv.ActiveState)
	mgr.mu.Unlock()

	if activeState == "" || !IsOAuthSessionPending(activeState, "") {
		writeRemoteOAuthJSON(w, http.StatusConflict, map[string]any{
			"error":       "This sign-in attempt has expired or ended. Click 'Start fresh attempt' to try again.",
			"can_restart": true,
		})
		return
	}

	code, state, errMsg, errParse := parseRemoteOAuthCallbackInput(req.RedirectURL, req.Code, req.State, req.Error, activeState)
	if errParse != nil {
		writeRemoteOAuthJSON(w, http.StatusBadRequest, map[string]any{"error": errParse.Error()})
		return
	}

	cbBody, _ := json.Marshal(map[string]any{
		"code":  code,
		"state": state,
		"error": errMsg,
	})
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	cbReq := httptest.NewRequest(http.MethodPost, "/v8/management/oauth/callback", bytes.NewReader(cbBody))
	cbReq.Header.Set("Content-Type", "application/json")
	c.Request = cbReq

	h.PostOAuthCallbackV8(c)

	if rec.Code < 200 || rec.Code >= 300 {
		var errResp map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &errResp)
		msg, _ := errResp["error"].(string)
		if strings.TrimSpace(msg) == "" {
			msg = "Failed to accept OAuth callback."
		}
		writeRemoteOAuthJSON(w, rec.Code, map[string]any{
			"error":       msg,
			"can_restart": rec.Code == http.StatusConflict || rec.Code == http.StatusNotFound,
		})
		return
	}
	writeRemoteOAuthJSON(w, http.StatusOK, map[string]any{"status": "submitted"})
}
