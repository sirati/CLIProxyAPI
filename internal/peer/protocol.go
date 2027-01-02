package peer

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/MoeForge/moego/base64"
	"github.com/MoeForge/moego/json"
)

const (
	// ProtocolVersion is the current peer side-channel protocol version.
	ProtocolVersion = 1
	// MinCompatibleProtocolVersion is the oldest peer protocol version this node understands.
	MinCompatibleProtocolVersion = 1

	// Request headers carried on peer-to-peer data-plane HTTP calls.
	// All headers are optional and safely ignored by older or non-peer proxies.
	HeaderPeerTarget   = "X-CPA-Peer-Target"
	HeaderPeerPath     = "X-CPA-Peer-Path"
	HeaderPeerHopLimit = "X-CPA-Peer-Hop-Limit"
	HeaderPeerProtocol = "X-CPA-Peer-Protocol"

	// Response headers optionally attached by a peer proxy for synchronous backoff/quota sync.
	HeaderPeerAccount = "X-CPA-Peer-Account"
	HeaderPeerBackoff = "X-CPA-Peer-Backoff"
	HeaderPeerQuota   = "X-CPA-Peer-Quota"

	// Peer operational modes reported in status views and auth attributes.
	ModeSideChannel     = "side-channel"
	ModeSideChannelPoll = "side-channel-poll"
	ModeNativeFallback  = "native-fallback"
	ModeDisconnected    = "disconnected"

	maxInlineHeaderBytes = 4096
)

// StateResponse is the version-resilient snapshot served by GET /peer/v1/state.
// All fields except ProtocolVersion/ServerID/Accounts are optional; unknown fields
// from newer versions are ignored without failing decoding.
type StateResponse struct {
	ProtocolVersion      int                      `json:"protocol_version"`
	MinCompatibleVersion int                      `json:"min_compatible_version,omitempty"`
	ServerID             string                   `json:"server_id"`
	ProxyVersion         string                   `json:"proxy_version,omitempty"`
	Capabilities         []string                 `json:"capabilities,omitempty"`
	Now                  time.Time                `json:"now"`
	Accounts             []AccountSnapshot        `json:"accounts"`
	Sessions             []SessionBindingSnapshot `json:"sessions,omitempty"`
	Extensions           map[string]any           `json:"extensions,omitempty"`
}

// AccountSnapshot describes one exposed account (local or transitively learned)
// without revealing any upstream credential secrets.
type AccountSnapshot struct {
	CanonicalID    string           `json:"canonical_id"`
	OriginServerID string           `json:"origin_server_id"`
	RouteID        string           `json:"route_id"`
	Provider       string           `json:"provider"`
	Label          string           `json:"label,omitempty"`
	Path           []string         `json:"path"`
	Hops           int              `json:"hops"`
	Available      bool             `json:"available"`
	Weight         int              `json:"weight,omitempty"`
	Priority       int              `json:"priority,omitempty"`
	Protocols      []string         `json:"protocols,omitempty"`
	Models         []ModelSnapshot  `json:"models,omitempty"`
	Quota          *QuotaSnapshot   `json:"quota,omitempty"`
	Backoff        *BackoffSnapshot `json:"backoff,omitempty"`
	Extensions     map[string]any   `json:"extensions,omitempty"`
}

// ModelSnapshot carries lightweight model metadata for exposed accounts.
type ModelSnapshot struct {
	ID                         string   `json:"id"`
	DisplayName                string   `json:"display_name,omitempty"`
	ContextLength              int      `json:"context_length,omitempty"`
	MaxCompletionTokens        int      `json:"max_completion_tokens,omitempty"`
	ThinkingLevels             []string `json:"thinking_levels,omitempty"`
	ThinkingMin                int      `json:"thinking_min,omitempty"`
	ThinkingMax                int      `json:"thinking_max,omitempty"`
	ThinkingZeroAllowed        bool     `json:"thinking_zero_allowed,omitempty"`
	ThinkingDynamicAllowed     bool     `json:"thinking_dynamic_allowed,omitempty"`
	SupportConfigurationUpdate bool     `json:"support_configuration_update,omitempty"`
	SupportsWebSearch          bool     `json:"supports_web_search,omitempty"`
}

// QuotaSnapshot propagates provider-agnostic and provider-specific quota signals.
type QuotaSnapshot struct {
	Exhausted         bool              `json:"exhausted,omitempty"`
	RoutingStopped    bool              `json:"routing_stopped,omitempty"`
	RemainingFraction *float64          `json:"remaining_fraction,omitempty"`
	Signals           map[string]string `json:"signals,omitempty"`
}

// BackoffSnapshot propagates authoritative egress backoff/cooldown deadlines.
// Relative durations (RetryAfterMs) are included alongside RFC3339 timestamps so
// clock skew between peers never corrupts cooldown intervals.
type BackoffSnapshot struct {
	Authority         string                          `json:"authority,omitempty"`
	AuthCooldownUntil *time.Time                      `json:"auth_cooldown_until,omitempty"`
	RetryAfterMs      int64                           `json:"retry_after_ms,omitempty"`
	QuotaExceeded     bool                            `json:"quota_exceeded,omitempty"`
	Reason            string                          `json:"reason,omitempty"`
	StatusCode        int                             `json:"status_code,omitempty"`
	OutageUntil       *time.Time                      `json:"outage_until,omitempty"`
	OutageRetryMs     int64                           `json:"outage_retry_ms,omitempty"`
	CodexPausedUntil  *time.Time                      `json:"codex_paused_until,omitempty"`
	CodexPauseMs      int64                           `json:"codex_pause_ms,omitempty"`
	Models            map[string]ModelBackoffSnapshot `json:"models,omitempty"`
	UpdatedAt         *time.Time                      `json:"updated_at,omitempty"`
}

// ModelBackoffSnapshot captures per-model backoff/cooldown state.
type ModelBackoffSnapshot struct {
	Until         *time.Time `json:"until,omitempty"`
	RetryAfterMs  int64      `json:"retry_after_ms,omitempty"`
	QuotaExceeded bool       `json:"quota_exceeded,omitempty"`
	Reason        string     `json:"reason,omitempty"`
	StatusCode    int        `json:"status_code,omitempty"`
}

// SessionBindingSnapshot shares an active session affinity binding across linked peers.
type SessionBindingSnapshot struct {
	SessionKey  string     `json:"session_key"`
	CanonicalID string     `json:"canonical_id"`
	Provider    string     `json:"provider,omitempty"`
	ExpiresInMs int64      `json:"expires_in_ms,omitempty"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
}

// EventMessage is pushed over GET /peer/v1/events as an SSE data payload.
type EventMessage struct {
	ProtocolVersion int            `json:"protocol_version"`
	Type            string         `json:"type"` // "state", "ping"
	ServerID        string         `json:"server_id,omitempty"`
	Now             time.Time      `json:"now"`
	State           *StateResponse `json:"state,omitempty"`
}

// CanonicalAccountID derives a deterministic, non-secret account identifier scoped
// to the final egress server UUID and its local auth ID.
func CanonicalAccountID(originServerID, authID string) string {
	originServerID = strings.TrimSpace(originServerID)
	authID = strings.TrimSpace(authID)
	if originServerID == "" || authID == "" {
		return ""
	}
	sum := sha256.Sum256([]byte("cpa-peer-account\x00" + originServerID + "\x00" + authID))
	return originServerID + ":" + hex.EncodeToString(sum[:12])
}

// RouteID derives an opaque per-hop route token for X-CPA-Peer-Target.
func RouteID(localServerID, authID string) string {
	sum := sha256.Sum256([]byte("cpa-peer-route\x00" + strings.TrimSpace(localServerID) + "\x00" + strings.TrimSpace(authID)))
	return hex.EncodeToString(sum[:16])
}

// GeneratePeerToken returns a cryptographically random peer bearer token.
func GeneratePeerToken() (string, error) {
	var raw [24]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate peer token: %w", err)
	}
	return "cpapeer_" + hex.EncodeToString(raw[:]), nil
}

// EncodeHeaderJSON encodes v into a compact base64url string for HTTP headers.
// Returns empty string if serialization fails or exceeds the safe header size limit.
func EncodeHeaderJSON(v any) string {
	data, err := json.Marshal(v)
	if err != nil || len(data) == 0 || len(data) > maxInlineHeaderBytes {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(data)
}

// DecodeHeaderJSON decodes a base64url-encoded JSON header value into dst.
// Malformed or oversized headers are ignored safely and return false.
func DecodeHeaderJSON(raw string, dst any) bool {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > maxInlineHeaderBytes*2 {
		return false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil || len(decoded) == 0 {
		return false
	}
	return json.Unmarshal(decoded, dst) == nil
}

// ResolveDeadline computes a local deadline preferring a relative millisecond
// duration (clock-skew immune) and falling back to an absolute timestamp shifted
// by clockOffset (localNow - remoteNow).
func ResolveDeadline(now time.Time, retryMs int64, until *time.Time, clockOffset time.Duration) time.Time {
	if retryMs > 0 {
		return now.Add(time.Duration(retryMs) * time.Millisecond)
	}
	if until != nil && !until.IsZero() {
		adjusted := until.Add(clockOffset)
		if adjusted.After(now) {
			return adjusted
		}
	}
	return time.Time{}
}

// ParsePathHeader parses a comma-separated X-CPA-Peer-Path header into trimmed server IDs.
func ParsePathHeader(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	seen := make(map[string]struct{}, len(parts))
	for _, part := range parts {
		id := strings.TrimSpace(part)
		if id == "" {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out
}

// FormatPathHeader encodes a slice of server IDs as a comma-separated X-CPA-Peer-Path header value.
func FormatPathHeader(path []string) string {
	cleaned := make([]string, 0, len(path))
	for _, item := range path {
		if trimmed := strings.TrimSpace(item); trimmed != "" {
			cleaned = append(cleaned, trimmed)
		}
	}
	return strings.Join(cleaned, ",")
}

// AppendPath returns a new path slice containing serverID appended if non-empty.
func AppendPath(path []string, serverID string) []string {
	serverID = strings.TrimSpace(serverID)
	out := make([]string, 0, len(path)+1)
	for _, item := range path {
		if trimmed := strings.TrimSpace(item); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	if serverID != "" {
		out = append(out, serverID)
	}
	return out
}

// PathContains reports whether serverID appears anywhere in path.
func PathContains(path []string, serverID string) bool {
	serverID = strings.TrimSpace(serverID)
	if serverID == "" {
		return false
	}
	for _, hop := range path {
		if strings.EqualFold(strings.TrimSpace(hop), serverID) {
			return true
		}
	}
	return false
}
