package localmodels

import (
	"strings"
	"time"
)

// ServingState describes the live serving lifecycle of a local LLM model.
// Crucially, ServingStateInactive does not mean unavailable: sending a request
// activates and queues the model (inactive -> queued -> serving).
type ServingState string

const (
	ServingStateServing  ServingState = "serving"
	ServingStateQueued   ServingState = "queued"
	ServingStateInactive ServingState = "inactive"
)

// NormalizeServingState normalizes a raw serving_state string. Returns empty
// if the value is missing or unrecognized.
func NormalizeServingState(raw string) ServingState {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "serving", "active", "ready":
		return ServingStateServing
	case "queued", "starting", "loading", "switching", "waiting":
		return ServingStateQueued
	case "inactive", "idle", "off", "stopped":
		return ServingStateInactive
	default:
		return ""
	}
}

// ServingDetail carries optional provider-reported queue and lifecycle details.
type ServingDetail struct {
	Phase            string     `json:"phase,omitempty"`
	Reason           string     `json:"reason,omitempty"`
	QueuePosition    *int       `json:"queue_position,omitempty"`
	InFlightRequests int        `json:"in_flight_requests"`
	HeldRequests     int        `json:"held_requests"`
	EstimatedStartAt *time.Time `json:"estimated_start_at,omitempty"`
}

// Clone returns a deep copy of ServingDetail.
func (d *ServingDetail) Clone() *ServingDetail {
	if d == nil {
		return nil
	}
	cp := *d
	if d.QueuePosition != nil {
		v := *d.QueuePosition
		cp.QueuePosition = &v
	}
	if d.EstimatedStartAt != nil {
		t := d.EstimatedStartAt.UTC()
		cp.EstimatedStartAt = &t
	}
	return &cp
}

// ModelCapabilities describes normalized model capabilities reported by the
// local inference provider or config override.
type ModelCapabilities struct {
	Thinking         bool     `json:"thinking"`
	ToolSearch       bool     `json:"tool_search"`
	Vision           bool     `json:"vision"`
	ReasoningEfforts []string `json:"reasoning_efforts,omitempty"`
}

// Clone returns a deep copy of ModelCapabilities.
func (c ModelCapabilities) Clone() ModelCapabilities {
	cp := c
	if len(c.ReasoningEfforts) > 0 {
		cp.ReasoningEfforts = append([]string(nil), c.ReasoningEfforts...)
	}
	return cp
}

// AntigravityLaunchConfig instructs T3 Code how to launch a local model via
// agy's native gateway mode without touching the subscription relay.
type AntigravityLaunchConfig struct {
	Mode               string `json:"mode"`
	GatewayURLPath     string `json:"gateway_url_path"`
	WireProtocol       string `json:"wire_protocol"`
	ModelID            string `json:"model_id"`
	APIKey             string `json:"api_key,omitempty"`
	DisableIdleTimeout bool   `json:"disable_idle_timeout"`
	QueueWaitTimeoutMS int64  `json:"queue_wait_timeout_ms"`
}

// ClaudeCodeLaunchConfig instructs T3 Code how to route a local model through
// Claude Code against CLIProxyAPI.
type ClaudeCodeLaunchConfig struct {
	BaseURLPath        string `json:"base_url_path"`
	ModelID            string `json:"model_id"`
	ProxyProvider      string `json:"proxy_provider"`
	DisableToolSearch  bool   `json:"disable_tool_search"`
	MaxContextTokens   int    `json:"max_context_tokens,omitempty"`
	DisableIdleTimeout bool   `json:"disable_idle_timeout"`
	QueueWaitTimeoutMS int64  `json:"queue_wait_timeout_ms"`
}

// CodexLaunchConfig instructs T3 Code how to route a local model through Codex.
type CodexLaunchConfig struct {
	BaseURLPath        string `json:"base_url_path"`
	ModelID            string `json:"model_id"`
	ProxyProvider      string `json:"proxy_provider"`
	DisableIdleTimeout bool   `json:"disable_idle_timeout"`
	QueueWaitTimeoutMS int64  `json:"queue_wait_timeout_ms"`
}

// GenericLaunchConfig instructs clients how to route a local model on standard
// OpenAI or Gemini API endpoints.
type GenericLaunchConfig struct {
	BaseURLPath        string `json:"base_url_path"`
	ModelID            string `json:"model_id"`
	ProxyProvider      string `json:"proxy_provider"`
	DisableIdleTimeout bool   `json:"disable_idle_timeout"`
	QueueWaitTimeoutMS int64  `json:"queue_wait_timeout_ms"`
}

// LaunchConfig contains per-harness launch metadata for a discovered local model.
type LaunchConfig struct {
	Antigravity *AntigravityLaunchConfig `json:"antigravity,omitempty"`
	ClaudeCode  *ClaudeCodeLaunchConfig  `json:"claude-code,omitempty"`
	Codex       *CodexLaunchConfig       `json:"codex,omitempty"`
	OpenAI      *GenericLaunchConfig     `json:"openai,omitempty"`
	Gemini      *GenericLaunchConfig     `json:"gemini,omitempty"`
}

// Clone returns a deep copy of LaunchConfig.
func (l LaunchConfig) Clone() LaunchConfig {
	out := LaunchConfig{}
	if l.Antigravity != nil {
		cp := *l.Antigravity
		out.Antigravity = &cp
	}
	if l.ClaudeCode != nil {
		cp := *l.ClaudeCode
		out.ClaudeCode = &cp
	}
	if l.Codex != nil {
		cp := *l.Codex
		out.Codex = &cp
	}
	if l.OpenAI != nil {
		cp := *l.OpenAI
		out.OpenAI = &cp
	}
	if l.Gemini != nil {
		cp := *l.Gemini
		out.Gemini = &cp
	}
	return out
}

// ProviderSummary describes one configured local inference provider.
type ProviderSummary struct {
	ID               string   `json:"id"`
	Name             string   `json:"name"`
	Reachable        bool     `json:"reachable"`
	APIFormat        string   `json:"api_format"`
	DefaultHarnesses []string `json:"default_harnesses"`
	LastError        string   `json:"last_error,omitempty"`
}

// DiscoveredModel describes one local LLM exposed by a configured local provider.
type DiscoveredModel struct {
	ID              string            `json:"id"`
	DisplayName     string            `json:"display_name,omitempty"`
	Description     string            `json:"description,omitempty"`
	Provider        string            `json:"provider"`
	IsLocal         bool              `json:"is_local"`
	Reachable       bool              `json:"reachable"`
	Harnesses       []string          `json:"harnesses"`
	Aliases         []string          `json:"aliases,omitempty"`
	APIFormat       string            `json:"api_format"`
	APIFormats      []string          `json:"api_formats,omitempty"`
	ContextLength   int               `json:"context_length,omitempty"`
	MaxOutputTokens int               `json:"max_output_tokens,omitempty"`
	Capabilities    ModelCapabilities `json:"capabilities"`
	ServingState    ServingState      `json:"serving_state"`
	ServingDetail   *ServingDetail    `json:"serving_detail,omitempty"`
	Launch          LaunchConfig      `json:"launch"`

	// Internal fields not serialized on public responses.
	UpstreamModelID  string   `json:"-"`
	Created          int64    `json:"-"`
	InputModalities  []string `json:"-"`
	OutputModalities []string `json:"-"`
}

// HasHarness reports whether the model is exposed to the canonical harness name.
func (m DiscoveredModel) HasHarness(harness string) bool {
	target := strings.ToLower(strings.TrimSpace(harness))
	if target == "" {
		return true
	}
	for _, h := range m.Harnesses {
		if strings.EqualFold(h, target) {
			return true
		}
	}
	return false
}

// Clone returns a deep copy of DiscoveredModel.
func (m DiscoveredModel) Clone() DiscoveredModel {
	cp := m
	cp.Harnesses = append([]string(nil), m.Harnesses...)
	if len(m.Aliases) > 0 {
		cp.Aliases = append([]string(nil), m.Aliases...)
	}
	if len(m.APIFormats) > 0 {
		cp.APIFormats = append([]string(nil), m.APIFormats...)
	}
	if len(m.InputModalities) > 0 {
		cp.InputModalities = append([]string(nil), m.InputModalities...)
	}
	if len(m.OutputModalities) > 0 {
		cp.OutputModalities = append([]string(nil), m.OutputModalities...)
	}
	cp.Capabilities = m.Capabilities.Clone()
	cp.ServingDetail = m.ServingDetail.Clone()
	cp.Launch = m.Launch.Clone()
	return cp
}

// Snapshot is the atomic view served by /v8/management/local/models and
// /v1/local/models (and pushed over ?watch=true SSE).
type Snapshot struct {
	Revision   uint64            `json:"revision"`
	ObservedAt time.Time         `json:"observed_at"`
	Providers  []ProviderSummary `json:"providers"`
	Models     []DiscoveredModel `json:"models"`
}
