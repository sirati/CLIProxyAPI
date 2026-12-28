package config

import (
	"fmt"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
)

const (
	// LocalHarnessAntigravity exposes local models strictly through the
	// dedicated local-only Antigravity gateway endpoint (/local/agy/*).
	LocalHarnessAntigravity = "antigravity"
	// LocalHarnessClaudeCode exposes local models on Anthropic Messages
	// (/v1/models for Anthropic callers, /v1/messages, /v1/messages/count_tokens).
	LocalHarnessClaudeCode = "claude-code"
	// LocalHarnessCodex exposes local models on OpenAI Responses and Codex
	// client model discovery (/v1/models?client_version=..., /v1/responses).
	LocalHarnessCodex = "codex"
	// LocalHarnessOpenAI exposes local models on OpenAI Chat Completions and
	// generic /v1/models.
	LocalHarnessOpenAI = "openai"
	// LocalHarnessGemini exposes local models on standard Gemini Developer API
	// routes (/v1beta/models, /v1beta/models/*action).
	LocalHarnessGemini = "gemini"

	// Canonical upstream wire protocol identifiers for local inference servers.
	LocalAPIFormatAnthropic = "anthropic"
	LocalAPIFormatOpenAI    = "openai"
	LocalAPIFormatGemini    = "gemini"

	// DefaultLocalProviderPollInterval is the fallback polling cadence when a
	// local provider's catalog endpoint does not support SSE ?watch=true.
	DefaultLocalProviderPollInterval = 10 * time.Second
	// MinLocalProviderPollInterval guards against excessive polling loops.
	MinLocalProviderPollInterval = 1 * time.Second
)

var canonicalLocalHarnessOrder = []string{
	LocalHarnessAntigravity,
	LocalHarnessClaudeCode,
	LocalHarnessCodex,
	LocalHarnessOpenAI,
	LocalHarnessGemini,
}

// AllLocalHarnesses returns a fresh copy of all supported local exposure harnesses.
func AllLocalHarnesses() []string {
	return append([]string(nil), canonicalLocalHarnessOrder...)
}

// NormalizeLocalHarness canonicalizes a harness name or alias.
func NormalizeLocalHarness(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "antigravity", "agy":
		return LocalHarnessAntigravity, true
	case "claude-code", "claude", "claude_code", "claudecode":
		return LocalHarnessClaudeCode, true
	case "codex", "openai-response", "openai-responses", "responses":
		return LocalHarnessCodex, true
	case "openai", "chat", "chat-completions":
		return LocalHarnessOpenAI, true
	case "gemini":
		return LocalHarnessGemini, true
	default:
		return "", false
	}
}

// NormalizeLocalHarnesses normalizes, expands wildcards ("*"/"all"), and
// deduplicates a list of harness identifiers in canonical order.
func NormalizeLocalHarnesses(raw []string) []string {
	if len(raw) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(canonicalLocalHarnessOrder))
	for _, entry := range raw {
		trimmed := strings.ToLower(strings.TrimSpace(entry))
		if trimmed == "" {
			continue
		}
		if trimmed == "*" || trimmed == "all" {
			return AllLocalHarnesses()
		}
		if canonical, ok := NormalizeLocalHarness(trimmed); ok {
			seen[canonical] = struct{}{}
		}
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for _, h := range canonicalLocalHarnessOrder {
		if _, ok := seen[h]; ok {
			out = append(out, h)
		}
	}
	return out
}

// NormalizeLocalAPIFormat normalizes the upstream wire protocol spoken by a
// local inference provider. An empty value returns empty (allowing the
// provider's catalog api_formats to decide).
func NormalizeLocalAPIFormat(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "":
		return ""
	case "anthropic", "claude", "messages":
		return "anthropic"
	case "openai", "openai-compatibility", "chat":
		return "openai"
	case "gemini":
		return "gemini"
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

// LocalProviderConfig configures an independent local LLM inference provider
// (such as NInfer behind gpu-arbiter, Ollama, vLLM, or llama.cpp) whose model
// catalog and live serving state are discovered dynamically and exposed per
// harness.
type LocalProviderConfig struct {
	// Name uniquely identifies this local provider (e.g., "ninfer").
	Name string `yaml:"name" json:"name"`

	// Disabled pauses catalog polling and hides this provider's models.
	Disabled bool `yaml:"disabled,omitempty" json:"disabled,omitempty"`

	// BaseURL is the upstream HTTP base URL of the local inference provider
	// (e.g., "http://127.0.0.1:18080").
	BaseURL string `yaml:"base-url" json:"base-url"`

	// CatalogURL optionally overrides the model discovery and watch URL.
	// Defaults to "<base-url>/v1/models".
	CatalogURL string `yaml:"catalog-url,omitempty" json:"catalog-url,omitempty"`

	// APIFormat selects the upstream wire protocol ("anthropic", "openai", or
	// "gemini"). When omitted, the first supported format from the provider's
	// catalog api_formats is used, falling back to "anthropic".
	APIFormat string `yaml:"api-format,omitempty" json:"api-format,omitempty"`

	// APIKey is an optional bearer/API key sent to the local provider.
	// Defaults to "local" when omitted.
	APIKey string `yaml:"api-key,omitempty" json:"api-key,omitempty"`

	// Prefix optionally namespaces discovered model IDs (e.g., "local/").
	Prefix string `yaml:"prefix,omitempty" json:"prefix,omitempty"`

	// Harnesses selects which harnesses can see and route to this provider's
	// models by default ("antigravity", "claude-code", "codex", "openai",
	// "gemini", or "*").
	Harnesses []string `yaml:"harnesses,omitempty" json:"harnesses,omitempty"`

	// Headers adds optional static HTTP headers to upstream requests.
	Headers map[string]string `yaml:"headers,omitempty" json:"headers,omitempty"`

	// PollInterval sets the fallback polling interval when SSE ?watch=true is
	// not supported by the provider. Defaults to "10s".
	PollInterval string `yaml:"poll-interval,omitempty" json:"poll-interval,omitempty"`

	// DisableCooling overrides credential cooling for this local provider.
	// Defaults to true because local servers queue instead of rate-limiting.
	DisableCooling *bool `yaml:"disable-cooling,omitempty" json:"disable-cooling,omitempty"`

	// RequestRetry overrides retry rounds for this local provider.
	// Defaults to 0.
	RequestRetry *int `yaml:"request-retry,omitempty" json:"request-retry,omitempty"`

	// Priority controls selection preference when multiple providers offer the
	// same model ID.
	Priority int `yaml:"priority,omitempty" json:"priority,omitempty"`

	// Models defines optional per-model overrides (harness exposure, aliases,
	// display names, or static fallback metadata). You do not need to list
	// models here when the inference provider publishes a /v1/models catalog.
	Models []LocalProviderModelOverride `yaml:"models,omitempty" json:"models,omitempty"`
}

// LocalProviderModelOverride optionally customizes a discovered local model or
// provides static fallback metadata before discovery completes.
type LocalProviderModelOverride struct {
	// Name is the upstream model ID published by the local provider.
	Name string `yaml:"name" json:"name"`

	// Alias optionally renames the client-facing model ID.
	Alias string `yaml:"alias,omitempty" json:"alias,omitempty"`

	// DisplayName optionally overrides the human-readable model label.
	DisplayName string `yaml:"display-name,omitempty" json:"display-name,omitempty"`

	// Disabled hides this specific model even if the provider advertises it.
	Disabled bool `yaml:"disabled,omitempty" json:"disabled,omitempty"`

	// Harnesses overrides the provider-level harness list for this model.
	Harnesses []string `yaml:"harnesses,omitempty" json:"harnesses,omitempty"`

	// APIFormat overrides the upstream wire protocol for this model.
	APIFormat string `yaml:"api-format,omitempty" json:"api-format,omitempty"`

	// MaxContextLength optionally overrides the advertised context window.
	MaxContextLength int `yaml:"max-context-length,omitempty" json:"max-context-length,omitempty"`

	// MaxOutputTokens optionally overrides the advertised max output tokens.
	MaxOutputTokens int `yaml:"max-output-tokens,omitempty" json:"max-output-tokens,omitempty"`

	// Thinking optionally overrides reasoning capability metadata.
	Thinking *registry.ThinkingSupport `yaml:"thinking,omitempty" json:"thinking,omitempty"`

	// InputModalities optionally overrides supported input modalities.
	InputModalities []string `yaml:"input-modalities,omitempty" json:"input-modalities,omitempty"`

	// OutputModalities optionally overrides supported output modalities.
	OutputModalities []string `yaml:"output-modalities,omitempty" json:"output-modalities,omitempty"`

	// ToolSearch optionally overrides whether native tool search is supported.
	ToolSearch *bool `yaml:"tool-search,omitempty" json:"tool-search,omitempty"`
}

// EffectiveDisableCooling returns the provider's cooling setting (default true).
func (p LocalProviderConfig) EffectiveDisableCooling() bool {
	if p.DisableCooling != nil {
		return *p.DisableCooling
	}
	return true
}

// EffectiveRequestRetry returns the provider's retry count (default 0).
func (p LocalProviderConfig) EffectiveRequestRetry() int {
	if p.RequestRetry != nil {
		return *p.RequestRetry
	}
	return 0
}

// EffectiveAPIKey returns the configured API key or "local" when unset.
func (p LocalProviderConfig) EffectiveAPIKey() string {
	if k := strings.TrimSpace(p.APIKey); k != "" {
		return k
	}
	return "local"
}

// EffectiveCatalogURL returns the resolved catalog endpoint URL.
func (p LocalProviderConfig) EffectiveCatalogURL() string {
	if u := strings.TrimSpace(p.CatalogURL); u != "" {
		return u
	}
	base := strings.TrimRight(strings.TrimSpace(p.BaseURL), "/")
	if base == "" {
		return ""
	}
	if strings.HasSuffix(base, "/v1") {
		return base + "/models"
	}
	return base + "/v1/models"
}

// EffectivePollInterval returns the parsed polling interval or the default.
func (p LocalProviderConfig) EffectivePollInterval() time.Duration {
	raw := strings.TrimSpace(p.PollInterval)
	if raw == "" {
		return DefaultLocalProviderPollInterval
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return DefaultLocalProviderPollInterval
	}
	if d < MinLocalProviderPollInterval {
		return MinLocalProviderPollInterval
	}
	return d
}

// ValidateLocalProviders validates local-providers entries during config parsing.
func (cfg *Config) ValidateLocalProviders() error {
	if cfg == nil || len(cfg.LocalProviders) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(cfg.LocalProviders))
	for i, p := range cfg.LocalProviders {
		name := strings.TrimSpace(p.Name)
		if name == "" {
			return fmt.Errorf("local-providers[%d].name is required", i)
		}
		key := strings.ToLower(name)
		if _, dup := seen[key]; dup {
			return fmt.Errorf("local-providers[%d]: duplicate provider name %q", i, name)
		}
		seen[key] = struct{}{}
		if strings.TrimSpace(p.BaseURL) == "" {
			return fmt.Errorf("local-providers[%d] (%s): base-url is required", i, name)
		}
		if rawFmt := strings.TrimSpace(p.APIFormat); rawFmt != "" {
			switch NormalizeLocalAPIFormat(rawFmt) {
			case "anthropic", "openai", "gemini":
			default:
				return fmt.Errorf("local-providers[%d] (%s): unsupported api-format %q (want anthropic, openai, or gemini)", i, name, rawFmt)
			}
		}
		if rawPoll := strings.TrimSpace(p.PollInterval); rawPoll != "" {
			d, err := time.ParseDuration(rawPoll)
			if err != nil || d <= 0 {
				return fmt.Errorf("local-providers[%d] (%s): invalid poll-interval %q", i, name, rawPoll)
			}
		}
		for _, h := range p.Harnesses {
			trimmed := strings.ToLower(strings.TrimSpace(h))
			if trimmed == "" || trimmed == "*" || trimmed == "all" {
				continue
			}
			if _, ok := NormalizeLocalHarness(trimmed); !ok {
				return fmt.Errorf("local-providers[%d] (%s): unsupported harness %q", i, name, h)
			}
		}
		for j, m := range p.Models {
			if rawFmt := strings.TrimSpace(m.APIFormat); rawFmt != "" {
				switch NormalizeLocalAPIFormat(rawFmt) {
				case "anthropic", "openai", "gemini":
				default:
					return fmt.Errorf("local-providers[%d].models[%d]: unsupported api-format %q", i, j, rawFmt)
				}
			}
			for _, h := range m.Harnesses {
				trimmed := strings.ToLower(strings.TrimSpace(h))
				if trimmed == "" || trimmed == "*" || trimmed == "all" {
					continue
				}
				if _, ok := NormalizeLocalHarness(trimmed); !ok {
					return fmt.Errorf("local-providers[%d].models[%d]: unsupported harness %q", i, j, h)
				}
			}
		}
	}
	return nil
}

// SanitizeLocalProviders normalizes whitespace, harnesses, and formats across
// configured local providers.
func (cfg *Config) SanitizeLocalProviders() {
	if cfg == nil || len(cfg.LocalProviders) == 0 {
		return
	}
	out := make([]LocalProviderConfig, 0, len(cfg.LocalProviders))
	for i := range cfg.LocalProviders {
		p := cfg.LocalProviders[i]
		p.Name = strings.TrimSpace(p.Name)
		p.BaseURL = strings.TrimRight(strings.TrimSpace(p.BaseURL), "/")
		p.CatalogURL = strings.TrimSpace(p.CatalogURL)
		p.APIFormat = NormalizeLocalAPIFormat(p.APIFormat)
		p.APIKey = strings.TrimSpace(p.APIKey)
		p.Prefix = strings.TrimSpace(p.Prefix)
		p.PollInterval = strings.TrimSpace(p.PollInterval)
		p.Harnesses = NormalizeLocalHarnesses(p.Harnesses)
		if p.Name == "" || p.BaseURL == "" {
			continue
		}
		if len(p.Headers) > 0 {
			cleaned := make(map[string]string, len(p.Headers))
			for k, v := range p.Headers {
				tk := strings.TrimSpace(k)
				if tk != "" {
					cleaned[tk] = strings.TrimSpace(v)
				}
			}
			p.Headers = cleaned
		}
		if len(p.Models) > 0 {
			models := make([]LocalProviderModelOverride, 0, len(p.Models))
			for _, m := range p.Models {
				m.Name = strings.TrimSpace(m.Name)
				m.Alias = strings.TrimSpace(m.Alias)
				m.DisplayName = strings.TrimSpace(m.DisplayName)
				m.APIFormat = NormalizeLocalAPIFormat(m.APIFormat)
				m.Harnesses = NormalizeLocalHarnesses(m.Harnesses)
				if m.Name == "" {
					continue
				}
				models = append(models, m)
			}
			p.Models = models
		}
		out = append(out, p)
	}
	cfg.LocalProviders = out
}
