package config

import (
	"strings"
	"time"
)

// Defaults of the Antigravity relay.
const (
	DefaultAntigravityRelayUpstreamURL = "https://daily-cloudcode-pa.googleapis.com"
	DefaultAntigravityRelayAICodeURL   = "https://aicode.googleapis.com"
	DefaultAntigravityRelayUserinfoURL = "https://www.googleapis.com/oauth2/v2/userinfo"
)

// DefaultAntigravityRelayClientVersions lists the Antigravity CLI versions the
// relay accepts when supported-client-versions is unset.
var DefaultAntigravityRelayClientVersions = []string{"1.5.18", "1.5.25", "1.5.29", "1.5.30", "1.5.31", "1.6.3", "1.6.4", "1.6.5"}

// AntigravityRelayConfig configures the relay for the official Antigravity CLI
// (agy) in Google-account mode. A relayed call runs through the normal
// credential pipeline (selection, session affinity, cooldowns, failover, risk
// guards, usage) and the Antigravity executor forwards agy's request unchanged
// except for the Authorization header. While the relay is enabled the proxy
// makes no Antigravity calls of its own.
type AntigravityRelayConfig struct {
	// Enabled turns the relay routes on: POST /agy/<instance>/v1internal:<method>,
	// POST /agy/<instance>/v1alpha:<method>, GET /agy/<instance>/oauth2/v2/userinfo
	// and the same routes without the /agy/<instance> prefix.
	Enabled bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`

	// UpstreamURL is the Cloud Code endpoint behind the v1internal routes.
	// Defaults to https://daily-cloudcode-pa.googleapis.com.
	UpstreamURL string `yaml:"upstream-url,omitempty" json:"upstream-url,omitempty"`

	// AICodeURL is the aicode endpoint behind the v1alpha routes.
	// Defaults to https://aicode.googleapis.com.
	AICodeURL string `yaml:"aicode-url,omitempty" json:"aicode-url,omitempty"`

	// UserinfoURL is the Google userinfo endpoint behind the userinfo routes.
	// Defaults to https://www.googleapis.com/oauth2/v2/userinfo.
	UserinfoURL string `yaml:"userinfo-url,omitempty" json:"userinfo-url,omitempty"`

	// SupportedClientVersions lists the Antigravity CLI versions allowed to use
	// the relay. Defaults to ["1.5.18", "1.5.25", "1.5.29", "1.5.30", "1.5.31", "1.6.3", "1.6.4", "1.6.5"].
	SupportedClientVersions []string `yaml:"supported-client-versions,omitempty" json:"supported-client-versions,omitempty"`

	// BlockOtherClients keeps every non-relay request away from Antigravity
	// credentials. Defaults to true while the relay is enabled.
	BlockOtherClients *bool `yaml:"block-other-clients,omitempty" json:"block-other-clients,omitempty"`

	// Credential pins every relayed call to one Antigravity credential, named
	// by auth ID, file name, auth index or email. Empty (the default) pools all
	// active Antigravity credentials with the configured routing strategy and
	// session affinity.
	Credential string `yaml:"credential,omitempty" json:"credential,omitempty"`

	// ClientTokens are the Bearer tokens agy may use on the relay routes. When
	// set, the relay accepts only these tokens and refuses the proxy's main API
	// keys; when empty, it accepts the main API keys. agy also sends its token to
	// Google's userinfo endpoint once per launch, so a dedicated token keeps the
	// main API keys away from Google.
	ClientTokens []string `yaml:"client-tokens,omitempty" json:"client-tokens,omitempty"`

	// SwitchoverCooldown is a Go duration (for example "5m") to wait before moving
	// a bound Antigravity relay session from a quota-exhausted account onto another
	// account. When empty or zero (the default), quota failover switches accounts
	// immediately within the same request. When positive, the proxy stops the call
	// with a 429 carrying the switchover timestamp and recovery ticket so clients
	// such as T3 Code automatically resume and switch accounts once the cooldown
	// elapses.
	SwitchoverCooldown string `yaml:"switchover-cooldown,omitempty" json:"switchover-cooldown,omitempty"`
}

// EffectiveSwitchoverCooldown parses SwitchoverCooldown, returning 0 when unset,
// invalid, or non-positive.
func (c AntigravityRelayConfig) EffectiveSwitchoverCooldown() time.Duration {
	raw := strings.TrimSpace(c.SwitchoverCooldown)
	if raw == "" {
		return 0
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return 0
	}
	return d
}

// EffectiveClientTokens returns the configured relay tokens without blanks.
func (c AntigravityRelayConfig) EffectiveClientTokens() []string {
	var tokens []string
	for _, token := range c.ClientTokens {
		if trimmed := strings.TrimSpace(token); trimmed != "" {
			tokens = append(tokens, trimmed)
		}
	}
	return tokens
}

func trimmedURLOr(value, fallback string) string {
	if trimmed := strings.TrimRight(strings.TrimSpace(value), "/"); trimmed != "" {
		return trimmed
	}
	return fallback
}

// EffectiveUpstreamURL returns the Cloud Code endpoint without a trailing slash.
func (c AntigravityRelayConfig) EffectiveUpstreamURL() string {
	return trimmedURLOr(c.UpstreamURL, DefaultAntigravityRelayUpstreamURL)
}

// EffectiveAICodeURL returns the aicode endpoint without a trailing slash.
func (c AntigravityRelayConfig) EffectiveAICodeURL() string {
	return trimmedURLOr(c.AICodeURL, DefaultAntigravityRelayAICodeURL)
}

// EffectiveUserinfoURL returns the userinfo endpoint.
func (c AntigravityRelayConfig) EffectiveUserinfoURL() string {
	if trimmed := strings.TrimSpace(c.UserinfoURL); trimmed != "" {
		return trimmed
	}
	return DefaultAntigravityRelayUserinfoURL
}

// EffectiveSupportedClientVersions returns the accepted CLI versions.
func (c AntigravityRelayConfig) EffectiveSupportedClientVersions() []string {
	versions := make([]string, 0, len(c.SupportedClientVersions))
	for _, version := range c.SupportedClientVersions {
		if trimmed := strings.TrimSpace(version); trimmed != "" {
			versions = append(versions, trimmed)
		}
	}
	if len(versions) == 0 {
		return append([]string(nil), DefaultAntigravityRelayClientVersions...)
	}
	return versions
}

// BlocksOtherClients reports whether non-relay requests are kept away from
// Antigravity credentials.
func (c AntigravityRelayConfig) BlocksOtherClients() bool {
	return c.Enabled && (c.BlockOtherClients == nil || *c.BlockOtherClients)
}
