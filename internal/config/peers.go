package config

import (
	"strings"
	"time"
)

const (
	// DefaultPeerSyncInterval is the default side-channel refresh cadence between linked peers.
	DefaultPeerSyncInterval = 15 * time.Second
	// MinPeerSyncInterval prevents overly aggressive polling loops.
	MinPeerSyncInterval = 3 * time.Second
	// DefaultPeerMaxHops bounds multi-hop peer-to-peer forwarding to prevent routing loops.
	DefaultPeerMaxHops = 8
	// MaxPeerMaxHops is the upper cap for peer hop limits.
	MaxPeerMaxHops = 32
)

// PeersConfig configures peer-to-peer linking between CLIProxyAPI instances.
// Linked proxies never exchange raw upstream credentials; each peer explicitly
// chooses which providers or accounts to expose to each inbound peer token.
type PeersConfig struct {
	// SyncInterval controls the default periodic side-channel sync cadence (default "15s").
	SyncInterval string `yaml:"sync-interval,omitempty" json:"sync-interval,omitempty"`
	// MaxHops limits transitive multi-hop forwarding depth (default 8).
	MaxHops int `yaml:"max-hops,omitempty" json:"max-hops,omitempty"`
	// Inbound lists remote peers allowed to connect to this proxy and what is exposed to each.
	Inbound []PeerInboundConfig `yaml:"inbound,omitempty" json:"inbound,omitempty"`
	// Outbound lists remote peers this proxy connects to as an upstream provider.
	Outbound []PeerOutboundConfig `yaml:"outbound,omitempty" json:"outbound,omitempty"`
}

// PeerInboundConfig defines an authorized remote peer connecting into this proxy.
type PeerInboundConfig struct {
	// ID uniquely identifies this inbound peer on this proxy.
	ID string `yaml:"id" json:"id"`
	// Name is an optional human-readable display label.
	Name string `yaml:"name,omitempty" json:"name,omitempty"`
	// Token is the bearer token the remote peer presents. It grants access only to
	// exposed providers/accounts and the peer side-channel, never to management APIs.
	Token string `yaml:"token" json:"token"`
	// Enabled toggles this inbound peer link. Defaults to true when nil.
	Enabled *bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	// Expose controls which local or transitive accounts are exposed to this peer.
	// When empty, nothing is exposed (default deny).
	Expose PeerExposeConfig `yaml:"expose" json:"expose"`
}

// PeerExposeConfig selects which accounts/providers ("agents") are exposed to a peer.
type PeerExposeConfig struct {
	// Providers exposes all accounts belonging to the named providers (e.g. "claude", "codex", "antigravity").
	Providers []string `yaml:"providers,omitempty" json:"providers,omitempty"`
	// Accounts exposes specific accounts matched by auth ID, label, file name, or canonical peer ID.
	Accounts []string `yaml:"accounts,omitempty" json:"accounts,omitempty"`
	// ExcludeAccounts excludes specific accounts even when their provider is listed in Providers.
	ExcludeAccounts []string `yaml:"exclude-accounts,omitempty" json:"exclude-accounts,omitempty"`
	// AllowTransit controls whether accounts learned from other peers may be re-exported
	// to this peer for multi-hop routing. Defaults to true when nil.
	AllowTransit *bool `yaml:"allow-transit,omitempty" json:"allow-transit,omitempty"`
	// ShareSessionAffinity controls whether session-to-account hints are shared over the
	// peer side-channel. Defaults to true when nil.
	ShareSessionAffinity *bool `yaml:"share-session-affinity,omitempty" json:"share-session-affinity,omitempty"`
}

// PeerOutboundConfig defines a remote peer proxy this instance connects to.
type PeerOutboundConfig struct {
	// ID uniquely identifies this outbound peer link.
	ID string `yaml:"id" json:"id"`
	// Name is an optional human-readable display label.
	Name string `yaml:"name,omitempty" json:"name,omitempty"`
	// URL is the base HTTP(S) URL of the remote CLIProxyAPI (e.g. "http://papa:8317").
	URL string `yaml:"url" json:"url"`
	// Token is the peer bearer token issued by the remote proxy.
	Token string `yaml:"token" json:"token"`
	// Enabled toggles this outbound peer link. Defaults to true when nil.
	Enabled *bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	// Priority breaks ties when two routes to the same canonical account have equal hop counts.
	// Higher priority is preferred; hop count always takes precedence over priority.
	Priority int `yaml:"priority,omitempty" json:"priority,omitempty"`
	// ProxyURL optionally overrides the HTTP/SOCKS proxy used to reach this peer.
	ProxyURL string `yaml:"proxy-url,omitempty" json:"proxy-url,omitempty"`
	// SyncInterval optionally overrides PeersConfig.SyncInterval for this peer.
	SyncInterval string `yaml:"sync-interval,omitempty" json:"sync-interval,omitempty"`
	// FallbackModels lists optional model IDs to register if both the side-channel and
	// standard /v1/models discovery fail completely.
	FallbackModels []string `yaml:"fallback-models,omitempty" json:"fallback-models,omitempty"`
}

// IsEnabled reports whether this inbound peer is active.
func (c PeerInboundConfig) IsEnabled() bool {
	return c.Enabled == nil || *c.Enabled
}

// DisplayName returns Name when set, falling back to ID.
func (c PeerInboundConfig) DisplayName() string {
	if name := strings.TrimSpace(c.Name); name != "" {
		return name
	}
	return strings.TrimSpace(c.ID)
}

// AllowsTransit reports whether transitively learned peer accounts can be re-exported.
func (c PeerExposeConfig) AllowsTransit() bool {
	return c.AllowTransit == nil || *c.AllowTransit
}

// SharesSessionAffinity reports whether session affinity hints are shared with this peer.
func (c PeerExposeConfig) SharesSessionAffinity() bool {
	return c.ShareSessionAffinity == nil || *c.ShareSessionAffinity
}

// HasAnySelection reports whether at least one provider or account is explicitly selected.
func (c PeerExposeConfig) HasAnySelection() bool {
	return len(c.Providers) > 0 || len(c.Accounts) > 0
}

// IsEnabled reports whether this outbound peer is active.
func (c PeerOutboundConfig) IsEnabled() bool {
	return c.Enabled == nil || *c.Enabled
}

// DisplayName returns Name when set, falling back to ID.
func (c PeerOutboundConfig) DisplayName() string {
	if name := strings.TrimSpace(c.Name); name != "" {
		return name
	}
	return strings.TrimSpace(c.ID)
}

// EffectiveSyncInterval parses the configured sync interval, applying defaults and bounds.
func (c PeersConfig) EffectiveSyncInterval() time.Duration {
	return parsePeerSyncInterval(c.SyncInterval, DefaultPeerSyncInterval)
}

// EffectiveSyncInterval returns this outbound peer's sync cadence, falling back to global.
func (c PeerOutboundConfig) EffectiveSyncInterval(global PeersConfig) time.Duration {
	return parsePeerSyncInterval(c.SyncInterval, global.EffectiveSyncInterval())
}

func parsePeerSyncInterval(raw string, fallback time.Duration) time.Duration {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fallback
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return fallback
	}
	if d < MinPeerSyncInterval {
		return MinPeerSyncInterval
	}
	return d
}

// EffectiveMaxHops returns the bounded multi-hop forwarding limit.
func (c PeersConfig) EffectiveMaxHops() int {
	if c.MaxHops <= 0 {
		return DefaultPeerMaxHops
	}
	if c.MaxHops > MaxPeerMaxHops {
		return MaxPeerMaxHops
	}
	return c.MaxHops
}

// Normalize cleans and canonicalizes peer entries in place.
func (c *PeersConfig) Normalize() {
	if c == nil {
		return
	}
	c.SyncInterval = strings.TrimSpace(c.SyncInterval)
	for i := range c.Inbound {
		in := &c.Inbound[i]
		in.ID = strings.TrimSpace(in.ID)
		in.Name = strings.TrimSpace(in.Name)
		in.Token = strings.TrimSpace(in.Token)
		in.Expose.Providers = normalizePeerStringList(in.Expose.Providers, true)
		in.Expose.Accounts = normalizePeerStringList(in.Expose.Accounts, false)
		in.Expose.ExcludeAccounts = normalizePeerStringList(in.Expose.ExcludeAccounts, false)
	}
	for i := range c.Outbound {
		out := &c.Outbound[i]
		out.ID = strings.TrimSpace(out.ID)
		out.Name = strings.TrimSpace(out.Name)
		out.URL = strings.TrimRight(strings.TrimSpace(out.URL), "/")
		out.Token = strings.TrimSpace(out.Token)
		out.ProxyURL = strings.TrimSpace(out.ProxyURL)
		out.SyncInterval = strings.TrimSpace(out.SyncInterval)
		out.FallbackModels = normalizePeerStringList(out.FallbackModels, false)
	}
}

func normalizePeerStringList(items []string, lower bool) []string {
	if len(items) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(items))
	out := make([]string, 0, len(items))
	for _, item := range items {
		val := strings.TrimSpace(item)
		if val == "" {
			continue
		}
		if lower {
			val = strings.ToLower(val)
		}
		key := strings.ToLower(val)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, val)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
