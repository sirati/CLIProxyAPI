package config

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultRemoteOAuthListen is the default loopback-only listen address for the
	// isolated remote OAuth handoff listener (served externally via Tailscale Funnel
	// or a reverse proxy).
	DefaultRemoteOAuthListen = "127.0.0.1:8319"
	// DefaultRemoteOAuthTailscaleFunnelPort is the default public HTTPS port exposed
	// by Tailscale Funnel inside an isolated Tailscale container.
	DefaultRemoteOAuthTailscaleFunnelPort = 443
	// DefaultRemoteOAuthTTL is the default validity window for a remote OAuth invite.
	DefaultRemoteOAuthTTL = 24 * time.Hour
	// MinRemoteOAuthTTL is the shortest allowed remote OAuth invite lifetime.
	MinRemoteOAuthTTL = 5 * time.Minute
	// MaxRemoteOAuthTTL is the longest allowed remote OAuth invite lifetime.
	MaxRemoteOAuthTTL = 7 * 24 * time.Hour
)

// RemoteOAuthConfig configures the isolated HTTP listener and optional Tailscale
// Funnel exposure used for async remote OAuth handoff links.
//
// The listener is completely separate from the main API/management server and
// responds HTTP 404 to every path except active invite UUIDs.
type RemoteOAuthConfig struct {
	// Enabled starts the dedicated remote OAuth listener.
	Enabled bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	// Listen is the local host:port bound by the isolated remote OAuth HTTP server
	// (default "127.0.0.1:8319").
	Listen string `yaml:"listen,omitempty" json:"listen,omitempty"`
	// PublicBaseURL optionally overrides the externally reachable base URL used when
	// constructing invite links (for example "https://cliproxy.example.ts.net").
	// When empty and TailscaleFunnel is enabled, the node's Tailscale MagicDNS HTTPS
	// URL is derived automatically from tailscaled.
	PublicBaseURL string `yaml:"public-base-url,omitempty" json:"public-base-url,omitempty"`
	// TailscaleFunnel automatically configures Tailscale Funnel via tailscaled's
	// LocalAPI (/localapi/v0/serve-config) to proxy HTTPS traffic on
	// TailscaleFunnelPort to the isolated Listen address.
	TailscaleFunnel bool `yaml:"tailscale-funnel,omitempty" json:"tailscale-funnel,omitempty"`
	// TailscaleFunnelPort selects the public HTTPS port for Tailscale Funnel.
	// Tailscale Funnel supports 443 (default), 8443, and 10000.
	TailscaleFunnelPort int `yaml:"tailscale-funnel-port,omitempty" json:"tailscale-funnel-port,omitempty"`
	// TailscaleSocket optionally overrides the tailscaled LocalAPI Unix socket path.
	// When empty, peers.tailscale.socket (or /var/run/tailscale/tailscaled.sock) is used.
	TailscaleSocket string `yaml:"tailscale-socket,omitempty" json:"tailscale-socket,omitempty"`
	// TTL sets the default lifetime for newly created invites (default "24h",
	// bounded between 5m and 168h).
	TTL string `yaml:"ttl,omitempty" json:"ttl,omitempty"`
}

// Normalize trims whitespace and trailing slashes in place.
func (c *RemoteOAuthConfig) Normalize() {
	if c == nil {
		return
	}
	c.Listen = strings.TrimSpace(c.Listen)
	c.PublicBaseURL = strings.TrimRight(strings.TrimSpace(c.PublicBaseURL), "/")
	c.TailscaleSocket = strings.TrimSpace(c.TailscaleSocket)
	c.TTL = strings.TrimSpace(c.TTL)
}

// EffectiveListen returns the configured listen address or DefaultRemoteOAuthListen.
func (c RemoteOAuthConfig) EffectiveListen() string {
	if listen := strings.TrimSpace(c.Listen); listen != "" {
		return listen
	}
	return DefaultRemoteOAuthListen
}

// EffectiveProxyTargetURL returns the loopback HTTP URL that Tailscale Funnel should
// proxy to for this listener.
func (c RemoteOAuthConfig) EffectiveProxyTargetURL() string {
	listen := c.EffectiveListen()
	host, port, err := net.SplitHostPort(listen)
	if err != nil || strings.TrimSpace(port) == "" {
		return "http://" + DefaultRemoteOAuthListen
	}
	host = strings.TrimSpace(host)
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, port)
}

// EffectiveTailscaleFunnelPort returns the Funnel HTTPS port (default 443).
func (c RemoteOAuthConfig) EffectiveTailscaleFunnelPort() int {
	if c.TailscaleFunnelPort > 0 {
		return c.TailscaleFunnelPort
	}
	return DefaultRemoteOAuthTailscaleFunnelPort
}

// EffectiveTailscaleSocket returns the tailscaled Unix socket path to use.
func (c RemoteOAuthConfig) EffectiveTailscaleSocket(peers PeersConfig) string {
	if sock := strings.TrimSpace(c.TailscaleSocket); sock != "" {
		return sock
	}
	return peers.Tailscale.EffectiveSocket()
}

// EffectiveTTL returns the bounded default invite TTL.
func (c RemoteOAuthConfig) EffectiveTTL() time.Duration {
	raw := strings.TrimSpace(c.TTL)
	if raw == "" {
		return DefaultRemoteOAuthTTL
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return DefaultRemoteOAuthTTL
	}
	if d < MinRemoteOAuthTTL {
		return MinRemoteOAuthTTL
	}
	if d > MaxRemoteOAuthTTL {
		return MaxRemoteOAuthTTL
	}
	return d
}

// Validate checks configured remote OAuth listener and Tailscale Funnel parameters.
func (c RemoteOAuthConfig) Validate() error {
	if c.Enabled || strings.TrimSpace(c.Listen) != "" {
		listen := c.EffectiveListen()
		_, portStr, err := net.SplitHostPort(listen)
		if err != nil {
			return fmt.Errorf("oauth.remote-handoff.listen %q: %w", listen, err)
		}
		port, errPort := strconv.Atoi(portStr)
		if errPort != nil || port < 1 || port > 65535 {
			return fmt.Errorf("oauth.remote-handoff.listen %q: invalid port %q", listen, portStr)
		}
	}
	if c.TailscaleFunnelPort != 0 || (c.Enabled && c.TailscaleFunnel) {
		port := c.EffectiveTailscaleFunnelPort()
		if port != 443 && port != 8443 && port != 10000 {
			return fmt.Errorf("oauth.remote-handoff.tailscale-funnel-port %d: must be 443, 8443, or 10000", port)
		}
	}
	if rawBase := strings.TrimSpace(c.PublicBaseURL); rawBase != "" {
		u, errParse := url.Parse(rawBase)
		if errParse != nil || u == nil || (u.Scheme != "http" && u.Scheme != "https") || strings.TrimSpace(u.Host) == "" {
			return fmt.Errorf("oauth.remote-handoff.public-base-url %q: must be an http or https URL with host", rawBase)
		}
		if u.RawQuery != "" || u.Fragment != "" {
			return fmt.Errorf("oauth.remote-handoff.public-base-url %q: must not include query or fragment", rawBase)
		}
	}
	if rawTTL := strings.TrimSpace(c.TTL); rawTTL != "" {
		d, errParse := time.ParseDuration(rawTTL)
		if errParse != nil || d <= 0 {
			return fmt.Errorf("oauth.remote-handoff.ttl %q: must be a positive duration", rawTTL)
		}
	}
	return nil
}
