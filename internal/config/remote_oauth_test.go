package config

import (
	"testing"
	"time"
)

func TestRemoteOAuthConfigV8AndLegacyRoundTrip(t *testing.T) {
	v8YAML := []byte(`
config-version: 8
oauth:
  auth-dir: "/tmp/auths"
  remote-handoff:
    enabled: true
    listen: "127.0.0.1:8319"
    tailscale-funnel: true
    tailscale-funnel-port: 8443
    tailscale-socket: "/var/run/tailscale/custom.sock"
    public-base-url: "https://cliproxy.example.ts.net/"
    ttl: "12h"
`)
	cfg, err := ParseConfigBytes(v8YAML)
	if err != nil {
		t.Fatalf("ParseConfigBytes(v8) error: %v", err)
	}
	if !cfg.RemoteOAuth.Enabled {
		t.Fatal("RemoteOAuth.Enabled = false, want true")
	}
	if cfg.RemoteOAuth.Listen != "127.0.0.1:8319" {
		t.Fatalf("RemoteOAuth.Listen = %q, want 127.0.0.1:8319", cfg.RemoteOAuth.Listen)
	}
	if !cfg.RemoteOAuth.TailscaleFunnel || cfg.RemoteOAuth.TailscaleFunnelPort != 8443 {
		t.Fatalf("TailscaleFunnel = %t port = %d, want true / 8443", cfg.RemoteOAuth.TailscaleFunnel, cfg.RemoteOAuth.TailscaleFunnelPort)
	}
	if cfg.RemoteOAuth.PublicBaseURL != "https://cliproxy.example.ts.net" {
		t.Fatalf("PublicBaseURL = %q, want trimmed URL", cfg.RemoteOAuth.PublicBaseURL)
	}
	if cfg.RemoteOAuth.EffectiveTTL() != 12*time.Hour {
		t.Fatalf("EffectiveTTL() = %v, want 12h", cfg.RemoteOAuth.EffectiveTTL())
	}
	if cfg.RemoteOAuth.EffectiveProxyTargetURL() != "http://127.0.0.1:8319" {
		t.Fatalf("EffectiveProxyTargetURL() = %q", cfg.RemoteOAuth.EffectiveProxyTargetURL())
	}

	cloned := cfg.CloneForRuntime()
	if cloned == nil || !cloned.RemoteOAuth.Enabled || cloned.RemoteOAuth.TailscaleFunnelPort != 8443 {
		t.Fatalf("CloneForRuntime did not preserve RemoteOAuth: %#v", cloned)
	}

	legacyYAML := []byte(`
remote-oauth:
  enabled: true
  listen: "127.0.0.1:8325"
  tailscale-funnel: false
`)
	legacyCfg, errLegacy := ParseConfigBytes(legacyYAML)
	if errLegacy != nil {
		t.Fatalf("ParseConfigBytes(legacy) error: %v", errLegacy)
	}
	if !legacyCfg.RemoteOAuth.Enabled || legacyCfg.RemoteOAuth.Listen != "127.0.0.1:8325" {
		t.Fatalf("legacy RemoteOAuth = %#v", legacyCfg.RemoteOAuth)
	}
}

func TestRemoteOAuthConfigValidation(t *testing.T) {
	cases := []struct {
		name string
		cfg  RemoteOAuthConfig
	}{
		{
			name: "invalid listen address",
			cfg:  RemoteOAuthConfig{Enabled: true, Listen: "not-a-host-port"},
		},
		{
			name: "invalid funnel port",
			cfg:  RemoteOAuthConfig{Enabled: true, TailscaleFunnel: true, TailscaleFunnelPort: 8080},
		},
		{
			name: "invalid public base url",
			cfg:  RemoteOAuthConfig{Enabled: true, PublicBaseURL: "ftp://example.com"},
		},
		{
			name: "public base url with query",
			cfg:  RemoteOAuthConfig{Enabled: true, PublicBaseURL: "https://example.com?foo=bar"},
		},
		{
			name: "invalid ttl",
			cfg:  RemoteOAuthConfig{Enabled: true, TTL: "-5m"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.cfg.Validate(); err == nil {
				t.Fatalf("Validate() = nil, want error for %#v", tc.cfg)
			}
		})
	}
}
