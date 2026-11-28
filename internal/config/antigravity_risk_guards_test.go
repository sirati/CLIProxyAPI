package config

import "testing"

func TestAntigravityRiskGuardsV8Layout(t *testing.T) {
	raw := []byte(`config-version: 8
oauth:
  providers:
    antigravity:
      risk-guards:
        stop-on-fingerprint-429: true
        refresh-suspended-credentials: true
        max-attempts-per-request: 2
        limits:
          max-concurrent: 2
          requests-per-10s: 5
          requests-per-minute: 20
          requests-per-hour: 600
          input-tokens-per-minute: 100000
        warmup:
          max-age: "72h"
          limits:
            requests-per-minute: 5
        network-breaker:
          enabled: true
          quarantine: "45m"
          fingerprint-429-threshold: 4
          window: "15m"
`)
	if errValidate := ValidateV8Config(raw); errValidate != nil {
		t.Fatalf("validate: %v", errValidate)
	}
	cfg, errParse := ParseConfigBytes(raw)
	if errParse != nil {
		t.Fatalf("parse: %v", errParse)
	}
	g := cfg.Antigravity.RiskGuards
	if !g.StopOnFingerprint429 || !g.RefreshSuspendedCredentials || g.MaxAttemptsPerRequest != 2 {
		t.Fatalf("risk guard switches = %+v", g)
	}
	if g.Limits != (AntigravityCredentialLimits{MaxConcurrent: 2, RequestsPer10s: 5, RequestsPerMinute: 20, RequestsPerHour: 600, InputTokensPerMinute: 100000}) {
		t.Fatalf("limits = %+v", g.Limits)
	}
	if g.Warmup.MaxAge != "72h" || g.Warmup.Limits.RequestsPerMinute != 5 {
		t.Fatalf("warmup = %+v", g.Warmup)
	}
	if g.NetworkBreaker != (AntigravityNetworkBreakerConfig{Enabled: true, Quarantine: "45m", Fingerprint429Threshold: 4, Window: "15m"}) {
		t.Fatalf("network breaker = %+v", g.NetworkBreaker)
	}

	empty, errEmpty := ParseConfigBytes([]byte("config-version: 8\n"))
	if errEmpty != nil {
		t.Fatalf("parse empty: %v", errEmpty)
	}
	if empty.Antigravity.RiskGuards != (AntigravityRiskGuardsConfig{}) {
		t.Fatalf("default risk guards = %+v, want all off", empty.Antigravity.RiskGuards)
	}
}
