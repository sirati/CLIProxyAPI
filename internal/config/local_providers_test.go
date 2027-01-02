package config

import (
	"slices"
	"testing"
	"time"
)

func TestParseV8LocalProvidersAndNormalization(t *testing.T) {
	raw := []byte(`
config-version: 8
server:
  port: 8317
local-providers:
  - name: " ninfer "
    base-url: "http://127.0.0.1:18080/"
    api-format: "Claude"
    harnesses: ["agy", "claude", "codex", "antigravity"]
    poll-interval: "5s"
    models:
      - name: "qwen3.8-27b-quasar"
        display-name: "Qwen 3.8 27B Quasar"
        harnesses: ["*"]
`)
	cfg, err := ParseConfigBytes(raw)
	if err != nil {
		t.Fatalf("ParseConfigBytes failed: %v", err)
	}
	if len(cfg.LocalProviders) != 1 {
		t.Fatalf("len(LocalProviders) = %d, want 1", len(cfg.LocalProviders))
	}
	p := cfg.LocalProviders[0]
	if p.Name != "ninfer" {
		t.Fatalf("Name = %q, want ninfer", p.Name)
	}
	if p.BaseURL != "http://127.0.0.1:18080" {
		t.Fatalf("BaseURL = %q, want trimmed URL", p.BaseURL)
	}
	if p.APIFormat != "anthropic" {
		t.Fatalf("APIFormat = %q, want anthropic", p.APIFormat)
	}
	if p.EffectiveAPIKey() != "local" {
		t.Fatalf("EffectiveAPIKey = %q, want local", p.EffectiveAPIKey())
	}
	if !p.EffectiveDisableCooling() {
		t.Fatal("EffectiveDisableCooling = false, want true by default")
	}
	if p.EffectiveRequestRetry() != 0 {
		t.Fatalf("EffectiveRequestRetry = %d, want 0 by default", p.EffectiveRequestRetry())
	}
	if p.EffectiveCatalogURL() != "http://127.0.0.1:18080/v1/models" {
		t.Fatalf("EffectiveCatalogURL = %q", p.EffectiveCatalogURL())
	}
	if p.EffectivePollInterval() != 5*time.Second {
		t.Fatalf("EffectivePollInterval = %v, want 5s", p.EffectivePollInterval())
	}
	wantHarnesses := []string{LocalHarnessAntigravity, LocalHarnessClaudeCode, LocalHarnessCodex}
	if !slices.Equal(p.Harnesses, wantHarnesses) {
		t.Fatalf("Harnesses = %v, want %v", p.Harnesses, wantHarnesses)
	}
	if len(p.Models) != 1 || !slices.Equal(p.Models[0].Harnesses, AllLocalHarnesses()) {
		t.Fatalf("model override harnesses = %+v, want all", p.Models)
	}
}

func TestValidateLocalProvidersRejectsInvalidEntries(t *testing.T) {
	cases := []struct {
		name string
		yaml string
	}{
		{
			name: "missing name",
			yaml: "config-version: 8\nlocal-providers:\n  - base-url: http://127.0.0.1:18080\n",
		},
		{
			name: "duplicate name",
			yaml: "config-version: 8\nlocal-providers:\n  - name: ninfer\n    base-url: http://127.0.0.1:18080\n  - name: NINFER\n    base-url: http://127.0.0.1:18081\n",
		},
		{
			name: "unsupported harness",
			yaml: "config-version: 8\nlocal-providers:\n  - name: ninfer\n    base-url: http://127.0.0.1:18080\n    harnesses: [invalid-harness]\n",
		},
		{
			name: "unsupported api-format",
			yaml: "config-version: 8\nlocal-providers:\n  - name: ninfer\n    base-url: http://127.0.0.1:18080\n    api-format: grpc\n",
		},
		{
			name: "invalid poll-interval",
			yaml: "config-version: 8\nlocal-providers:\n  - name: ninfer\n    base-url: http://127.0.0.1:18080\n    poll-interval: -5s\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseConfigBytes([]byte(tc.yaml)); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}
