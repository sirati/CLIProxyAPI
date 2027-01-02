package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestOutageHoldConfigDefaultsAndHelpers(t *testing.T) {
	var cfg OutageHoldConfig
	if !cfg.IsEnabled() {
		t.Fatalf("default OutageHoldConfig.IsEnabled() = false, want true")
	}
	if !cfg.IsEnabledForProvider("codex") || !cfg.IsEnabledForProvider("antigravity") {
		t.Fatalf("default IsEnabledForProvider should be true for all providers")
	}
	if got := cfg.MaxBackoffDuration(5 * time.Minute); got != 5*time.Minute {
		t.Fatalf("default MaxBackoffDuration = %s, want 5m", got)
	}

	cfg.DisabledProviders = []string{" Codex ", "antigravity"}
	if cfg.IsEnabledForProvider("codex") || cfg.IsEnabledForProvider("CODEX") {
		t.Fatalf("expected codex to be disabled case-insensitively")
	}
	if cfg.IsEnabledForProvider("antigravity") {
		t.Fatalf("expected antigravity to be disabled")
	}
	if !cfg.IsEnabledForProvider("gemini") {
		t.Fatalf("expected gemini to stay enabled")
	}

	cfg.MaxBackoff = "45s"
	if got := cfg.MaxBackoffDuration(5 * time.Minute); got != 45*time.Second {
		t.Fatalf("MaxBackoffDuration(45s) = %s, want 45s", got)
	}
	cfg.MaxBackoff = "invalid"
	if got := cfg.MaxBackoffDuration(5 * time.Minute); got != 5*time.Minute {
		t.Fatalf("invalid MaxBackoffDuration = %s, want fallback 5m", got)
	}

	falseVal := false
	cfg.Enabled = &falseVal
	if cfg.IsEnabled() || cfg.IsEnabledForProvider("gemini") {
		t.Fatalf("expected explicit enabled=false to disable all providers")
	}
}

func TestOutageHoldConfigYAMLRoundTripAndClone(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "config.yaml")
	initialYAML := `port: 8317
routing:
  strategy: round-robin
  outage-hold:
    enabled: false
    disabled-providers:
      - codex
    max-backoff: 30s
`
	if errWrite := os.WriteFile(configPath, []byte(initialYAML), 0o600); errWrite != nil {
		t.Fatalf("os.WriteFile() error = %v", errWrite)
	}

	loaded, errLoad := LoadConfigOptional(configPath, false)
	if errLoad != nil {
		t.Fatalf("LoadConfigOptional() error = %v", errLoad)
	}
	if loaded.Routing.OutageHold.Enabled == nil || *loaded.Routing.OutageHold.Enabled {
		t.Fatalf("loaded.Routing.OutageHold.Enabled = %v, want explicit false", loaded.Routing.OutageHold.Enabled)
	}
	if loaded.Routing.OutageHold.IsEnabled() {
		t.Fatalf("loaded.Routing.OutageHold.IsEnabled() = true, want false")
	}
	if len(loaded.Routing.OutageHold.DisabledProviders) != 1 || loaded.Routing.OutageHold.DisabledProviders[0] != "codex" {
		t.Fatalf("loaded.Routing.OutageHold.DisabledProviders = %v, want [codex]", loaded.Routing.OutageHold.DisabledProviders)
	}
	if got := loaded.Routing.OutageHold.MaxBackoffDuration(5 * time.Minute); got != 30*time.Second {
		t.Fatalf("loaded MaxBackoffDuration = %s, want 30s", got)
	}

	cloned := loaded.CloneForRuntime()
	*cloned.Routing.OutageHold.Enabled = true
	cloned.Routing.OutageHold.DisabledProviders[0] = "gemini"
	if *loaded.Routing.OutageHold.Enabled {
		t.Fatalf("CloneForRuntime aliased Routing.OutageHold.Enabled pointer")
	}
	if loaded.Routing.OutageHold.DisabledProviders[0] != "codex" {
		t.Fatalf("CloneForRuntime aliased Routing.OutageHold.DisabledProviders slice")
	}

	// Saving back must preserve explicit routing.outage-hold.enabled: false.
	if errSave := SaveConfigPreserveComments(configPath, loaded); errSave != nil {
		t.Fatalf("SaveConfigPreserveComments() error = %v", errSave)
	}
	reloaded, errReload := LoadConfigOptional(configPath, false)
	if errReload != nil {
		t.Fatalf("LoadConfigOptional() after save error = %v", errReload)
	}
	if reloaded.Routing.OutageHold.Enabled == nil || *reloaded.Routing.OutageHold.Enabled {
		savedBytes, _ := os.ReadFile(configPath)
		t.Fatalf("reloaded.Routing.OutageHold.Enabled = %v, want explicit false\nsaved YAML:\n%s", reloaded.Routing.OutageHold.Enabled, savedBytes)
	}
	if reloaded.Routing.OutageHold.MaxBackoff != "30s" {
		t.Fatalf("reloaded.Routing.OutageHold.MaxBackoff = %q, want 30s", reloaded.Routing.OutageHold.MaxBackoff)
	}
}
