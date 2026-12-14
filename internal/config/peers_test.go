package config

import (
	"testing"
	"time"
)

func TestPeersConfigYAMLAndDefaults(t *testing.T) {
	raw := []byte(`
config-version: 8
peers:
  sync-interval: "20s"
  max-hops: 6
  inbound:
    - id: " laptop "
      name: " Laptop "
      token: " cpapeer_in_123 "
      expose:
        providers: ["Claude", "codex", "claude"]
        accounts: [" auth-1 ", "auth-1"]
        exclude-accounts: [" auth-skip "]
  outbound:
    - id: " papa "
      url: " https://papa.local:8317/ "
      token: " cpapeer_out_456 "
      priority: 5
      sync-interval: "1s"
`)

	cfg, err := ParseConfigBytes(raw)
	if err != nil {
		t.Fatalf("ParseConfigBytes() error = %v", err)
	}
	if cfg.Peers.EffectiveSyncInterval() != 20*time.Second {
		t.Fatalf("sync interval = %s, want 20s", cfg.Peers.EffectiveSyncInterval())
	}
	if cfg.Peers.EffectiveMaxHops() != 6 {
		t.Fatalf("max hops = %d, want 6", cfg.Peers.EffectiveMaxHops())
	}
	if len(cfg.Peers.Inbound) != 1 {
		t.Fatalf("inbound len = %d, want 1", len(cfg.Peers.Inbound))
	}
	in := cfg.Peers.Inbound[0]
	if in.ID != "laptop" || in.Name != "Laptop" || in.Token != "cpapeer_in_123" {
		t.Fatalf("unexpected inbound = %+v", in)
	}
	if !in.IsEnabled() || !in.Expose.AllowsTransit() || !in.Expose.SharesSessionAffinity() || !in.Expose.HasAnySelection() {
		t.Fatalf("unexpected inbound defaults = %+v", in)
	}
	if len(in.Expose.Providers) != 2 || in.Expose.Providers[0] != "claude" || in.Expose.Providers[1] != "codex" {
		t.Fatalf("providers = %v, want [claude codex]", in.Expose.Providers)
	}
	if len(in.Expose.Accounts) != 1 || in.Expose.Accounts[0] != "auth-1" {
		t.Fatalf("accounts = %v, want [auth-1]", in.Expose.Accounts)
	}
	if len(in.Expose.ExcludeAccounts) != 1 || in.Expose.ExcludeAccounts[0] != "auth-skip" {
		t.Fatalf("exclude accounts = %v, want [auth-skip]", in.Expose.ExcludeAccounts)
	}

	if len(cfg.Peers.Outbound) != 1 {
		t.Fatalf("outbound len = %d, want 1", len(cfg.Peers.Outbound))
	}
	out := cfg.Peers.Outbound[0]
	if out.ID != "papa" || out.URL != "https://papa.local:8317" || out.Token != "cpapeer_out_456" || out.Priority != 5 {
		t.Fatalf("unexpected outbound = %+v", out)
	}
	if out.EffectiveSyncInterval(cfg.Peers) != MinPeerSyncInterval {
		t.Fatalf("clamped outbound sync interval = %s, want %s", out.EffectiveSyncInterval(cfg.Peers), MinPeerSyncInterval)
	}

	cloned := cfg.CloneForRuntime()
	cloned.Peers.Inbound[0].Expose.Providers[0] = "mutated"
	if cfg.Peers.Inbound[0].Expose.Providers[0] != "claude" {
		t.Fatal("CloneForRuntime did not deep-copy PeersConfig")
	}
}
