package auth

import (
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

func TestClaudeRefreshKeepaliveBeforeRefreshTokenExpiry(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	m := NewManager(nil, nil, nil)

	// Access token claims to be valid for 48 hours, but last_refresh was 6h ago.
	a := &Auth{
		ID:       "claude-keepalive",
		Provider: "claude",
		Status:   StatusActive,
		Metadata: map[string]any{
			"type":          "claude",
			"access_token":  "tok",
			"refresh_token": "rt",
			"last_refresh":  now.Add(-ClaudeMaxRefreshInterval).Format(time.RFC3339),
			"expired":       now.Add(48 * time.Hour).Format(time.RFC3339),
		},
	}
	if !m.shouldRefresh(a, now) {
		t.Fatal("claude credential should refresh at ClaudeMaxRefreshInterval even when access expiry is far out")
	}

	// Explicit refresh_expires_at approaching within 4h lead triggers refresh (normal 24h+ refresh token lifetime).
	b := &Auth{
		ID:       "claude-rt-expiring",
		Provider: "claude",
		Status:   StatusActive,
		Metadata: map[string]any{
			"type":               "claude",
			"access_token":       "tok",
			"refresh_token":      "rt",
			"last_refresh":       now.Add(-24 * time.Hour).Format(time.RFC3339),
			"expired":            now.Add(24 * time.Hour).Format(time.RFC3339),
			"refresh_expires_at": now.Add(3 * time.Hour).Format(time.RFC3339),
		},
	}
	if !m.shouldRefresh(b, now) {
		t.Fatal("claude credential should refresh before refresh_expires_at runs out")
	}

	// Short-lived refresh token (total TTL 4h, last_refresh 1h ago) schedules at the 50% midpoint rather than tight-looping.
	shortRT := &Auth{
		ID:       "claude-rt-short",
		Provider: "claude",
		Status:   StatusActive,
		Metadata: map[string]any{
			"type":               "claude",
			"access_token":       "tok",
			"refresh_token":      "rt",
			"last_refresh":       now.Add(-time.Hour).Format(time.RFC3339),
			"expired":            now.Add(24 * time.Hour).Format(time.RFC3339),
			"refresh_expires_at": now.Add(3 * time.Hour).Format(time.RFC3339),
		},
	}
	if next, ok := m.nextRefreshCheckAt(now, shortRT, time.Minute); !ok || !next.Equal(now.Add(time.Hour)) {
		t.Fatalf("short-lived refresh token next = (%v, %v), want (%v, true)", next, ok, now.Add(time.Hour))
	}

	// Fresh refresh token far from both max interval and refresh_expires_at schedules at last_refresh + ClaudeMaxRefreshInterval.
	c := &Auth{
		ID:       "claude-fresh",
		Provider: "claude",
		Status:   StatusActive,
		Metadata: map[string]any{
			"type":               "claude",
			"access_token":       "tok",
			"refresh_token":      "rt",
			"last_refresh":       now.Format(time.RFC3339),
			"expired":            now.Add(24 * time.Hour).Format(time.RFC3339),
			"refresh_expires_at": now.Add(30 * 24 * time.Hour).Format(time.RFC3339),
		},
	}
	next, ok := m.nextRefreshCheckAt(now, c, time.Minute)
	if !ok {
		t.Fatal("claude credential was not scheduled")
	}
	want := now.Add(ClaudeMaxRefreshInterval)
	if !next.Equal(want) {
		t.Fatalf("nextRefreshCheckAt = %v, want %v", next, want)
	}
}

func TestCodexRefreshKeepaliveBeforeRefreshTokenExpiry(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	m := NewManager(nil, nil, nil)

	// Outer JWT valid for 14 days (so exp - 96h is 10d away), but last_refresh was 5d ago -> must refresh now.
	outer := &Auth{
		ID:       "codex-outer-keepalive",
		Provider: "codex",
		Status:   StatusActive,
		Metadata: map[string]any{
			"type":          "codex",
			"access_token":  makeIssue6742JWT(now.Add(14 * 24 * time.Hour)),
			"refresh_token": "rt-outer",
			"last_refresh":  now.Add(-CodexOuterMaxRefreshInterval).Format(time.RFC3339),
			"expired":       now.Add(14 * 24 * time.Hour).Format(time.RFC3339),
		},
	}
	if _, has, need := CodexOuterNeedsRefresh(outer, now); !has || !need {
		t.Fatalf("CodexOuterNeedsRefresh = (has=%v, need=%v), want (true, true) at CodexOuterMaxRefreshInterval", has, need)
	}
	if !m.shouldRefresh(outer, now) {
		t.Fatal("manager.shouldRefresh = false, want true for Codex outer at max keepalive interval")
	}

	// Outer with explicit refresh_expires_at inside lead window must refresh now.
	outerRT := &Auth{
		ID:       "codex-outer-rt-expiring",
		Provider: "codex",
		Status:   StatusActive,
		Metadata: map[string]any{
			"type":               "codex",
			"access_token":       makeIssue6742JWT(now.Add(10 * 24 * time.Hour)),
			"refresh_token":      "rt-outer",
			"last_refresh":       now.Add(-10 * 24 * time.Hour).Format(time.RFC3339),
			"expired":            now.Add(10 * 24 * time.Hour).Format(time.RFC3339),
			"refresh_expires_at": now.Add(48 * time.Hour).Format(time.RFC3339),
		},
	}
	if _, _, need := CodexOuterNeedsRefresh(outerRT, now); !need {
		t.Fatal("CodexOuterNeedsRefresh = false, want true when refresh_expires_at is within lead")
	}

	// Outer with refresh_expires_at sooner than CodexOuterMaxRefreshInterval (e.g. 3d ago -> expires in 48h, 5d total, half=60h).
	outerRTSoon := &Auth{
		ID:       "codex-outer-rt-soon",
		Provider: "codex",
		Status:   StatusActive,
		Metadata: map[string]any{
			"type":               "codex",
			"access_token":       makeIssue6742JWT(now.Add(10 * 24 * time.Hour)),
			"refresh_token":      "rt-outer",
			"last_refresh":       now.Add(-3 * 24 * time.Hour).Format(time.RFC3339),
			"expired":            now.Add(10 * 24 * time.Hour).Format(time.RFC3339),
			"refresh_expires_at": now.Add(48 * time.Hour).Format(time.RFC3339),
		},
	}
	if _, _, need := CodexOuterNeedsRefresh(outerRTSoon, now); !need {
		t.Fatal("CodexOuterNeedsRefresh = false, want true when past refresh_expires_at midpoint before CodexOuterMaxRefreshInterval")
	}

	// SIWC with long access expiry still refreshes before siwc.refresh_expires_at,
	// while honoring earliest_refresh_at.
	siwc := &Auth{
		ID:       "codex-siwc-keepalive",
		Provider: "codex",
		Status:   StatusActive,
		Metadata: map[string]any{
			"type":          "codex",
			"access_token":  makeIssue6742JWT(now.Add(10 * 24 * time.Hour)),
			"refresh_token": "rt-outer",
			"last_refresh":  now.Format(time.RFC3339),
			"expired":       now.Add(10 * 24 * time.Hour).Format(time.RFC3339),
			"use_siwc":      true,
			"siwc": map[string]any{
				"client_id":          "client-1",
				"access_token":       "siwc-tok",
				"refresh_token":      "siwc-rt",
				"last_refresh":       now.Add(-2 * 24 * time.Hour).Format(time.RFC3339),
				"expires_at":         now.Add(10 * 24 * time.Hour).Format(time.RFC3339),
				"refresh_expires_at": now.Add(12 * time.Hour).Format(time.RFC3339),
			},
		},
	}
	if _, has, need := CodexSIWCNeedsRefresh(siwc, now); !has || !need {
		t.Fatalf("CodexSIWCNeedsRefresh = (has=%v, need=%v), want (true, true) before siwc refresh_expires_at", has, need)
	}

	earliest := now.Add(2 * time.Hour)
	siwc.Metadata["siwc"].(map[string]any)["earliest_refresh_at"] = earliest.Format(time.RFC3339)
	due, has, need := CodexSIWCNeedsRefresh(siwc, now)
	if !has || need || !due.Equal(earliest) {
		t.Fatalf("CodexSIWCNeedsRefresh with earliest_refresh_at = (due=%v, has=%v, need=%v), want (%v, true, false)", due, has, need, earliest)
	}
}

func TestAntigravityLazyModeRefreshesBeforeRefreshTokenExpiry(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	m := NewManager(nil, nil, nil)
	cfg := &config.Config{}
	cfg.Antigravity.RefreshMode = "lazy"
	m.SetConfig(cfg)

	// In lazy mode with refresh_token and last_refresh, keepalive schedules at last_refresh + AntigravityMaxRefreshInterval.
	a := &Auth{
		ID:       "ag-lazy-keepalive",
		Provider: "antigravity",
		Status:   StatusActive,
		Metadata: map[string]any{
			"type":          "antigravity",
			"access_token":  "tok",
			"refresh_token": "rt",
			"last_refresh":  now.Add(-AntigravityMaxRefreshInterval).Format(time.RFC3339),
			"expired":       now.Add(30 * time.Minute).Format(time.RFC3339),
		},
	}
	m.auths[a.ID] = a
	next, scheduled := m.nextRefreshCheckAt(now, a, time.Minute)
	if !scheduled || !next.Equal(now) {
		t.Fatalf("lazy Antigravity keepalive schedule = (%v, %v), want (%v, true)", next, scheduled, now)
	}
	if !m.shouldRefresh(a, now) {
		t.Fatal("lazy Antigravity credential at keepalive ceiling should refresh")
	}
	if m.skipLazyBackgroundRefreshAt(a, now) {
		t.Fatal("skipLazyBackgroundRefreshAt blocked due refresh-token keepalive")
	}
	if job := m.markRefreshPending(nil, a.ID, a.RegistrationEpoch, now); job == nil {
		t.Fatal("markRefreshPending rejected due lazy keepalive job")
	}

	// Explicit refresh_expires_at within 24h lead schedules immediately (normal 7d refresh token lifetime).
	b := &Auth{
		ID:       "ag-lazy-rt-expiring",
		Provider: "antigravity",
		Status:   StatusActive,
		Metadata: map[string]any{
			"type":               "antigravity",
			"access_token":       "tok",
			"refresh_token":      "rt",
			"last_refresh":       now.Add(-5 * 24 * time.Hour).Format(time.RFC3339),
			"expired":            now.Add(30 * time.Minute).Format(time.RFC3339),
			"refresh_expires_at": now.Add(12 * time.Hour).Format(time.RFC3339),
		},
	}
	if !m.shouldRefresh(b, now) {
		t.Fatal("lazy Antigravity credential should refresh before refresh_expires_at")
	}
	if m.skipLazyBackgroundRefreshAt(b, now) {
		t.Fatal("skipLazyBackgroundRefreshAt blocked credential with expiring refresh_expires_at")
	}
}
