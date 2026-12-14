package auth

import (
	"testing"
	"time"
)

func TestApplyAntigravityGrantPersistsRefreshExpiresAt(t *testing.T) {
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	meta := map[string]any{}
	ApplyAntigravityGrant(meta, &AntigravityGrant{
		AccessToken:           "acc-1",
		RefreshToken:          "rt-1",
		ExpiresIn:             3600,
		RefreshTokenExpiresIn: 7 * 24 * 3600,
		RequestedAt:           now,
	})
	want := now.Add(7 * 24 * time.Hour).Format(time.RFC3339)
	if got, _ := meta["refresh_expires_at"].(string); got != want {
		t.Fatalf("refresh_expires_at = %q, want %q", got, want)
	}

	// Rotating the refresh token without refresh_token_expires_in clears stale expiry.
	ApplyAntigravityGrant(meta, &AntigravityGrant{
		AccessToken:  "acc-2",
		RefreshToken: "rt-2",
		ExpiresIn:    3600,
		RequestedAt:  now.Add(time.Hour),
	})
	if _, exists := meta["refresh_expires_at"]; exists {
		t.Fatalf("stale refresh_expires_at survived refresh token rotation: %v", meta["refresh_expires_at"])
	}
}
