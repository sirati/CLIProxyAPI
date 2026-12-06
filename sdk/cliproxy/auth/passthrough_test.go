package auth

import (
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/antigravityrelay"
)

// While the relay is on, the proactive refresh loop leaves Antigravity
// credentials alone; they refresh only when a relayed call needs a token.
func TestAntigravityRelayOwnsTheRefreshOfAntigravityCredentials(t *testing.T) {
	m := NewManager(nil, nil, nil)
	now := time.Now()
	antigravity := &Auth{ID: "ag", Provider: "antigravity", Metadata: map[string]any{
		"access_token": "a", "refresh_token": "r", "expired": now.Add(time.Minute).Format(time.RFC3339),
	}}
	t.Cleanup(func() { antigravityrelay.Configure(antigravityrelay.Settings{}) })

	if _, scheduled := m.nextRefreshCheckAt(now, antigravity, time.Minute); !scheduled {
		t.Fatal("an expiring Antigravity credential is not scheduled while the relay is off")
	}
	antigravityrelay.Configure(antigravityrelay.Settings{Enabled: true})
	if _, scheduled := m.nextRefreshCheckAt(now, antigravity, time.Minute); scheduled {
		t.Fatal("an Antigravity credential is scheduled for proactive refresh while the relay is on")
	}
}

// While the relay is on, idle Antigravity credentials do not auto-refresh, so
// an expired access token with a valid refresh token must stay selectable for
// on-demand refresh during execution.
func TestAntigravityRelayExpiredTokenRemainsSelectableForOnDemandRefresh(t *testing.T) {
	now := time.Now()
	expiredAt := now.Add(-24 * time.Hour).Format(time.RFC3339)
	t.Cleanup(func() { antigravityrelay.Configure(antigravityrelay.Settings{}) })

	cred := &Auth{ID: "ag-expired", Provider: "antigravity", Status: StatusActive, Metadata: map[string]any{
		"access_token": "old-token", "refresh_token": "rt-valid", "expired": expiredAt,
	}}
	if blocked, _, _ := isAuthBlockedForModel(cred, "gemini-3-flash", now); !blocked {
		t.Fatal("expired credential should be blocked when relay is disabled")
	}

	antigravityrelay.Configure(antigravityrelay.Settings{Enabled: true})
	if blocked, reason, _ := isAuthBlockedForModel(cred, "gemini-3-flash", now); blocked {
		t.Fatalf("expired relay credential with refresh_token blocked (reason=%v), want selectable", reason)
	}
	if isAuthBlockedByQuotaOrAuthForModel(cred, "gemini-3-flash", now) {
		t.Fatal("expired relay credential with refresh_token blocked for session affinity, want selectable")
	}

	noRefresh := cred.Clone()
	delete(noRefresh.Metadata, "refresh_token")
	if blocked, _, _ := isAuthBlockedForModel(noRefresh, "gemini-3-flash", now); !blocked {
		t.Fatal("expired relay credential without refresh_token should remain blocked")
	}

	requiresSignIn := cred.Clone()
	requiresSignIn.RequiresSignIn = true
	if blocked, _, _ := isAuthBlockedForModel(requiresSignIn, "gemini-3-flash", now); !blocked {
		t.Fatal("relay credential requiring sign-in should remain blocked")
	}

	rejected := cred.Clone()
	rejected.RejectedAccessToken = "old-token"
	if blocked, _, _ := isAuthBlockedForModel(rejected, "gemini-3-flash", now); !blocked {
		t.Fatal("relay credential with rejected active access token should remain blocked")
	}
}
