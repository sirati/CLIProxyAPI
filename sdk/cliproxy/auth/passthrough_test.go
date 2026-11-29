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
