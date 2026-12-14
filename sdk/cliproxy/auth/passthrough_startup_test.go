package auth

import (
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/antigravityrelay"
)

func TestPreferUnexhaustedPassthroughControlPlaneAuthsAvoidsFullyExhaustedAccount(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	antigravityrelay.ResetQuotaForTest()
	t.Cleanup(antigravityrelay.ResetQuotaForTest)

	// Account A (like 7f5ef7be): BOTH Claude and Gemini buckets are exhausted.
	bothExhaustedBody := []byte(`{
		"groups": [
			{"displayName": "Claude", "buckets": [{"bucketId": "claude", "remainingFraction": 0, "resetTime": "2026-12-15T12:00:00Z"}]},
			{"displayName": "Gemini", "buckets": [{"bucketId": "gemini", "remainingFraction": 0, "resetTime": "2026-12-15T12:00:00Z"}]}
		]
	}`)
	if !antigravityrelay.CaptureQuota("ag-both-exhausted", antigravityrelay.MethodRetrieveUserQuotaSummary, bothExhaustedBody) {
		t.Fatal("failed to capture both-exhausted quota")
	}

	// Account B (like c6ea923b): Claude is exhausted, Gemini still has 80% quota.
	partialBody := []byte(`{
		"groups": [
			{"displayName": "Claude", "buckets": [{"bucketId": "claude", "remainingFraction": 0, "resetTime": "2026-12-15T12:00:00Z"}]},
			{"displayName": "Gemini", "buckets": [{"bucketId": "gemini", "remainingFraction": 0.8, "resetTime": "2026-12-15T12:00:00Z"}]}
		]
	}`)
	if !antigravityrelay.CaptureQuota("ag-gemini-available", antigravityrelay.MethodRetrieveUserQuotaSummary, partialBody) {
		t.Fatal("failed to capture partial quota")
	}

	authA := &Auth{
		ID:       "ag-both-exhausted",
		Provider: "antigravity",
		ModelStates: map[string]*ModelState{
			"claude-opus-5-5-high": {Quota: QuotaState{Exceeded: true, NextRecoverAt: now.Add(time.Hour)}},
			"gemini-4-neon-xhigh":  {Quota: QuotaState{Exceeded: true, NextRecoverAt: now.Add(time.Hour)}},
		},
	}
	authB := &Auth{
		ID:       "ag-gemini-available",
		Provider: "antigravity",
		ModelStates: map[string]*ModelState{
			"claude-opus-5-5-high": {Quota: QuotaState{Exceeded: true, NextRecoverAt: now.Add(time.Hour)}},
		},
	}

	got := preferUnexhaustedPassthroughControlPlaneAuths([]*Auth{authA, authB}, now)
	if len(got) != 1 || got[0].ID != "ag-gemini-available" {
		ids := make([]string, 0, len(got))
		for _, a := range got {
			ids = append(ids, a.ID)
		}
		t.Fatalf("preferUnexhaustedPassthroughControlPlaneAuths() = %v, want [ag-gemini-available]", ids)
	}
}
