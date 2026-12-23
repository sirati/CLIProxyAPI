package auth

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/antigravityrelay"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

func TestResolvePreferredAuthID_MatchesByIDFileNameIndexEmailSkipsDisabledAndProviderScope(t *testing.T) {
	ctx := context.Background()
	m := NewManager(nil, nil, nil)

	aClaude, err := m.Register(WithSkipPersist(ctx), &Auth{
		ID:       "claude-auth-1",
		FileName: "claude-work.json",
		Provider: "claude",
		Status:   StatusActive,
		Metadata: map[string]any{"email": "shared@example.com"},
	})
	if err != nil {
		t.Fatalf("register claude: %v", err)
	}
	aCodex, err := m.Register(WithSkipPersist(ctx), &Auth{
		ID:       "codex-auth-1",
		FileName: "codex-work.json",
		Provider: "codex",
		Status:   StatusActive,
		Metadata: map[string]any{"email": "shared@example.com"},
	})
	if err != nil {
		t.Fatalf("register codex: %v", err)
	}
	aAG, err := m.Register(WithSkipPersist(ctx), &Auth{
		ID:       "ag-auth-1",
		FileName: "antigravity-user.json",
		Provider: "antigravity",
		Status:   StatusActive,
		Metadata: map[string]any{"email": "AG-User@Example.com", "account_id": "acct-42"},
	})
	if err != nil {
		t.Fatalf("register ag: %v", err)
	}
	if _, err := m.Register(WithSkipPersist(ctx), &Auth{
		ID:       "ag-disabled",
		FileName: "antigravity-disabled.json",
		Provider: "antigravity",
		Status:   StatusDisabled,
		Disabled: true,
		Metadata: map[string]any{"email": "disabled@example.com"},
	}); err != nil {
		t.Fatalf("register disabled ag: %v", err)
	}

	agIndex := aAG.EnsureIndex()
	cases := []struct {
		name      string
		want      string
		providers []string
		wantID    string
		wantOK    bool
	}{
		{name: "exact ID", want: "ag-auth-1", providers: []string{"antigravity"}, wantID: "ag-auth-1", wantOK: true},
		{name: "file name", want: "antigravity-user.json", providers: []string{"antigravity"}, wantID: "ag-auth-1", wantOK: true},
		{name: "auth index", want: agIndex, providers: []string{"antigravity"}, wantID: "ag-auth-1", wantOK: true},
		{name: "case-insensitive email", want: "ag-user@example.com", providers: []string{"antigravity"}, wantID: "ag-auth-1", wantOK: true},
		{name: "account_id", want: "ACCT-42", providers: []string{"antigravity"}, wantID: "ag-auth-1", wantOK: true},
		{name: "shared email scoped to claude", want: "SHARED@EXAMPLE.COM", providers: []string{"claude"}, wantID: aClaude.ID, wantOK: true},
		{name: "shared email scoped to codex", want: "shared@example.com", providers: []string{"codex"}, wantID: aCodex.ID, wantOK: true},
		{name: "wrong provider returns false", want: "claude-auth-1", providers: []string{"codex"}, wantID: "", wantOK: false},
		{name: "disabled skipped for soft preference", want: "ag-disabled", providers: []string{"antigravity"}, wantID: "", wantOK: false},
		{name: "unknown returns false", want: "does-not-exist", providers: []string{"antigravity"}, wantID: "", wantOK: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := m.ResolvePreferredAuthID(ctx, tc.want, tc.providers...)
			if ok != tc.wantOK || got != tc.wantID {
				t.Fatalf("ResolvePreferredAuthID(%q, %v) = (%q, %v), want (%q, %v)", tc.want, tc.providers, got, ok, tc.wantID, tc.wantOK)
			}
		})
	}

	// Peer scope filters out disallowed credentials.
	scopedCtx := WithPeerScope(ctx, &PeerScope{AllowedAuthIDs: map[string]struct{}{"claude-auth-1": {}}})
	if got, ok := m.ResolvePreferredAuthID(scopedCtx, "ag-auth-1", "antigravity"); ok || got != "" {
		t.Fatalf("peer-scoped ResolvePreferredAuthID(ag-auth-1) = (%q, %v), want empty/false", got, ok)
	}
	if got, ok := m.ResolvePreferredAuthID(scopedCtx, "shared@example.com", "claude"); !ok || got != "claude-auth-1" {
		t.Fatalf("peer-scoped ResolvePreferredAuthID(claude) = (%q, %v), want claude-auth-1", got, ok)
	}
}

func TestSoftAccountAffinity_SelectorsPreferHealthyAndFallbackOnCooldownQuotaOrUnknown(t *testing.T) {
	antigravityrelay.ResetQuotaForTest()
	antigravityrelay.ResetIsolationForTest()
	t.Cleanup(func() {
		antigravityrelay.ResetQuotaForTest()
		antigravityrelay.ResetIsolationForTest()
	})

	now := time.Now().UTC()
	ag1 := &Auth{ID: "ag-1", Provider: "antigravity", Status: StatusActive, Attributes: map[string]string{"priority": "10"}}
	ag2 := &Auth{ID: "ag-2", Provider: "antigravity", Status: StatusActive, Attributes: map[string]string{"priority": "0"}}

	// 1. SessionAffinitySelector with ClaudeWeeklyResetFirstSelector fallback:
	// ag-1 has higher priority AND sooner weekly reset, yet healthy preferred ag-2 wins on cold fork.
	antigravityrelay.CaptureQuota(ag1.ID, "getQuotaSummary", []byte(`{"groups":[{"buckets":[{"bucketId":"3p-weekly","remainingFraction":0.8,"resetTime":"`+now.Add(1*time.Hour).Format(time.RFC3339)+`"}]}]}`))
	antigravityrelay.CaptureQuota(ag2.ID, "getQuotaSummary", []byte(`{"groups":[{"buckets":[{"bucketId":"3p-weekly","remainingFraction":0.8,"resetTime":"`+now.Add(48*time.Hour).Format(time.RFC3339)+`"}]}]}`))

	selector := NewSessionAffinitySelectorWithConfig(SessionAffinityConfig{
		Fallback: NewClaudeWeeklyResetFirstSelector(&RoundRobinSelector{}),
		TTL:      time.Hour,
	})
	defer selector.Stop()

	// Startup control-plane call on fork-1 binds to preferred ag-2.
	fork1Headers := http.Header{"X-Session-Id": []string{"agy-relay:s:fork-1"}}
	startupOpts := cliproxyexecutor.Options{
		Headers:     fork1Headers,
		Metadata:    map[string]any{cliproxyexecutor.PreferredAuthMetadataKey: "ag-2"},
		Passthrough: &cliproxyexecutor.PassthroughRequest{API: antigravityrelay.APICloudCode, Call: "loadCodeAssist"},
	}
	pickedStartup, err := selector.Pick(context.Background(), "antigravity", "", startupOpts, []*Auth{ag1, ag2})
	if err != nil || pickedStartup == nil || pickedStartup.ID != "ag-2" {
		t.Fatalf("startup preferred Pick = (%v, %v), want ag-2", pickedStartup, err)
	}

	// First generate turn on fork-1 MUST keep preferred ag-2 instead of pre-generation weekly-reset rebinding to ag-1.
	genOpts := cliproxyexecutor.Options{
		Headers:     fork1Headers,
		Metadata:    map[string]any{cliproxyexecutor.PreferredAuthMetadataKey: "ag-2"},
		Passthrough: &cliproxyexecutor.PassthroughRequest{API: antigravityrelay.APICloudCode, Call: "generateContent"},
	}
	pickedGen, err := selector.Pick(context.Background(), "antigravity", "claude-opus-5-5", genOpts, []*Auth{ag1, ag2})
	if err != nil || pickedGen == nil || pickedGen.ID != "ag-2" {
		t.Fatalf("turn 1 preferred Pick = (%v, %v), want ag-2 (no weekly-reset yank)", pickedGen, err)
	}

	// 2. When preferred ag-2 is cooling down on cold fork-2, soft affinity falls back cleanly to healthy ag-1.
	ag2Cooling := ag2.Clone()
	ag2Cooling.ModelStates = map[string]*ModelState{
		"claude-opus-5-5": {
			Status:         StatusActive,
			Unavailable:    true,
			NextRetryAfter: now.Add(10 * time.Minute),
			Quota:          QuotaState{Exceeded: true, NextRecoverAt: now.Add(10 * time.Minute)},
		},
	}
	fork2Headers := http.Header{"X-Session-Id": []string{"agy-relay:s:fork-2"}}
	fork2Opts := cliproxyexecutor.Options{
		Headers:     fork2Headers,
		Metadata:    map[string]any{cliproxyexecutor.PreferredAuthMetadataKey: "ag-2"},
		Passthrough: &cliproxyexecutor.PassthroughRequest{API: antigravityrelay.APICloudCode, Call: "generateContent"},
	}
	pickedFallback, err := selector.Pick(context.Background(), "antigravity", "claude-opus-5-5", fork2Opts, []*Auth{ag1, ag2Cooling})
	if err != nil || pickedFallback == nil || pickedFallback.ID != "ag-1" {
		t.Fatalf("cooling preferred fallback Pick = (%v, %v), want ag-1", pickedFallback, err)
	}

	// 3. Once fork-2 switched over and bound to ag-1, subsequent turns stay on ag-1 even after ag-2 recovers (no mid-session flapping).
	pickedStable, err := selector.Pick(context.Background(), "antigravity", "claude-opus-5-5", fork2Opts, []*Auth{ag1, ag2})
	if err != nil || pickedStable == nil || pickedStable.ID != "ag-1" {
		t.Fatalf("post-switchover stability Pick = (%v, %v), want ag-1", pickedStable, err)
	}

	// 4. When preferred ag-2 has an exhausted weekly quota bucket on cold fork-3, soft affinity falls back to ag-1.
	antigravityrelay.CaptureQuota(ag2.ID, "fetchAvailableModels", []byte(`{"models":{"claude-opus-5-5":{"quotaInfo":{"remainingFraction":0,"resetTime":"`+now.Add(48*time.Hour).Format(time.RFC3339)+`"}}}}`))
	fork3Opts := cliproxyexecutor.Options{
		Headers:     http.Header{"X-Session-Id": []string{"agy-relay:s:fork-3"}},
		Metadata:    map[string]any{cliproxyexecutor.PreferredAuthMetadataKey: "ag-2"},
		Passthrough: &cliproxyexecutor.PassthroughRequest{API: antigravityrelay.APICloudCode, Call: "generateContent"},
	}
	pickedExhausted, err := selector.Pick(context.Background(), "antigravity", "claude-opus-5-5", fork3Opts, []*Auth{ag1, ag2})
	if err != nil || pickedExhausted == nil || pickedExhausted.ID != "ag-1" {
		t.Fatalf("exhausted weekly quota fallback Pick = (%v, %v), want ag-1", pickedExhausted, err)
	}
	antigravityrelay.ResetQuotaForTest()

	// 5. Bare RoundRobinSelector, FillFirstSelector, WeightedRoundRobinSelector, and ClaudeWeeklyResetFirstSelector
	// all prefer healthy lower-priority preferred auth, and fall back to highest-priority tier when unavailable/unknown.
	for _, tc := range []struct {
		name string
		sel  Selector
	}{
		{name: "round-robin", sel: &RoundRobinSelector{}},
		{name: "fill-first", sel: &FillFirstSelector{}},
		{name: "weighted-round-robin", sel: &WeightedRoundRobinSelector{}},
		{name: "claude-weekly-reset-first", sel: NewClaudeWeeklyResetFirstSelector(&FillFirstSelector{})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prefOpts := cliproxyexecutor.Options{Metadata: map[string]any{cliproxyexecutor.PreferredAuthMetadataKey: "ag-2"}}
			got, err := tc.sel.Pick(context.Background(), "antigravity", "claude-opus-5-5", prefOpts, []*Auth{ag1, ag2})
			if err != nil || got == nil || got.ID != "ag-2" {
				t.Fatalf("%s preferred Pick = (%v, %v), want ag-2", tc.name, got, err)
			}
			// When preferred is cooling, fallback respects priority tier (picks ag-1).
			gotCool, err := tc.sel.Pick(context.Background(), "antigravity", "claude-opus-5-5", prefOpts, []*Auth{ag1, ag2Cooling})
			if err != nil || gotCool == nil || gotCool.ID != "ag-1" {
				t.Fatalf("%s cooling fallback Pick = (%v, %v), want ag-1", tc.name, gotCool, err)
			}
			// When preferred is unknown, fallback respects priority tier (picks ag-1).
			unknownOpts := cliproxyexecutor.Options{Metadata: map[string]any{cliproxyexecutor.PreferredAuthMetadataKey: "unknown"}}
			gotUnk, err := tc.sel.Pick(context.Background(), "antigravity", "claude-opus-5-5", unknownOpts, []*Auth{ag1, ag2})
			if err != nil || gotUnk == nil || gotUnk.ID != "ag-1" {
				t.Fatalf("%s unknown fallback Pick = (%v, %v), want ag-1", tc.name, gotUnk, err)
			}
		})
	}
}
