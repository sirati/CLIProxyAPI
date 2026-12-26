package auth

import (
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/antigravityrelay"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

func TestLiveRoutingSnapshot_ClaudeCohortFableAndSessions(t *testing.T) {
	now := time.Date(2026, 12, 26, 18, 0, 0, 0, time.UTC)

	cw := NewClaudeWeeklyResetFirstSelector(&RoundRobinSelector{})
	cw.nowFunc = func() time.Time { return now }
	subagents := true
	aff := NewSessionAffinitySelectorWithConfig(SessionAffinityConfig{
		Fallback:         cw,
		TTL:              time.Hour,
		SubagentAffinity: &subagents,
		RebindOn:         SessionAffinityRebindOnQuota,
	})
	defer aff.Stop()
	aff.cache.nowFunc = func() time.Time { return now }

	mgr := NewManager(nil, aff, nil)
	cfg := &config.Config{
		RequestRetry: 3,
		Routing: config.RoutingConfig{
			Strategy:                 "round-robin",
			ClaudeWeeklyResetFirst:   true,
			SessionAffinity:          true,
			SessionAffinityTTL:       "1h",
			SessionAffinitySubagents: &subagents,
			SessionAffinityRebindOn:  SessionAffinityRebindOnQuota,
			ClaudeWeeklyStarter:      "claude-haiku-4-5",
		},
	}
	mgr.runtimeConfig.Store(cfg)

	makeClaudeAuth := func(id, email string, weeklyReset, fiveReset time.Time, weeklyUsed, fiveUsed string, fableUsed string) *Auth {
		signals := map[string]string{
			"anthropic-ratelimit-unified-7d-reset":       strconv.FormatInt(weeklyReset.Unix(), 10),
			"anthropic-ratelimit-unified-7d-utilization": weeklyUsed,
			"anthropic-ratelimit-unified-7d-status":      "allowed",
		}
		if !fiveReset.IsZero() {
			signals["anthropic-ratelimit-unified-5h-reset"] = strconv.FormatInt(fiveReset.Unix(), 10)
			signals["anthropic-ratelimit-unified-5h-utilization"] = fiveUsed
			signals["anthropic-ratelimit-unified-5h-status"] = "allowed"
		}
		if fableUsed != "" {
			signals["anthropic-ratelimit-unified-7d_oi-reset"] = strconv.FormatInt(weeklyReset.Unix(), 10)
			signals["anthropic-ratelimit-unified-7d_oi-utilization"] = fableUsed
			signals["anthropic-ratelimit-unified-7d_oi-status"] = "allowed"
		}
		return &Auth{
			ID:       id,
			FileName: id,
			Provider: "claude",
			Status:   StatusActive,
			Metadata: map[string]any{"email": email},
			Quota: QuotaState{
				ObservedAt: now.Add(-2 * time.Minute),
				Signals:    signals,
			},
		}
	}

	// auth-soon: resets in 6h, 5h running calmly -> should win #1 Next.
	authSoon := makeClaudeAuth("claude-soon.json", "soon@example.com", now.Add(6*time.Hour), now.Add(3*time.Hour), "0.50", "0.20", "")
	// auth-peer: resets in 12h (inside 12h cohort, delta=6h), no 5h limit -> cohort #2.
	authPeer := makeClaudeAuth("claude-peer.json", "peer@example.com", now.Add(12*time.Hour), time.Time{}, "0.20", "", "")
	// auth-late: resets in 30h (delta=24h > 12h) -> deferred_cohort.
	authLate := makeClaudeAuth("claude-late.json", "late@example.com", now.Add(30*time.Hour), now.Add(4*time.Hour), "0.10", "0.10", "")
	// auth-fable: weekly left 0.40 <= fableLeft(0.80)/2 + 0.05 -> fable_reserved for non-Fable models.
	authFable := makeClaudeAuth("claude-fable.json", "fable@example.com", now.Add(4*time.Hour), now.Add(4*time.Hour), "0.60", "0.10", "0.20")

	ctx := context.Background()
	reg := registry.GetGlobalRegistry()
	for _, a := range []*Auth{authSoon, authPeer, authLate, authFable} {
		if _, err := mgr.Register(ctx, a); err != nil {
			t.Fatalf("register %s: %v", a.ID, err)
		}
		reg.RegisterClient(a.ID, "claude", []*registry.ModelInfo{
			{ID: "claude-sonnet-4-6"},
			{ID: "claude-fable-5-2"},
		})
	}
	defer func() {
		for _, a := range []*Auth{authSoon, authPeer, authLate, authFable} {
			reg.UnregisterClient(a.ID)
		}
	}()

	// Bind 2 sticky sessions onto authPeer using the real session-binding path.
	aff.cache.setSessionAliases(authPeer.ID, "claude", "header:sess-1", "claude|header:sess-1")
	aff.cache.setSessionAliases(authPeer.ID, "claude", "header:sess-2", "claude|header:sess-2")

	// Snapshot must match selector Pick without mutating pendingPicks.
	snap := mgr.LiveRoutingSnapshot(ctx, "claude-sonnet-4-6", now)
	if !snap.Policy.ClaudeWeeklyResetFirst {
		t.Fatalf("expected claude_weekly_reset_first=true")
	}
	if snap.Policy.SessionAffinityRebindOn != SessionAffinityRebindOnQuota {
		t.Fatalf("expected rebind_on=quota, got %q", snap.Policy.SessionAffinityRebindOn)
	}
	if snap.SessionAffinity.TotalActive != 2 {
		t.Fatalf("expected 2 active sessions, got %d", snap.SessionAffinity.TotalActive)
	}
	if snap.ModelRoute == nil {
		t.Fatalf("expected non-nil model_route")
	}
	if snap.ModelRoute.SchedulerMode != "weekly_5h_paced" {
		t.Fatalf("expected weekly_5h_paced, got %q", snap.ModelRoute.SchedulerMode)
	}
	if snap.ModelRoute.NextAuthID != authSoon.ID {
		t.Fatalf("expected NextAuthID=%s, got %s", authSoon.ID, snap.ModelRoute.NextAuthID)
	}

	byID := make(map[string]LiveRoutingMember)
	for _, m := range snap.ModelRoute.Members {
		byID[m.AuthID] = m
	}
	if byID[authSoon.ID].State != "next" || byID[authSoon.ID].Rank != 1 {
		t.Fatalf("expected authSoon state=next rank=1, got %+v", byID[authSoon.ID])
	}
	if byID[authSoon.ID].SharePercent != nil {
		t.Fatalf("expected nil share_percent under weekly_5h_paced, got %v", *byID[authSoon.ID].SharePercent)
	}
	if byID[authPeer.ID].State != "cohort" || byID[authPeer.ID].Rank != 2 || byID[authPeer.ID].ActiveSessions != 2 {
		t.Fatalf("expected authPeer state=cohort rank=2 sessions=2, got %+v", byID[authPeer.ID])
	}
	if byID[authPeer.ID].Quota == nil || byID[authPeer.ID].Quota.HasFiveHour {
		t.Fatalf("expected authPeer has_five_hour=false, got %+v", byID[authPeer.ID].Quota)
	}
	if byID[authLate.ID].State != "deferred_cohort" {
		t.Fatalf("expected authLate deferred_cohort, got %+v", byID[authLate.ID])
	}
	if byID[authFable.ID].State != "fable_reserved" {
		t.Fatalf("expected authFable fable_reserved for sonnet, got %+v", byID[authFable.ID])
	}

	// Verify Pick agrees with NextAuthID and inspection did not inject pending picks,
	// committed picks, or deficit mutations.
	if st, ok := cw.ensureTracker().states[quotaBucketKey{provider: "claude", authID: authSoon.ID, bucket: "default"}]; ok {
		if len(st.pendingPicks) > 0 || len(st.committedPicks) > 0 || st.deficit != 0 {
			t.Fatalf("expected zero tracker mutations after read-only snapshot, got pending=%d committed=%d deficit=%v", len(st.pendingPicks), len(st.committedPicks), st.deficit)
		}
	}
	if byID[authSoon.ID].Quota == nil || byID[authSoon.ID].Quota.EffectiveFiveHourRem == nil || byID[authSoon.ID].Quota.ObservedBurnRatePerHour == nil || byID[authSoon.ID].Quota.EffectiveActiveSessions == nil {
		t.Fatalf("expected extended sticky breakdown fields on 5h member quota, got %+v", byID[authSoon.ID].Quota)
	}
	picked, errPick := cw.Pick(ctx, "claude", "claude-sonnet-4-6", cliproxyexecutor.Options{}, []*Auth{authSoon, authPeer, authLate, authFable})
	if errPick != nil || picked == nil || picked.ID != snap.ModelRoute.NextAuthID {
		t.Fatalf("selector Pick=%v err=%v disagreed with snapshot NextAuthID=%s", picked, errPick, snap.ModelRoute.NextAuthID)
	}

	// For a Fable model, authFable is NO LONGER reserved and wins (resets in 4h < 6h).
	fableSnap := mgr.LiveRoutingSnapshot(ctx, "claude-fable-5-2", now)
	if fableSnap.ModelRoute == nil || fableSnap.ModelRoute.NextAuthID != authFable.ID {
		t.Fatalf("expected authFable to win for Fable model, got %+v", fableSnap.ModelRoute)
	}
}

func TestLiveRoutingSnapshot_AntigravitySeparateBucketsAndFreeTier(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	antigravityrelay.ResetQuotaForTest()
	antigravityrelay.ResetIsolationForTest()
	t.Cleanup(func() {
		antigravityrelay.ResetQuotaForTest()
		antigravityrelay.ResetIsolationForTest()
	})

	cw := NewClaudeWeeklyResetFirstSelector(&RoundRobinSelector{})
	cw.nowFunc = func() time.Time { return now }
	mgr := NewManager(nil, cw, nil)

	paidA := &Auth{ID: "agy-paid-a.json", FileName: "agy-paid-a.json", Provider: "antigravity", Status: StatusActive, Metadata: map[string]any{"email": "a@example.com"}}
	paidB := &Auth{ID: "agy-paid-b.json", FileName: "agy-paid-b.json", Provider: "antigravity", Status: StatusActive, Metadata: map[string]any{"email": "b@example.com"}}
	freeC := &Auth{ID: "agy-free-c.json", FileName: "agy-free-c.json", Provider: "antigravity", Status: StatusActive, Metadata: map[string]any{"email": "free@example.com"}}

	ctx := context.Background()
	for _, a := range []*Auth{paidA, paidB, freeC} {
		if _, err := mgr.Register(ctx, a); err != nil {
			t.Fatalf("register %s: %v", a.ID, err)
		}
	}

	t6 := now.Add(6 * time.Hour).Format(time.RFC3339)
	t24 := now.Add(24 * time.Hour).Format(time.RFC3339)
	t5h := now.Add(4 * time.Hour).Format(time.RFC3339)

	// paidA: pro tier, gemini resets soon (6h) and 3p late (24h).
	antigravityrelay.CaptureQuota(paidA.ID, antigravityrelay.MethodLoadCodeAssist, []byte(`{"currentTier":{"id":"g1-pro-tier"}}`))
	antigravityrelay.CaptureQuota(paidA.ID, antigravityrelay.MethodFetchAvailableModels, []byte(`{"models":{"gemini-4-neon":{"quotaInfo":{"remainingFraction":0.5}},"claude-sonnet-4-6":{"quotaInfo":{"remainingFraction":0.5}},"gemini-3-flash":{"quotaInfo":{"remainingFraction":0.5}}}}`))
	antigravityrelay.CaptureQuota(paidA.ID, antigravityrelay.MethodRetrieveUserQuotaSummary, []byte(
		`{"groups":[{"displayName":"Gemini","buckets":[{"bucketId":"gemini-weekly","remainingFraction":0.5,"resetTime":"`+t6+`"},{"bucketId":"gemini-5h","remainingFraction":0.5,"resetTime":"`+t5h+`"}]},{"displayName":"3P","buckets":[{"bucketId":"3p-weekly","remainingFraction":0.5,"resetTime":"`+t24+`"},{"bucketId":"3p-5h","remainingFraction":0.5,"resetTime":"`+t5h+`"}]}]}`,
	))

	// paidB: pro tier, 3p resets soon (6h) and gemini late (24h).
	antigravityrelay.CaptureQuota(paidB.ID, antigravityrelay.MethodLoadCodeAssist, []byte(`{"currentTier":{"id":"g1-pro-tier"}}`))
	antigravityrelay.CaptureQuota(paidB.ID, antigravityrelay.MethodFetchAvailableModels, []byte(`{"models":{"gemini-4-neon":{"quotaInfo":{"remainingFraction":0.5}},"claude-sonnet-4-6":{"quotaInfo":{"remainingFraction":0.5}},"gemini-3-flash":{"quotaInfo":{"remainingFraction":0.5}}}}`))
	antigravityrelay.CaptureQuota(paidB.ID, antigravityrelay.MethodRetrieveUserQuotaSummary, []byte(
		`{"groups":[{"displayName":"Gemini","buckets":[{"bucketId":"gemini-weekly","remainingFraction":0.5,"resetTime":"`+t24+`"},{"bucketId":"gemini-5h","remainingFraction":0.5,"resetTime":"`+t5h+`"}]},{"displayName":"3P","buckets":[{"bucketId":"3p-weekly","remainingFraction":0.5,"resetTime":"`+t6+`"},{"bucketId":"3p-5h","remainingFraction":0.5,"resetTime":"`+t5h+`"}]}]}`,
	))

	// freeC: free tier, supports gemini-3-flash only.
	antigravityrelay.CaptureQuota(freeC.ID, antigravityrelay.MethodLoadCodeAssist, []byte(`{"currentTier":{"id":"free-tier"}}`))
	antigravityrelay.CaptureQuota(freeC.ID, antigravityrelay.MethodFetchAvailableModels, []byte(`{"models":{"gemini-3-flash":{"quotaInfo":{"remainingFraction":1.0}}}}`))
	antigravityrelay.CaptureQuota(freeC.ID, antigravityrelay.MethodRetrieveUserQuotaSummary, []byte(
		`{"groups":[{"displayName":"Gemini","buckets":[{"bucketId":"gemini-weekly","remainingFraction":1.0,"resetTime":"`+t24+`"}]}]}`,
	))

	snap := mgr.LiveRoutingSnapshot(ctx, "", now)
	poolsByID := make(map[string]LiveRoutingPool)
	for _, p := range snap.Pools {
		poolsByID[p.ID] = p
	}
	if poolsByID["antigravity:gemini"].NextAuthID != paidA.ID {
		t.Fatalf("expected antigravity:gemini winner=%s, got %s", paidA.ID, poolsByID["antigravity:gemini"].NextAuthID)
	}
	if poolsByID["antigravity:3p"].NextAuthID != paidB.ID {
		t.Fatalf("expected antigravity:3p winner=%s, got %s", paidB.ID, poolsByID["antigravity:3p"].NextAuthID)
	}

	// Model route for gemini-3-flash prefers freeC over paidA/paidB.
	flashSnap := mgr.LiveRoutingSnapshot(ctx, "gemini-3-flash", now)
	if flashSnap.ModelRoute == nil || !flashSnap.ModelRoute.FreeTierPreferred || flashSnap.ModelRoute.NextAuthID != freeC.ID {
		t.Fatalf("expected free-tier preference selecting %s for gemini-3-flash, got %+v", freeC.ID, flashSnap.ModelRoute)
	}
}
