package auth

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/antigravityrelay"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/riskguard"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

func TestEvaluateRouteAvailability_AntigravityBudgetsFreeTierSwitchoverAndQuarantine(t *testing.T) {
	antigravityrelay.ResetQuotaForTest()
	t.Cleanup(antigravityrelay.ResetQuotaForTest)
	riskguard.Reset()
	t.Cleanup(riskguard.Reset)

	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	restoreAGClock := antigravityrelay.SetQuotaClockForTest(func() time.Time { return now })
	defer restoreAGClock()
	restoreRGClock := riskguard.SetClock(func() time.Time { return now })
	defer restoreRGClock()

	sel := NewSessionAffinitySelectorWithConfig(SessionAffinityConfig{
		Fallback: NewClaudeWeeklyResetFirstSelector(&RoundRobinSelector{}),
		TTL:      time.Hour,
	})
	defer sel.Stop()

	mgr := NewManager(nil, sel, nil)
	mgr.SetConfig(&config.Config{})

	paid1 := &Auth{ID: "ag-paid-1", Provider: "antigravity", Status: StatusActive}
	paid2 := &Auth{ID: "ag-paid-2", Provider: "antigravity", Status: StatusActive}
	free1 := &Auth{ID: "ag-free-1", Provider: "antigravity", Status: StatusActive}
	for _, a := range []*Auth{paid1, paid2, free1} {
		if _, err := mgr.Register(WithSkipPersist(context.Background()), a); err != nil {
			t.Fatal(err)
		}
	}

	// Paid accounts support Neon High + Opus High + Flash Lite; free account supports Flash Lite ONLY.
	antigravityrelay.CaptureQuota(paid1.ID, antigravityrelay.MethodLoadCodeAssist, []byte(`{"paidTier":{"id":"g1-pro-tier"}}`))
	antigravityrelay.CaptureQuota(paid1.ID, antigravityrelay.MethodFetchAvailableModels, []byte(`{"models":{
		"gemini-4-neon-high":{"displayName":"Gemini 4 Neon (High)","quotaInfo":{"remainingFraction":0,"resetTime":"2026-12-23T18:00:00Z"}},
		"claude-opus-5-5-high":{"displayName":"Claude Opus 5.5 (High)","quotaInfo":{"remainingFraction":0.75,"resetTime":"2026-12-27T00:00:00Z"}},
		"gemini-3.5-flash-lite":{"displayName":"Gemini 3.5 Flash Lite","quotaInfo":{"remainingFraction":0,"resetTime":"2026-12-23T18:00:00Z"}}
	}}`))
	antigravityrelay.CaptureQuota(paid1.ID, antigravityrelay.MethodRetrieveUserQuotaSummary, []byte(`{"groups":[
		{"displayName":"Gemini","buckets":[{"bucketId":"gemini-weekly","window":"WEEKLY","remainingFraction":0,"resetTime":"2026-12-23T18:00:00Z"}]},
		{"displayName":"3P","buckets":[{"bucketId":"3p-weekly","window":"WEEKLY","remainingFraction":0.75,"resetTime":"2026-12-27T00:00:00Z"}]}
	]}`))

	antigravityrelay.CaptureQuota(paid2.ID, antigravityrelay.MethodLoadCodeAssist, []byte(`{"paidTier":{"id":"g1-ultra-tier"}}`))
	antigravityrelay.CaptureQuota(paid2.ID, antigravityrelay.MethodFetchAvailableModels, []byte(`{"models":{
		"gemini-4-neon-high":{"displayName":"Gemini 4 Neon (High)","quotaInfo":{"remainingFraction":0,"resetTime":"2026-12-23T15:00:00Z"}},
		"claude-opus-5-5-high":{"displayName":"Claude Opus 5.5 (High)","quotaInfo":{"remainingFraction":0.9,"resetTime":"2026-12-28T00:00:00Z"}},
		"gemini-3.5-flash-lite":{"displayName":"Gemini 3.5 Flash Lite","quotaInfo":{"remainingFraction":0,"resetTime":"2026-12-23T15:00:00Z"}}
	}}`))
	antigravityrelay.CaptureQuota(paid2.ID, antigravityrelay.MethodRetrieveUserQuotaSummary, []byte(`{"groups":[
		{"displayName":"Gemini","buckets":[{"bucketId":"gemini-weekly","window":"WEEKLY","remainingFraction":0,"resetTime":"2026-12-23T15:00:00Z"}]},
		{"displayName":"3P","buckets":[{"bucketId":"3p-weekly","window":"WEEKLY","remainingFraction":0.9,"resetTime":"2026-12-28T00:00:00Z"}]}
	]}`))

	antigravityrelay.CaptureQuota(free1.ID, antigravityrelay.MethodLoadCodeAssist, []byte(`{"currentTier":{"id":"free-tier"}}`))
	antigravityrelay.CaptureQuota(free1.ID, antigravityrelay.MethodFetchAvailableModels, []byte(`{"models":{
		"gemini-3.5-flash-lite":{"displayName":"Gemini 3.5 Flash Lite","quotaInfo":{"remainingFraction":1.0,"resetTime":"2026-12-24T00:00:00Z"}}
	}}`))

	// 1. Paid-only gemini-4-neon-high MUST exclude free1 (eligible=2, available=0), returning waiting with paid2's earlier 15:00 ETA!
	stNeon := mgr.EvaluateRouteAvailability(context.Background(), RouteAvailabilityQuery{
		Provider: "antigravity",
		Model:    "gemini-4-neon-high",
	}, now)
	if stNeon.Available || stNeon.State != "waiting" {
		t.Fatalf("neon status = %+v, want waiting", stNeon)
	}
	if stNeon.EligibleCredentials != 2 || stNeon.AvailableCredentials != 0 {
		t.Fatalf("neon counts = (%d, %d), want (2, 0)", stNeon.EligibleCredentials, stNeon.AvailableCredentials)
	}
	if stNeon.Bucket != "gemini-weekly" || stNeon.Reason != "quota_exhausted" {
		t.Fatalf("neon bucket/reason = (%q, %q), want (gemini-weekly, quota_exhausted)", stNeon.Bucket, stNeon.Reason)
	}
	wantNeonRetry := time.Date(2026, 12, 23, 15, 0, 0, 0, time.UTC)
	if stNeon.RetryAt == nil || !stNeon.RetryAt.Equal(wantNeonRetry) {
		t.Fatalf("neon retry_at = %v, want %v", stNeon.RetryAt, wantNeonRetry)
	}

	// Verify routeRecovery also does NOT falsely report ready because of free1.
	ready, retry := mgr.routeRecovery(recoveryTicket{
		providers:   []string{"antigravity"},
		model:       "gemini-4-neon-high",
		passthrough: true,
	}, now)
	if ready || !retry.Equal(wantNeonRetry) {
		t.Fatalf("routeRecovery(neon) = (%v, %v), want (false, %v)", ready, retry, wantNeonRetry)
	}

	// 2. Separate 3P budget: claude-opus-5-5-high is AVAILABLE on both paid accounts despite gemini-weekly being 0%!
	stOpus := mgr.EvaluateRouteAvailability(context.Background(), RouteAvailabilityQuery{
		Provider: "antigravity",
		Model:    "claude-opus-5-5-high",
	}, now)
	if !stOpus.Available || stOpus.State != "available" || stOpus.Bucket != "3p-weekly" || stOpus.AvailableCredentials != 2 {
		t.Fatalf("opus status = %+v, want available on 3p-weekly with 2 creds", stOpus)
	}

	// 3. Free-supported model: gemini-3.5-flash-lite IS available via free1 even when both paid accounts have 0% Gemini quota!
	stFlash := mgr.EvaluateRouteAvailability(context.Background(), RouteAvailabilityQuery{
		Provider: "antigravity",
		Model:    "gemini-3.5-flash-lite",
	}, now)
	if !stFlash.Available || stFlash.EligibleCredentials != 3 || stFlash.AvailableCredentials != 1 {
		t.Fatalf("flash status = %+v, want available (eligible=3, available=1)", stFlash)
	}

	// 4. Soft session affinity + switchover cooldown:
	// Bind session "inst-sw" to paid1, exhaust paid1's 3p-weekly while paid2 still has 3p-weekly.
	sessionKey := "header:" + antigravityrelay.SessionKey("scope1234567", "inst-sw")
	if _, errPick := sel.Pick(context.Background(), "antigravity", "claude-opus-5-5-high", cliproxyexecutor.Options{
		Headers:     http.Header{"X-Session-Id": {antigravityrelay.SessionKey("scope1234567", "inst-sw")}},
		Metadata:    map[string]any{cliproxyexecutor.PreferredAuthMetadataKey: paid1.ID},
		Passthrough: &cliproxyexecutor.PassthroughRequest{API: antigravityrelay.APICloudCode, Call: "streamGenerateContent"},
	}, []*Auth{paid1, paid2}); errPick != nil {
		t.Fatalf("bind inst-sw: %v", errPick)
	}
	antigravityrelay.RecordQuotaExhausted(paid1.ID, "claude-opus-5-5-high", now.Add(4*time.Hour))

	// With switchover-cooldown = 0 -> switchover_available immediately!
	stSwitchNow := mgr.EvaluateRouteAvailability(context.Background(), RouteAvailabilityQuery{
		Provider:  "antigravity",
		Model:     "claude-opus-5-5-high",
		SessionID: "inst-sw",
	}, now)
	if !stSwitchNow.Available || !stSwitchNow.Switchover || stSwitchNow.Reason != "switchover_available" || stSwitchNow.BoundAuthID != paid1.ID || stSwitchNow.BoundAvailable == nil || *stSwitchNow.BoundAvailable {
		t.Fatalf("switchover_available status = %+v", stSwitchNow)
	}

	// With active switchover-cooldown gate -> waiting until gate deadline!
	antigravityrelay.Configure(antigravityrelay.Settings{Enabled: true, SwitchoverCooldown: 5 * time.Minute})
	t.Cleanup(func() { antigravityrelay.Configure(antigravityrelay.Settings{}) })
	gateReady := antigravityrelay.EnsureSwitchoverGate(sessionKey, nil, paid1.ID, now, now, 5*time.Minute)
	stSwitchGate := mgr.EvaluateRouteAvailability(context.Background(), RouteAvailabilityQuery{
		Provider:  "antigravity",
		Model:     "claude-opus-5-5-high",
		SessionID: "inst-sw",
	}, now)
	if stSwitchGate.Available || !stSwitchGate.Switchover || stSwitchGate.Reason != "switchover_cooldown" || stSwitchGate.RetryAt == nil || !stSwitchGate.RetryAt.Equal(gateReady) {
		t.Fatalf("switchover_cooldown status = %+v, want waiting until %v", stSwitchGate, gateReady)
	}

	// 5. Network quarantine blocks all Antigravity routes with exact quarantine ETA.
	netHash := riskguard.NetworkHash("")
	riskguard.DefaultBreaker().RecordTerminal(netHash, "cred-x", riskguard.ClassTOSViolation, riskguard.BreakerSettings{
		Enabled:    true,
		Quarantine: 30 * time.Minute,
		Threshold:  1,
		Window:     10 * time.Minute,
	})
	stQuarantine := mgr.EvaluateRouteAvailability(context.Background(), RouteAvailabilityQuery{
		Provider: "antigravity",
		Model:    "claude-opus-5-5-high",
	}, now)
	if stQuarantine.Available || stQuarantine.Reason != "network_quarantine" || stQuarantine.RetryAt == nil || !stQuarantine.RetryAt.Equal(now.Add(30*time.Minute)) {
		t.Fatalf("network_quarantine status = %+v", stQuarantine)
	}
}

func TestNativeFreeTierAntigravityRoutingAndProviderCatalog(t *testing.T) {
	antigravityrelay.ResetQuotaForTest()
	t.Cleanup(antigravityrelay.ResetQuotaForTest)
	reg := registry.GetGlobalRegistry()

	now := time.Now().UTC().Truncate(time.Second)
	restoreClock := antigravityrelay.SetQuotaClockForTest(func() time.Time { return now })
	defer restoreClock()
	paidReset := now.Add(72 * time.Hour).Format(time.RFC3339)
	freeReset := now.Add(24 * time.Hour).Format(time.RFC3339)

	sel := NewSessionAffinitySelectorWithConfig(SessionAffinityConfig{
		Fallback: NewClaudeWeeklyResetFirstSelector(&RoundRobinSelector{}),
		TTL:      time.Hour,
	})
	defer sel.Stop()

	mgr := NewManager(nil, sel, nil)
	paid := &Auth{ID: "ag-paid-cat", Provider: "antigravity", Status: StatusActive}
	free := &Auth{ID: "ag-free-cat", Provider: "antigravity", Status: StatusActive}
	codexFree := &Auth{ID: "codex-free-cat", Provider: "codex", Status: StatusActive, Attributes: map[string]string{"plan_type": "free"}}
	codexPro := &Auth{ID: "codex-pro-cat", Provider: "codex", Status: StatusActive, Attributes: map[string]string{"plan_type": "pro"}}
	for _, a := range []*Auth{paid, free, codexFree, codexPro} {
		if _, err := mgr.Register(WithSkipPersist(context.Background()), a); err != nil {
			t.Fatal(err)
		}
	}
	reg.RegisterClient(codexFree.ID, "codex", []*registry.ModelInfo{{ID: "gpt-5-mini", DisplayName: "GPT 5 Mini", Type: "codex"}})
	reg.RegisterClient(codexPro.ID, "codex", []*registry.ModelInfo{
		{ID: "gpt-5-mini", DisplayName: "GPT 5 Mini", Type: "codex"},
		{ID: "gpt-6.1-sol", DisplayName: "GPT 6.1 Sol", Type: "codex"},
	})
	t.Cleanup(func() {
		reg.UnregisterClient(codexFree.ID)
		reg.UnregisterClient(codexPro.ID)
	})

	antigravityrelay.CaptureQuota(paid.ID, antigravityrelay.MethodLoadCodeAssist, []byte(`{"paidTier":{"id":"g1-pro-tier"}}`))
	antigravityrelay.CaptureQuota(paid.ID, antigravityrelay.MethodFetchAvailableModels, []byte(`{"models":{
		"gemini-4-neon-high":{"displayName":"Gemini 4 Neon (High)","quotaInfo":{"remainingFraction":0.6,"resetTime":"`+paidReset+`"}},
		"gemini-3.5-flash-lite":{"displayName":"Gemini 3.5 Flash Lite","quotaInfo":{"remainingFraction":0.6,"resetTime":"`+paidReset+`"}}
	}}`))
	antigravityrelay.CaptureQuota(paid.ID, antigravityrelay.MethodRetrieveUserQuotaSummary, []byte(`{"groups":[
		{"displayName":"Gemini","buckets":[{"bucketId":"gemini-weekly","window":"WEEKLY","remainingFraction":0.6,"resetTime":"`+paidReset+`"}]}
	]}`))

	antigravityrelay.CaptureQuota(free.ID, antigravityrelay.MethodLoadCodeAssist, []byte(`{"currentTier":{"id":"free-tier"}}`))
	antigravityrelay.CaptureQuota(free.ID, antigravityrelay.MethodFetchAvailableModels, []byte(`{"models":{
		"gemini-3.5-flash-lite":{"displayName":"Gemini 3.5 Flash Lite","quotaInfo":{"remainingFraction":1.0,"resetTime":"`+freeReset+`"}}
	}}`))

	// 1. Model-less startup (model == "") MUST prefer paid account over free account so agy's fetchAvailableModels isn't poisoned.
	ctxPT := withPassthrough(context.Background(), cliproxyexecutor.Options{Passthrough: &cliproxyexecutor.PassthroughRequest{API: antigravityrelay.APICloudCode, Call: "fetchAvailableModels"}})
	startupPicked, errStart := sel.Pick(ctxPT, "antigravity", "", cliproxyexecutor.Options{
		Headers:     http.Header{"X-Session-Id": {antigravityrelay.SessionKey("scope", "startup-1")}},
		Passthrough: &cliproxyexecutor.PassthroughRequest{API: antigravityrelay.APICloudCode, Call: "fetchAvailableModels"},
	}, []*Auth{free, paid})
	if errStart != nil || startupPicked == nil || startupPicked.ID != paid.ID {
		t.Fatalf("model-less startup picked = %v (err=%v), want %s", startupPicked, errStart, paid.ID)
	}

	// 2. Paid-only model: authServesRouteModel rejects free account; only paid is eligible.
	if mgr.authServesRouteModel(ctxPT, reg, free, "gemini-4-neon-high") {
		t.Fatal("expected authServesRouteModel(free, gemini-4-neon-high) = false")
	}
	if !mgr.authServesRouteModel(ctxPT, reg, paid, "gemini-4-neon-high") {
		t.Fatal("expected authServesRouteModel(paid, gemini-4-neon-high) = true")
	}

	// 3. Free-supported model: Turn 1 on the startup session (or fresh session) picks free account first to save paid quota!
	flashPicked, errFlash := sel.Pick(ctxPT, "antigravity", "gemini-3.5-flash-lite", cliproxyexecutor.Options{
		Headers:     http.Header{"X-Session-Id": {antigravityrelay.SessionKey("scope", "startup-1")}},
		Passthrough: &cliproxyexecutor.PassthroughRequest{API: antigravityrelay.APICloudCode, Call: "streamGenerateContent"},
	}, []*Auth{paid, free})
	if errFlash != nil || flashPicked == nil || flashPicked.ID != free.ID {
		t.Fatalf("free-supported Turn-1 picked = %v (err=%v), want %s", flashPicked, errFlash, free.ID)
	}

	// 4. Exhaust free account -> Flash Lite falls back cleanly to paid account!
	antigravityrelay.RecordQuotaExhausted(free.ID, "gemini-3.5-flash-lite", now.Add(2*time.Hour))
	flashFallback, errFB := sel.Pick(ctxPT, "antigravity", "gemini-3.5-flash-lite", cliproxyexecutor.Options{
		Headers:     http.Header{"X-Session-Id": {antigravityrelay.SessionKey("scope", "startup-2")}},
		Passthrough: &cliproxyexecutor.PassthroughRequest{API: antigravityrelay.APICloudCode, Call: "streamGenerateContent"},
	}, []*Auth{paid, free})
	if errFB != nil || flashFallback == nil || flashFallback.ID != paid.ID {
		t.Fatalf("free-exhausted fallback picked = %v (err=%v), want %s", flashFallback, errFB, paid.ID)
	}

	// 5. ProviderModelCatalog union for Antigravity includes paid-only Neon AND Flash Lite with accurate tiers and availability.
	agCat := mgr.ProviderModelCatalog(context.Background(), "antigravity", now)
	if agCat.CredentialsTotal != 2 || agCat.CredentialsEnabled != 2 || len(agCat.Models) != 2 {
		t.Fatalf("ag catalog = %+v, want 2 creds and 2 models", agCat)
	}
	byID := map[string]ProviderModelSummary{}
	for _, m := range agCat.Models {
		byID[m.ID] = m
	}
	if neon := byID["gemini-4-neon-high"]; !neon.Available || neon.FreeTierSupported || neon.SupportingCredentials != 1 || neon.AvailableCredentials != 1 {
		t.Fatalf("ag catalog neon = %+v", neon)
	}
	if flash := byID["gemini-3.5-flash-lite"]; !flash.Available || !flash.FreeTierSupported || flash.SupportingCredentials != 2 || flash.AvailableCredentials != 1 {
		t.Fatalf("ag catalog flash = %+v", flash)
	}

	// 6. ProviderModelCatalog union for Codex includes pro-only gpt-6.1-sol AND free+pro gpt-5-mini.
	codexCat := mgr.ProviderModelCatalog(context.Background(), "codex", now)
	if codexCat.CredentialsEnabled != 2 || len(codexCat.Models) != 2 {
		t.Fatalf("codex catalog = %+v", codexCat)
	}
	codexByID := map[string]ProviderModelSummary{}
	for _, m := range codexCat.Models {
		codexByID[m.ID] = m
	}
	if sol := codexByID["gpt-6.1-sol"]; sol.FreeTierSupported || sol.SupportingCredentials != 1 || !sol.Available {
		t.Fatalf("codex catalog gpt-6.1-sol = %+v", sol)
	}
	if mini := codexByID["gpt-5-mini"]; !mini.FreeTierSupported || mini.SupportingCredentials != 2 || !mini.Available {
		t.Fatalf("codex catalog gpt-5-mini = %+v", mini)
	}
}
