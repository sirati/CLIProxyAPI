package auth

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/antigravityrelay"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

func recordAntigravityGeminiDualQuota(authID string, now time.Time, weeklyReset time.Time, weeklyRem float64, fiveHourReset time.Time, fiveHourRem float64, fiveHourRunning bool) {
	antigravityrelay.CaptureQuota(authID, antigravityrelay.MethodLoadCodeAssist, []byte(`{"paidTier":{"id":"g1-pro-tier"}}`))
	wReset := weeklyReset.UTC().Format(time.RFC3339)
	antigravityrelay.CaptureQuota(authID, antigravityrelay.MethodFetchAvailableModels, []byte(fmt.Sprintf(`{"models":{"gemini-4-neon":{"quotaInfo":{"remainingFraction":%.4f,"resetTime":"%s"}},"gemini-2.5-flash-lite":{"quotaInfo":{"remainingFraction":%.4f,"resetTime":"%s"}},"claude-opus-5-5-high":{"quotaInfo":{"remainingFraction":%.4f,"resetTime":"%s"}}}}`, weeklyRem, wReset, weeklyRem, wReset, weeklyRem, wReset)))
	fiveHourJSON := fmt.Sprintf(`{"bucketId":"gemini-5h","remainingFraction":%.4f}`, fiveHourRem)
	if fiveHourRunning && !fiveHourReset.IsZero() {
		fiveHourJSON = fmt.Sprintf(`{"bucketId":"gemini-5h","remainingFraction":%.4f,"resetTime":"%s"}`, fiveHourRem, fiveHourReset.UTC().Format(time.RFC3339))
	}
	threePFiveHourJSON := fmt.Sprintf(`{"bucketId":"3p-5h","remainingFraction":%.4f}`, fiveHourRem)
	if fiveHourRunning && !fiveHourReset.IsZero() {
		threePFiveHourJSON = fmt.Sprintf(`{"bucketId":"3p-5h","remainingFraction":%.4f,"resetTime":"%s"}`, fiveHourRem, fiveHourReset.UTC().Format(time.RFC3339))
	}
	summary := fmt.Sprintf(`{"groups":[{"displayName":"Gemini","buckets":[{"bucketId":"gemini-weekly","remainingFraction":%.4f,"resetTime":"%s"},%s]},{"displayName":"3P","buckets":[{"bucketId":"3p-weekly","remainingFraction":%.4f,"resetTime":"%s"},%s]}]}`,
		weeklyRem, wReset, fiveHourJSON, weeklyRem, wReset, threePFiveHourJSON)
	antigravityrelay.CaptureQuota(authID, antigravityrelay.MethodRetrieveUserQuotaSummary, []byte(summary))
}

func makePassthroughOpts(sessionID, call, model, cascadeID string, extraMeta map[string]any) cliproxyexecutor.Options {
	body := []byte(`{}`)
	if cascadeID != "" {
		body = []byte(fmt.Sprintf(`{"model":"%s","request":{"labels":{"cascade_id":"%s","root_cascade_id":"%s"}}}`, model, cascadeID, cascadeID))
	}
	meta := make(map[string]any, len(extraMeta))
	for k, v := range extraMeta {
		meta[k] = v
	}
	return cliproxyexecutor.Options{
		Headers:  http.Header{"X-Session-Id": {sessionID}},
		Metadata: meta,
		Passthrough: &cliproxyexecutor.PassthroughRequest{
			API:  antigravityrelay.APICloudCode,
			Call: call,
			Body: body,
		},
	}
}

func TestSessionAffinity_AntigravityGeminiDropsAffinityAfter1hIdleAcrossAllLayers(t *testing.T) {
	t.Run("Layer A drops Gemini after 1h idle despite 5m control-plane polls and stays sticky under 60m", func(t *testing.T) {
		antigravityrelay.ResetQuotaForTest()
		antigravityrelay.ResetIsolationForTest()
		t.Cleanup(func() {
			antigravityrelay.ResetQuotaForTest()
			antigravityrelay.ResetIsolationForTest()
		})

		curNow := time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)
		clockFn := func() time.Time { return curNow }
		t.Cleanup(antigravityrelay.SetQuotaClockForTest(clockFn))
		t.Cleanup(antigravityrelay.SetIsolationNowForTest(clockFn))
		t.Cleanup(SetPassthroughNowForTest(clockFn))

		cw := NewClaudeWeeklyResetFirstSelector(&RoundRobinSelector{})
		sel := NewSessionAffinitySelectorWithConfig(SessionAffinityConfig{
			Fallback: cw,
			TTL:      time.Hour,
		})
		t.Cleanup(sel.Stop)
		t.Cleanup(sel.SetClockForTest(clockFn))

		ag1 := &Auth{ID: "ag-1", Provider: "antigravity", Status: StatusActive}
		ag2 := &Auth{ID: "ag-2", Provider: "antigravity", Status: StatusActive}
		auths := []*Auth{ag1, ag2}

		// At t0: ag-1 resets soonest (18h) vs ag-2 (48h), so Turn 1 binds to ag-1.
		recordAntigravityGeminiDualQuota("ag-1", curNow, curNow.Add(18*time.Hour), 0.80, curNow.Add(4*time.Hour), 0.90, true)
		recordAntigravityGeminiDualQuota("ag-2", curNow, curNow.Add(48*time.Hour), 0.90, curNow.Add(4*time.Hour), 0.95, true)
		cw.ObserveAntigravitySummary("ag-1", curNow)
		cw.ObserveAntigravitySummary("ag-2", curNow)

		const sessID = "agy-layer-a"
		const cascID = "11111111-1111-4111-8111-111111111101"
		turn1Opts := makePassthroughOpts(sessID, "streamGenerateContent", "gemini-4-neon", cascID, nil)
		picked1, err := sel.Pick(context.Background(), "antigravity", "gemini-4-neon", turn1Opts, auths)
		if err != nil || picked1 == nil || picked1.ID != "ag-1" {
			t.Fatalf("turn 1 Pick = (%v, %v), want ag-1", picked1, err)
		}
		sel.OnResult(Result{AuthID: picked1.ID, Provider: "antigravity", Model: "gemini-4-neon", Options: turn1Opts, Success: true})
		antigravityrelay.RecordSessionBinding(passthroughSessionKey(turn1Opts), picked1.ID)
		antigravityrelay.RecordConversationBinding(turn1Opts.Passthrough.Body, picked1.ID)
		antigravityrelay.RecordGenerateBinding(passthroughSessionKey(turn1Opts), turn1Opts.Passthrough.Body, picked1.ID, curNow)

		// Now flip weekly urgency so ag-2 resets much sooner (12h) than ag-1 (48h).
		// Keep SessionCache alive with fetchConfig + fetchAvailableModels every 5m for 55m (< 60m).
		for step := 1; step <= 11; step++ {
			curNow = curNow.Add(5 * time.Minute)
			recordAntigravityGeminiDualQuota("ag-1", curNow, curNow.Add(48*time.Hour), 0.80, curNow.Add(4*time.Hour), 0.90, true)
			recordAntigravityGeminiDualQuota("ag-2", curNow, curNow.Add(12*time.Hour), 0.80, curNow.Add(4*time.Hour), 0.95, true)
			cw.ObserveAntigravitySummary("ag-1", curNow)
			cw.ObserveAntigravitySummary("ag-2", curNow)

			call := antigravityrelay.MethodFetchConfig
			if step%2 == 0 {
				call = antigravityrelay.MethodFetchAvailableModels
			}
			cpOpts := makePassthroughOpts(sessID, call, "", "", nil)
			cpPicked, errCP := sel.Pick(context.Background(), "antigravity", "", cpOpts, auths)
			if errCP != nil || cpPicked == nil || cpPicked.ID != "ag-1" {
				t.Fatalf("control-plane step %d Pick = (%v, %v), want sticky ag-1", step, cpPicked, errCP)
			}
			sel.OnResult(Result{AuthID: cpPicked.ID, Provider: "antigravity", Model: "", Options: cpOpts, Success: true})
		}

		// At +55m (< 1h): Gemini generate MUST stay sticky on ag-1.
		turn55Opts := makePassthroughOpts(sessID, "streamGenerateContent", "gemini-4-neon", cascID, nil)
		picked55, err := sel.Pick(context.Background(), "antigravity", "gemini-4-neon", turn55Opts, auths)
		if err != nil || picked55 == nil || picked55.ID != "ag-1" {
			t.Fatalf("at +55m (< 1h) Pick = (%v, %v), want sticky ag-1", picked55, err)
		}
		sel.OnResult(Result{AuthID: picked55.ID, Provider: "antigravity", Model: "gemini-4-neon", Options: turn55Opts, Success: true})
		antigravityrelay.RecordGenerateBinding(passthroughSessionKey(turn55Opts), turn55Opts.Passthrough.Body, picked55.ID, curNow)

		// Now advance 65m past the +55m generate with 5m control-plane polls keeping SessionCache alive.
		for step := 1; step <= 13; step++ {
			curNow = curNow.Add(5 * time.Minute)
			recordAntigravityGeminiDualQuota("ag-1", curNow, curNow.Add(48*time.Hour), 0.80, curNow.Add(4*time.Hour), 0.90, true)
			recordAntigravityGeminiDualQuota("ag-2", curNow, curNow.Add(12*time.Hour), 0.80, curNow.Add(4*time.Hour), 0.95, true)
			cw.ObserveAntigravitySummary("ag-1", curNow)
			cw.ObserveAntigravitySummary("ag-2", curNow)

			cpOpts := makePassthroughOpts(sessID, antigravityrelay.MethodFetchConfig, "", "", nil)
			cpPicked, errCP := sel.Pick(context.Background(), "antigravity", "", cpOpts, auths)
			if errCP != nil || cpPicked == nil || cpPicked.ID != "ag-1" {
				t.Fatalf("idle poll %d Pick = (%v, %v), want ag-1 before generate", step, cpPicked, errCP)
			}
			sel.OnResult(Result{AuthID: cpPicked.ID, Provider: "antigravity", Model: "", Options: cpOpts, Success: true})
		}

		// At +65m since last generate: Layer A MUST drop affinity and move to ag-2!
		turnDropOpts := makePassthroughOpts(sessID, "streamGenerateContent", "gemini-4-neon", cascID, nil)
		pickedDrop, err := sel.Pick(context.Background(), "antigravity", "gemini-4-neon", turnDropOpts, auths)
		if err != nil || pickedDrop == nil || pickedDrop.ID != "ag-2" {
			t.Fatalf("at +65m idle Pick = (%v, %v), want ag-2 after 1h-idle-drop", pickedDrop, err)
		}
		if !isCrossAccountFailoverMetadata(turnDropOpts.Metadata) {
			t.Fatal("expected CrossAccountFailoverMetadataKey = true after 1h-idle-drop move")
		}
		canonicalID := sessionMetadataString(turnDropOpts.Metadata, cliproxyexecutor.CanonicalSessionIDMetadataKey)
		if !cw.ensureTracker().SessionSwitchCooldownActive(canonicalID, shedSessionCooldown, curNow.Add(34*time.Minute)) {
			t.Fatal("expected 1h-idle-drop move to record 35m session switch cooldown")
		}
		// Subsequent turn immediately after stays on ag-2.
		curNow = curNow.Add(10 * time.Second)
		turnNextOpts := makePassthroughOpts(sessID, "streamGenerateContent", "gemini-4-neon", cascID, nil)
		pickedNext, err := sel.Pick(context.Background(), "antigravity", "gemini-4-neon", turnNextOpts, auths)
		if err != nil || pickedNext == nil || pickedNext.ID != "ag-2" {
			t.Fatalf("next turn Pick = (%v, %v), want ag-2", pickedNext, err)
		}
	})

	t.Run("Layer B gates persisted KV resurrection at 1h idle", func(t *testing.T) {
		antigravityrelay.ResetQuotaForTest()
		antigravityrelay.ResetIsolationForTest()
		t.Cleanup(func() {
			antigravityrelay.ResetQuotaForTest()
			antigravityrelay.ResetIsolationForTest()
		})

		curNow := time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)
		clockFn := func() time.Time { return curNow }
		t.Cleanup(antigravityrelay.SetQuotaClockForTest(clockFn))
		t.Cleanup(antigravityrelay.SetIsolationNowForTest(clockFn))

		const sessID = "agy-layer-b"
		const cascID = "22222222-2222-4222-8222-222222222202"
		opts := makePassthroughOpts(sessID, "streamGenerateContent", "gemini-4-neon", cascID, nil)
		sk := passthroughSessionKey(opts)
		antigravityrelay.RecordSessionBinding(sk, "ag-1")
		antigravityrelay.RecordConversationBinding(opts.Passthrough.Body, "ag-1")
		antigravityrelay.RecordGenerateBinding(sk, opts.Passthrough.Body, "ag-1", curNow)

		ag1 := &Auth{ID: "ag-1", Provider: "antigravity", Status: StatusActive}
		ag2 := &Auth{ID: "ag-2", Provider: "antigravity", Status: StatusActive}
		auths := []*Auth{ag1, ag2}

		// At +55m with brand-new selector (empty SessionCache): Layer B MUST resurrect ag-1.
		curNow = curNow.Add(55 * time.Minute)
		recordAntigravityGeminiDualQuota("ag-1", curNow, curNow.Add(48*time.Hour), 0.80, curNow.Add(4*time.Hour), 0.90, true)
		recordAntigravityGeminiDualQuota("ag-2", curNow, curNow.Add(12*time.Hour), 0.80, curNow.Add(4*time.Hour), 0.95, true)
		cwFresh := NewClaudeWeeklyResetFirstSelector(&RoundRobinSelector{})
		selFresh := NewSessionAffinitySelectorWithConfig(SessionAffinityConfig{Fallback: cwFresh, TTL: time.Hour})
		t.Cleanup(selFresh.Stop)
		t.Cleanup(selFresh.SetClockForTest(clockFn))
		cwFresh.ObserveAntigravitySummary("ag-1", curNow)
		cwFresh.ObserveAntigravitySummary("ag-2", curNow)

		pickedFresh, err := selFresh.Pick(context.Background(), "antigravity", "gemini-4-neon", makePassthroughOpts(sessID, "streamGenerateContent", "gemini-4-neon", cascID, nil), auths)
		if err != nil || pickedFresh == nil || pickedFresh.ID != "ag-1" {
			t.Fatalf("Layer B at +55m Pick = (%v, %v), want resurrected ag-1", pickedFresh, err)
		}

		// At +65m with brand-new selector (empty SessionCache): Layer B MUST drop ag-1 and schedule ag-2.
		curNow = curNow.Add(10 * time.Minute)
		recordAntigravityGeminiDualQuota("ag-1", curNow, curNow.Add(48*time.Hour), 0.80, curNow.Add(4*time.Hour), 0.90, true)
		recordAntigravityGeminiDualQuota("ag-2", curNow, curNow.Add(12*time.Hour), 0.80, curNow.Add(4*time.Hour), 0.95, true)
		cwStale := NewClaudeWeeklyResetFirstSelector(&RoundRobinSelector{})
		selStale := NewSessionAffinitySelectorWithConfig(SessionAffinityConfig{Fallback: cwStale, TTL: time.Hour})
		t.Cleanup(selStale.Stop)
		t.Cleanup(selStale.SetClockForTest(clockFn))
		cwStale.ObserveAntigravitySummary("ag-1", curNow)
		cwStale.ObserveAntigravitySummary("ag-2", curNow)

		staleOpts := makePassthroughOpts(sessID, "streamGenerateContent", "gemini-4-neon", cascID, nil)
		pickedStale, err := selStale.Pick(context.Background(), "antigravity", "gemini-4-neon", staleOpts, auths)
		if err != nil || pickedStale == nil || pickedStale.ID != "ag-2" {
			t.Fatalf("Layer B at +65m Pick = (%v, %v), want ag-2", pickedStale, err)
		}
		if !isCrossAccountFailoverMetadata(staleOpts.Metadata) {
			t.Fatal("expected CrossAccountFailoverMetadataKey = true on Layer B drop")
		}
	})

	t.Run("Layer C T3 respawn suppresses stale preferred auth on Turn 1 while keeping cold unknown prefs", func(t *testing.T) {
		antigravityrelay.ResetQuotaForTest()
		antigravityrelay.ResetIsolationForTest()
		t.Cleanup(func() {
			antigravityrelay.ResetQuotaForTest()
			antigravityrelay.ResetIsolationForTest()
		})

		curNow := time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)
		clockFn := func() time.Time { return curNow }
		t.Cleanup(antigravityrelay.SetQuotaClockForTest(clockFn))
		t.Cleanup(antigravityrelay.SetIsolationNowForTest(clockFn))

		cw := NewClaudeWeeklyResetFirstSelector(&RoundRobinSelector{})
		sel := NewSessionAffinitySelectorWithConfig(SessionAffinityConfig{Fallback: cw, TTL: time.Hour})
		t.Cleanup(sel.Stop)
		t.Cleanup(sel.SetClockForTest(clockFn))

		ag1 := &Auth{ID: "ag-1", Provider: "antigravity", Status: StatusActive}
		ag2 := &Auth{ID: "ag-2", Provider: "antigravity", Status: StatusActive}
		auths := []*Auth{ag1, ag2}

		// Original instance generated casc-c on ag-1 at t0.
		const cascC = "33333333-3333-4333-8333-333333333303"
		oldOpts := makePassthroughOpts("old-inst", "streamGenerateContent", "gemini-4-neon", cascC, nil)
		antigravityrelay.RecordGenerateBinding(passthroughSessionKey(oldOpts), oldOpts.Passthrough.Body, "ag-1", curNow)

		// Advance 65m; ag-2 resets much sooner than ag-1 (both healthy, not overloaded).
		curNow = curNow.Add(65 * time.Minute)
		recordAntigravityGeminiDualQuota("ag-1", curNow, curNow.Add(48*time.Hour), 0.80, curNow.Add(4*time.Hour), 0.90, true)
		recordAntigravityGeminiDualQuota("ag-2", curNow, curNow.Add(12*time.Hour), 0.80, curNow.Add(4*time.Hour), 0.95, true)
		cw.ObserveAntigravitySummary("ag-1", curNow)
		cw.ObserveAntigravitySummary("ag-2", curNow)

		// Step 1 (Startup loadCodeAssist on new-inst with /account/ag-1/model/gemini-4-neon, no cascade_id):
		// P0 #1: cold unknown preferred auth MUST be honored at startup (binds to ag-1).
		startupOpts := makePassthroughOpts("new-inst", antigravityrelay.MethodLoadCodeAssist, "", "", map[string]any{
			cliproxyexecutor.PreferredAuthMetadataKey:               "ag-1",
			cliproxyexecutor.AntigravityStartupModelHintMetadataKey: "gemini-4-neon",
		})
		pickedStart, err := sel.Pick(context.Background(), "antigravity", "", startupOpts, auths)
		if err != nil || pickedStart == nil || pickedStart.ID != "ag-1" {
			t.Fatalf("T3 respawn startup Pick = (%v, %v), want ag-1", pickedStart, err)
		}

		// Step 2 (Turn 1 streamGenerateContent with cascade_id=cascC and /account/ag-1 still in metadata):
		// Layer A finds cascade:cascC at t0 (65m idle), drops ag-1, strips PreferredAuthMetadataKey, picks ag-2!
		curNow = curNow.Add(time.Second)
		turn1Opts := makePassthroughOpts("new-inst", "streamGenerateContent", "gemini-4-neon", cascC, map[string]any{
			cliproxyexecutor.PreferredAuthMetadataKey:               "ag-1",
			cliproxyexecutor.AntigravityStartupModelHintMetadataKey: "gemini-4-neon",
		})
		pickedTurn1, err := sel.Pick(context.Background(), "antigravity", "gemini-4-neon", turn1Opts, auths)
		if err != nil || pickedTurn1 == nil || pickedTurn1.ID != "ag-2" {
			t.Fatalf("T3 respawn Turn 1 Pick = (%v, %v), want ag-2 (stale pref suppressed)", pickedTurn1, err)
		}
		if !isCrossAccountFailoverMetadata(turn1Opts.Metadata) {
			t.Fatal("expected CrossAccountFailoverMetadataKey = true on T3 respawn Turn 1 move")
		}
		// Verify startup commitment on ag-1 was released on move.
		st1 := cw.ensureTracker().states[quotaBucketKey{provider: "antigravity", authID: "ag-1", bucket: "gemini"}]
		canonicalNewInst := sessionMetadataString(turn1Opts.Metadata, cliproxyexecutor.CanonicalSessionIDMetadataKey)
		if st1 != nil {
			if _, stillActive := st1.activeSessions[canonicalNewInst]; stillActive {
				t.Fatalf("expected ag-1 activeSessions to release %q after 1h-idle-drop move", canonicalNewInst)
			}
		}

		// Step 3 (Turn 2 on new-inst still carrying /account/ag-1): stays on ag-2 (no oscillation).
		curNow = curNow.Add(5 * time.Second)
		turn2Opts := makePassthroughOpts("new-inst", "streamGenerateContent", "gemini-4-neon", cascC, map[string]any{
			cliproxyexecutor.PreferredAuthMetadataKey: "ag-1",
		})
		pickedTurn2, err := sel.Pick(context.Background(), "antigravity", "gemini-4-neon", turn2Opts, auths)
		if err != nil || pickedTurn2 == nil || pickedTurn2.ID != "ag-2" {
			t.Fatalf("T3 respawn Turn 2 Pick = (%v, %v), want sticky ag-2", pickedTurn2, err)
		}

		// Step 4 (P0 #1 cold unknown fork with brand-new cascade_id and /account/ag-1): MUST honor ag-1!
		const freshForkCasc = "33333333-3333-4333-8333-333333333399"
		freshForkOpts := makePassthroughOpts("fresh-fork-inst", "streamGenerateContent", "gemini-4-neon", freshForkCasc, map[string]any{
			cliproxyexecutor.PreferredAuthMetadataKey: "ag-1",
		})
		pickedFork, err := sel.Pick(context.Background(), "antigravity", "gemini-4-neon", freshForkOpts, auths)
		if err != nil || pickedFork == nil || pickedFork.ID != "ag-1" {
			t.Fatalf("cold unknown fork Pick = (%v, %v), want ag-1 (P0 #1)", pickedFork, err)
		}
	})

	t.Run("non-Gemini models stay sticky past 1h idle", func(t *testing.T) {
		antigravityrelay.ResetQuotaForTest()
		antigravityrelay.ResetIsolationForTest()
		t.Cleanup(func() {
			antigravityrelay.ResetQuotaForTest()
			antigravityrelay.ResetIsolationForTest()
		})

		curNow := time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)
		clockFn := func() time.Time { return curNow }
		t.Cleanup(antigravityrelay.SetQuotaClockForTest(clockFn))
		t.Cleanup(antigravityrelay.SetIsolationNowForTest(clockFn))

		cw := NewClaudeWeeklyResetFirstSelector(&RoundRobinSelector{})
		sel := NewSessionAffinitySelectorWithConfig(SessionAffinityConfig{Fallback: cw, TTL: 4 * time.Hour})
		t.Cleanup(sel.Stop)
		t.Cleanup(sel.SetClockForTest(clockFn))

		// 1. Antigravity 3P Claude stays sticky past 1h.
		ag1 := &Auth{ID: "ag-1", Provider: "antigravity", Status: StatusActive}
		ag2 := &Auth{ID: "ag-2", Provider: "antigravity", Status: StatusActive}
		recordAntigravityGeminiDualQuota("ag-1", curNow, curNow.Add(18*time.Hour), 0.80, curNow.Add(4*time.Hour), 0.90, true)
		recordAntigravityGeminiDualQuota("ag-2", curNow, curNow.Add(48*time.Hour), 0.80, curNow.Add(4*time.Hour), 0.90, true)
		cw.ObserveAntigravitySummary("ag-1", curNow)
		cw.ObserveAntigravitySummary("ag-2", curNow)

		p3Opts := makePassthroughOpts("agy-3p-sess", "streamGenerateContent", "claude-opus-5-5-high", "44444444-4444-4444-8444-444444444404", nil)
		p1, err := sel.Pick(context.Background(), "antigravity", "claude-opus-5-5-high", p3Opts, []*Auth{ag1, ag2})
		if err != nil || p1.ID != "ag-1" {
			t.Fatalf("3P turn 1 = (%v, %v), want ag-1", p1, err)
		}
		antigravityrelay.RecordGenerateBinding(passthroughSessionKey(p3Opts), p3Opts.Passthrough.Body, p1.ID, curNow)

		// 2. Direct Claude and Codex bind at t0.
		c1 := &Auth{ID: "claude-1", Provider: "claude", Status: StatusActive, Quota: QuotaState{ObservedAt: curNow, Signals: claudeDualSignals(curNow.Add(18*time.Hour), 0.20, curNow.Add(4*time.Hour), 0.10, true)}}
		c2 := &Auth{ID: "claude-2", Provider: "claude", Status: StatusActive, Quota: QuotaState{ObservedAt: curNow, Signals: claudeDualSignals(curNow.Add(48*time.Hour), 0.20, curNow.Add(4*time.Hour), 0.10, true)}}
		clPicked1, err := sel.Pick(context.Background(), "claude", "claude-opus-5-5", cliproxyexecutor.Options{Headers: http.Header{"X-Session-Id": {"direct-claude-sess"}}}, []*Auth{c1, c2})
		if err != nil || clPicked1.ID != "claude-1" {
			t.Fatalf("direct claude turn 1 = (%v, %v), want claude-1", clPicked1, err)
		}
		x1 := &Auth{ID: "codex-1", Provider: "codex", Status: StatusActive}
		x2 := &Auth{ID: "codex-2", Provider: "codex", Status: StatusActive}
		cxPicked1, err := sel.Pick(context.Background(), "codex", "gpt-5.4", cliproxyexecutor.Options{Headers: http.Header{"X-Session-Id": {"direct-codex-sess"}}}, []*Auth{x1, x2})
		if err != nil || cxPicked1.ID != "codex-1" {
			t.Fatalf("direct codex turn 1 = (%v, %v), want codex-1", cxPicked1, err)
		}

		// Advance 70m and flip urgency in favor of account 2 for all three.
		curNow = curNow.Add(70 * time.Minute)
		recordAntigravityGeminiDualQuota("ag-1", curNow, curNow.Add(48*time.Hour), 0.80, curNow.Add(4*time.Hour), 0.90, true)
		recordAntigravityGeminiDualQuota("ag-2", curNow, curNow.Add(12*time.Hour), 0.80, curNow.Add(4*time.Hour), 0.95, true)
		cw.ObserveAntigravitySummary("ag-1", curNow)
		cw.ObserveAntigravitySummary("ag-2", curNow)

		p2, err := sel.Pick(context.Background(), "antigravity", "claude-opus-5-5-high", makePassthroughOpts("agy-3p-sess", "streamGenerateContent", "claude-opus-5-5-high", "44444444-4444-4444-8444-444444444404", nil), []*Auth{ag1, ag2})
		if err != nil || p2.ID != "ag-1" {
			t.Fatalf("3P Claude after 70m = (%v, %v), want sticky ag-1", p2, err)
		}

		c1.Quota = QuotaState{ObservedAt: curNow, Signals: claudeDualSignals(curNow.Add(48*time.Hour), 0.20, curNow.Add(4*time.Hour), 0.10, true)}
		c2.Quota = QuotaState{ObservedAt: curNow, Signals: claudeDualSignals(curNow.Add(12*time.Hour), 0.20, curNow.Add(4*time.Hour), 0.10, true)}
		clPicked2, err := sel.Pick(context.Background(), "claude", "claude-opus-5-5", cliproxyexecutor.Options{Headers: http.Header{"X-Session-Id": {"direct-claude-sess"}}}, []*Auth{c1, c2})
		if err != nil || clPicked2.ID != "claude-1" {
			t.Fatalf("direct claude after 70m = (%v, %v), want sticky claude-1", clPicked2, err)
		}

		cxPicked2, err := sel.Pick(context.Background(), "codex", "gpt-5.4", cliproxyexecutor.Options{Headers: http.Header{"X-Session-Id": {"direct-codex-sess"}}}, []*Auth{x2, x1})
		if err != nil || cxPicked2.ID != "codex-1" {
			t.Fatalf("direct codex after 70m = (%v, %v), want sticky codex-1", cxPicked2, err)
		}
	})

	t.Run("safety guards protect rebindNever, strict pin, non-passthrough crossAccount pin, and skip fallbackKey resurrection", func(t *testing.T) {
		antigravityrelay.ResetQuotaForTest()
		antigravityrelay.ResetIsolationForTest()
		t.Cleanup(func() {
			antigravityrelay.ResetQuotaForTest()
			antigravityrelay.ResetIsolationForTest()
		})

		curNow := time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)
		clockFn := func() time.Time { return curNow }
		t.Cleanup(antigravityrelay.SetQuotaClockForTest(clockFn))
		t.Cleanup(antigravityrelay.SetIsolationNowForTest(clockFn))

		ag1 := &Auth{ID: "ag-1", Provider: "antigravity", Status: StatusActive}
		ag2 := &Auth{ID: "ag-2", Provider: "antigravity", Status: StatusActive}
		auths := []*Auth{ag1, ag2}

		// 1. rebindNeverForModel stays sticky past 1h.
		cwNever := NewClaudeWeeklyResetFirstSelector(&RoundRobinSelector{})
		selNever := NewSessionAffinitySelectorWithConfig(SessionAffinityConfig{
			Fallback:       cwNever,
			TTL:            4 * time.Hour,
			RebindOnModels: []string{"gemini-4-neon"},
		})
		t.Cleanup(selNever.Stop)
		t.Cleanup(selNever.SetClockForTest(clockFn))
		recordAntigravityGeminiDualQuota("ag-1", curNow, curNow.Add(18*time.Hour), 0.80, curNow.Add(4*time.Hour), 0.90, true)
		recordAntigravityGeminiDualQuota("ag-2", curNow, curNow.Add(48*time.Hour), 0.80, curNow.Add(4*time.Hour), 0.90, true)
		cwNever.ObserveAntigravitySummary("ag-1", curNow)
		cwNever.ObserveAntigravitySummary("ag-2", curNow)

		neverOpts := makePassthroughOpts("never-sess", "streamGenerateContent", "gemini-4-neon", "55555555-5555-4555-8555-555555555505", nil)
		if p, err := selNever.Pick(context.Background(), "antigravity", "gemini-4-neon", neverOpts, auths); err != nil || p.ID != "ag-1" {
			t.Fatalf("rebindNever turn 1 = (%v, %v), want ag-1", p, err)
		}
		antigravityrelay.RecordGenerateBinding(passthroughSessionKey(neverOpts), neverOpts.Passthrough.Body, "ag-1", curNow)

		// 2. Non-passthrough Gemini crossAccount pin + strict pin + fallbackKey skip.
		cwMain := NewClaudeWeeklyResetFirstSelector(&RoundRobinSelector{})
		selMain := NewSessionAffinitySelectorWithConfig(SessionAffinityConfig{Fallback: cwMain, TTL: 4 * time.Hour})
		t.Cleanup(selMain.Stop)
		t.Cleanup(selMain.SetClockForTest(clockFn))
		cwMain.ObserveAntigravitySummary("ag-1", curNow)
		cwMain.ObserveAntigravitySummary("ag-2", curNow)

		nonPTOpts := cliproxyexecutor.Options{Headers: http.Header{"X-Session-Id": {"non-pt-gemini"}}}
		if p, err := selMain.Pick(context.Background(), "antigravity", "gemini-4-neon", nonPTOpts, auths); err != nil || p.ID != "ag-1" {
			t.Fatalf("non-PT turn 1 = (%v, %v), want ag-1", p, err)
		}
		pinOpts := makePassthroughOpts("strict-pin-sess", "streamGenerateContent", "gemini-4-neon", "55555555-5555-4555-8555-555555555506", map[string]any{
			cliproxyexecutor.PinnedAuthMetadataKey: "ag-1",
		})
		if p, err := selMain.Pick(context.Background(), "antigravity", "gemini-4-neon", pinOpts, []*Auth{ag1}); err != nil || p.ID != "ag-1" {
			t.Fatalf("strict pin turn 1 = (%v, %v), want ag-1", p, err)
		}
		antigravityrelay.RecordGenerateBinding(passthroughSessionKey(pinOpts), pinOpts.Passthrough.Body, "ag-1", curNow)
		// Bind parent & child sessions to ag-1 so fallbackKey points to ag-1.
		parentOpts := cliproxyexecutor.Options{Headers: http.Header{"X-Session-Id": {"parent-fallback-sess"}}}
		if p, err := selMain.Pick(context.Background(), "antigravity", "gemini-4-neon", parentOpts, auths); err != nil || p.ID != "ag-1" {
			t.Fatalf("parent turn 1 = (%v, %v), want ag-1", p, err)
		}
		childOpts := cliproxyexecutor.Options{
			Headers:  http.Header{"X-Session-Id": {"child-fallback-sess"}},
			Metadata: map[string]any{cliproxyexecutor.ParentSessionIDMetadataKey: "parent-fallback-sess"},
		}
		if p, err := selMain.Pick(context.Background(), "antigravity", "gemini-4-neon", childOpts, auths); err != nil || p.ID != "ag-1" {
			t.Fatalf("child turn 1 = (%v, %v), want ag-1", p, err)
		}

		// Advance 70m and flip urgency to ag-2.
		curNow = curNow.Add(70 * time.Minute)
		recordAntigravityGeminiDualQuota("ag-1", curNow, curNow.Add(48*time.Hour), 0.80, curNow.Add(4*time.Hour), 0.90, true)
		recordAntigravityGeminiDualQuota("ag-2", curNow, curNow.Add(12*time.Hour), 0.80, curNow.Add(4*time.Hour), 0.95, true)
		cwNever.ObserveAntigravitySummary("ag-1", curNow)
		cwNever.ObserveAntigravitySummary("ag-2", curNow)
		cwMain.ObserveAntigravitySummary("ag-1", curNow)
		cwMain.ObserveAntigravitySummary("ag-2", curNow)

		// rebindNever stays on ag-1.
		if p, err := selNever.Pick(context.Background(), "antigravity", "gemini-4-neon", makePassthroughOpts("never-sess", "streamGenerateContent", "gemini-4-neon", "55555555-5555-4555-8555-555555555505", nil), auths); err != nil || p.ID != "ag-1" {
			t.Fatalf("rebindNever after 70m = (%v, %v), want sticky ag-1", p, err)
		}
		// Strict pin stays on ag-1 even with both auths available.
		if p, err := selMain.Pick(context.Background(), "antigravity", "gemini-4-neon", makePassthroughOpts("strict-pin-sess", "streamGenerateContent", "gemini-4-neon", "55555555-5555-4555-8555-555555555506", map[string]any{
			cliproxyexecutor.PinnedAuthMetadataKey: "ag-1",
		}), auths); err != nil || p.ID != "ag-1" {
			t.Fatalf("strict pin after 70m = (%v, %v), want sticky ag-1", p, err)
		}
		// Child with fallbackKey pointing to ag-1 MUST skip fallbackKey resurrection and move to ag-2 (P1 #7.2).
		childOpts2 := cliproxyexecutor.Options{
			Headers:  http.Header{"X-Session-Id": {"child-fallback-sess"}},
			Metadata: map[string]any{cliproxyexecutor.ParentSessionIDMetadataKey: "parent-fallback-sess"},
		}
		if p, err := selMain.Pick(context.Background(), "antigravity", "gemini-4-neon", childOpts2, auths); err != nil || p.ID != "ag-2" {
			t.Fatalf("child after 70m idle = (%v, %v), want ag-2 (skip fallbackKey resurrection)", p, err)
		}

		// Non-passthrough Gemini first 1h-idle-drop moves ag-1 -> ag-2 (crossAccount=true)...
		nonPTOpts2 := cliproxyexecutor.Options{Headers: http.Header{"X-Session-Id": {"non-pt-gemini"}}, Metadata: map[string]any{}}
		if p, err := selMain.Pick(context.Background(), "antigravity", "gemini-4-neon", nonPTOpts2, auths); err != nil || p.ID != "ag-2" {
			t.Fatalf("non-PT first 1h drop = (%v, %v), want ag-2", p, err)
		}
		if !isCrossAccountFailoverMetadata(nonPTOpts2.Metadata) {
			t.Fatal("expected non-PT first 1h drop to set CrossAccountFailoverMetadataKey")
		}
		// ...and after another 70m idle with ag-1 now resetting sooner, non-PT cachedCrossAccount pin MUST stay on ag-2!
		curNow = curNow.Add(70 * time.Minute)
		recordAntigravityGeminiDualQuota("ag-1", curNow, curNow.Add(12*time.Hour), 0.80, curNow.Add(4*time.Hour), 0.95, true)
		recordAntigravityGeminiDualQuota("ag-2", curNow, curNow.Add(48*time.Hour), 0.80, curNow.Add(4*time.Hour), 0.90, true)
		cwMain.ObserveAntigravitySummary("ag-1", curNow)
		cwMain.ObserveAntigravitySummary("ag-2", curNow)
		if p, err := selMain.Pick(context.Background(), "antigravity", "gemini-4-neon", cliproxyexecutor.Options{Headers: http.Header{"X-Session-Id": {"non-pt-gemini"}}}, auths); err != nil || p.ID != "ag-2" {
			t.Fatalf("non-PT second 1h idle with cachedCrossAccount = (%v, %v), want pinned ag-2", p, err)
		}
	})

	t.Run("passthroughSwitchoverCooldown > 1h bypasses for Gemini >= 1h idle but still enforces 3P Claude", func(t *testing.T) {
		antigravityrelay.ResetQuotaForTest()
		antigravityrelay.ResetIsolationForTest()
		antigravityrelay.Configure(antigravityrelay.Settings{
			Enabled:            true,
			SwitchoverCooldown: 2 * time.Hour,
		})
		t.Cleanup(func() {
			antigravityrelay.Configure(antigravityrelay.Settings{})
			antigravityrelay.ResetQuotaForTest()
			antigravityrelay.ResetIsolationForTest()
		})

		curNow := time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)
		clockFn := func() time.Time { return curNow }
		t.Cleanup(antigravityrelay.SetQuotaClockForTest(clockFn))
		t.Cleanup(antigravityrelay.SetIsolationNowForTest(clockFn))
		t.Cleanup(SetPassthroughNowForTest(clockFn))

		sel := NewSessionAffinitySelectorWithConfig(SessionAffinityConfig{Fallback: &RoundRobinSelector{}, TTL: 4 * time.Hour})
		t.Cleanup(sel.Stop)
		t.Cleanup(sel.SetClockForTest(clockFn))
		mgr := NewManager(nil, sel, nil)

		ag1 := &Auth{
			ID:       "ag-1",
			Provider: "antigravity",
			Status:   StatusActive,
			ModelStates: map[string]*ModelState{
				"gemini-4-neon": {
					Unavailable:    true,
					NextRetryAfter: curNow.Add(3 * time.Hour),
					Quota:          QuotaState{Exceeded: true, NextRecoverAt: curNow.Add(3 * time.Hour)},
				},
				"claude-opus-5-5-high": {
					Unavailable:    true,
					NextRetryAfter: curNow.Add(3 * time.Hour),
					Quota:          QuotaState{Exceeded: true, NextRecoverAt: curNow.Add(3 * time.Hour)},
				},
			},
		}
		ag2 := &Auth{ID: "ag-2", Provider: "antigravity", Status: StatusActive}
		if _, err := mgr.Register(context.Background(), ag1); err != nil {
			t.Fatalf("register ag-1: %v", err)
		}
		if _, err := mgr.Register(context.Background(), ag2); err != nil {
			t.Fatalf("register ag-2: %v", err)
		}

		gemOpts := makePassthroughOpts("sw-gem-sess", "streamGenerateContent", "gemini-4-neon", "66666666-6666-4666-8666-666666666601", nil)
		skGem := passthroughSessionKey(gemOpts)
		antigravityrelay.RecordSessionBinding(skGem, "ag-1")
		antigravityrelay.RecordGenerateBinding(skGem, gemOpts.Passthrough.Body, "ag-1", curNow)

		clOpts := makePassthroughOpts("sw-3p-sess", "streamGenerateContent", "claude-opus-5-5-high", "66666666-6666-4666-8666-666666666602", nil)
		skCl := passthroughSessionKey(clOpts)
		antigravityrelay.RecordSessionBinding(skCl, "ag-1")
		antigravityrelay.RecordGenerateBinding(skCl, clOpts.Passthrough.Body, "ag-1", curNow)

		ctxPT := withPassthrough(context.Background(), gemOpts)

		// At +30m (< 1h): Gemini switchover cooldown MUST still block.
		curNow = curNow.Add(30 * time.Minute)
		if err := mgr.passthroughSwitchoverCooldown(ctxPT, []string{"antigravity"}, "gemini-4-neon", gemOpts, nil); err == nil {
			t.Fatal("expected Gemini switchover cooldown to block at +30m (< 1h)")
		}

		// At +65m (>= 1h): Gemini MUST bypass 2h switchover cooldown, while 3P Claude MUST still block!
		curNow = curNow.Add(35 * time.Minute)
		if err := mgr.passthroughSwitchoverCooldown(ctxPT, []string{"antigravity"}, "gemini-4-neon", gemOpts, nil); err != nil {
			t.Fatalf("expected Gemini >= 1h idle to bypass switchover cooldown, got %v", err)
		}
		if err := mgr.passthroughSwitchoverCooldown(ctxPT, []string{"antigravity"}, "claude-opus-5-5-high", clOpts, nil); err == nil {
			t.Fatal("expected 3P Claude to still enforce 2h switchover cooldown at +65m")
		}
	})
}

func TestSessionAffinity_Preemptive5hRebalancePlace1AndPlace2(t *testing.T) {
	setupOverloadedAntigravityPool := func(t *testing.T, curNow *time.Time) (*ClaudeWeeklyResetFirstSelector, *SessionAffinitySelector, []*Auth) {
		t.Helper()
		antigravityrelay.ResetQuotaForTest()
		antigravityrelay.ResetIsolationForTest()
		t.Cleanup(func() {
			antigravityrelay.ResetQuotaForTest()
			antigravityrelay.ResetIsolationForTest()
		})

		clockFn := func() time.Time { return *curNow }
		t.Cleanup(antigravityrelay.SetQuotaClockForTest(clockFn))
		t.Cleanup(antigravityrelay.SetIsolationNowForTest(clockFn))

		cw := NewClaudeWeeklyResetFirstSelector(&RoundRobinSelector{})
		sel := NewSessionAffinitySelectorWithConfig(SessionAffinityConfig{
			Fallback: cw,
			TTL:      4 * time.Hour,
		})
		t.Cleanup(sel.Stop)
		t.Cleanup(sel.SetClockForTest(clockFn))

		agHot := &Auth{ID: "ag-hot", Provider: "antigravity", Status: StatusActive}
		agCool := &Auth{ID: "ag-cool", Provider: "antigravity", Status: StatusActive}

		// Establish calibrated 5h burn on ag-hot: burned 0.45 in 15m (= 1.80/h against ~0.18/h target),
		// while ag-cool is cool (0.95 remaining on 4h 5h window) in the same 48h weekly cohort.
		tStart := curNow.Add(-15 * time.Minute)
		*curNow = tStart
		recordAntigravityGeminiDualQuota("ag-hot", *curNow, curNow.Add(48*time.Hour), 0.85, curNow.Add(3*time.Hour), 0.80, true)
		recordAntigravityGeminiDualQuota("ag-cool", *curNow, curNow.Add(48*time.Hour), 0.90, curNow.Add(4*time.Hour), 0.95, true)
		cw.ObserveAntigravitySummary("ag-hot", *curNow)
		cw.ObserveAntigravitySummary("ag-cool", *curNow)
		for i := range 50 {
			cw.ObserveTurn(agHot, "gemini-4-neon", fmt.Sprintf("bg-sess-%d", i%10), tStart.Add(time.Duration(i)*15*time.Second))
		}

		*curNow = tStart.Add(15 * time.Minute)
		recordAntigravityGeminiDualQuota("ag-hot", *curNow, curNow.Add(48*time.Hour), 0.76, curNow.Add(165*time.Minute), 0.35, true)
		recordAntigravityGeminiDualQuota("ag-cool", *curNow, curNow.Add(48*time.Hour), 0.90, curNow.Add(225*time.Minute), 0.95, true)
		cw.ObserveAntigravitySummary("ag-hot", *curNow)
		cw.ObserveAntigravitySummary("ag-cool", *curNow)

		return cw, sel, []*Auth{agHot, agCool}
	}

	t.Run("Place 1 sheds live passthrough primary generate, respects 35m cooldown, and skips auxiliary/pinned/direct providers", func(t *testing.T) {
		curNow := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
		cw, sel, auths := setupOverloadedAntigravityPool(t, &curNow)

		// Pre-bind inst-p1 to ag-hot at curNow - 20m (Tier 1 cold idle=20m) via single-auth pick.
		tBind := curNow.Add(-20 * time.Minute)
		savedNow := curNow
		curNow = tBind
		bindOpts := makePassthroughOpts("inst-p1", "streamGenerateContent", "gemini-4-neon", "77777777-7777-4777-8777-777777777701", nil)
		if p, err := sel.Pick(context.Background(), "antigravity", "gemini-4-neon", bindOpts, []*Auth{auths[0]}); err != nil || p.ID != "ag-hot" {
			t.Fatalf("bind inst-p1 = (%v, %v), want ag-hot", p, err)
		}
		antigravityrelay.RecordGenerateBinding(passthroughSessionKey(bindOpts), bindOpts.Passthrough.Body, "ag-hot", tBind)

		// Pre-bind inst-aux and inst-pin to ag-hot at tBind too.
		auxBindOpts := makePassthroughOpts("inst-aux", "streamGenerateContent", "gemini-4-neon", "77777777-7777-4777-8777-777777777702", nil)
		if p, err := sel.Pick(context.Background(), "antigravity", "gemini-4-neon", auxBindOpts, []*Auth{auths[0]}); err != nil || p.ID != "ag-hot" {
			t.Fatalf("bind inst-aux = (%v, %v), want ag-hot", p, err)
		}
		antigravityrelay.RecordGenerateBinding(passthroughSessionKey(auxBindOpts), auxBindOpts.Passthrough.Body, "ag-hot", tBind)

		pinBindOpts := makePassthroughOpts("inst-pin", "streamGenerateContent", "gemini-4-neon", "77777777-7777-4777-8777-777777777703", map[string]any{
			cliproxyexecutor.PinnedAuthMetadataKey: "ag-hot",
		})
		if p, err := sel.Pick(context.Background(), "antigravity", "gemini-4-neon", pinBindOpts, []*Auth{auths[0]}); err != nil || p.ID != "ag-hot" {
			t.Fatalf("bind inst-pin = (%v, %v), want ag-hot", p, err)
		}
		antigravityrelay.RecordGenerateBinding(passthroughSessionKey(pinBindOpts), pinBindOpts.Passthrough.Body, "ag-hot", tBind)

		curNow = savedNow

		// 1. Auxiliary flash-lite call MUST NOT shed.
		auxOpts := makePassthroughOpts("inst-aux", "streamGenerateContent", "gemini-2.5-flash-lite", "77777777-7777-4777-8777-777777777702", nil)
		if p, err := sel.Pick(context.Background(), "antigravity", "gemini-2.5-flash-lite", auxOpts, auths); err != nil || p.ID != "ag-hot" {
			t.Fatalf("auxiliary flash-lite Pick = (%v, %v), want sticky ag-hot", p, err)
		}

		// 2. Strict PinnedAuthMetadataKey MUST NOT shed.
		pinOpts := makePassthroughOpts("inst-pin", "streamGenerateContent", "gemini-4-neon", "77777777-7777-4777-8777-777777777703", map[string]any{
			cliproxyexecutor.PinnedAuthMetadataKey: "ag-hot",
		})
		if p, err := sel.Pick(context.Background(), "antigravity", "gemini-4-neon", pinOpts, auths); err != nil || p.ID != "ag-hot" {
			t.Fatalf("strict pin Pick = (%v, %v), want sticky ag-hot", p, err)
		}

		// 3. Primary passthrough generate on inst-p1 MUST shed ag-hot -> ag-cool with CrossAccountFailoverMetadataKey = true.
		shedOpts := makePassthroughOpts("inst-p1", "streamGenerateContent", "gemini-4-neon", "77777777-7777-4777-8777-777777777701", nil)
		pShed, err := sel.Pick(context.Background(), "antigravity", "gemini-4-neon", shedOpts, auths)
		if err != nil || pShed == nil || pShed.ID != "ag-cool" {
			t.Fatalf("Place 1 primary generate Pick = (%v, %v), want ag-cool", pShed, err)
		}
		if !isCrossAccountFailoverMetadata(shedOpts.Metadata) {
			t.Fatal("expected CrossAccountFailoverMetadataKey = true after Place 1 shed")
		}
		canonicalP1 := sessionMetadataString(shedOpts.Metadata, cliproxyexecutor.CanonicalSessionIDMetadataKey)
		if !cw.ensureTracker().SessionSwitchCooldownActive(canonicalP1, shedSessionCooldown, curNow.Add(34*time.Minute)) {
			t.Fatal("expected Place 1 shed to arm 35m per-session cooldown")
		}

		// 4. Direct Claude and direct Codex sticky sessions MUST NOT shed mid-session at Place 1.
		cHot := &Auth{
			ID: "claude-hot", Provider: "claude", Status: StatusActive,
			Quota: QuotaState{ObservedAt: curNow.Add(-15 * time.Minute), Signals: claudeDualSignals(curNow.Add(48*time.Hour), 0.15, curNow.Add(3*time.Hour), 0.20, true)},
		}
		cw.ObserveAuthQuota(cHot, "claude-opus-5-5", curNow.Add(-15*time.Minute))
		cHot.Quota = QuotaState{ObservedAt: curNow, Signals: claudeDualSignals(curNow.Add(48*time.Hour), 0.25, curNow.Add(3*time.Hour), 0.65, true)}
		cw.ObserveAuthQuota(cHot, "claude-opus-5-5", curNow)
		cCool := &Auth{
			ID: "claude-cool", Provider: "claude", Status: StatusActive,
			Quota: QuotaState{ObservedAt: curNow, Signals: claudeDualSignals(curNow.Add(48*time.Hour), 0.10, curNow.Add(4*time.Hour), 0.05, true)},
		}
		cw.ObserveAuthQuota(cCool, "claude-opus-5-5", curNow)

		clOpts := cliproxyexecutor.Options{Headers: http.Header{"X-Session-Id": {"direct-claude-p1"}}}
		if p, err := sel.Pick(context.Background(), "claude", "claude-opus-5-5", clOpts, []*Auth{cHot}); err != nil || p.ID != "claude-hot" {
			t.Fatalf("bind direct claude = (%v, %v), want claude-hot", p, err)
		}
		curNow = curNow.Add(20 * time.Minute)
		if p, err := sel.Pick(context.Background(), "claude", "claude-opus-5-5", cliproxyexecutor.Options{Headers: http.Header{"X-Session-Id": {"direct-claude-p1"}}}, []*Auth{cHot, cCool}); err != nil || p.ID != "claude-hot" {
			t.Fatalf("direct claude sticky Pick = (%v, %v), want sticky claude-hot (no Place 1 shed)", p, err)
		}

		xHot := &Auth{ID: "codex-hot", Provider: "codex", Status: StatusActive, Quota: cHot.Quota}
		xCool := &Auth{ID: "codex-cool", Provider: "codex", Status: StatusActive, Quota: cCool.Quota}
		if p, err := sel.Pick(context.Background(), "codex", "gpt-5.4", cliproxyexecutor.Options{Headers: http.Header{"X-Session-Id": {"direct-codex-p1"}}}, []*Auth{xHot}); err != nil || p.ID != "codex-hot" {
			t.Fatalf("bind direct codex = (%v, %v), want codex-hot", p, err)
		}
		if p, err := sel.Pick(context.Background(), "codex", "gpt-5.4", cliproxyexecutor.Options{Headers: http.Header{"X-Session-Id": {"direct-codex-p1"}}}, []*Auth{xHot, xCool}); err != nil || p.ID != "codex-hot" {
			t.Fatalf("direct codex sticky Pick = (%v, %v), want sticky codex-hot (no Place 1 shed)", p, err)
		}
	})

	t.Run("Place 2 overrides overloaded cold preferred auth and forced 429 failover records switch cooldown", func(t *testing.T) {
		curNow := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
		cw, sel, auths := setupOverloadedAntigravityPool(t, &curNow)

		// Cold preferred session pointing at overloaded ag-hot yields to ag-cool via Place 2.
		p2Opts := makePassthroughOpts("inst-p2-cold", antigravityrelay.MethodLoadCodeAssist, "", "", map[string]any{
			cliproxyexecutor.PreferredAuthMetadataKey:               "ag-hot",
			cliproxyexecutor.AntigravityStartupModelHintMetadataKey: "gemini-4-neon",
		})
		picked, err := sel.Pick(context.Background(), "antigravity", "", p2Opts, auths)
		if err != nil || picked == nil || picked.ID != "ag-cool" {
			t.Fatalf("Place 2 cold preferred Pick = (%v, %v), want ag-cool", picked, err)
		}
		if !isCrossAccountFailoverMetadata(p2Opts.Metadata) {
			t.Fatal("expected CrossAccountFailoverMetadataKey = true after Place 2 override")
		}

		// Subsequent turn still carrying /account/ag-hot stays on ag-cool.
		curNow = curNow.Add(2 * time.Second)
		p2Turn2 := makePassthroughOpts("inst-p2-cold", "streamGenerateContent", "gemini-4-neon", "88888888-8888-4888-8888-888888888801", map[string]any{
			cliproxyexecutor.PreferredAuthMetadataKey: "ag-hot",
		})
		picked2, err := sel.Pick(context.Background(), "antigravity", "gemini-4-neon", p2Turn2, auths)
		if err != nil || picked2 == nil || picked2.ID != "ag-cool" {
			t.Fatalf("Place 2 Turn 2 Pick = (%v, %v), want sticky ag-cool", picked2, err)
		}

		// Strict pin on cold overloaded ag-hot MUST stay on ag-hot.
		pinColdOpts := makePassthroughOpts("inst-p2-pin", antigravityrelay.MethodLoadCodeAssist, "", "", map[string]any{
			cliproxyexecutor.PreferredAuthMetadataKey:               "ag-hot",
			cliproxyexecutor.PinnedAuthMetadataKey:                  "ag-hot",
			cliproxyexecutor.AntigravityStartupModelHintMetadataKey: "gemini-4-neon",
		})
		pickedPin, err := sel.Pick(context.Background(), "antigravity", "", pinColdOpts, auths)
		if err != nil || pickedPin == nil || pickedPin.ID != "ag-hot" {
			t.Fatalf("strict pin cold Pick = (%v, %v), want ag-hot", pickedPin, err)
		}

		// Forced 429 failover records 35m switch cooldown.
		f429Opts := makePassthroughOpts("inst-forced-429", "streamGenerateContent", "gemini-4-neon", "88888888-8888-4888-8888-888888888802", nil)
		if p, err := sel.Pick(context.Background(), "antigravity", "gemini-4-neon", f429Opts, []*Auth{auths[0]}); err != nil || p.ID != "ag-hot" {
			t.Fatalf("bind forced-429 = (%v, %v), want ag-hot", p, err)
		}
		antigravityrelay.RecordGenerateBinding(passthroughSessionKey(f429Opts), f429Opts.Passthrough.Body, "ag-hot", curNow)
		auths[0].ModelStates = map[string]*ModelState{
			"gemini-4-neon": {
				Unavailable:    true,
				NextRetryAfter: curNow.Add(time.Hour),
				Quota:          QuotaState{Exceeded: true, NextRecoverAt: curNow.Add(time.Hour)},
			},
		}
		failOpts := makePassthroughOpts("inst-forced-429", "streamGenerateContent", "gemini-4-neon", "88888888-8888-4888-8888-888888888802", nil)
		pFail, err := sel.Pick(context.Background(), "antigravity", "gemini-4-neon", failOpts, auths)
		if err != nil || pFail == nil || pFail.ID != "ag-cool" {
			t.Fatalf("forced 429 failover Pick = (%v, %v), want ag-cool", pFail, err)
		}
		canonicalF429 := sessionMetadataString(failOpts.Metadata, cliproxyexecutor.CanonicalSessionIDMetadataKey)
		if !cw.ensureTracker().SessionSwitchCooldownActive(canonicalF429, shedSessionCooldown, curNow.Add(34*time.Minute)) {
			t.Fatal("expected forced 429 failover to record 35m session switch cooldown")
		}
	})

	t.Run("Place 2 startup model-hint filters unsupported free-tier and 429-cooldown peers", func(t *testing.T) {
		curNow := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
		cw, sel, baseAuths := setupOverloadedAntigravityPool(t, &curNow)
		agHot := baseAuths[0]
		agCool := baseAuths[1]

		// Free-tier account lacks gemini-4-neon (only lists flash-lite) but has a sooner
		// weekly reset and full 5h quota so TryPreemptiveShed would pick it if unfiltered.
		agFree := &Auth{ID: "ag-free", Provider: "antigravity", Status: StatusActive}
		wFree := curNow.Add(18 * time.Hour).UTC().Format(time.RFC3339)
		fhFree := curNow.Add(4 * time.Hour).UTC().Format(time.RFC3339)
		antigravityrelay.CaptureQuota("ag-free", antigravityrelay.MethodLoadCodeAssist, []byte(`{"currentTier":{"id":"free-tier"}}`))
		antigravityrelay.CaptureQuota("ag-free", antigravityrelay.MethodFetchAvailableModels, []byte(fmt.Sprintf(
			`{"models":{"gemini-2.5-flash-lite":{"quotaInfo":{"remainingFraction":1.0,"resetTime":"%s"}}}}`, wFree)))
		antigravityrelay.CaptureQuota("ag-free", antigravityrelay.MethodRetrieveUserQuotaSummary, []byte(fmt.Sprintf(
			`{"groups":[{"displayName":"Gemini","buckets":[{"bucketId":"gemini-weekly","remainingFraction":1.0,"resetTime":"%s"},{"bucketId":"gemini-5h","remainingFraction":1.0,"resetTime":"%s"}]}]}`,
			wFree, fhFree)))
		cw.ObserveAntigravitySummary("ag-free", curNow)

		// Paid account in 429 cooldown for gemini-4-neon with a sooner weekly reset and full 5h quota
		// so TryPreemptiveShed would pick it if unfiltered.
		ag429 := &Auth{
			ID:       "ag-429",
			Provider: "antigravity",
			Status:   StatusActive,
			ModelStates: map[string]*ModelState{
				"gemini-4-neon": {
					Unavailable:    true,
					NextRetryAfter: curNow.Add(30 * time.Minute),
					Quota:          QuotaState{Exceeded: true, NextRecoverAt: curNow.Add(30 * time.Minute)},
				},
			},
		}
		recordAntigravityGeminiDualQuota("ag-429", curNow, curNow.Add(20*time.Hour), 1.0, curNow.Add(4*time.Hour), 1.0, true)
		cw.ObserveAntigravitySummary("ag-429", curNow)

		pool := []*Auth{agHot, agFree, ag429, agCool}
		startOpts := makePassthroughOpts("inst-p2-filter", antigravityrelay.MethodLoadCodeAssist, "", "", map[string]any{
			cliproxyexecutor.PreferredAuthMetadataKey:               "ag-hot",
			cliproxyexecutor.AntigravityStartupModelHintMetadataKey: "gemini-4-neon",
		})
		picked, err := sel.Pick(context.Background(), "antigravity", "", startOpts, pool)
		if err != nil || picked == nil || picked.ID != "ag-cool" {
			t.Fatalf("Place 2 startup Pick with free+429 peers = (%v, %v), want ag-cool", picked, err)
		}
	})

	t.Run("Layer A ignores foreign genAuthID timestamp after Place 2 startup move", func(t *testing.T) {
		antigravityrelay.ResetQuotaForTest()
		antigravityrelay.ResetIsolationForTest()
		t.Cleanup(func() {
			antigravityrelay.ResetQuotaForTest()
			antigravityrelay.ResetIsolationForTest()
		})

		t0 := time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)
		curNow := t0
		clockFn := func() time.Time { return curNow }
		t.Cleanup(antigravityrelay.SetQuotaClockForTest(clockFn))
		t.Cleanup(antigravityrelay.SetIsolationNowForTest(clockFn))

		cw := NewClaudeWeeklyResetFirstSelector(&RoundRobinSelector{})
		sel := NewSessionAffinitySelectorWithConfig(SessionAffinityConfig{
			Fallback: cw,
			TTL:      4 * time.Hour,
		})
		t.Cleanup(sel.Stop)
		t.Cleanup(sel.SetClockForTest(clockFn))

		ag1 := &Auth{ID: "ag-1", Provider: "antigravity", Status: StatusActive}
		ag2 := &Auth{ID: "ag-2", Provider: "antigravity", Status: StatusActive}
		ag3 := &Auth{ID: "ag-3", Provider: "antigravity", Status: StatusActive}
		auths := []*Auth{ag1, ag2, ag3}

		// old-inst generates C1 on ag-1 at t0.
		const cascID = "88888888-8888-4888-8888-888888888899"
		oldOpts := makePassthroughOpts("old-inst", "streamGenerateContent", "gemini-4-neon", cascID, nil)
		antigravityrelay.RecordGenerateBinding(passthroughSessionKey(oldOpts), oldOpts.Passthrough.Body, "ag-1", t0)

		// Drive ag-1 into 5h overload over [t0+50m, t0+65m]; ag-2 is cool (24h weekly), ag-3 is cool (36h weekly).
		tObs1 := t0.Add(50 * time.Minute)
		curNow = tObs1
		recordAntigravityGeminiDualQuota("ag-1", curNow, curNow.Add(48*time.Hour), 0.85, curNow.Add(3*time.Hour), 0.80, true)
		recordAntigravityGeminiDualQuota("ag-2", curNow, curNow.Add(24*time.Hour), 0.90, curNow.Add(4*time.Hour), 0.95, true)
		recordAntigravityGeminiDualQuota("ag-3", curNow, curNow.Add(36*time.Hour), 0.90, curNow.Add(4*time.Hour), 0.95, true)
		cw.ObserveAntigravitySummary("ag-1", curNow)
		cw.ObserveAntigravitySummary("ag-2", curNow)
		cw.ObserveAntigravitySummary("ag-3", curNow)
		for i := range 50 {
			cw.ObserveTurn(ag1, "gemini-4-neon", fmt.Sprintf("foreign-bg-%d", i%10), tObs1.Add(time.Duration(i)*15*time.Second))
		}

		curNow = t0.Add(65 * time.Minute)
		recordAntigravityGeminiDualQuota("ag-1", curNow, curNow.Add(48*time.Hour), 0.76, curNow.Add(165*time.Minute), 0.35, true)
		recordAntigravityGeminiDualQuota("ag-2", curNow, curNow.Add(24*time.Hour), 0.90, curNow.Add(225*time.Minute), 0.95, true)
		recordAntigravityGeminiDualQuota("ag-3", curNow, curNow.Add(36*time.Hour), 0.90, curNow.Add(225*time.Minute), 0.95, true)
		cw.ObserveAntigravitySummary("ag-1", curNow)
		cw.ObserveAntigravitySummary("ag-2", curNow)
		cw.ObserveAntigravitySummary("ag-3", curNow)

		// At t0+65m, new-inst starts with /account/ag-1/model/gemini-4-neon -> Place 2 moves startup to ag-2.
		startOpts := makePassthroughOpts("new-inst-foreign", antigravityrelay.MethodLoadCodeAssist, "", "", map[string]any{
			cliproxyexecutor.PreferredAuthMetadataKey:               "ag-1",
			cliproxyexecutor.AntigravityStartupModelHintMetadataKey: "gemini-4-neon",
		})
		pickedStart, err := sel.Pick(context.Background(), "antigravity", "", startOpts, auths)
		if err != nil || pickedStart == nil || pickedStart.ID != "ag-2" {
			t.Fatalf("startup Pick = (%v, %v), want ag-2 via Place 2", pickedStart, err)
		}

		// 1s later, ag-3 resets soonest (12h) so any spurious Layer A idle-drop of ag-2 would double-switch to ag-3.
		curNow = curNow.Add(time.Second)
		recordAntigravityGeminiDualQuota("ag-3", curNow, curNow.Add(12*time.Hour), 0.90, curNow.Add(225*time.Minute), 0.95, true)
		cw.ObserveAntigravitySummary("ag-3", curNow)

		turn1Opts := makePassthroughOpts("new-inst-foreign", "streamGenerateContent", "gemini-4-neon", cascID, map[string]any{
			cliproxyexecutor.PreferredAuthMetadataKey:               "ag-1",
			cliproxyexecutor.AntigravityStartupModelHintMetadataKey: "gemini-4-neon",
		})
		pickedTurn1, err := sel.Pick(context.Background(), "antigravity", "gemini-4-neon", turn1Opts, auths)
		if err != nil || pickedTurn1 == nil || pickedTurn1.ID != "ag-2" {
			t.Fatalf("Turn 1 Pick with foreign cascade C1 = (%v, %v), want sticky ag-2 (no double-switch to ag-3)", pickedTurn1, err)
		}
	})

	t.Run("Turn 1 after model-less preferred startup uses cold threshold without shedBurnOffset", func(t *testing.T) {
		antigravityrelay.ResetQuotaForTest()
		antigravityrelay.ResetIsolationForTest()
		t.Cleanup(func() {
			antigravityrelay.ResetQuotaForTest()
			antigravityrelay.ResetIsolationForTest()
		})

		curNow := time.Date(2026, 12, 31, 13, 0, 0, 0, time.UTC)
		clockFn := func() time.Time { return curNow }
		t.Cleanup(antigravityrelay.SetQuotaClockForTest(clockFn))
		t.Cleanup(antigravityrelay.SetIsolationNowForTest(clockFn))

		cw := NewClaudeWeeklyResetFirstSelector(&RoundRobinSelector{})
		sel := NewSessionAffinitySelectorWithConfig(SessionAffinityConfig{
			Fallback: cw,
			TTL:      4 * time.Hour,
		})
		t.Cleanup(sel.Stop)
		t.Cleanup(sel.SetClockForTest(clockFn))

		ag1 := &Auth{ID: "ag-1", Provider: "antigravity", Status: StatusActive}
		ag2 := &Auth{ID: "ag-2", Provider: "antigravity", Status: StatusActive}
		auths := []*Auth{ag1, ag2}

		// Craft ag-1 with ShedRho around 1.08 (strictly between cold 1.00 and hot 1.38):
		// Over 15m, 5h rem drops 0.472 -> 0.400 with 2.0h left in the 5h window.
		tStart := curNow.Add(-15 * time.Minute)
		curNow = tStart
		recordAntigravityGeminiDualQuota("ag-1", curNow, curNow.Add(48*time.Hour), 0.85, curNow.Add(135*time.Minute), 0.472, true)
		recordAntigravityGeminiDualQuota("ag-2", curNow, curNow.Add(48*time.Hour), 0.90, curNow.Add(4*time.Hour), 0.95, true)
		cw.ObserveAntigravitySummary("ag-1", curNow)
		cw.ObserveAntigravitySummary("ag-2", curNow)

		curNow = tStart.Add(15 * time.Minute)
		recordAntigravityGeminiDualQuota("ag-1", curNow, curNow.Add(48*time.Hour), 0.84, curNow.Add(2*time.Hour), 0.400, true)
		recordAntigravityGeminiDualQuota("ag-2", curNow, curNow.Add(48*time.Hour), 0.90, curNow.Add(225*time.Minute), 0.95, true)
		cw.ObserveAntigravitySummary("ag-1", curNow)
		cw.ObserveAntigravitySummary("ag-2", curNow)

		// Verify ag-1 ShedRho is strictly between shedColdRho (1.00) and shedHotRho (1.38).
		cohort, bds, _ := cw.evaluateWeeklyCohortBreakdowns(auths, "gemini-4-neon", curNow)
		var ag1Rho float64
		for i, c := range cohort {
			if c.auth.ID == "ag-1" {
				ag1Rho = bds[i].ShedRho
			}
		}
		if ag1Rho < shedColdRho || ag1Rho >= shedHotRho {
			t.Fatalf("ag-1 ShedRho = %.3f, want in [%.2f, %.2f)", ag1Rho, shedColdRho, shedHotRho)
		}

		// Step 1: Model-less /account/ag-1 startup (model == "", no hint) binds to ag-1 without Place 2.
		startOpts := makePassthroughOpts("inst-modelless-pref", antigravityrelay.MethodLoadCodeAssist, "", "", map[string]any{
			cliproxyexecutor.PreferredAuthMetadataKey: "ag-1",
		})
		pickedStart, err := sel.Pick(context.Background(), "antigravity", "", startOpts, auths)
		if err != nil || pickedStart == nil || pickedStart.ID != "ag-1" {
			t.Fatalf("model-less startup Pick = (%v, %v), want ag-1", pickedStart, err)
		}

		// Step 2: 1s later, Turn 1 gemini-4-neon with brand-new cascade_id sheds via isColdPreferred=true to ag-2.
		curNow = curNow.Add(time.Second)
		turn1Opts := makePassthroughOpts("inst-modelless-pref", "streamGenerateContent", "gemini-4-neon", "88888888-8888-4888-8888-888888888877", map[string]any{
			cliproxyexecutor.PreferredAuthMetadataKey: "ag-1",
		})
		pickedTurn1, err := sel.Pick(context.Background(), "antigravity", "gemini-4-neon", turn1Opts, auths)
		if err != nil || pickedTurn1 == nil || pickedTurn1.ID != "ag-2" {
			t.Fatalf("Turn 1 after model-less preferred startup Pick = (%v, %v), want ag-2 (rho=%.3f)", pickedTurn1, err, ag1Rho)
		}
		if !isCrossAccountFailoverMetadata(turn1Opts.Metadata) {
			t.Fatal("expected CrossAccountFailoverMetadataKey = true after cold preferred Turn 1 shed")
		}
		// Must not charge shedBurnOffset on ag-1 for a session that never generated there.
		st1 := cw.ensureTracker().states[quotaBucketKey{provider: "antigravity", authID: "ag-1", bucket: "gemini"}]
		if st1 != nil && st1.shedBurnOffset != 0 {
			t.Fatalf("ag-1 shedBurnOffset = %.4f, want 0 for cold preferred Turn 1 shed", st1.shedBurnOffset)
		}
	})
}

func TestSessionAffinity_ConcurrentShedNotClobberedByParallelCacheHit(t *testing.T) {
	antigravityrelay.ResetQuotaForTest()
	antigravityrelay.ResetIsolationForTest()
	t.Cleanup(func() {
		antigravityrelay.ResetQuotaForTest()
		antigravityrelay.ResetIsolationForTest()
	})

	var clockMu sync.Mutex
	curNow := time.Date(2026, 12, 31, 14, 0, 0, 0, time.UTC)
	clockFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curNow
	}
	setClock := func(ts time.Time) {
		clockMu.Lock()
		curNow = ts
		clockMu.Unlock()
	}
	t.Cleanup(antigravityrelay.SetQuotaClockForTest(clockFn))
	t.Cleanup(antigravityrelay.SetIsolationNowForTest(clockFn))

	cw := NewClaudeWeeklyResetFirstSelector(&RoundRobinSelector{})
	sel := NewSessionAffinitySelectorWithConfig(SessionAffinityConfig{
		Fallback: cw,
		TTL:      4 * time.Hour,
	})
	t.Cleanup(sel.Stop)
	t.Cleanup(sel.SetClockForTest(clockFn))

	agHot := &Auth{ID: "ag-race-hot", Provider: "antigravity", Status: StatusActive}
	agCool := &Auth{ID: "ag-race-cool", Provider: "antigravity", Status: StatusActive}
	auths := []*Auth{agHot, agCool}

	// Bind session at t0 - 20m on ag-race-hot so idle = 20m (Tier 1 cold).
	tTarget := curNow
	tBind := tTarget.Add(-20 * time.Minute)
	setClock(tBind)
	const sessID = "inst-concurrent-shed"
	const cascID = "99999999-9999-4999-8999-999999999901"
	initOpts := makePassthroughOpts(sessID, "streamGenerateContent", "gemini-4-neon", cascID, nil)
	if p, err := sel.Pick(context.Background(), "antigravity", "gemini-4-neon", initOpts, []*Auth{agHot}); err != nil || p.ID != "ag-race-hot" {
		t.Fatalf("initial bind = (%v, %v), want ag-race-hot", p, err)
	}
	antigravityrelay.RecordGenerateBinding(passthroughSessionKey(initOpts), initOpts.Passthrough.Body, "ag-race-hot", tBind)

	// Drive ag-race-hot into severe 5h burn over the last 15m.
	tObs1 := tTarget.Add(-15 * time.Minute)
	setClock(tObs1)
	recordAntigravityGeminiDualQuota("ag-race-hot", tObs1, tObs1.Add(48*time.Hour), 0.85, tObs1.Add(3*time.Hour), 0.80, true)
	recordAntigravityGeminiDualQuota("ag-race-cool", tObs1, tObs1.Add(48*time.Hour), 0.90, tObs1.Add(4*time.Hour), 0.95, true)
	cw.ObserveAntigravitySummary("ag-race-hot", tObs1)
	cw.ObserveAntigravitySummary("ag-race-cool", tObs1)
	for i := range 50 {
		cw.ObserveTurn(agHot, "gemini-4-neon", fmt.Sprintf("race-bg-%d", i%10), tObs1.Add(time.Duration(i)*15*time.Second))
	}

	setClock(tTarget)
	recordAntigravityGeminiDualQuota("ag-race-hot", tTarget, tTarget.Add(48*time.Hour), 0.76, tTarget.Add(165*time.Minute), 0.35, true)
	recordAntigravityGeminiDualQuota("ag-race-cool", tTarget, tTarget.Add(48*time.Hour), 0.90, tTarget.Add(225*time.Minute), 0.95, true)
	cw.ObserveAntigravitySummary("ag-race-hot", tTarget)
	cw.ObserveAntigravitySummary("ag-race-cool", tTarget)

	// Fire 24 parallel generate Picks on the same session: one sheds ag-race-hot -> ag-race-cool
	// while parallel non-shed cache hits and OnResult completions for ag-race-hot race concurrently.
	const workers = 24
	start := make(chan struct{})
	var movedCount atomic.Int32
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			opts := makePassthroughOpts(sessID, "streamGenerateContent", "gemini-4-neon", cascID, nil)
			picked, err := sel.Pick(context.Background(), "antigravity", "gemini-4-neon", opts, auths)
			if err != nil || picked == nil {
				t.Errorf("concurrent Pick failed: (%v, %v)", picked, err)
				return
			}
			if picked.ID == "ag-race-cool" {
				movedCount.Add(1)
			}
			sel.OnResult(Result{
				AuthID:   picked.ID,
				Provider: "antigravity",
				Model:    "gemini-4-neon",
				Options:  opts,
				Success:  true,
			})
		}()
	}
	close(start)
	wg.Wait()

	if movedCount.Load() < 1 {
		t.Fatalf("expected at least 1 concurrent goroutine to shed to ag-race-cool, got %d", movedCount.Load())
	}

	// Verify SessionCache was NOT clobbered back to ag-race-hot!
	afterOpts := makePassthroughOpts(sessID, "streamGenerateContent", "gemini-4-neon", cascID, nil)
	gotAfter, err := sel.Pick(context.Background(), "antigravity", "gemini-4-neon", afterOpts, auths)
	if err != nil || gotAfter == nil || gotAfter.ID != "ag-race-cool" {
		t.Fatalf("post-race Pick = (%v, %v), want ag-race-cool (parallel cache hit must not clobber shed)", gotAfter, err)
	}
}
