package auth

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/antigravityrelay"
	internallogging "github.com/router-for-me/CLIProxyAPI/v8/internal/logging"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

func claudeDualSignals(weeklyReset time.Time, weeklyUsed float64, fiveReset time.Time, fiveUsed float64, include5h bool) map[string]string {
	sig := map[string]string{
		"Anthropic-Ratelimit-Unified-Status":         "allowed",
		"Anthropic-Ratelimit-Unified-7d-Status":      "allowed",
		"Anthropic-Ratelimit-Unified-7d-Utilization": strconv.FormatFloat(weeklyUsed, 'f', 4, 64),
		"Anthropic-Ratelimit-Unified-7d-Reset":       strconv.FormatInt(weeklyReset.Unix(), 10),
	}
	if include5h {
		sig["Anthropic-Ratelimit-Unified-5h-Status"] = "allowed"
		sig["Anthropic-Ratelimit-Unified-5h-Utilization"] = strconv.FormatFloat(fiveUsed, 'f', 4, 64)
		if !fiveReset.IsZero() {
			sig["Anthropic-Ratelimit-Unified-5h-Reset"] = strconv.FormatInt(fiveReset.Unix(), 10)
		}
	}
	return sig
}

func codexDualSignals(weeklyReset time.Time, weeklyUsedPct float64, weeklyWindowMins int64, fiveReset time.Time, fiveUsedPct float64, include5h bool) map[string]string {
	if !include5h {
		return map[string]string{
			"X-Codex-Allowed":                "true",
			"X-Codex-Primary-Used-Percent":   strconv.FormatFloat(weeklyUsedPct, 'f', 2, 64),
			"X-Codex-Primary-Window-Minutes": strconv.FormatInt(weeklyWindowMins, 10),
			"X-Codex-Primary-Reset-At":       strconv.FormatInt(weeklyReset.Unix(), 10),
		}
	}
	sig := map[string]string{
		"X-Codex-Allowed":                  "true",
		"X-Codex-Primary-Used-Percent":     strconv.FormatFloat(fiveUsedPct, 'f', 2, 64),
		"X-Codex-Primary-Window-Minutes":   "300",
		"X-Codex-Secondary-Used-Percent":   strconv.FormatFloat(weeklyUsedPct, 'f', 2, 64),
		"X-Codex-Secondary-Window-Minutes": strconv.FormatInt(weeklyWindowMins, 10),
		"X-Codex-Secondary-Reset-At":       strconv.FormatInt(weeklyReset.Unix(), 10),
	}
	if !fiveReset.IsZero() {
		sig["X-Codex-Primary-Reset-At"] = strconv.FormatInt(fiveReset.Unix(), 10)
	}
	return sig
}

func TestWeekly5hScheduler_Equal37hPairStaggersOrganicStartsAndExcludes6d(t *testing.T) {
	antigravityrelay.ResetQuotaForTest()
	antigravityrelay.ResetIsolationForTest()
	t.Cleanup(func() {
		antigravityrelay.ResetQuotaForTest()
		antigravityrelay.ResetIsolationForTest()
	})

	curNow := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	restoreClock := antigravityrelay.SetQuotaClockForTest(func() time.Time { return curNow })
	t.Cleanup(restoreClock)

	r37 := curNow.Add(37 * time.Hour).Format(time.RFC3339)
	r144 := curNow.Add(144 * time.Hour).Format(time.RFC3339)
	for _, tc := range []struct {
		id, reset string
	}{
		{"ag-a", r37},
		{"ag-b", r37},
		{"ag-6d", r144},
	} {
		antigravityrelay.CaptureQuota(tc.id, antigravityrelay.MethodRetrieveUserQuotaSummary, []byte(
			`{"groups":[{"displayName":"Gemini","buckets":[{"bucketId":"gemini-weekly","remainingFraction":1,"resetTime":"`+tc.reset+`"},{"bucketId":"gemini-5h","remainingFraction":1}]}]}`,
		))
	}

	sel := NewClaudeWeeklyResetFirstSelector(&RoundRobinSelector{})
	sel.nowFunc = func() time.Time { return curNow }
	auths := []*Auth{
		{ID: "ag-a", Provider: "antigravity", Status: StatusActive},
		{ID: "ag-b", Provider: "antigravity", Status: StatusActive},
		{ID: "ag-6d", Provider: "antigravity", Status: StatusActive},
	}

	first, err := sel.Pick(context.Background(), "antigravity", "gemini-4-neon-high", cliproxyexecutor.Options{}, auths)
	if err != nil {
		t.Fatalf("first Pick() error = %v", err)
	}
	if first.ID != "ag-a" {
		t.Fatalf("first Pick() = %q, want ag-a", first.ID)
	}

	// Second brand-new session arrives before summary refreshes: must go to ag-b
	// to start ag-b's 5h window organically, never touching ag-6d.
	curNow = curNow.Add(10 * time.Second)
	second, err := sel.Pick(context.Background(), "antigravity", "gemini-4-neon-high", cliproxyexecutor.Options{}, auths)
	if err != nil {
		t.Fatalf("second Pick() error = %v", err)
	}
	if second.ID != "ag-b" {
		t.Fatalf("second Pick() = %q, want ag-b (organic 5h start stagger)", second.ID)
	}

	// Verify 6d account is never selected while the 37h pair is eligible.
	for i := range 6 {
		curNow = curNow.Add(5 * time.Second)
		picked, errPick := sel.Pick(context.Background(), "antigravity", "gemini-4-neon-high", cliproxyexecutor.Options{}, auths)
		if errPick != nil {
			t.Fatalf("pick %d error = %v", i, errPick)
		}
		if picked.ID == "ag-6d" {
			t.Fatalf("pick %d selected 6-day account ag-6d while 37h cohort was eligible", i)
		}
	}
}

func TestWeekly5hScheduler_Equal37hStartupHintDoesNotSpuriouslyRebindTurn1(t *testing.T) {
	antigravityrelay.ResetQuotaForTest()
	antigravityrelay.ResetIsolationForTest()
	t.Cleanup(func() {
		antigravityrelay.ResetQuotaForTest()
		antigravityrelay.ResetIsolationForTest()
	})

	curNow := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	restoreClock := antigravityrelay.SetQuotaClockForTest(func() time.Time { return curNow })
	t.Cleanup(restoreClock)

	r37 := curNow.Add(37 * time.Hour).Format(time.RFC3339)
	for _, id := range []string{"ag-a", "ag-b"} {
		antigravityrelay.CaptureQuota(id, antigravityrelay.MethodRetrieveUserQuotaSummary, []byte(
			`{"groups":[{"displayName":"Gemini","buckets":[{"bucketId":"gemini-weekly","remainingFraction":1,"resetTime":"`+r37+`"},{"bucketId":"gemini-5h","remainingFraction":1}]}]}`,
		))
	}

	weeklySel := NewClaudeWeeklyResetFirstSelector(&RoundRobinSelector{})
	weeklySel.nowFunc = func() time.Time { return curNow }
	selector := NewSessionAffinitySelector(weeklySel)
	t.Cleanup(selector.Stop)

	auths := []*Auth{
		{ID: "ag-a", Provider: "antigravity", Status: StatusActive},
		{ID: "ag-b", Provider: "antigravity", Status: StatusActive},
	}
	headers := http.Header{"X-Session-Id": []string{"agy-relay:s:inst-37h-hint"}}

	startupOpts := cliproxyexecutor.Options{
		Headers: headers,
		Metadata: map[string]any{
			cliproxyexecutor.AntigravityStartupModelHintMetadataKey: "gemini-4-neon-high",
		},
		Passthrough: &cliproxyexecutor.PassthroughRequest{
			API:  antigravityrelay.APICloudCode,
			Call: antigravityrelay.MethodLoadCodeAssist,
		},
	}
	startupAuth, err := selector.Pick(context.Background(), "antigravity", "", startupOpts, auths)
	if err != nil {
		t.Fatalf("startup Pick() error = %v", err)
	}

	turn1Opts := cliproxyexecutor.Options{
		Headers:  headers,
		Metadata: map[string]any{},
		Passthrough: &cliproxyexecutor.PassthroughRequest{
			API:  antigravityrelay.APICloudCode,
			Call: "streamGenerateContent",
			Body: []byte(`{"model":"gemini-4-neon-high"}`),
		},
	}
	turn1Auth, err := selector.Pick(context.Background(), "antigravity", "gemini-4-neon-high", turn1Opts, auths)
	if err != nil {
		t.Fatalf("turn1 Pick() error = %v", err)
	}
	if turn1Auth.ID != startupAuth.ID {
		t.Fatalf("turn1 rebound from %q to %q on identical 37h pair", startupAuth.ID, turn1Auth.ID)
	}
	if xa, _ := turn1Opts.Metadata[cliproxyexecutor.CrossAccountFailoverMetadataKey].(bool); xa {
		t.Fatal("expected CrossAccountFailoverMetadataKey=false when startup already bound a healthy cohort account")
	}
}

func TestWeekly5hScheduler_TwelveHourCohortCutoffStrict(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)

	// 20h vs 35h (diff 15h > 12h): even when 20h is burning very hot with low 5h headroom,
	// 35h must be strictly excluded while 20h is still available.
	sel := NewClaudeWeeklyResetFirstSelector(&FillFirstSelector{})
	sel.nowFunc = func() time.Time { return now }

	auth20 := &Auth{
		ID:       "claude-20h",
		Provider: "claude",
		Quota: QuotaState{
			ObservedAt: now.Add(-15 * time.Minute),
			Signals:    claudeDualSignals(now.Add(20*time.Hour), 0.30, now.Add(4*time.Hour), 0.50, true),
		},
	}
	sel.ObserveAuthQuota(auth20, "claude-opus-5-5", now.Add(-15*time.Minute))
	auth20.Quota.ObservedAt = now
	auth20.Quota.Signals = claudeDualSignals(now.Add(20*time.Hour), 0.35, now.Add(4*time.Hour), 0.90, true)
	sel.ObserveAuthQuota(auth20, "claude-opus-5-5", now)

	auth35 := &Auth{
		ID:       "claude-35h",
		Provider: "claude",
		Quota: QuotaState{
			ObservedAt: now,
			Signals:    claudeDualSignals(now.Add(35*time.Hour), 0.10, time.Time{}, 0, true),
		},
	}
	picked, err := sel.Pick(context.Background(), "claude", "claude-opus-5-5", cliproxyexecutor.Options{}, []*Auth{auth20, auth35})
	if err != nil {
		t.Fatalf("Pick() error = %v", err)
	}
	if picked.ID != "claude-20h" {
		t.Fatalf("picked %q, want claude-20h (35h is >12h later and strictly excluded)", picked.ID)
	}

	// At exact 12h boundary (20h vs 32h), severe 5h overheating on 20h spills cleanly to 32h.
	auth32 := &Auth{
		ID:       "claude-32h",
		Provider: "claude",
		Quota: QuotaState{
			ObservedAt: now,
			Signals:    claudeDualSignals(now.Add(32*time.Hour), 0.10, time.Time{}, 0, true),
		},
	}
	pickedBoundary, err := sel.Pick(context.Background(), "claude", "claude-opus-5-5", cliproxyexecutor.Options{}, []*Auth{auth20, auth32})
	if err != nil {
		t.Fatalf("Pick() boundary error = %v", err)
	}
	if pickedBoundary.ID != "claude-32h" {
		t.Fatalf("picked %q at 12h boundary under severe 5h overheat, want claude-32h", pickedBoundary.ID)
	}
}

func TestWeekly5hScheduler_Urgent6hVs17hStrongPreferenceAndCrashOverflow(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	sel := NewClaudeWeeklyResetFirstSelector(&FillFirstSelector{})
	sel.nowFunc = func() time.Time { return now }

	// 6h account is healthy (under-paced), 17h account is unstarted (diff 11h <= 12h).
	auth6h := &Auth{
		ID:       "claude-6h",
		Provider: "claude",
		Quota: QuotaState{
			ObservedAt: now,
			Signals:    claudeDualSignals(now.Add(6*time.Hour), 0.40, now.Add(4*time.Hour), 0.15, true),
		},
	}
	auth17h := &Auth{
		ID:       "claude-17h",
		Provider: "claude",
		Quota: QuotaState{
			ObservedAt: now,
			Signals:    claudeDualSignals(now.Add(17*time.Hour), 0.10, time.Time{}, 0, true),
		},
	}

	snap6, _, _ := budgetWindowSnapshotForAuth(auth6h, "claude-opus-5-5", now)
	snap17, _, _ := budgetWindowSnapshotForAuth(auth17h, "claude-opus-5-5", now)
	sc6 := scoreWeeklyCohortCandidate(sel.ensureTracker(), auth6h.ID, snap6, snap6.WeeklyResetAt, now)
	sc17 := scoreWeeklyCohortCandidate(sel.ensureTracker(), auth17h.ID, snap17, snap6.WeeklyResetAt, now)
	if sc6 < 10*sc17 {
		t.Fatalf("expected strong preference for 6h over 17h (score6=%v, score17=%v, ratio=%.2f)", sc6, sc17, sc6/sc17)
	}

	picked, err := sel.Pick(context.Background(), "claude", "claude-opus-5-5", cliproxyexecutor.Options{}, []*Auth{auth6h, auth17h})
	if err != nil {
		t.Fatalf("Pick() error = %v", err)
	}
	if picked.ID != "claude-6h" {
		t.Fatalf("picked %q, want claude-6h", picked.ID)
	}

	// Now drive claude-6h into rapid 5h burn (projected to crash into 5h=0 in ~30m while 3.5h remain).
	t1 := now.Add(5 * time.Minute)
	auth6h.Quota.ObservedAt = t1
	auth6h.Quota.Signals = claudeDualSignals(now.Add(6*time.Hour), 0.45, now.Add(4*time.Hour), 0.35, true)
	sel.ObserveAuthQuota(auth6h, "claude-opus-5-5", t1)

	t2 := now.Add(20 * time.Minute)
	sel.nowFunc = func() time.Time { return t2 }
	auth6h.Quota.ObservedAt = t2
	auth6h.Quota.Signals = claudeDualSignals(now.Add(6*time.Hour), 0.55, now.Add(4*time.Hour), 0.85, true)
	sel.ObserveAuthQuota(auth6h, "claude-opus-5-5", t2)

	pickedHot, err := sel.Pick(context.Background(), "claude", "claude-opus-5-5", cliproxyexecutor.Options{}, []*Auth{auth6h, auth17h})
	if err != nil {
		t.Fatalf("Pick() hot error = %v", err)
	}
	if pickedHot.ID != "claude-17h" {
		t.Fatalf("picked %q when claude-6h is projected to crash into 5h=0, want overflow to claude-17h", pickedHot.ID)
	}
}

func TestWeekly5hScheduler_NoEmptierAccountOscillation(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	sel := NewClaudeWeeklyResetFirstSelector(&FillFirstSelector{})
	sel.nowFunc = func() time.Time { return now }

	// Account A (20h left) was ALREADY intentionally drained to 25% weekly remaining
	// and is 50% through its 5h window (2.5h left, on pace).
	// Account B (28h left, diff 8h <= 12h) is still at 95% weekly remaining and 90% 5h left (4.5h left).
	// Draining A must NOT cause traffic to shift back to B just because A is emptier.
	authA := &Auth{
		ID:       "claude-a-20h",
		Provider: "claude",
		Quota: QuotaState{
			ObservedAt: now,
			Signals:    claudeDualSignals(now.Add(20*time.Hour), 0.75, now.Add(150*time.Minute), 0.50, true),
		},
	}
	authB := &Auth{
		ID:       "claude-b-28h",
		Provider: "claude",
		Quota: QuotaState{
			ObservedAt: now,
			Signals:    claudeDualSignals(now.Add(28*time.Hour), 0.05, now.Add(270*time.Minute), 0.10, true),
		},
	}

	// Record matching gentle burn rates on both (both comfortably under-paced at 10%/hr).
	tPrev := now.Add(-15 * time.Minute)
	prevA := &Auth{ID: authA.ID, Provider: "claude", Quota: QuotaState{ObservedAt: tPrev, Signals: claudeDualSignals(now.Add(20*time.Hour), 0.74, now.Add(150*time.Minute), 0.475, true)}}
	prevB := &Auth{ID: authB.ID, Provider: "claude", Quota: QuotaState{ObservedAt: tPrev, Signals: claudeDualSignals(now.Add(28*time.Hour), 0.04, now.Add(270*time.Minute), 0.075, true)}}
	sel.ObserveAuthQuota(prevA, "claude-opus-5-5", tPrev)
	sel.ObserveAuthQuota(prevB, "claude-opus-5-5", tPrev)
	sel.ObserveAuthQuota(authA, "claude-opus-5-5", now)
	sel.ObserveAuthQuota(authB, "claude-opus-5-5", now)

	picked, err := sel.Pick(context.Background(), "claude", "claude-opus-5-5", cliproxyexecutor.Options{}, []*Auth{authA, authB})
	if err != nil {
		t.Fatalf("Pick() error = %v", err)
	}
	if picked.ID != "claude-a-20h" {
		t.Fatalf("picked %q, want claude-a-20h (emptier earlier-deadline account must not oscillate back to fuller peer)", picked.ID)
	}
}

func TestWeekly5hScheduler_ObservedBurnRateDecayAndFinishingSoonSweetSpot(t *testing.T) {
	t.Parallel()
	curNow := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	sel := NewClaudeWeeklyResetFirstSelector(&FillFirstSelector{})
	sel.nowFunc = func() time.Time { return curNow }

	weeklyReset := curNow.Add(37 * time.Hour)
	fiveResetA := curNow.Add(4 * time.Hour)
	fiveResetB := curNow.Add(4 * time.Hour)

	authA := &Auth{ID: "a", Provider: "claude", Quota: QuotaState{ObservedAt: curNow, Signals: claudeDualSignals(weeklyReset, 0.20, fiveResetA, 0.10, true)}}
	authB := &Auth{ID: "b", Provider: "claude", Quota: QuotaState{ObservedAt: curNow, Signals: claudeDualSignals(weeklyReset, 0.20, fiveResetB, 0.10, true)}}
	sel.ObserveAuthQuota(authA, "claude-opus-5-5", curNow)
	sel.ObserveAuthQuota(authB, "claude-opus-5-5", curNow)

	// Account A burns 40% in 20 minutes (120%/hr -> rho >> 1); Account B burns 2% in 20m (6%/hr).
	curNow = curNow.Add(20 * time.Minute)
	authA.Quota = QuotaState{ObservedAt: curNow, Signals: claudeDualSignals(weeklyReset, 0.28, fiveResetA, 0.50, true)}
	authB.Quota = QuotaState{ObservedAt: curNow, Signals: claudeDualSignals(weeklyReset, 0.21, fiveResetB, 0.12, true)}
	sel.ObserveAuthQuota(authA, "claude-opus-5-5", curNow)
	sel.ObserveAuthQuota(authB, "claude-opus-5-5", curNow)

	picked, err := sel.Pick(context.Background(), "claude", "claude-opus-5-5", cliproxyexecutor.Options{}, []*Auth{authA, authB})
	if err != nil {
		t.Fatalf("Pick() hot error = %v", err)
	}
	if picked.ID != "b" {
		t.Fatalf("picked %q while a burned at 120%%/hr, want b", picked.ID)
	}

	// Advance clock 2h40m with Account A completely idle (only 1h left on A's 5h with 50% left!),
	// while B is fresh (4h left on 5h with 80% left). Idle decay + finishing-soon bonus
	// must route back to A so A drains near 0% right before its 5h renewal.
	curNow = curNow.Add(160 * time.Minute)
	authB.Quota = QuotaState{ObservedAt: curNow, Signals: claudeDualSignals(weeklyReset, 0.25, curNow.Add(4*time.Hour), 0.20, true)}
	sel.ObserveAuthQuota(authB, "claude-opus-5-5", curNow)

	pickedFinish, err := sel.Pick(context.Background(), "claude", "claude-opus-5-5", cliproxyexecutor.Options{}, []*Auth{authA, authB})
	if err != nil {
		t.Fatalf("Pick() finish-soon error = %v", err)
	}
	if pickedFinish.ID != "a" {
		t.Fatalf("picked %q, want a (decayed idle burn + finishing soon with 50%% left in 1h)", pickedFinish.ID)
	}

	// Tiny-headroom guard: if A only has 3% 5h left with 1h remaining, new sessions
	// must prefer B so existing sticky sessions finish A without crashing new sessions.
	authA.Quota = QuotaState{ObservedAt: curNow, Signals: claudeDualSignals(weeklyReset, 0.38, fiveResetA, 0.97, true)}
	sel.ObserveAuthQuota(authA, "claude-opus-5-5", curNow)
	pickedGuard, err := sel.Pick(context.Background(), "claude", "claude-opus-5-5", cliproxyexecutor.Options{}, []*Auth{authA, authB})
	if err != nil {
		t.Fatalf("Pick() tiny-headroom error = %v", err)
	}
	if pickedGuard.ID != "b" {
		t.Fatalf("picked %q when a has only 3%% 5h left with 1h to reset, want b", pickedGuard.ID)
	}
}

func TestWeekly5hScheduler_MixedFiveHourAndNoFiveHourPools(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)

	t.Run("claude mixed pool equal deadline drains 5h first then spills to trusted no-5h", func(t *testing.T) {
		sel := NewClaudeWeeklyResetFirstSelector(&FillFirstSelector{})
		sel.nowFunc = func() time.Time { return now }

		// Note ID ordering: no-5h sorts alphabetically BEFORE 5h to prove ID-order invariance.
		no5h := &Auth{
			ID:       "a-trusted-no5h",
			Provider: "claude",
			Quota:    QuotaState{ObservedAt: now, Signals: claudeDualSignals(now.Add(24*time.Hour), 0.20, time.Time{}, 0, false)},
		}
		with5h := &Auth{
			ID:       "b-standard-5h",
			Provider: "claude",
			Quota:    QuotaState{ObservedAt: now, Signals: claudeDualSignals(now.Add(24*time.Hour), 0.20, now.Add(4*time.Hour), 0.15, true)},
		}

		picked, err := sel.Pick(context.Background(), "claude", "claude-opus-5-5", cliproxyexecutor.Options{}, []*Auth{no5h, with5h})
		if err != nil {
			t.Fatalf("Pick() error = %v", err)
		}
		if picked.ID != "b-standard-5h" {
			t.Fatalf("picked %q, want b-standard-5h (drain perishable 5h cycles first at equal deadline)", picked.ID)
		}

		// Overheat b-standard-5h -> overflow spills cleanly to a-trusted-no5h.
		t1 := now.Add(15 * time.Minute)
		sel.nowFunc = func() time.Time { return t1 }
		with5h.Quota = QuotaState{ObservedAt: t1, Signals: claudeDualSignals(now.Add(24*time.Hour), 0.30, now.Add(4*time.Hour), 0.55, true)}
		sel.ObserveAuthQuota(with5h, "claude-opus-5-5", t1)

		pickedOverflow, err := sel.Pick(context.Background(), "claude", "claude-opus-5-5", cliproxyexecutor.Options{}, []*Auth{no5h, with5h})
		if err != nil {
			t.Fatalf("Pick() overflow error = %v", err)
		}
		if pickedOverflow.ID != "a-trusted-no5h" {
			t.Fatalf("picked %q when 5h peer overheated, want a-trusted-no5h", pickedOverflow.ID)
		}
	})

	t.Run("earlier deadline no-5h beats later deadline 5h", func(t *testing.T) {
		sel := NewClaudeWeeklyResetFirstSelector(&FillFirstSelector{})
		sel.nowFunc = func() time.Time { return now }

		no5hSoon := &Auth{
			ID:       "codex-weekly-only-10h",
			Provider: "codex",
			Quota:    QuotaState{ObservedAt: now, Signals: codexDualSignals(now.Add(10*time.Hour), 30, 10080, time.Time{}, 0, false)},
		}
		with5hLater := &Auth{
			ID:       "codex-5h-18h",
			Provider: "codex",
			Quota:    QuotaState{ObservedAt: now, Signals: codexDualSignals(now.Add(18*time.Hour), 10, 10080, now.Add(4*time.Hour), 5, true)},
		}
		picked, err := sel.Pick(context.Background(), "codex", "gpt-6.3-astra", cliproxyexecutor.Options{}, []*Auth{no5hSoon, with5hLater})
		if err != nil {
			t.Fatalf("Pick() error = %v", err)
		}
		if picked.ID != "codex-weekly-only-10h" {
			t.Fatalf("picked %q, want codex-weekly-only-10h (10h deadline strongly beats 18h)", picked.ID)
		}
	})
}

func TestWeekly5hScheduler_CodexSignalsMonthlyResetAfterAndStickyObservation(t *testing.T) {
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)

	t.Run("codex parses monthly team window, reset-after-seconds, and skips exhausted", func(t *testing.T) {
		sel := NewClaudeWeeklyResetFirstSelector(&FillFirstSelector{})
		sel.nowFunc = func() time.Time { return now }

		// Exhausted 5h window (100% used with future reset) -> skipped.
		exhausted5h := &Auth{
			ID:       "codex-exh",
			Provider: "codex",
			Quota:    QuotaState{ObservedAt: now, Signals: codexDualSignals(now.Add(10*time.Hour), 20, 10080, now.Add(2*time.Hour), 100, true)},
		}
		// Monthly team account (43200m) resetting in 30h using reset-after-seconds anchored at ObservedAt.
		monthlySoon := &Auth{
			ID:       "codex-team-soon",
			Provider: "codex",
			Quota: QuotaState{
				ObservedAt: now.Add(-1 * time.Hour),
				Signals: map[string]string{
					"X-Codex-Primary-Used-Percent":          "15",
					"X-Codex-Primary-Window-Minutes":        "300",
					"X-Codex-Primary-Reset-After-Seconds":   strconv.Itoa(4 * 3600), // 3h left from now
					"X-Codex-Secondary-Used-Percent":        "40",
					"X-Codex-Secondary-Window-Minutes":      "43200",
					"X-Codex-Secondary-Reset-After-Seconds": strconv.Itoa(31 * 3600), // 30h left from now
				},
			},
		}
		// Weekly account resetting in 90h -> outside 12h cohort.
		weeklyLate := &Auth{
			ID:       "codex-late",
			Provider: "codex",
			Quota:    QuotaState{ObservedAt: now, Signals: codexDualSignals(now.Add(90*time.Hour), 10, 10080, now.Add(4*time.Hour), 5, true)},
		}

		picked, err := sel.Pick(context.Background(), "codex", "gpt-6.3-astra", cliproxyexecutor.Options{}, []*Auth{exhausted5h, monthlySoon, weeklyLate})
		if err != nil {
			t.Fatalf("Pick() error = %v", err)
		}
		if picked.ID != "codex-team-soon" {
			t.Fatalf("picked %q, want codex-team-soon", picked.ID)
		}
	})

	t.Run("manager MarkResult feeds Codex response headers to selector burn tracker", func(t *testing.T) {
		const model = "codex-sched-observe-test"
		weeklySel := NewClaudeWeeklyResetFirstSelector(&RoundRobinSelector{})
		affinity := NewSessionAffinitySelector(weeklySel)
		t.Cleanup(affinity.Stop)
		manager := NewManager(nil, affinity, nil)
		manager.RegisterExecutor(&aliasRoutingExecutor{id: "codex"})

		reg := registry.GetGlobalRegistry()
		for _, id := range []string{"codex-a", "codex-b"} {
			if _, err := manager.Register(context.Background(), &Auth{ID: id, Provider: "codex", Status: StatusActive}); err != nil {
				t.Fatalf("register %s: %v", id, err)
			}
			reg.RegisterClient(id, "codex", []*registry.ModelInfo{{ID: model}})
			t.Cleanup(func() { reg.UnregisterClient(id) })
			manager.RefreshSchedulerEntry(id)
		}

		realNow := time.Now()
		for id, reset := range map[string]time.Time{
			"codex-a": realNow.Add(18 * time.Hour),
			"codex-b": realNow.Add(120 * time.Hour),
		} {
			ctx := internallogging.WithResponseHeadersHolder(context.Background())
			internallogging.SetResponseHeaders(ctx, http.Header{
				"X-Codex-Allowed":                  []string{"true"},
				"X-Codex-Primary-Used-Percent":     []string{"12"},
				"X-Codex-Primary-Window-Minutes":   []string{"300"},
				"X-Codex-Primary-Reset-At":         []string{strconv.FormatInt(realNow.Add(4*time.Hour).Unix(), 10)},
				"X-Codex-Secondary-Used-Percent":   []string{"25"},
				"X-Codex-Secondary-Window-Minutes": []string{"10080"},
				"X-Codex-Secondary-Reset-At":       []string{strconv.FormatInt(reset.Unix(), 10)},
			})
			manager.MarkResult(ctx, Result{AuthID: id, Provider: "codex", Model: model, RouteModel: model, Success: true})
		}

		selected, err := manager.SelectAuth(context.Background(), "codex", model, cliproxyexecutor.Options{
			Headers: http.Header{"X-Session-Id": []string{"codex-weekly-session-1"}},
		})
		if err != nil {
			t.Fatalf("SelectAuth() error = %v", err)
		}
		if selected.ID != "codex-a" {
			t.Fatalf("SelectAuth() = %q, want codex-a (soonest weekly reset)", selected.ID)
		}
	})
}

func TestWeekly5hScheduler_AntigravityGeminiAnd3PBucketsIndependent(t *testing.T) {
	antigravityrelay.ResetQuotaForTest()
	antigravityrelay.ResetIsolationForTest()
	t.Cleanup(func() {
		antigravityrelay.ResetQuotaForTest()
		antigravityrelay.ResetIsolationForTest()
	})

	curNow := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	restoreClock := antigravityrelay.SetQuotaClockForTest(func() time.Time { return curNow })
	t.Cleanup(restoreClock)

	sel := NewClaudeWeeklyResetFirstSelector(&FillFirstSelector{})
	sel.nowFunc = func() time.Time { return curNow }

	// Both accounts have gemini expiring in 37h, while on 3p ag-1 expires in 14h and ag-2 expires in 120h.
	r37 := curNow.Add(37 * time.Hour).Format(time.RFC3339)
	r14 := curNow.Add(14 * time.Hour).Format(time.RFC3339)
	r120 := curNow.Add(120 * time.Hour).Format(time.RFC3339)
	r5h := curNow.Add(4 * time.Hour).Format(time.RFC3339)

	capture := func(id string, gemWFrac, gem5Frac, p3WFrac, p35Frac float64, gemW, p3W string) {
		antigravityrelay.CaptureQuota(id, antigravityrelay.MethodRetrieveUserQuotaSummary, []byte(fmt.Sprintf(
			`{"groups":[{"displayName":"Gemini","buckets":[{"bucketId":"gemini-weekly","remainingFraction":%.2f,"resetTime":%q},{"bucketId":"gemini-5h","remainingFraction":%.2f,"resetTime":%q}]},{"displayName":"3P","buckets":[{"bucketId":"3p-weekly","remainingFraction":%.2f,"resetTime":%q},{"bucketId":"3p-5h","remainingFraction":%.2f,"resetTime":%q}]}]}`,
			gemWFrac, gemW, gem5Frac, r5h, p3WFrac, p3W, p35Frac, r5h,
		)))
	}

	capture("ag-1", 0.90, 0.90, 0.70, 0.90, r37, r14)
	capture("ag-2", 0.90, 0.90, 0.90, 0.90, r37, r120)
	sel.ObserveAntigravitySummary("ag-1", curNow)
	sel.ObserveAntigravitySummary("ag-2", curNow)

	// Drive ag-1's gemini-5h into heavy burn (50% burned in 20m -> rho >> 1),
	// leaving ag-1's 3p-5h completely calm!
	curNow = curNow.Add(20 * time.Minute)
	capture("ag-1", 0.80, 0.40, 0.70, 0.90, r37, r14)
	capture("ag-2", 0.89, 0.88, 0.90, 0.90, r37, r120)
	sel.ObserveAntigravitySummary("ag-1", curNow)
	sel.ObserveAntigravitySummary("ag-2", curNow)

	auths := []*Auth{
		{ID: "ag-1", Provider: "antigravity", Status: StatusActive},
		{ID: "ag-2", Provider: "antigravity", Status: StatusActive},
	}

	// Gemini traffic must shift to ag-2 because ag-1's gemini-5h is burning hot.
	gemPick, err := sel.Pick(context.Background(), "antigravity", "gemini-4-neon-high", cliproxyexecutor.Options{}, auths)
	if err != nil {
		t.Fatalf("gemini Pick() error = %v", err)
	}
	if gemPick.ID != "ag-2" {
		t.Fatalf("gemini Pick() = %q, want ag-2 (ag-1 gemini-5h is over-paced)", gemPick.ID)
	}

	// Simultaneously, 3P traffic must pick ag-1 (14h vs 120h) with zero bleed from gemini-5h!
	p3Pick, err := sel.Pick(context.Background(), "antigravity", "claude-opus-5-5-high", cliproxyexecutor.Options{}, auths)
	if err != nil {
		t.Fatalf("3p Pick() error = %v", err)
	}
	if p3Pick.ID != "ag-1" {
		t.Fatalf("3p Pick() = %q, want ag-1 (3p bucket must be independent of gemini-5h)", p3Pick.ID)
	}
}

func TestWeekly5hScheduler_FreeTierAntigravityStillPreferred(t *testing.T) {
	antigravityrelay.ResetQuotaForTest()
	antigravityrelay.ResetIsolationForTest()
	t.Cleanup(func() {
		antigravityrelay.ResetQuotaForTest()
		antigravityrelay.ResetIsolationForTest()
	})

	curNow := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	restoreClock := antigravityrelay.SetQuotaClockForTest(func() time.Time { return curNow })
	t.Cleanup(restoreClock)

	// Paid account expires sooner (6h) than free-tier account (90h), but free-tier
	// supports the model and is healthy -> free-tier must still be preferred first.
	antigravityrelay.CaptureQuota("ag-paid", antigravityrelay.MethodLoadCodeAssist, []byte(`{"paidTier":{"id":"g1-pro-tier"}}`))
	antigravityrelay.CaptureQuota("ag-paid", antigravityrelay.MethodFetchAvailableModels, []byte(`{"models":{"gemini-4-neon-high":{"quotaInfo":{"remainingFraction":0.9,"resetTime":"`+curNow.Add(6*time.Hour).Format(time.RFC3339)+`"}}}}`))
	antigravityrelay.CaptureQuota("ag-paid", antigravityrelay.MethodRetrieveUserQuotaSummary, []byte(`{"groups":[{"displayName":"Gemini","buckets":[{"bucketId":"gemini-weekly","remainingFraction":0.9,"resetTime":"`+curNow.Add(6*time.Hour).Format(time.RFC3339)+`"},{"bucketId":"gemini-5h","remainingFraction":1}]}]}`))

	antigravityrelay.CaptureQuota("ag-free", antigravityrelay.MethodLoadCodeAssist, []byte(`{"currentTier":{"id":"free-tier"}}`))
	antigravityrelay.CaptureQuota("ag-free", antigravityrelay.MethodFetchAvailableModels, []byte(`{"models":{"gemini-4-neon-high":{"quotaInfo":{"remainingFraction":0.9,"resetTime":"`+curNow.Add(90*time.Hour).Format(time.RFC3339)+`"}}}}`))
	antigravityrelay.CaptureQuota("ag-free", antigravityrelay.MethodRetrieveUserQuotaSummary, []byte(`{"groups":[{"displayName":"Gemini","buckets":[{"bucketId":"gemini-weekly","remainingFraction":0.9,"resetTime":"`+curNow.Add(90*time.Hour).Format(time.RFC3339)+`"},{"bucketId":"gemini-5h","remainingFraction":1}]}]}`))

	sel := NewClaudeWeeklyResetFirstSelector(&FillFirstSelector{})
	sel.nowFunc = func() time.Time { return curNow }
	picked, err := sel.Pick(context.Background(), "antigravity", "gemini-4-neon-high", cliproxyexecutor.Options{}, []*Auth{
		{ID: "ag-paid", Provider: "antigravity", Status: StatusActive},
		{ID: "ag-free", Provider: "antigravity", Status: StatusActive},
	})
	if err != nil {
		t.Fatalf("Pick() error = %v", err)
	}
	if picked.ID != "ag-free" {
		t.Fatalf("picked %q, want ag-free (free-tier preference must be preserved)", picked.ID)
	}
}

func TestWeekly5hScheduler_StickyStartupBurstSpreadsAcrossCloseCohort(t *testing.T) {
	antigravityrelay.ResetQuotaForTest()
	antigravityrelay.ResetIsolationForTest()
	t.Cleanup(func() {
		antigravityrelay.ResetQuotaForTest()
		antigravityrelay.ResetIsolationForTest()
	})

	curNow := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	restoreClock := antigravityrelay.SetQuotaClockForTest(func() time.Time { return curNow })
	t.Cleanup(restoreClock)

	// Two accounts in the same 12h cohort (36h vs 40h left, both running 5h with
	// 90% remaining and 4h left) receive a rapid burst of 20 brand-new agy startup
	// control-plane calls before any quota poll updates. Previously, startup calls
	// passed recordPick=false and strict argmax sent 100% (20/20) to ag-36h.
	r36 := curNow.Add(36 * time.Hour).Format(time.RFC3339)
	r40 := curNow.Add(40 * time.Hour).Format(time.RFC3339)
	r5h := curNow.Add(4 * time.Hour).Format(time.RFC3339)
	antigravityrelay.CaptureQuota("ag-36h", antigravityrelay.MethodRetrieveUserQuotaSummary, []byte(
		`{"groups":[{"displayName":"Gemini","buckets":[{"bucketId":"gemini-weekly","remainingFraction":0.80,"resetTime":"`+r36+`"},{"bucketId":"gemini-5h","remainingFraction":0.90,"resetTime":"`+r5h+`"}]}]}`,
	))
	antigravityrelay.CaptureQuota("ag-40h", antigravityrelay.MethodRetrieveUserQuotaSummary, []byte(
		`{"groups":[{"displayName":"Gemini","buckets":[{"bucketId":"gemini-weekly","remainingFraction":0.80,"resetTime":"`+r40+`"},{"bucketId":"gemini-5h","remainingFraction":0.90,"resetTime":"`+r5h+`"}]}]}`,
	))

	weeklySel := NewClaudeWeeklyResetFirstSelector(&RoundRobinSelector{})
	weeklySel.nowFunc = func() time.Time { return curNow }
	sel := NewSessionAffinitySelector(weeklySel)
	t.Cleanup(sel.Stop)

	auths := []*Auth{
		{ID: "ag-36h", Provider: "antigravity", Status: StatusActive},
		{ID: "ag-40h", Provider: "antigravity", Status: StatusActive},
	}

	counts := map[string]int{}
	for i := range 20 {
		curNow = curNow.Add(5 * time.Second)
		opts := cliproxyexecutor.Options{
			Headers: http.Header{"X-Session-Id": {fmt.Sprintf("agy-relay:s:burst-inst-%d", i)}},
			Metadata: map[string]any{
				cliproxyexecutor.AntigravityStartupModelHintMetadataKey: "gemini-4-neon",
			},
			Passthrough: &cliproxyexecutor.PassthroughRequest{
				API:  antigravityrelay.APICloudCode,
				Call: antigravityrelay.MethodLoadCodeAssist,
			},
		}
		picked, err := sel.Pick(context.Background(), "antigravity", "", opts, auths)
		if err != nil {
			t.Fatalf("burst startup %d Pick() error = %v", i, err)
		}
		counts[picked.ID]++
	}

	if counts["ag-36h"] == 0 || counts["ag-40h"] == 0 {
		t.Fatalf("expected startup burst to spread across both cohort accounts, got %v", counts)
	}
	if counts["ag-36h"] > 15 || counts["ag-40h"] < 5 {
		t.Fatalf("expected bounded spread (not single-account herd-in), got %v", counts)
	}
	if counts["ag-36h"] < counts["ag-40h"] {
		t.Fatalf("expected earlier-deadline ag-36h to receive >= ag-40h share, got %v", counts)
	}
}

func TestWeekly5hScheduler_CommittedStickyLoadSurvivesIntermediatePollAndLearnsTurnBurn(t *testing.T) {
	t.Parallel()
	curNow := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	sel := NewClaudeWeeklyResetFirstSelector(&FillFirstSelector{})
	sel.nowFunc = func() time.Time { return curNow }

	weeklyReset := curNow.Add(36 * time.Hour)
	fiveReset := curNow.Add(4 * time.Hour)
	authA := &Auth{ID: "claude-a", Provider: "claude", Quota: QuotaState{ObservedAt: curNow, Signals: claudeDualSignals(weeklyReset, 0.20, fiveReset, 0.10, true)}}
	authB := &Auth{ID: "claude-b", Provider: "claude", Quota: QuotaState{ObservedAt: curNow, Signals: claudeDualSignals(weeklyReset, 0.20, fiveReset, 0.10, true)}}
	sel.ObserveAuthQuota(authA, "claude-opus-5-5", curNow)
	sel.ObserveAuthQuota(authB, "claude-opus-5-5", curNow)

	// Bind 8 sticky sessions onto authA via preferred-account resumes (bypassing Pick)
	// and advance 4 minutes with a fresh quota poll showing only a tiny initial dip.
	for i := range 8 {
		sel.RecordStickySessionBinding(authA, "claude-opus-5-5", fmt.Sprintf("sess-a-%d", i), curNow)
	}
	curNow = curNow.Add(4 * time.Minute)
	// Deliver a quota poll at +4m that wipes legacy pendingPicks; committed sticky load
	// on authA must still steer a brand-new session onto idle authB!
	authA.Quota = QuotaState{ObservedAt: curNow, Signals: claudeDualSignals(weeklyReset, 0.205, fiveReset, 0.11, true)}
	authB.Quota = QuotaState{ObservedAt: curNow, Signals: claudeDualSignals(weeklyReset, 0.20, fiveReset, 0.10, true)}
	sel.ObserveAuthQuota(authA, "claude-opus-5-5", curNow)
	sel.ObserveAuthQuota(authB, "claude-opus-5-5", curNow)

	picked, err := sel.Pick(context.Background(), "claude", "claude-opus-5-5", cliproxyexecutor.Options{
		Headers: http.Header{"X-Session-Id": {"new-sess-after-poll"}},
	}, []*Auth{authA, authB})
	if err != nil {
		t.Fatalf("Pick() after intermediate poll error = %v", err)
	}
	if picked.ID != "claude-b" {
		t.Fatalf("picked %q, want claude-b (authA carries 8 committed sticky sessions surviving poll)", picked.ID)
	}

	// Now verify zero-poll-lag turn-rate EWMA + learned burn-per-turn detection:
	// feed 20 turns on authA while 5h usage increases by 0.10 -> learns bpt = 0.005/turn.
	for i := range 20 {
		curNow = curNow.Add(15 * time.Second)
		sel.ObserveTurn(authA, "claude-opus-5-5", fmt.Sprintf("sess-a-%d", i%8), curNow)
	}
	authA.Quota = QuotaState{ObservedAt: curNow, Signals: claudeDualSignals(weeklyReset, 0.22, fiveReset, 0.21, true)}
	sel.ObserveAuthQuota(authA, "claude-opus-5-5", curNow)

	// Send 40 rapid turns on authA WITHOUT any new quota poll (simulating 10-min poll lag).
	// The tracker's live turn-rate EWMA * learned_bpt must immediately project overheating on authA.
	for i := range 40 {
		curNow = curNow.Add(5 * time.Second)
		sel.ObserveTurn(authA, "claude-opus-5-5", fmt.Sprintf("sess-a-%d", i%8), curNow)
	}
	snapA, _, _ := budgetWindowSnapshotForAuth(authA, "claude-opus-5-5", curNow)
	snapB, _, _ := budgetWindowSnapshotForAuth(authB, "claude-opus-5-5", curNow)
	cohortCal := []scoredWeeklyCandidate{{auth: authA, snap: snapA}, {auth: authB, snap: snapB}}
	cal := sel.ensureTracker().CalibrateStickyPool(cohortCal, cohortCal, curNow)
	if cal.burnPerTurn <= 0 {
		t.Fatalf("expected positive learned burnPerTurn, got %v", cal.burnPerTurn)
	}
	bdA := evaluateWeeklyCohortScoreWithCalibration(sel.ensureTracker(), authA.ID, snapA, weeklyReset, cal, curNow)
	bdB := evaluateWeeklyCohortScoreWithCalibration(sel.ensureTracker(), authB.ID, snapB, weeklyReset, cal, curNow)
	if bdA.PacingRho <= 1.0 || bdA.Score >= bdB.Score {
		t.Fatalf("expected authA to project overheat before next poll (rhoA=%.2f scoreA=%.3f vs rhoB=%.2f scoreB=%.3f)", bdA.PacingRho, bdA.Score, bdB.PacingRho, bdB.Score)
	}
}

func TestWeekly5hScheduler_AuxiliaryFlashLiteDoesNotPingPongPreGenBinding(t *testing.T) {
	antigravityrelay.ResetQuotaForTest()
	antigravityrelay.ResetIsolationForTest()
	t.Cleanup(func() {
		antigravityrelay.ResetQuotaForTest()
		antigravityrelay.ResetIsolationForTest()
	})

	curNow := time.Now().UTC().Truncate(time.Second)
	restoreClock := antigravityrelay.SetQuotaClockForTest(func() time.Time { return curNow })
	t.Cleanup(restoreClock)

	// Reproduces the exact Dec 26 19:11:01 empirical race:
	// - ag-3p-soon: 3p-weekly resets in 12h (best for Claude), gemini-weekly resets in 120h
	// - ag-gem-soon: gemini-weekly resets in 12h (best for Gemini), 3p-weekly resets in 120h
	// A new Claude session starts with /model/claude-sonnet-5-5 hint -> startup binds to ag-3p-soon.
	// Before Turn 1 completes (HasAnyGenerateBinding == false), agy fires a concurrent
	// gemini-3.5-flash-lite title call alongside claude-sonnet-5-5-high Turn 1.
	// Previously, flash-lite rebound the session to ag-gem-soon and then claude-sonnet-5-5-high
	// rebound it right back to ag-3p-soon (cross-account ping-pong!).
	r12 := curNow.Add(12 * time.Hour).Format(time.RFC3339)
	r120 := curNow.Add(120 * time.Hour).Format(time.RFC3339)
	antigravityrelay.CaptureQuota("ag-3p-soon", antigravityrelay.MethodRetrieveUserQuotaSummary, []byte(
		`{"groups":[{"displayName":"Gemini","buckets":[{"bucketId":"gemini-weekly","remainingFraction":0.9,"resetTime":"`+r120+`"},{"bucketId":"gemini-5h","remainingFraction":1.0}]},{"displayName":"3P","buckets":[{"bucketId":"3p-weekly","remainingFraction":0.8,"resetTime":"`+r12+`"},{"bucketId":"3p-5h","remainingFraction":1.0}]}]}`,
	))
	antigravityrelay.CaptureQuota("ag-gem-soon", antigravityrelay.MethodRetrieveUserQuotaSummary, []byte(
		`{"groups":[{"displayName":"Gemini","buckets":[{"bucketId":"gemini-weekly","remainingFraction":0.8,"resetTime":"`+r12+`"},{"bucketId":"gemini-5h","remainingFraction":1.0}]},{"displayName":"3P","buckets":[{"bucketId":"3p-weekly","remainingFraction":0.9,"resetTime":"`+r120+`"},{"bucketId":"3p-5h","remainingFraction":1.0}]}]}`,
	))

	weeklySel := NewClaudeWeeklyResetFirstSelector(&RoundRobinSelector{})
	weeklySel.nowFunc = func() time.Time { return curNow }
	sel := NewSessionAffinitySelector(weeklySel)
	t.Cleanup(sel.Stop)

	auths := []*Auth{
		{ID: "ag-3p-soon", Provider: "antigravity", Status: StatusActive},
		{ID: "ag-gem-soon", Provider: "antigravity", Status: StatusActive},
	}
	headers := http.Header{"X-Session-Id": {"agy-relay:s:inst-claude-title-race"}}

	// 1. Startup with claude-sonnet-5-5 hint binds cleanly to ag-3p-soon.
	startupOpts := cliproxyexecutor.Options{
		Headers: headers,
		Metadata: map[string]any{
			cliproxyexecutor.AntigravityStartupModelHintMetadataKey: "claude-sonnet-5-5",
		},
		Passthrough: &cliproxyexecutor.PassthroughRequest{
			API:  antigravityrelay.APICloudCode,
			Call: antigravityrelay.MethodLoadCodeAssist,
		},
	}
	startupAuth, err := sel.Pick(context.Background(), "antigravity", "", startupOpts, auths)
	if err != nil || startupAuth.ID != "ag-3p-soon" {
		t.Fatalf("startup Pick() = (%v, %v), want ag-3p-soon", startupAuth, err)
	}

	// 2. Concurrent auxiliary gemini-3.5-flash-lite call arrives BEFORE HasAnyGenerateBinding:
	// must stay on healthy ag-3p-soon without cross-account rebind!
	titleOpts := cliproxyexecutor.Options{
		Headers:  headers,
		Metadata: map[string]any{},
		Passthrough: &cliproxyexecutor.PassthroughRequest{
			API:  antigravityrelay.APICloudCode,
			Call: "streamGenerateContent",
			Body: []byte(`{"model":"gemini-3.5-flash-lite"}`),
		},
	}
	titleAuth, err := sel.Pick(context.Background(), "antigravity", "gemini-3.5-flash-lite", titleOpts, auths)
	if err != nil || titleAuth.ID != "ag-3p-soon" {
		t.Fatalf("auxiliary flash-lite Pick() = (%v, %v), want sticky ag-3p-soon (no ping-pong rebind)", titleAuth, err)
	}
	if xa, _ := titleOpts.Metadata[cliproxyexecutor.CrossAccountFailoverMetadataKey].(bool); xa {
		t.Fatal("expected CrossAccountFailoverMetadataKey=false on auxiliary flash-lite call")
	}

	// 3. Primary claude-sonnet-5-5-high Turn 1 lands directly on ag-3p-soon without failover!
	turn1Opts := cliproxyexecutor.Options{
		Headers:  headers,
		Metadata: map[string]any{},
		Passthrough: &cliproxyexecutor.PassthroughRequest{
			API:  antigravityrelay.APICloudCode,
			Call: "streamGenerateContent",
			Body: []byte(`{"model":"claude-sonnet-5-5-high"}`),
		},
	}
	turn1Auth, err := sel.Pick(context.Background(), "antigravity", "claude-sonnet-5-5-high", turn1Opts, auths)
	if err != nil || turn1Auth.ID != "ag-3p-soon" {
		t.Fatalf("primary Turn 1 Pick() = (%v, %v), want ag-3p-soon", turn1Auth, err)
	}
	if xa, _ := turn1Opts.Metadata[cliproxyexecutor.CrossAccountFailoverMetadataKey].(bool); xa {
		t.Fatal("expected CrossAccountFailoverMetadataKey=false on primary Turn 1")
	}
}

func TestWeekly5hScheduler_DeterministicMultiSessionSimulationPreventsSingleAccountHerdIn(t *testing.T) {
	t.Parallel()

	runSim := func(turnsPer5h float64) (turns [3]int, exh [3]int) {
		baseNow := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
		curNow := baseNow
		sel := NewClaudeWeeklyResetFirstSelector(&RoundRobinSelector{})
		sel.nowFunc = func() time.Time { return curNow }

		type simAcct struct {
			auth       *Auth
			weeklyRst  time.Time
			fiveRst    time.Time
			weeklyUsed float64
			fiveUsed   float64
			turns      int
			exh5h      int
			nextPoll   time.Time
		}
		accts := []*simAcct{
			{
				auth:      &Auth{ID: "acct-36h", Provider: "claude", Status: StatusActive},
				weeklyRst: baseNow.Add(36 * time.Hour),
				fiveRst:   baseNow.Add(4 * time.Hour),
				nextPoll:  baseNow,
			},
			{
				auth:      &Auth{ID: "acct-40h", Provider: "claude", Status: StatusActive},
				weeklyRst: baseNow.Add(40 * time.Hour),
				fiveRst:   baseNow.Add(4 * time.Hour),
				nextPoll:  baseNow.Add(6 * time.Minute),
			},
			{
				auth:      &Auth{ID: "acct-60h-outside", Provider: "claude", Status: StatusActive},
				weeklyRst: baseNow.Add(60 * time.Hour),
				fiveRst:   baseNow.Add(4 * time.Hour),
				nextPoll:  baseNow,
			},
		}
		syncObs := func(a *simAcct) {
			a.auth.Quota = QuotaState{
				ObservedAt: curNow,
				Signals:    claudeDualSignals(a.weeklyRst, a.weeklyUsed, a.fiveRst, a.fiveUsed, true),
			}
			sel.ObserveAuthQuota(a.auth, "claude-opus-5-5", curNow)
		}
		for _, a := range accts {
			syncObs(a)
		}

		type simSession struct {
			id         string
			acct       *simAcct
			turnsLeft  int
			turnsPerMt int
		}
		turnPattern := []int{25, 40, 35, 110, 30, 55, 180, 45, 30, 75}
		var sessions []*simSession
		nextSessID := 0

		const simMinutes = 180 // 3 hours of bursty traffic
		authSlice := []*Auth{accts[0].auth, accts[1].auth, accts[2].auth}

		for m := range simMinutes {
			curNow = baseNow.Add(time.Duration(m) * time.Minute)
			// Deliver lagged quota polls every 12 minutes.
			for _, a := range accts {
				if !curNow.Before(a.nextPoll) {
					syncObs(a)
					a.nextPoll = curNow.Add(12 * time.Minute)
				}
			}

			// Bursty arrivals: 2 sessions every 4 minutes (30/hr average).
			if m%4 == 0 {
				for range 2 {
					sid := fmt.Sprintf("sim-sess-%d", nextSessID)
					turnsTarget := turnPattern[nextSessID%len(turnPattern)]
					nextSessID++
					picked, errPick := sel.Pick(context.Background(), "claude", "claude-opus-5-5", cliproxyexecutor.Options{
						Headers: http.Header{"X-Session-Id": {sid}},
					}, authSlice)
					if errPick != nil {
						t.Fatalf("minute %d Pick() error = %v", m, errPick)
					}
					var target *simAcct
					for _, a := range accts {
						if a.auth.ID == picked.ID {
							target = a
							break
						}
					}
					sessions = append(sessions, &simSession{
						id:         sid,
						acct:       target,
						turnsLeft:  turnsTarget,
						turnsPerMt: 2,
					})
				}
			}

			// Execute sticky turns on each active session.
			alive := sessions[:0]
			for _, s := range sessions {
				n := min(s.turnsPerMt, s.turnsLeft)
				for range n {
					s.acct.turns++
					s.acct.fiveUsed = min(1.0, s.acct.fiveUsed+1.0/turnsPer5h)
					s.acct.weeklyUsed = min(1.0, s.acct.weeklyUsed+0.20/turnsPer5h)
					if s.acct.fiveUsed >= 1.0 {
						s.acct.exh5h++
					}
					sel.ObserveTurn(s.acct.auth, "claude-opus-5-5", s.id, curNow)
				}
				s.turnsLeft -= n
				if s.turnsLeft > 0 {
					alive = append(alive, s)
				}
			}
			sessions = alive
		}
		for i := range 3 {
			turns[i] = accts[i].turns
			exh[i] = accts[i].exh5h
		}
		return turns, exh
	}

	t.Run("non-saturated cohort stays inside 12h cutoff", func(t *testing.T) {
		// Demand (~1875 turns/h) is below combined 4h sustainable capacity (~2190 turns/h
		// at turnsPer5h=4200): acct-36h and acct-40h balance cleanly while acct-60h stays 0.
		turns, exh := runSim(4200.0)
		if turns[2] != 0 {
			t.Fatalf("outside-12h account acct-60h received %d turns while cohort was below saturation, want 0", turns[2])
		}
		if exh[0] > 0 || exh[1] > 0 {
			t.Fatalf("unexpected 5h exhaustion in non-saturated simulation: exh=%v turns=%v", exh, turns)
		}
		totalTurns := turns[0] + turns[1]
		share0 := float64(turns[0]) / float64(totalTurns)
		share1 := float64(turns[1]) / float64(totalTurns)
		if share0 > 0.72 || share1 < 0.28 {
			t.Fatalf("expected balanced sticky spread across 36h/40h cohort, got %.1f%%/%.1f%% (%d/%d turns)",
				100*share0, 100*share1, turns[0], turns[1])
		}
		if share0 < share1 {
			t.Fatalf("expected earlier-deadline acct-36h to carry >= acct-40h, got %.1f%%/%.1f%%", 100*share0, 100*share1)
		}
	})

	t.Run("saturated non-urgent cohort overflows bounded excess to next cohort", func(t *testing.T) {
		// Demand (~1875 turns/h) exceeds combined 4h sustainable capacity (~1150 turns/h
		// at turnsPer5h=2200): cross-cohort overflow spills excess onto acct-60h while
		// keeping acct-36h and acct-40h heavily utilized with zero 5h exhaustion.
		turns, exh := runSim(2200.0)
		if turns[2] == 0 {
			t.Fatalf("expected saturated non-urgent cohort to overflow excess turns onto acct-60h, got turns=%v", turns)
		}
		if exh[0] > 0 || exh[1] > 0 || exh[2] > 0 {
			t.Fatalf("unexpected 5h exhaustion with cross-cohort overflow enabled: exh=%v turns=%v", exh, turns)
		}
		if turns[0]+turns[1] <= turns[2] {
			t.Fatalf("expected primary cohort to carry majority of load before overflowing, got turns=%v", turns)
		}
	})
}

func TestWeekly5hScheduler_Turn1KeepsCompetitiveCohortPeerAssignedAtStartup(t *testing.T) {
	antigravityrelay.ResetQuotaForTest()
	antigravityrelay.ResetIsolationForTest()
	t.Cleanup(func() {
		antigravityrelay.ResetQuotaForTest()
		antigravityrelay.ResetIsolationForTest()
	})

	curNow := time.Date(2026, 12, 29, 15, 0, 0, 0, time.UTC)
	restoreClock := antigravityrelay.SetQuotaClockForTest(func() time.Time { return curNow })
	t.Cleanup(restoreClock)

	// 24h vs 28h (4h spread -> peer score ~0.51x bestScore, between 0.35 and 0.75).
	// Startup gated-deficit placement intentionally assigns some sessions to ag-peer;
	// Turn 1 must keep ag-peer instead of stealing them back to ag-soon.
	r24 := curNow.Add(24 * time.Hour).Format(time.RFC3339)
	r28 := curNow.Add(28 * time.Hour).Format(time.RFC3339)
	r5h := curNow.Add(4 * time.Hour).Format(time.RFC3339)
	antigravityrelay.CaptureQuota("ag-soon", antigravityrelay.MethodRetrieveUserQuotaSummary, []byte(
		`{"groups":[{"displayName":"Gemini","buckets":[{"bucketId":"gemini-weekly","remainingFraction":0.80,"resetTime":"`+r24+`"},{"bucketId":"gemini-5h","remainingFraction":0.90,"resetTime":"`+r5h+`"}]}]}`,
	))
	antigravityrelay.CaptureQuota("ag-peer", antigravityrelay.MethodRetrieveUserQuotaSummary, []byte(
		`{"groups":[{"displayName":"Gemini","buckets":[{"bucketId":"gemini-weekly","remainingFraction":0.80,"resetTime":"`+r28+`"},{"bucketId":"gemini-5h","remainingFraction":0.90,"resetTime":"`+r5h+`"}]}]}`,
	))

	weeklySel := NewClaudeWeeklyResetFirstSelector(&RoundRobinSelector{})
	weeklySel.nowFunc = func() time.Time { return curNow }
	sel := NewSessionAffinitySelector(weeklySel)
	t.Cleanup(sel.Stop)

	auths := []*Auth{
		{ID: "ag-soon", Provider: "antigravity", Status: StatusActive},
		{ID: "ag-peer", Provider: "antigravity", Status: StatusActive},
	}

	peerSessions := 0
	for i := range 12 {
		curNow = curNow.Add(2 * time.Second)
		headers := http.Header{"X-Session-Id": {fmt.Sprintf("agy-relay:s:inst-keep-peer-%d", i)}}
		startupOpts := cliproxyexecutor.Options{
			Headers: headers,
			Metadata: map[string]any{
				cliproxyexecutor.AntigravityStartupModelHintMetadataKey: "gemini-4-neon",
			},
			Passthrough: &cliproxyexecutor.PassthroughRequest{
				API:  antigravityrelay.APICloudCode,
				Call: antigravityrelay.MethodLoadCodeAssist,
			},
		}
		startupAuth, err := sel.Pick(context.Background(), "antigravity", "", startupOpts, auths)
		if err != nil {
			t.Fatalf("session %d startup Pick() error = %v", i, err)
		}

		curNow = curNow.Add(time.Second)
		turn1Opts := cliproxyexecutor.Options{
			Headers: headers,
			Metadata: map[string]any{
				cliproxyexecutor.AntigravityStartupModelHintMetadataKey: "gemini-4-neon",
			},
			Passthrough: &cliproxyexecutor.PassthroughRequest{
				API:  antigravityrelay.APICloudCode,
				Call: "streamGenerateContent",
				Body: []byte(`{"model":"gemini-4-neon-high"}`),
			},
		}
		turn1Auth, err := sel.Pick(context.Background(), "antigravity", "gemini-4-neon-high", turn1Opts, auths)
		if err != nil {
			t.Fatalf("session %d Turn 1 Pick() error = %v", i, err)
		}
		if turn1Auth.ID != startupAuth.ID {
			t.Fatalf("session %d Turn 1 stole binding from %q to %q", i, startupAuth.ID, turn1Auth.ID)
		}
		if xa, _ := turn1Opts.Metadata[cliproxyexecutor.CrossAccountFailoverMetadataKey].(bool); xa {
			t.Fatalf("session %d unexpectedly set CrossAccountFailoverMetadataKey=true", i)
		}
		if startupAuth.ID == "ag-peer" {
			peerSessions++
		}
	}
	if peerSessions == 0 {
		t.Fatal("expected at least one startup session to bind to competitive cohort peer ag-peer")
	}
}

func TestWeekly5hScheduler_UnstartedPeerKeepsOwnSessionOnTurn1WhileStaggeringConcurrentSession(t *testing.T) {
	antigravityrelay.ResetQuotaForTest()
	antigravityrelay.ResetIsolationForTest()
	t.Cleanup(func() {
		antigravityrelay.ResetQuotaForTest()
		antigravityrelay.ResetIsolationForTest()
	})

	curNow := time.Date(2026, 12, 29, 15, 0, 0, 0, time.UTC)
	restoreClock := antigravityrelay.SetQuotaClockForTest(func() time.Time { return curNow })
	t.Cleanup(restoreClock)

	// ag-running resets slightly sooner (24h vs 25.5h), but ag-unstarted has an
	// unstarted 5h window (1.30x bonus -> wins Session 1).
	r24 := curNow.Add(24 * time.Hour).Format(time.RFC3339)
	r255 := curNow.Add(25*time.Hour + 30*time.Minute).Format(time.RFC3339)
	r5h := curNow.Add(4 * time.Hour).Format(time.RFC3339)
	antigravityrelay.CaptureQuota("ag-running", antigravityrelay.MethodRetrieveUserQuotaSummary, []byte(
		`{"groups":[{"displayName":"Gemini","buckets":[{"bucketId":"gemini-weekly","remainingFraction":0.80,"resetTime":"`+r24+`"},{"bucketId":"gemini-5h","remainingFraction":0.90,"resetTime":"`+r5h+`"}]}]}`,
	))
	antigravityrelay.CaptureQuota("ag-unstarted", antigravityrelay.MethodRetrieveUserQuotaSummary, []byte(
		`{"groups":[{"displayName":"Gemini","buckets":[{"bucketId":"gemini-weekly","remainingFraction":0.90,"resetTime":"`+r255+`"},{"bucketId":"gemini-5h","remainingFraction":1.0}]}]}`,
	))

	weeklySel := NewClaudeWeeklyResetFirstSelector(&RoundRobinSelector{})
	weeklySel.nowFunc = func() time.Time { return curNow }
	sel := NewSessionAffinitySelector(weeklySel)
	t.Cleanup(sel.Stop)

	auths := []*Auth{
		{ID: "ag-running", Provider: "antigravity", Status: StatusActive},
		{ID: "ag-unstarted", Provider: "antigravity", Status: StatusActive},
	}

	// 1. Session 1 startup claims ag-unstarted.
	headers1 := http.Header{"X-Session-Id": {"agy-relay:s:inst-unstarted-1"}}
	s1Startup, err := sel.Pick(context.Background(), "antigravity", "", cliproxyexecutor.Options{
		Headers: headers1,
		Metadata: map[string]any{
			cliproxyexecutor.AntigravityStartupModelHintMetadataKey: "gemini-4-neon",
		},
		Passthrough: &cliproxyexecutor.PassthroughRequest{
			API:  antigravityrelay.APICloudCode,
			Call: antigravityrelay.MethodLoadCodeAssist,
		},
	}, auths)
	if err != nil || s1Startup.ID != "ag-unstarted" {
		t.Fatalf("session 1 startup Pick() = (%v, %v), want ag-unstarted", s1Startup, err)
	}

	// 2. Session 2 arrives 500ms later: sees ag-unstarted as pendingStart and
	// staggers onto ag-running instead of piling onto ag-unstarted.
	curNow = curNow.Add(500 * time.Millisecond)
	headers2 := http.Header{"X-Session-Id": {"agy-relay:s:inst-unstarted-2"}}
	s2Startup, err := sel.Pick(context.Background(), "antigravity", "", cliproxyexecutor.Options{
		Headers: headers2,
		Metadata: map[string]any{
			cliproxyexecutor.AntigravityStartupModelHintMetadataKey: "gemini-4-neon",
		},
		Passthrough: &cliproxyexecutor.PassthroughRequest{
			API:  antigravityrelay.APICloudCode,
			Call: antigravityrelay.MethodLoadCodeAssist,
		},
	}, auths)
	if err != nil || s2Startup.ID != "ag-running" {
		t.Fatalf("session 2 startup Pick() = (%v, %v), want ag-running (stagger away from pendingStart)", s2Startup, err)
	}

	// 3. Session 1 Turn 1 arrives 1s later: its own startup pick must NOT suppress
	// its own unstarted-5h bonus or double-count its committed load.
	curNow = curNow.Add(time.Second)
	s1Turn1Opts := cliproxyexecutor.Options{
		Headers: headers1,
		Metadata: map[string]any{
			cliproxyexecutor.AntigravityStartupModelHintMetadataKey: "gemini-4-neon",
		},
		Passthrough: &cliproxyexecutor.PassthroughRequest{
			API:  antigravityrelay.APICloudCode,
			Call: "streamGenerateContent",
			Body: []byte(`{"model":"gemini-4-neon-high"}`),
		},
	}
	s1Turn1, err := sel.Pick(context.Background(), "antigravity", "gemini-4-neon-high", s1Turn1Opts, auths)
	if err != nil || s1Turn1.ID != "ag-unstarted" {
		t.Fatalf("session 1 Turn 1 Pick() = (%v, %v), want ag-unstarted", s1Turn1, err)
	}
	if xa, _ := s1Turn1Opts.Metadata[cliproxyexecutor.CrossAccountFailoverMetadataKey].(bool); xa {
		t.Fatal("expected CrossAccountFailoverMetadataKey=false when keeping own unstarted peer")
	}

	// 4. Verify ReleaseSessionPick clears pendingStart when a session actually rebinds away.
	snapUnstarted, _, ok := budgetWindowSnapshotForAuth(auths[1], "gemini-4-neon-high", curNow)
	if !ok {
		t.Fatal("expected valid snapshot for ag-unstarted")
	}
	tracker := weeklySel.ensureTracker()
	if !tracker.IsPendingStartForSession("ag-unstarted", snapUnstarted, "other-session", curNow) {
		t.Fatal("expected ag-unstarted to be pendingStart for other-session before release")
	}
	tracker.ReleaseSessionPick("ag-unstarted", snapUnstarted, "header:agy-relay:s:inst-unstarted-1")
	if tracker.IsPendingStartForSession("ag-unstarted", snapUnstarted, "other-session", curNow) {
		t.Fatal("expected ag-unstarted pendingStart to clear after ReleaseSessionPick")
	}
}

func TestQuotaBurnTracker_QuantizedFiveHourStepBurnPerTurnAccuracy(t *testing.T) {
	t.Parallel()
	tracker := newQuotaBurnTracker()
	baseNow := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	curNow := baseNow
	weeklyReset := baseNow.Add(30 * time.Hour)
	fiveReset := baseNow.Add(5 * time.Hour)

	makeSnap := func(used5h float64, at time.Time) budgetWindowSnapshot {
		return budgetWindowSnapshot{
			Provider:          "antigravity",
			BucketKey:         "gemini",
			ObservedAt:        at,
			WeeklyRunning:     true,
			WeeklyResetAt:     weeklyReset,
			WeeklyRemaining:   0.80,
			HasFiveHour:       true,
			FiveHourRunning:   true,
			FiveHourResetAt:   fiveReset,
			FiveHourRemaining: 1.0 - used5h,
		}
	}

	// Initial 5h window open at 0% used.
	tracker.Observe("ag-q", makeSnap(0.0, curNow), curNow)

	// 45 flat polls (1m apart) while executing 25 turns/minute (1,125 turns total).
	for m := 1; m <= 45; m++ {
		curNow = baseNow.Add(time.Duration(m) * time.Minute)
		for range 25 {
			tracker.RecordTurn("antigravity", "ag-q", "gemini", "sess-q", curNow)
		}
		tracker.Observe("ag-q", makeSnap(0.0, curNow), curNow)
	}

	// Minute 46: 25 more turns (1,150 total) trigger the quantized 20% step.
	curNow = baseNow.Add(46 * time.Minute)
	for range 25 {
		tracker.RecordTurn("antigravity", "ag-q", "gemini", "sess-q", curNow)
	}
	snapStep1 := makeSnap(0.20, curNow)
	tracker.Observe("ag-q", snapStep1, curNow)

	cal1 := tracker.CalibrateStickyPool([]scoredWeeklyCandidate{{auth: &Auth{ID: "ag-q"}, snap: snapStep1}}, nil, curNow)
	wantBPT1 := 0.20 / 1150.0
	if math.Abs(cal1.burnPerTurn-wantBPT1) > wantBPT1*0.05 {
		t.Fatalf("after quantized 20%% step over 1150 turns, burnPerTurn = %g, want ~%g (not 0.20/25 = 0.008)", cal1.burnPerTurn, wantBPT1)
	}

	// Advance past the 60m sample retention window (70 flat polls, 15 turns/min = 1,050 turns)
	// before hitting the 40% step: step anchor must survive sample pruning.
	for m := 1; m <= 70; m++ {
		curNow = curNow.Add(time.Minute)
		for range 15 {
			tracker.RecordTurn("antigravity", "ag-q", "gemini", "sess-q", curNow)
		}
		tracker.Observe("ag-q", makeSnap(0.20, curNow), curNow)
	}
	curNow = curNow.Add(time.Minute)
	snapStep2 := makeSnap(0.40, curNow)
	tracker.Observe("ag-q", snapStep2, curNow)

	cal2 := tracker.CalibrateStickyPool([]scoredWeeklyCandidate{{auth: &Auth{ID: "ag-q"}, snap: snapStep2}}, nil, curNow)
	wantBPT2 := 0.70*wantBPT1 + 0.30*(0.20/1050.0)
	if math.Abs(cal2.burnPerTurn-wantBPT2) > wantBPT2*0.05 {
		t.Fatalf("after second 20%% step across >60m plateau, burnPerTurn = %g, want ~%g", cal2.burnPerTurn, wantBPT2)
	}

	// Zero-turn external jump (0.40 -> 0.60) must re-anchor without distorting burnPerTurn.
	curNow = curNow.Add(2 * time.Minute)
	snapExt := makeSnap(0.60, curNow)
	tracker.Observe("ag-q", snapExt, curNow)
	calExt := tracker.CalibrateStickyPool([]scoredWeeklyCandidate{{auth: &Auth{ID: "ag-q"}, snap: snapExt}}, nil, curNow)
	if math.Abs(calExt.burnPerTurn-cal2.burnPerTurn) > 1e-12 {
		t.Fatalf("zero-turn jump modified burnPerTurn from %g to %g", cal2.burnPerTurn, calExt.burnPerTurn)
	}

	// Subsequent 1,000 local turns to 0.80 learn accurately from the 0.60 anchor.
	curNow = curNow.Add(20 * time.Minute)
	for range 1000 {
		tracker.RecordTurn("antigravity", "ag-q", "gemini", "sess-q", curNow)
	}
	snapStep3 := makeSnap(0.80, curNow)
	tracker.Observe("ag-q", snapStep3, curNow)
	cal3 := tracker.CalibrateStickyPool([]scoredWeeklyCandidate{{auth: &Auth{ID: "ag-q"}, snap: snapStep3}}, nil, curNow)
	wantBPT3 := 0.70*wantBPT2 + 0.30*(0.20/1000.0)
	if math.Abs(cal3.burnPerTurn-wantBPT3) > wantBPT3*0.05 {
		t.Fatalf("after post-external-jump step, burnPerTurn = %g, want ~%g", cal3.burnPerTurn, wantBPT3)
	}
}

type blockingRoundRobinSelector struct {
	entered chan struct{}
	release chan struct{}
	calls   atomic.Int32
	rr      RoundRobinSelector
}

func (b *blockingRoundRobinSelector) Pick(ctx context.Context, provider, model string, opts cliproxyexecutor.Options, auths []*Auth) (*Auth, error) {
	if b.calls.Add(1) == 1 {
		close(b.entered)
		select {
		case <-b.release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return b.rr.Pick(ctx, provider, model, opts, auths)
}

func TestSessionAffinitySelector_ConcurrentColdBindSerializesStartup(t *testing.T) {
	t.Parallel()
	blocker := &blockingRoundRobinSelector{
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
	sel := NewSessionAffinitySelector(blocker)
	t.Cleanup(sel.Stop)

	auths := []*Auth{
		{ID: "ag-1", Provider: "antigravity", Status: StatusActive},
		{ID: "ag-2", Provider: "antigravity", Status: StatusActive},
	}
	headers := http.Header{"X-Session-Id": {"agy-relay:s:inst-concurrent-cold"}}

	type pickResult struct {
		auth *Auth
		err  error
	}
	res1 := make(chan pickResult, 1)
	res2 := make(chan pickResult, 1)
	resCanceled := make(chan pickResult, 1)

	go func() {
		a, err := sel.Pick(context.Background(), "antigravity", "", cliproxyexecutor.Options{
			Headers: headers,
			Passthrough: &cliproxyexecutor.PassthroughRequest{
				API:  antigravityrelay.APIUserinfo,
				Call: "userinfo",
			},
		}, auths)
		res1 <- pickResult{auth: a, err: err}
	}()

	// Wait until goroutine 1 is inside the fallback selector holding the cold-bind slot.
	<-blocker.entered

	// Launch a concurrent startup call for the same session and a third call whose
	// context cancels while waiting on the in-flight cold bind.
	go func() {
		a, err := sel.Pick(context.Background(), "antigravity", "", cliproxyexecutor.Options{
			Headers: headers,
			Passthrough: &cliproxyexecutor.PassthroughRequest{
				API:  antigravityrelay.APICloudCode,
				Call: antigravityrelay.MethodLoadCodeAssist,
			},
		}, auths)
		res2 <- pickResult{auth: a, err: err}
	}()

	cancelCtx, cancel := context.WithCancel(context.Background())
	go func() {
		a, err := sel.Pick(cancelCtx, "antigravity", "", cliproxyexecutor.Options{
			Headers: headers,
			Passthrough: &cliproxyexecutor.PassthroughRequest{
				API:  antigravityrelay.APICloudCode,
				Call: antigravityrelay.MethodFetchAvailableModels,
			},
		}, auths)
		resCanceled <- pickResult{auth: a, err: err}
	}()

	// Cancel the third waiter before releasing goroutine 1 and ensure it unblocks promptly.
	cancel()
	gotCanceled := <-resCanceled
	if !errors.Is(gotCanceled.err, context.Canceled) {
		t.Fatalf("canceled waiter result = (%v, %v), want context.Canceled", gotCanceled.auth, gotCanceled.err)
	}

	// Ensure waiter 2 is queued behind goroutine 1 (fallback calls still == 1), then release.
	if got := blocker.calls.Load(); got != 1 {
		t.Fatalf("fallback Pick calls before release = %d, want 1", got)
	}
	close(blocker.release)

	r1 := <-res1
	r2 := <-res2
	if r1.err != nil || r2.err != nil {
		t.Fatalf("Pick errors: r1=%v r2=%v", r1.err, r2.err)
	}
	if r1.auth == nil || r2.auth == nil || r1.auth.ID != r2.auth.ID {
		t.Fatalf("concurrent cold startup split across accounts: r1=%v r2=%v", r1.auth, r2.auth)
	}
	if got := blocker.calls.Load(); got != 1 {
		t.Fatalf("fallback Pick calls after both completed = %d, want 1", got)
	}

	// Also verify burst fan-out on a fresh session settles on a single account with 1 fallback Pick.
	var wg sync.WaitGroup
	blocker2 := &blockingRoundRobinSelector{
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
	sel2 := NewSessionAffinitySelector(blocker2)
	t.Cleanup(sel2.Stop)
	burstHeaders := http.Header{"X-Session-Id": {"agy-relay:s:inst-concurrent-burst"}}
	pickedIDs := make([]string, 8)
	pickedErrs := make([]error, 8)
	for i := range 8 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			a, err := sel2.Pick(context.Background(), "antigravity", "", cliproxyexecutor.Options{
				Headers: burstHeaders,
				Passthrough: &cliproxyexecutor.PassthroughRequest{
					API:  antigravityrelay.APICloudCode,
					Call: antigravityrelay.MethodLoadCodeAssist,
				},
			}, auths)
			pickedErrs[idx] = err
			if a != nil {
				pickedIDs[idx] = a.ID
			}
		}(i)
	}
	<-blocker2.entered
	close(blocker2.release)
	wg.Wait()
	for i := range 8 {
		if pickedErrs[i] != nil {
			t.Fatalf("burst goroutine %d error = %v", i, pickedErrs[i])
		}
		if pickedIDs[i] != pickedIDs[0] {
			t.Fatalf("burst goroutine %d got %q, want %q", i, pickedIDs[i], pickedIDs[0])
		}
	}
	if got := blocker2.calls.Load(); got != 1 {
		t.Fatalf("burst fallback Pick calls = %d, want 1", got)
	}
}

func TestWeekly5hScheduler_AuxiliaryFlashLiteWithPrimaryHintDoesNotHijackToFreeTier(t *testing.T) {
	antigravityrelay.ResetQuotaForTest()
	antigravityrelay.ResetIsolationForTest()
	t.Cleanup(func() {
		antigravityrelay.ResetQuotaForTest()
		antigravityrelay.ResetIsolationForTest()
	})

	curNow := time.Now().UTC().Truncate(time.Second)
	restoreClock := antigravityrelay.SetQuotaClockForTest(func() time.Time { return curNow })
	t.Cleanup(restoreClock)

	r24 := curNow.Add(24 * time.Hour).Format(time.RFC3339)
	r100 := curNow.Add(100 * time.Hour).Format(time.RFC3339)

	antigravityrelay.CaptureQuota("ag-paid", antigravityrelay.MethodLoadCodeAssist, []byte(`{"paidTier":{"id":"g1-pro-tier"}}`))
	antigravityrelay.CaptureQuota("ag-paid", antigravityrelay.MethodFetchAvailableModels, []byte(
		`{"models":{"gemini-4-neon-high":{"quotaInfo":{"remainingFraction":0.9,"resetTime":"`+r24+`"}},"gemini-3.5-flash-lite":{"quotaInfo":{"remainingFraction":0.9,"resetTime":"`+r24+`"}}}}`,
	))
	antigravityrelay.CaptureQuota("ag-paid", antigravityrelay.MethodRetrieveUserQuotaSummary, []byte(
		`{"groups":[{"displayName":"Gemini","buckets":[{"bucketId":"gemini-weekly","remainingFraction":0.9,"resetTime":"`+r24+`"},{"bucketId":"gemini-5h","remainingFraction":0.9,"resetTime":"`+curNow.Add(4*time.Hour).Format(time.RFC3339)+`"}]}]}`,
	))

	antigravityrelay.CaptureQuota("ag-free", antigravityrelay.MethodLoadCodeAssist, []byte(`{"currentTier":{"id":"free-tier"}}`))
	antigravityrelay.CaptureQuota("ag-free", antigravityrelay.MethodFetchAvailableModels, []byte(
		`{"models":{"gemini-3.5-flash-lite":{"quotaInfo":{"remainingFraction":0.9,"resetTime":"`+r100+`"}}}}`,
	))
	antigravityrelay.CaptureQuota("ag-free", antigravityrelay.MethodRetrieveUserQuotaSummary, []byte(
		`{"groups":[{"displayName":"Gemini","buckets":[{"bucketId":"gemini-weekly","remainingFraction":0.9,"resetTime":"`+r100+`"},{"bucketId":"gemini-5h","remainingFraction":1.0}]}]}`,
	))

	weeklySel := NewClaudeWeeklyResetFirstSelector(&RoundRobinSelector{})
	weeklySel.nowFunc = func() time.Time { return curNow }
	sel := NewSessionAffinitySelector(weeklySel)
	t.Cleanup(sel.Stop)

	auths := []*Auth{
		{ID: "ag-paid", Provider: "antigravity", Status: StatusActive},
		{ID: "ag-free", Provider: "antigravity", Status: StatusActive},
	}

	// 1. Primary gemini-4-neon session: startup binds to ag-paid.
	headersPrimary := http.Header{"X-Session-Id": {"agy-relay:s:inst-primary-neon"}}
	startPrimary, err := sel.Pick(context.Background(), "antigravity", "", cliproxyexecutor.Options{
		Headers: headersPrimary,
		Metadata: map[string]any{
			cliproxyexecutor.AntigravityStartupModelHintMetadataKey: "gemini-4-neon",
		},
		Passthrough: &cliproxyexecutor.PassthroughRequest{
			API:  antigravityrelay.APICloudCode,
			Call: antigravityrelay.MethodLoadCodeAssist,
		},
	}, auths)
	if err != nil || startPrimary.ID != "ag-paid" {
		t.Fatalf("primary startup Pick() = (%v, %v), want ag-paid", startPrimary, err)
	}

	// Pre-gen auxiliary gemini-3.5-flash-lite call carrying the session's primary
	// /model/gemini-4-neon hint must stay on ag-paid instead of hijacking to ag-free.
	auxOpts := cliproxyexecutor.Options{
		Headers: headersPrimary,
		Metadata: map[string]any{
			cliproxyexecutor.AntigravityStartupModelHintMetadataKey: "gemini-4-neon",
		},
		Passthrough: &cliproxyexecutor.PassthroughRequest{
			API:  antigravityrelay.APICloudCode,
			Call: "streamGenerateContent",
			Body: []byte(`{"model":"gemini-3.5-flash-lite"}`),
		},
	}
	auxAuth, err := sel.Pick(context.Background(), "antigravity", "gemini-3.5-flash-lite", auxOpts, auths)
	if err != nil || auxAuth.ID != "ag-paid" {
		t.Fatalf("auxiliary flash-lite Pick() = (%v, %v), want ag-paid (no free-tier hijack)", auxAuth, err)
	}
	if xa, _ := auxOpts.Metadata[cliproxyexecutor.CrossAccountFailoverMetadataKey].(bool); xa {
		t.Fatal("expected CrossAccountFailoverMetadataKey=false on auxiliary flash-lite call")
	}

	// Primary Turn 1 gemini-4-neon-high stays on ag-paid with zero failover.
	turn1Opts := cliproxyexecutor.Options{
		Headers: headersPrimary,
		Metadata: map[string]any{
			cliproxyexecutor.AntigravityStartupModelHintMetadataKey: "gemini-4-neon",
		},
		Passthrough: &cliproxyexecutor.PassthroughRequest{
			API:  antigravityrelay.APICloudCode,
			Call: "streamGenerateContent",
			Body: []byte(`{"model":"gemini-4-neon-high"}`),
		},
	}
	turn1Auth, err := sel.Pick(context.Background(), "antigravity", "gemini-4-neon-high", turn1Opts, auths)
	if err != nil || turn1Auth.ID != "ag-paid" {
		t.Fatalf("primary Turn 1 Pick() = (%v, %v), want ag-paid", turn1Auth, err)
	}
	if xa, _ := turn1Opts.Metadata[cliproxyexecutor.CrossAccountFailoverMetadataKey].(bool); xa {
		t.Fatal("expected CrossAccountFailoverMetadataKey=false on primary Turn 1")
	}

	// 2. Standalone flash-lite session with NO primary hint still switches over to ag-free.
	headersStandalone := http.Header{"X-Session-Id": {"agy-relay:s:inst-standalone-flash"}}
	startStandalone, err := sel.Pick(context.Background(), "antigravity", "", cliproxyexecutor.Options{
		Headers:  headersStandalone,
		Metadata: map[string]any{},
		Passthrough: &cliproxyexecutor.PassthroughRequest{
			API:  antigravityrelay.APICloudCode,
			Call: antigravityrelay.MethodLoadCodeAssist,
		},
	}, auths)
	if err != nil {
		t.Fatalf("standalone startup Pick() error = %v", err)
	}
	if startStandalone.ID != "ag-paid" {
		t.Fatalf("standalone startup Pick() = %q, want ag-paid (earlier weekly reset on model=\"\")", startStandalone.ID)
	}
	standaloneTurn1, err := sel.Pick(context.Background(), "antigravity", "gemini-3.5-flash-lite", cliproxyexecutor.Options{
		Headers:  headersStandalone,
		Metadata: map[string]any{},
		Passthrough: &cliproxyexecutor.PassthroughRequest{
			API:  antigravityrelay.APICloudCode,
			Call: "streamGenerateContent",
			Body: []byte(`{"model":"gemini-3.5-flash-lite"}`),
		},
	}, auths)
	if err != nil || standaloneTurn1.ID != "ag-free" {
		t.Fatalf("standalone flash-lite Turn 1 Pick() = (%v, %v), want ag-free", standaloneTurn1, err)
	}
}

func TestQuotaBurnTracker_CoarseQuantizedSlopeCumulativeAlphaAndFineBurstAccuracy(t *testing.T) {
	t.Parallel()

	t.Run("20pct quantized meter avoids sawtooth spikes and interpolates eff5hRem", func(t *testing.T) {
		tracker := newQuotaBurnTracker()
		baseNow := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
		curNow := baseNow
		weeklyReset := baseNow.Add(72 * time.Hour)
		fiveReset := baseNow.Add(5 * time.Hour)

		mk := func(used5h, wRem float64, at time.Time) budgetWindowSnapshot {
			return budgetWindowSnapshot{
				Provider:          "antigravity",
				BucketKey:         "gemini",
				ObservedAt:        at,
				WeeklyRunning:     true,
				WeeklyResetAt:     weeklyReset,
				WeeklyRemaining:   wRem,
				HasFiveHour:       true,
				FiveHourRunning:   true,
				FiveHourResetAt:   fiveReset,
				FiveHourRemaining: 1.0 - used5h,
			}
		}

		// True burn rate = 20% every 45m = 0.2667/h (1200 turns per 20% step).
		tracker.Observe("ag-20", mk(0.0, 1.0, curNow), curNow)
		for m := 1; m <= 44; m++ {
			curNow = baseNow.Add(time.Duration(m) * time.Minute)
			for range 26 {
				tracker.RecordTurn("antigravity", "ag-20", "gemini", "sess-a", curNow)
			}
			if m%10 == 0 {
				tracker.Observe("ag-20", mk(0.0, 1.0, curNow), curNow)
			}
		}
		curNow = baseNow.Add(45 * time.Minute)
		for range 56 {
			tracker.RecordTurn("antigravity", "ag-20", "gemini", "sess-a", curNow)
		}
		snap1 := mk(0.20, 1.0, curNow)
		tracker.Observe("ag-20", snap1, curNow)

		cal := tracker.CalibrateStickyPool([]scoredWeeklyCandidate{{auth: &Auth{ID: "ag-20"}, snap: snap1}}, nil, curNow)
		est1 := tracker.EstimateStickyBurn("ag-20", snap1, cal, curNow)
		// Previously 20m sample window produced 0.20 / (15m) = 0.80/h or 0.60/h spike;
		// unclamped step slope must stay tightly near true 0.2667/h.
		if est1.ObservedBurnRatePerHour < 0.20 || est1.ObservedBurnRatePerHour > 0.35 {
			t.Fatalf("20%% step ObservedBurnRatePerHour = %.4f, want ~0.2667 (no sawtooth spike)", est1.ObservedBurnRatePerHour)
		}

		// Halfway through the next 45m plateau (22m later, 600 more turns, flat poll at now):
		// turn-interpolated eff5hRem must drop from 0.80 to ~0.70 despite flat poll!
		for m := 46; m <= 67; m++ {
			curNow = baseNow.Add(time.Duration(m) * time.Minute)
			for range 27 {
				tracker.RecordTurn("antigravity", "ag-20", "gemini", "sess-a", curNow)
			}
		}
		snapFlat := mk(0.20, 1.0, curNow)
		tracker.Observe("ag-20", snapFlat, curNow)
		estFlat := tracker.EstimateStickyBurn("ag-20", snapFlat, cal, curNow)
		if estFlat.EffectiveFiveHourRem > 0.72 || estFlat.EffectiveFiveHourRem < 0.66 {
			t.Fatalf("interpolated EffectiveFiveHourRem = %.4f after ~600 turns on flat 0.80 poll, want ~0.70", estFlat.EffectiveFiveHourRem)
		}

		// Flat idle polls for 2.5h past the last step must decay both stepRate and cumRate.
		curNow = baseNow.Add(195 * time.Minute)
		snapIdle := mk(0.20, 1.0, curNow)
		tracker.Observe("ag-20", snapIdle, curNow)
		estIdle := tracker.EstimateStickyBurn("ag-20", snapIdle, cal, curNow)
		if estIdle.ObservedBurnRatePerHour > 0.05 {
			t.Fatalf("expected ObservedBurnRatePerHour to decay cleanly when idle past expected step interval, got %.4f", estIdle.ObservedBurnRatePerHour)
		}
	})

	t.Run("5pct and 20pct quantized cumulative alpha avoids 0.50 poisoning across 5h resets", func(t *testing.T) {
		tracker := newQuotaBurnTracker()
		baseNow := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
		weeklyReset := baseNow.Add(100 * time.Hour)

		// 5% quantized meter, true alpha = 0.20: 5h steps by 0.05 every 15m (0.20/h),
		// weekly steps by 0.05 every 0.25 of 5h burn.
		fiveReset := baseNow.Add(5 * time.Hour)
		curNow := baseNow
		wRem := 1.0
		tracker.Observe("ag-5pct", budgetWindowSnapshot{
			Provider: "antigravity", BucketKey: "gemini", ObservedAt: curNow,
			WeeklyRunning: true, WeeklyResetAt: weeklyReset, WeeklyRemaining: wRem,
			HasFiveHour: true, FiveHourRunning: true, FiveHourResetAt: fiveReset, FiveHourRemaining: 1.0,
		}, curNow)

		var lastSnap5 budgetWindowSnapshot
		for step := 1; step <= 16; step++ {
			curNow = baseNow.Add(time.Duration(step*15) * time.Minute)
			used5h := float64(step) * 0.05
			if step%5 == 0 {
				wRem -= 0.05
			}
			lastSnap5 = budgetWindowSnapshot{
				Provider: "antigravity", BucketKey: "gemini", ObservedAt: curNow,
				WeeklyRunning: true, WeeklyResetAt: weeklyReset, WeeklyRemaining: wRem,
				HasFiveHour: true, FiveHourRunning: true, FiveHourResetAt: fiveReset, FiveHourRemaining: 1.0 - used5h,
			}
			tracker.Observe("ag-5pct", lastSnap5, curNow)
		}
		est5 := tracker.EstimateStickyBurn("ag-5pct", lastSnap5, stickyPoolCalibration{burnPerSession: stickyDefaultBurnPerSession}, curNow)
		if est5.ObservedBurnRatePerHour < 0.16 || est5.ObservedBurnRatePerHour > 0.24 {
			t.Fatalf("5%% quantized ObservedBurnRatePerHour = %.4f, want ~0.20/h", est5.ObservedBurnRatePerHour)
		}
		alpha5 := tracker.EstimatedAlpha("antigravity", "ag-5pct", "gemini")
		if alpha5 < 0.17 || alpha5 > 0.23 {
			t.Fatalf("5%% quantized learned alpha = %.4f, want ~0.20 (must not poison to 0.50)", alpha5)
		}

		// 20% quantized meter, true alpha = 0.20 across a 5h window reset within the same weekly window:
		// Window 1 burns 0.0 -> 0.80 (weekly still 1.00), window resets, Window 2 burns 0.20 -> weekly drops to 0.80.
		t2 := baseNow
		fiveR1 := t2.Add(5 * time.Hour)
		for i, u := range []float64{0.0, 0.20, 0.40, 0.60, 0.80} {
			at := t2.Add(time.Duration(i*45) * time.Minute)
			tracker.Observe("ag-20pct", budgetWindowSnapshot{
				Provider: "antigravity", BucketKey: "gemini", ObservedAt: at,
				WeeklyRunning: true, WeeklyResetAt: weeklyReset, WeeklyRemaining: 1.0,
				HasFiveHour: true, FiveHourRunning: true, FiveHourResetAt: fiveR1, FiveHourRemaining: 1.0 - u,
			}, at)
		}
		// Window 1 expires (!FiveHourRunning), then Window 2 starts and hits 0.20 while weekly steps 1.00 -> 0.80.
		tExp := fiveR1.Add(5 * time.Minute)
		tracker.Observe("ag-20pct", budgetWindowSnapshot{
			Provider: "antigravity", BucketKey: "gemini", ObservedAt: tExp,
			WeeklyRunning: true, WeeklyResetAt: weeklyReset, WeeklyRemaining: 1.0,
			HasFiveHour: true, FiveHourRunning: false, FiveHourRemaining: 1.0,
		}, tExp)
		fiveR2 := tExp.Add(5 * time.Hour)
		tW2 := tExp.Add(45 * time.Minute)
		tracker.Observe("ag-20pct", budgetWindowSnapshot{
			Provider: "antigravity", BucketKey: "gemini", ObservedAt: tW2,
			WeeklyRunning: true, WeeklyResetAt: weeklyReset, WeeklyRemaining: 0.80,
			HasFiveHour: true, FiveHourRunning: true, FiveHourResetAt: fiveR2, FiveHourRemaining: 0.80,
		}, tW2)
		alpha20 := tracker.EstimatedAlpha("antigravity", "ag-20pct", "gemini")
		if alpha20 < 0.18 || alpha20 > 0.22 {
			t.Fatalf("20%% cross-5h-reset learned alpha = %.4f, want ~0.20 (must not poison to 0.50)", alpha20)
		}
	})

	t.Run("fine-grained 1pct Claude/Codex burst slope is not underestimated and external bursts are detected", func(t *testing.T) {
		tracker := newQuotaBurnTracker()
		baseNow := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
		weeklyReset := baseNow.Add(48 * time.Hour)
		fiveReset := baseNow.Add(5 * time.Hour)

		// 1.20/h burst = 0.01 every 30 seconds for 10 minutes (used5h: 0.00 -> 0.20).
		var lastSnap budgetWindowSnapshot
		for step := 0; step <= 20; step++ {
			at := baseNow.Add(time.Duration(step*30) * time.Second)
			used := float64(step) * 0.01
			lastSnap = budgetWindowSnapshot{
				Provider: "claude", BucketKey: "default", ObservedAt: at,
				WeeklyRunning: true, WeeklyResetAt: weeklyReset, WeeklyRemaining: 1.0 - 0.20*used,
				HasFiveHour: true, FiveHourRunning: true, FiveHourResetAt: fiveReset, FiveHourRemaining: 1.0 - used,
			}
			tracker.Observe("claude-burst", lastSnap, at)
		}
		atEnd := baseNow.Add(10 * time.Minute)
		cal := stickyPoolCalibration{burnPerTurn: 0.002, burnPerSession: 0.04}
		est := tracker.EstimateStickyBurn("claude-burst", lastSnap, cal, atEnd)
		if est.ObservedBurnRatePerHour < 0.90 || est.ObservedBurnRatePerHour > 1.40 {
			t.Fatalf("1%% continuous burst ObservedBurnRatePerHour = %.4f, want ~1.20/h (must not clamp dt to 10m)", est.ObservedBurnRatePerHour)
		}
		// Zero local turns (external usage burst): liveTurnBurn == 0 must NOT cap obsForBase down to cumRate!
		if est.LiveTurnBurnRatePerHour != 0 {
			t.Fatalf("expected LiveTurnBurnRatePerHour == 0 for external burst, got %.4f", est.LiveTurnBurnRatePerHour)
		}
		if est.ProjectedBurnRatePerHour < 0.90 {
			t.Fatalf("external burst with liveTurnBurn=0 was blinded: ProjectedBurnRatePerHour = %.4f, want >= 0.90", est.ProjectedBurnRatePerHour)
		}
	})
}

func TestWeekly5hScheduler_WeeklyFocusGuardBlocksOverflowAndShedding(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 30, 14, 0, 0, 0, time.UTC)

	// Verify regime boundaries of isWeeklyFocusUrgent directly.
	cases := []struct {
		name  string
		dwHrs float64
		wRem  float64
		alpha float64
		want  bool
	}{
		{"2h_35pct", 2, 0.35, 0.25, true},
		{"3h_35pct", 3, 0.35, 0.25, true},
		{"5h_35pct", 5, 0.35, 0.25, true},
		{"8h_35pct", 8, 0.35, 0.25, true},
		{"24h_80pct", 24, 0.80, 0.20, true},
		{"48h_80pct", 48, 0.80, 0.20, false},
		{"84h_60pct", 84, 0.60, 0.20, false},
	}
	for _, tc := range cases {
		snap := budgetWindowSnapshot{
			WeeklyRunning:   true,
			WeeklyResetAt:   now.Add(time.Duration(tc.dwHrs * float64(time.Hour))),
			WeeklyRemaining: tc.wRem,
		}
		if got := isWeeklyFocusUrgent(snap, tc.alpha, now); got != tc.want {
			t.Fatalf("isWeeklyFocusUrgent(%s) = %v, want %v", tc.name, got, tc.want)
		}
	}

	// Across 2h, 3h, 5h, and 8h tight weekly windows, heavy 5h burn on A must NOT
	// overflow new picks or preemptively shed sessions onto cool B (72h weekly).
	for _, dwHrs := range []float64{2, 3, 5, 8} {
		t.Run(fmt.Sprintf("dw_%.0fh_blocks_overflow_and_shed", dwHrs), func(t *testing.T) {
			sel := NewClaudeWeeklyResetFirstSelector(&RoundRobinSelector{})
			sel.nowFunc = func() time.Time { return now }

			weeklyA := now.Add(time.Duration(dwHrs * float64(time.Hour)))
			fiveA := now.Add(time.Duration(min(dwHrs, 4.0) * float64(time.Hour)))
			authA := &Auth{
				ID:       "claude-urgent-a",
				Provider: "claude",
				Status:   StatusActive,
				Quota: QuotaState{
					ObservedAt: now.Add(-15 * time.Minute),
					Signals:    claudeDualSignals(weeklyA, 0.60, fiveA, 0.20, true),
				},
			}
			sel.ObserveAuthQuota(authA, "claude-opus-5-5", now.Add(-15*time.Minute))
			// Drive heavy 5h burn on A (0.20 -> 0.65 in 15m = 1.80/h, rho >> 1.5).
			authA.Quota.ObservedAt = now
			authA.Quota.Signals = claudeDualSignals(weeklyA, 0.65, fiveA, 0.65, true)
			sel.ObserveAuthQuota(authA, "claude-opus-5-5", now)

			authB := &Auth{
				ID:       "claude-later-b",
				Provider: "claude",
				Status:   StatusActive,
				Quota: QuotaState{
					ObservedAt: now,
					Signals:    claudeDualSignals(now.Add(72*time.Hour), 0.10, now.Add(4*time.Hour), 0.05, true),
				},
			}
			sel.ObserveAuthQuota(authB, "claude-opus-5-5", now)

			auths := []*Auth{authA, authB}
			picked, err := sel.Pick(context.Background(), "claude", "claude-opus-5-5", cliproxyexecutor.Options{}, auths)
			if err != nil {
				t.Fatalf("Pick() error = %v", err)
			}
			if picked.ID != authA.ID {
				t.Fatalf("dw=%.0fh: Pick() overflowed to %q despite weekly focus urgency, want %q", dwHrs, picked.ID, authA.ID)
			}

			for _, idle := range []time.Duration{20 * time.Minute, 8 * time.Minute, 2 * time.Minute, 10 * time.Second} {
				if dec := sel.TryPreemptiveShed(auths, authA.ID, "claude-opus-5-5", "sess-focus", idle, false, now); dec.ShouldMove {
					t.Fatalf("dw=%.0fh idle=%v: TryPreemptiveShed moved off urgent weekly account: %+v", dwHrs, idle, dec)
				}
			}
			if dec := sel.TryPreemptiveShed(auths, authA.ID, "claude-opus-5-5", "sess-focus", 0, true, now); dec.ShouldMove {
				t.Fatalf("dw=%.0fh coldPreferred: TryPreemptiveShed moved off urgent weekly account: %+v", dwHrs, dec)
			}
		})
	}
}

func TestWeekly5hScheduler_CrossCohortSaturationOverflowAndTurn1Keep(t *testing.T) {
	t.Parallel()
	curNow := time.Date(2026, 12, 30, 14, 0, 0, 0, time.UTC)
	sel := NewClaudeWeeklyResetFirstSelector(&RoundRobinSelector{})
	sel.nowFunc = func() time.Time { return curNow }

	// C0 (48h weekly, non-urgent, alpha=0.20): saturated on 5h (burned 0.45 in 15m -> rho >> 0.98).
	authC0 := &Auth{
		ID:       "claude-c0",
		Provider: "claude",
		Status:   StatusActive,
		Quota: QuotaState{
			ObservedAt: curNow.Add(-15 * time.Minute),
			Signals:    claudeDualSignals(curNow.Add(48*time.Hour), 0.11, curNow.Add(4*time.Hour), 0.15, true),
		},
	}
	sel.ObserveAuthQuota(authC0, "claude-opus-5-5", curNow.Add(-15*time.Minute))
	authC0.Quota.ObservedAt = curNow
	authC0.Quota.Signals = claudeDualSignals(curNow.Add(48*time.Hour), 0.20, curNow.Add(4*time.Hour), 0.60, true)
	sel.ObserveAuthQuota(authC0, "claude-opus-5-5", curNow)

	// C1 (72h & 76h weekly): both cool.
	authC1A := &Auth{
		ID:       "claude-c1-a",
		Provider: "claude",
		Status:   StatusActive,
		Quota: QuotaState{
			ObservedAt: curNow,
			Signals:    claudeDualSignals(curNow.Add(72*time.Hour), 0.10, curNow.Add(4*time.Hour), 0.10, true),
		},
	}
	authC1B := &Auth{
		ID:       "claude-c1-b",
		Provider: "claude",
		Status:   StatusActive,
		Quota: QuotaState{
			ObservedAt: curNow,
			Signals:    claudeDualSignals(curNow.Add(76*time.Hour), 0.10, curNow.Add(4*time.Hour), 0.10, true),
		},
	}
	sel.ObserveAuthQuota(authC1A, "claude-opus-5-5", curNow)
	sel.ObserveAuthQuota(authC1B, "claude-opus-5-5", curNow)

	auths := []*Auth{authC0, authC1A, authC1B}

	// New session overflows past saturated C0 onto C1.
	picked, err := sel.Pick(context.Background(), "claude", "claude-opus-5-5", cliproxyexecutor.Options{
		Headers: http.Header{"X-Session-Id": {"sess-overflow-1"}},
	}, auths)
	if err != nil {
		t.Fatalf("Pick() overflow error = %v", err)
	}
	if picked.ID != authC1A.ID && picked.ID != authC1B.ID {
		t.Fatalf("Pick() = %q, want overflow into C1 (%q or %q)", picked.ID, authC1A.ID, authC1B.ID)
	}

	// Turn-1 keep: a session initially bound on cool peer claude-c1-b in C1 stays on
	// claude-c1-b instead of being stolen back to saturated C0 or churned to C1-a.
	kept, okKeep := sel.preferredWeeklyAuthForPreGenWithSession(auths, authC1B.ID, "claude-opus-5-5", "sess-turn1-c1b", curNow)
	if !okKeep || kept == nil || kept.ID != authC1B.ID {
		t.Fatalf("Turn-1 keep = (%v, %v), want cool C1 peer %q", kept, okKeep, authC1B.ID)
	}

	// Once C0 cools down (2h idle, fresh calm poll), new picks return to C0.
	curNow = curNow.Add(2 * time.Hour)
	authC0.Quota.ObservedAt = curNow
	authC0.Quota.Signals = claudeDualSignals(curNow.Add(46*time.Hour), 0.20, curNow.Add(2*time.Hour), 0.60, true)
	sel.ObserveAuthQuota(authC0, "claude-opus-5-5", curNow)
	pickedBack, err := sel.Pick(context.Background(), "claude", "claude-opus-5-5", cliproxyexecutor.Options{
		Headers: http.Header{"X-Session-Id": {"sess-cool-return"}},
	}, auths)
	if err != nil {
		t.Fatalf("Pick() after C0 cooled error = %v", err)
	}
	if pickedBack.ID != authC0.ID {
		t.Fatalf("Pick() after C0 cooled = %q, want %q", pickedBack.ID, authC0.ID)
	}
}

func TestWeekly5hScheduler_PreemptiveSheddingRescuesTrappedPileupAndGuards(t *testing.T) {
	t.Run("cold-start guard blocks false hot shedding on fresh 0pct window", func(t *testing.T) {
		now := time.Date(2026, 12, 30, 15, 0, 0, 0, time.UTC)
		sel := NewClaudeWeeklyResetFirstSelector(&RoundRobinSelector{})
		sel.nowFunc = func() time.Time { return now }

		// Fresh 0%-used window with 12 active sessions after restart (bpt == 0, obsBurn == 0).
		authA := &Auth{
			ID:       "claude-fresh-a",
			Provider: "claude",
			Status:   StatusActive,
			Quota:    QuotaState{ObservedAt: now, Signals: claudeDualSignals(now.Add(48*time.Hour), 0.10, now.Add(4*time.Hour+55*time.Minute), 0.0, true)},
		}
		authB := &Auth{
			ID:       "claude-fresh-b",
			Provider: "claude",
			Status:   StatusActive,
			Quota:    QuotaState{ObservedAt: now, Signals: claudeDualSignals(now.Add(48*time.Hour), 0.10, now.Add(4*time.Hour+55*time.Minute), 0.0, true)},
		}
		sel.ObserveAuthQuota(authA, "claude-opus-5-5", now)
		sel.ObserveAuthQuota(authB, "claude-opus-5-5", now)
		for i := range 12 {
			sel.ObserveTurn(authA, "claude-opus-5-5", fmt.Sprintf("fresh-sess-%d", i), now)
		}

		for _, idle := range []time.Duration{10 * time.Second, 2 * time.Minute, 8 * time.Minute, 20 * time.Minute} {
			if dec := sel.TryPreemptiveShed([]*Auth{authA, authB}, authA.ID, "claude-opus-5-5", "fresh-sess-0", idle, false, now); dec.ShouldMove {
				t.Fatalf("cold-start guard failed at idle=%v: falsely shed on fresh 0%% window: %+v", idle, dec)
			}
		}
	})

	t.Run("Dec 30 15:01 trapped d447 pileup rescue across tiers with cooldowns and target filters", func(t *testing.T) {
		curNow := time.Date(2026, 12, 30, 15, 1, 30, 0, time.UTC)
		sel := NewClaudeWeeklyResetFirstSelector(&RoundRobinSelector{})
		sel.nowFunc = func() time.Time { return curNow }

		// d447: later cohort (48h weekly), 50% 5h left with 2.25h remaining, calibrated bpt = 0.0002,
		// holding trapped active pileup burning ~0.36/h against rTarget ~0.24/h (shedRho ~1.50).
		d447 := &Auth{
			ID:       "d447",
			Provider: "claude",
			Status:   StatusActive,
			Quota:    QuotaState{ObservedAt: curNow.Add(-45 * time.Minute), Signals: claudeDualSignals(curNow.Add(48*time.Hour), 0.20, curNow.Add(135*time.Minute), 0.30, true)},
		}
		sel.ObserveAuthQuota(d447, "claude-opus-5-5", curNow.Add(-45*time.Minute))
		// Feed 1000 turns over 45m to learn bpt = 0.0002 and build active turnRateEWMA.
		for i := range 1000 {
			at := curNow.Add(-45*time.Minute + time.Duration(i)*2700*time.Millisecond)
			sel.ObserveTurn(d447, "claude-opus-5-5", fmt.Sprintf("trapped-%d", i%30), at)
		}
		d447.Quota = QuotaState{ObservedAt: curNow, Signals: claudeDualSignals(curNow.Add(48*time.Hour), 0.24, curNow.Add(135*time.Minute), 0.50, true)}
		sel.ObserveAuthQuota(d447, "claude-opus-5-5", curNow)
		// Add a recent burst on d447 so shedRho >= 1.45.
		for i := range 180 {
			at := curNow.Add(-3*time.Minute + time.Duration(i)*time.Second)
			sel.ObserveTurn(d447, "claude-opus-5-5", fmt.Sprintf("trapped-%d", i%20), at)
		}

		// Earlier cohort c6ea (18h weekly, freshly reset 5h) + dying-weekly peer (30h weekly, 4% weekly left).
		c6ea := &Auth{
			ID:       "c6ea",
			Provider: "claude",
			Status:   StatusActive,
			Quota:    QuotaState{ObservedAt: curNow, Signals: claudeDualSignals(curNow.Add(18*time.Hour), 0.40, time.Time{}, 0.0, true)},
		}
		dying := &Auth{
			ID:       "dying-weekly",
			Provider: "claude",
			Status:   StatusActive,
			Quota:    QuotaState{ObservedAt: curNow, Signals: claudeDualSignals(curNow.Add(16*time.Hour), 0.96, time.Time{}, 0.0, true)},
		}
		sel.ObserveAuthQuota(c6ea, "claude-opus-5-5", curNow)
		sel.ObserveAuthQuota(dying, "claude-opus-5-5", curNow)

		auths := []*Auth{d447, c6ea, dying}

		// 1. Cold tier (idle=20m) sheds onto c6ea (NOT dying-weekly despite dying resetting 2h earlier!).
		decCold := sel.TryPreemptiveShed(auths, d447.ID, "claude-opus-5-5", "trapped-0", 20*time.Minute, false, curNow)
		if !decCold.ShouldMove || decCold.Target == nil || decCold.Target.ID != c6ea.ID || decCold.Tier != "cold" {
			t.Fatalf("cold shed = %+v, want move to c6ea (skipping dying-weekly)", decCold)
		}

		// 2. Source cold pacing (20s): immediate second cold shed is blocked at +10s, allowed at +25s.
		if decBlocked := sel.TryPreemptiveShed(auths, d447.ID, "claude-opus-5-5", "trapped-1", 20*time.Minute, false, curNow.Add(10*time.Second)); decBlocked.ShouldMove {
			t.Fatalf("expected 20s cold source pacing to block shed at +10s: %+v", decBlocked)
		}
		// 3. Warm tier (idle=8m) succeeds on a different session.
		decWarm := sel.TryPreemptiveShed(auths, d447.ID, "claude-opus-5-5", "trapped-2", 8*time.Minute, false, curNow.Add(2*time.Second))
		if !decWarm.ShouldMove || decWarm.Target.ID != c6ea.ID || decWarm.Tier != "warm" {
			t.Fatalf("warm shed = %+v, want move to c6ea", decWarm)
		}

		// 4. Active tier (idle=2m) succeeds, then blocks hot tier within 45s shared active/hot pacing.
		decActive := sel.TryPreemptiveShed(auths, d447.ID, "claude-opus-5-5", "trapped-3", 2*time.Minute, false, curNow.Add(5*time.Second))
		if !decActive.ShouldMove || decActive.Target.ID != c6ea.ID || decActive.Tier != "active" {
			t.Fatalf("active shed = %+v, want move to c6ea", decActive)
		}
		if decHotPaced := sel.TryPreemptiveShed(auths, d447.ID, "claude-opus-5-5", "trapped-4", 10*time.Second, false, curNow.Add(30*time.Second)); decHotPaced.ShouldMove {
			t.Fatalf("expected 45s shared active/hot pacing to block hot shed at +25s after active: %+v", decHotPaced)
		}

		// 5. Hot tier (idle=10s) after 50s: respects turns5m <= 8 guard when shedRho < 1.55,
		// and succeeds for a low-turn session.
		tHot := curNow.Add(55 * time.Second)
		// Add fresh turns on d447 so shedRho stays hot after previous offsets, while keeping hot-busy-sess > 8 turns in 5m.
		for i := range 200 {
			sel.ObserveTurn(d447, "claude-opus-5-5", fmt.Sprintf("trapped-%d", 5+(i%15)), tHot.Add(-time.Duration(200-i)*500*time.Millisecond))
		}
		decHot := sel.TryPreemptiveShed(auths, d447.ID, "claude-opus-5-5", "hot-quiet-sess", 10*time.Second, false, tHot)
		if !decHot.ShouldMove || decHot.Target.ID != c6ea.ID || decHot.Tier != "hot" {
			t.Fatalf("hot shed = %+v, want move to c6ea", decHot)
		}

		// 6. Per-session 35m cooldown: trapped-0 (shed at curNow) cannot shed again at +34m.
		if decCool := sel.TryPreemptiveShed(auths, d447.ID, "claude-opus-5-5", "trapped-0", 20*time.Minute, false, curNow.Add(34*time.Minute)); decCool.ShouldMove {
			t.Fatalf("expected 35m per-session cooldown to block trapped-0 at +34m: %+v", decCool)
		}

		// 7. Target 15m anti-bounce: d447 just shed at tHot, so d447 is rejected as a target at tHot+14m, accepted at tHot+15m.
		snapD447, _, _ := budgetWindowSnapshotForAuth(d447, "claude-opus-5-5", tHot)
		if !sel.ensureTracker().IsRecentShedder(d447.ID, snapD447, shedTargetAntiBounce, tHot.Add(14*time.Minute)) {
			t.Fatal("expected d447 to be flagged as recent shedder at +14m")
		}
		if sel.ensureTracker().IsRecentShedder(d447.ID, snapD447, shedTargetAntiBounce, tHot.Add(15*time.Minute)) {
			t.Fatal("expected d447 anti-bounce cooldown to expire at +15m")
		}

		// 8. Hot tier turns5m > 8 blocks when shedRho < 1.55, and dh < 0.35h blocks active/hot.
		tGuard := tHot.Add(2 * time.Minute)
		selGuard := NewClaudeWeeklyResetFirstSelector(&RoundRobinSelector{})
		selGuard.nowFunc = func() time.Time { return tGuard }
		srcG := &Auth{
			ID: "src-g", Provider: "claude", Status: StatusActive,
			Quota: QuotaState{ObservedAt: tGuard.Add(-15 * time.Minute), Signals: claudeDualSignals(tGuard.Add(48*time.Hour), 0.15, tGuard.Add(3*time.Hour), 0.20, true)},
		}
		selGuard.ObserveAuthQuota(srcG, "claude-opus-5-5", tGuard.Add(-15*time.Minute))
		// Burn 0.14 in 15m = 0.56/h -> against rTarget = 0.66 / (3 - 10/60) = 0.233 -> obs ~0.34..0.56;
		// craft exact shedRho between 1.38 and 1.55 (0.115 in 15m = 0.46/h, cum = 0.315/2.0 = 0.1575 -> blend 0.354 / 0.242 = 1.46).
		srcG.Quota = QuotaState{ObservedAt: tGuard, Signals: claudeDualSignals(tGuard.Add(48*time.Hour), 0.18, tGuard.Add(3*time.Hour), 0.315, true)}
		selGuard.ObserveAuthQuota(srcG, "claude-opus-5-5", tGuard)
		for i := range 9 {
			selGuard.ObserveTurn(srcG, "claude-opus-5-5", "busy-hot-sess", tGuard.Add(-time.Duration(9-i)*10*time.Second))
		}
		dstG := &Auth{
			ID: "dst-g", Provider: "claude", Status: StatusActive,
			Quota: QuotaState{ObservedAt: tGuard, Signals: claudeDualSignals(tGuard.Add(48*time.Hour), 0.10, tGuard.Add(4*time.Hour), 0.05, true)},
		}
		selGuard.ObserveAuthQuota(dstG, "claude-opus-5-5", tGuard)
		if decBusy := selGuard.TryPreemptiveShed([]*Auth{srcG, dstG}, srcG.ID, "claude-opus-5-5", "busy-hot-sess", 10*time.Second, false, tGuard); decBusy.ShouldMove {
			t.Fatalf("expected turns5m > 8 to block hot shed when shedRho < 1.55, got %+v", decBusy)
		}
		// RecordSessionSwitch and ReleaseSessionPickForModel helper verification for WP4.
		selGuard.RecordStickySessionBinding(srcG, "claude-opus-5-5", "wp4-sess", tGuard)
		selGuard.ReleaseSessionPickForModel(srcG, "claude-opus-5-5", "wp4-sess", tGuard)
		selGuard.RecordSessionSwitch("wp4-sess", tGuard)
		if !selGuard.ensureTracker().SessionSwitchCooldownActive("wp4-sess", shedSessionCooldown, tGuard.Add(34*time.Minute)) {
			t.Fatal("expected RecordSessionSwitch to enforce 35m cooldown")
		}
		if selGuard.ensureTracker().SessionSwitchCooldownActive("wp4-sess", shedSessionCooldown, tGuard.Add(35*time.Minute)) {
			t.Fatal("expected RecordSessionSwitch cooldown to expire at 35m")
		}

		// dh < 0.35h (15m left on 5h window) must block active/hot shedding.
		srcSoon5h := &Auth{
			ID: "src-soon-5h", Provider: "claude", Status: StatusActive,
			Quota: QuotaState{ObservedAt: tGuard.Add(-15 * time.Minute), Signals: claudeDualSignals(tGuard.Add(48*time.Hour), 0.20, tGuard.Add(15*time.Minute), 0.50, true)},
		}
		selGuard.ObserveAuthQuota(srcSoon5h, "claude-opus-5-5", tGuard.Add(-15*time.Minute))
		srcSoon5h.Quota = QuotaState{ObservedAt: tGuard, Signals: claudeDualSignals(tGuard.Add(48*time.Hour), 0.25, tGuard.Add(15*time.Minute), 0.90, true)}
		selGuard.ObserveAuthQuota(srcSoon5h, "claude-opus-5-5", tGuard)
		if decDh := selGuard.TryPreemptiveShed([]*Auth{srcSoon5h, dstG}, srcSoon5h.ID, "claude-opus-5-5", "dh-sess", 2*time.Minute, false, tGuard); decDh.ShouldMove {
			t.Fatalf("expected dh < 0.35h to block active shed, got %+v", decDh)
		}

		// Bounded session maps: hard cap at burnTrackerMaxKeys = 4096.
		capTracker := newQuotaBurnTracker()
		for i := range burnTrackerMaxKeys + 50 {
			sid := fmt.Sprintf("cap-sess-%d", i)
			ts := tGuard.Add(time.Duration(i) * time.Millisecond)
			capTracker.RecordSessionSwitch(sid, ts)
			capTracker.RecordTurn("claude", "a", "default", sid, ts)
		}
		if len(capTracker.sessionLastSwitch) > burnTrackerMaxKeys {
			t.Fatalf("sessionLastSwitch exceeded cap %d: got %d", burnTrackerMaxKeys, len(capTracker.sessionLastSwitch))
		}
		if len(capTracker.sessionRecentTurns) > burnTrackerMaxKeys {
			t.Fatalf("sessionRecentTurns exceeded cap %d: got %d", burnTrackerMaxKeys, len(capTracker.sessionRecentTurns))
		}
	})

	t.Run("idle-decayed shedBurnOffset and newWindow reset", func(t *testing.T) {
		now := time.Date(2026, 12, 30, 15, 0, 0, 0, time.UTC)
		tracker := newQuotaBurnTracker()
		snapA := budgetWindowSnapshot{
			Provider: "antigravity", BucketKey: "gemini", ObservedAt: now,
			WeeklyRunning: true, WeeklyResetAt: now.Add(48 * time.Hour), WeeklyRemaining: 0.80,
			HasFiveHour: true, FiveHourRunning: true, FiveHourResetAt: now.Add(3 * time.Hour), FiveHourRemaining: 0.60,
		}
		snapB := budgetWindowSnapshot{
			Provider: "antigravity", BucketKey: "gemini", ObservedAt: now,
			WeeklyRunning: true, WeeklyResetAt: now.Add(24 * time.Hour), WeeklyRemaining: 0.80,
			HasFiveHour: true, FiveHourRunning: true, FiveHourResetAt: now.Add(4 * time.Hour), FiveHourRemaining: 0.90,
		}
		tracker.Observe("ag-a", snapA, now)
		tracker.Observe("ag-b", snapB, now)

		// Shedding a 36m-idle session (3 half-lives of 12m) must scale source shedBurnOffset
		// by 2^-3 = 0.125 while preserving full estSessionBurn on target B's committedPick!
		estBurn := 0.08
		if !tracker.CommitPreemptiveShed("ag-a", "ag-b", snapA, snapB, "sess-cold-idle", "cold", 36*time.Minute, estBurn, shedPaceCold, shedSessionCooldown, shedTargetAntiBounce, false, now) {
			t.Fatal("CommitPreemptiveShed() = false, want true")
		}
		stA := tracker.states[quotaBucketKey{provider: "antigravity", authID: "ag-a", bucket: "gemini"}]
		stB := tracker.states[quotaBucketKey{provider: "antigravity", authID: "ag-b", bucket: "gemini"}]
		wantOffset := estBurn * 0.125
		if math.Abs(stA.shedBurnOffset-wantOffset) > 1e-6 {
			t.Fatalf("stA.shedBurnOffset = %.6f, want idle-decayed %.6f", stA.shedBurnOffset, wantOffset)
		}
		if len(stB.committedPicks) != 1 || math.Abs(stB.committedPicks[0].weightBurn-estBurn) > 1e-6 {
			t.Fatalf("expected full estSessionBurn %.4f on target B committedPick, got %+v", estBurn, stB.committedPicks)
		}

		// Observing a new 5h window must zero shedBurnOffset, shedBurnOffsetAt, slope & step state.
		tNew := now.Add(4 * time.Hour)
		snapNew := snapA
		snapNew.ObservedAt = tNew
		snapNew.FiveHourResetAt = tNew.Add(5 * time.Hour)
		snapNew.FiveHourRemaining = 1.0
		tracker.Observe("ag-a", snapNew, tNew)
		if stA.shedBurnOffset != 0 || !stA.shedBurnOffsetAt.IsZero() || stA.hasStepSlope {
			t.Fatalf("newWindow failed to reset shed/slope state: offset=%v at=%v hasStepSlope=%v", stA.shedBurnOffset, stA.shedBurnOffsetAt, stA.hasStepSlope)
		}

		// Observing !FiveHourRunning must also zero shedBurnOffset, hasSlopeAnchor, hasStepSlope, hasLastStep.
		stA.shedBurnOffset = 0.05
		stA.shedBurnOffsetAt = tNew
		snapOff := snapNew
		snapOff.ObservedAt = tNew.Add(time.Minute)
		snapOff.FiveHourRunning = false
		tracker.Observe("ag-a", snapOff, tNew.Add(time.Minute))
		if stA.shedBurnOffset != 0 || !stA.shedBurnOffsetAt.IsZero() || stA.hasSlopeAnchor || stA.hasStepSlope || stA.hasLastStep {
			t.Fatalf("!FiveHourRunning failed to reset state: offset=%v slopeAnchor=%v stepSlope=%v lastStep=%v",
				stA.shedBurnOffset, stA.hasSlopeAnchor, stA.hasStepSlope, stA.hasLastStep)
		}
	})

	t.Run("free-tier target filtering keeps paid source in pool and Place 3 rebalances soft preferred only", func(t *testing.T) {
		antigravityrelay.ResetQuotaForTest()
		antigravityrelay.ResetIsolationForTest()
		t.Cleanup(func() {
			antigravityrelay.ResetQuotaForTest()
			antigravityrelay.ResetIsolationForTest()
		})

		curNow := time.Date(2026, 12, 30, 15, 0, 0, 0, time.UTC)
		restoreClock := antigravityrelay.SetQuotaClockForTest(func() time.Time { return curNow })
		t.Cleanup(restoreClock)

		r48 := curNow.Add(48 * time.Hour).Format(time.RFC3339)
		r5h := curNow.Add(3 * time.Hour).Format(time.RFC3339)

		antigravityrelay.CaptureQuota("ag-paid-hot", antigravityrelay.MethodLoadCodeAssist, []byte(`{"paidTier":{"id":"g1-pro-tier"}}`))
		antigravityrelay.CaptureQuota("ag-paid-hot", antigravityrelay.MethodFetchAvailableModels, []byte(`{"models":{"gemini-3-flash":{"quotaInfo":{"remainingFraction":0.6,"resetTime":"`+r48+`"}}}}`))
		antigravityrelay.CaptureQuota("ag-paid-hot", antigravityrelay.MethodRetrieveUserQuotaSummary, []byte(`{"groups":[{"displayName":"Gemini","buckets":[{"bucketId":"gemini-weekly","remainingFraction":0.80,"resetTime":"`+r48+`"},{"bucketId":"gemini-5h","remainingFraction":0.80,"resetTime":"`+r5h+`"}]}]}`))

		antigravityrelay.CaptureQuota("ag-free-cool", antigravityrelay.MethodLoadCodeAssist, []byte(`{"currentTier":{"id":"free-tier"}}`))
		antigravityrelay.CaptureQuota("ag-free-cool", antigravityrelay.MethodFetchAvailableModels, []byte(`{"models":{"gemini-3-flash":{"quotaInfo":{"remainingFraction":1.0,"resetTime":"`+r48+`"}}}}`))
		antigravityrelay.CaptureQuota("ag-free-cool", antigravityrelay.MethodRetrieveUserQuotaSummary, []byte(`{"groups":[{"displayName":"Gemini","buckets":[{"bucketId":"gemini-weekly","remainingFraction":0.90,"resetTime":"`+r48+`"},{"bucketId":"gemini-5h","remainingFraction":1.0}]}]}`))

		sel := NewClaudeWeeklyResetFirstSelector(&RoundRobinSelector{})
		sel.nowFunc = func() time.Time { return curNow }
		sel.ObserveAntigravitySummary("ag-paid-hot", curNow)
		sel.ObserveAntigravitySummary("ag-free-cool", curNow)

		// Advance 15m and drive ag-paid-hot into severe 5h burn (0.20 -> 0.60 in 15m = 1.60/h).
		curNow = curNow.Add(15 * time.Minute)
		antigravityrelay.CaptureQuota("ag-paid-hot", antigravityrelay.MethodRetrieveUserQuotaSummary, []byte(`{"groups":[{"displayName":"Gemini","buckets":[{"bucketId":"gemini-weekly","remainingFraction":0.72,"resetTime":"`+r48+`"},{"bucketId":"gemini-5h","remainingFraction":0.40,"resetTime":"`+r5h+`"}]}]}`))
		sel.ObserveAntigravitySummary("ag-paid-hot", curNow)

		auths := []*Auth{
			{ID: "ag-paid-hot", Provider: "antigravity", Status: StatusActive},
			{ID: "ag-free-cool", Provider: "antigravity", Status: StatusActive},
		}

		// P0 #2: paid currentAuthID is NOT filtered out by preferFreeTierAntigravityCandidates;
		// Place 3 bare-selector Pick rebalances soft PreferredAuthMetadataKey onto ag-free-cool.
		pickedSoft, err := sel.Pick(context.Background(), "antigravity", "gemini-3-flash", cliproxyexecutor.Options{
			Headers:  http.Header{"X-Session-Id": {"place3-soft-sess"}},
			Metadata: map[string]any{cliproxyexecutor.PreferredAuthMetadataKey: "ag-paid-hot"},
		}, auths)
		if err != nil || pickedSoft == nil || pickedSoft.ID != "ag-free-cool" {
			t.Fatalf("Place 3 soft preferred Pick() = (%v, %v), want ag-free-cool", pickedSoft, err)
		}
		// Cold preferred rebalance must NOT charge shedBurnOffset or mark source as recent shedder.
		stPaid := sel.ensureTracker().states[quotaBucketKey{provider: "antigravity", authID: "ag-paid-hot", bucket: "gemini"}]
		if stPaid.shedBurnOffset != 0 || !stPaid.lastShedAnyAt.IsZero() {
			t.Fatalf("isColdPreferred unexpectedly mutated source shed state: offset=%v lastShedAnyAt=%v", stPaid.shedBurnOffset, stPaid.lastShedAnyAt)
		}

		// Strict PinnedAuthMetadataKey must NEVER preemptively rebalance.
		pickedPin, err := sel.Pick(context.Background(), "antigravity", "gemini-3-flash", cliproxyexecutor.Options{
			Headers: http.Header{"X-Session-Id": {"place3-pin-sess"}},
			Metadata: map[string]any{
				cliproxyexecutor.PreferredAuthMetadataKey: "ag-paid-hot",
				cliproxyexecutor.PinnedAuthMetadataKey:    "ag-paid-hot",
			},
		}, auths)
		if err != nil || pickedPin == nil || pickedPin.ID != "ag-paid-hot" {
			t.Fatalf("strict PinnedAuthMetadataKey Pick() = (%v, %v), want ag-paid-hot", pickedPin, err)
		}
	})

	t.Run("concurrent goroutines never double-shed under CommitPreemptiveShed", func(t *testing.T) {
		now := time.Date(2026, 12, 30, 15, 0, 0, 0, time.UTC)
		sel := NewClaudeWeeklyResetFirstSelector(&RoundRobinSelector{})
		sel.nowFunc = func() time.Time { return now }

		authHot := &Auth{
			ID:       "claude-race-hot",
			Provider: "claude",
			Status:   StatusActive,
			Quota:    QuotaState{ObservedAt: now.Add(-15 * time.Minute), Signals: claudeDualSignals(now.Add(48*time.Hour), 0.15, now.Add(3*time.Hour), 0.20, true)},
		}
		sel.ObserveAuthQuota(authHot, "claude-opus-5-5", now.Add(-15*time.Minute))
		authHot.Quota = QuotaState{ObservedAt: now, Signals: claudeDualSignals(now.Add(48*time.Hour), 0.22, now.Add(3*time.Hour), 0.65, true)}
		sel.ObserveAuthQuota(authHot, "claude-opus-5-5", now)

		authCool := &Auth{
			ID:       "claude-race-cool",
			Provider: "claude",
			Status:   StatusActive,
			Quota:    QuotaState{ObservedAt: now, Signals: claudeDualSignals(now.Add(48*time.Hour), 0.10, now.Add(4*time.Hour), 0.05, true)},
		}
		sel.ObserveAuthQuota(authCool, "claude-opus-5-5", now)
		auths := []*Auth{authHot, authCool}

		const workers = 32
		start := make(chan struct{})
		var committed atomic.Int32
		var wg sync.WaitGroup
		for i := range workers {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				<-start
				// Distinct sessions all racing against the same source 20s cold pacing slot.
				dec := sel.TryPreemptiveShed(auths, authHot.ID, "claude-opus-5-5", fmt.Sprintf("race-sess-%d", idx), 20*time.Minute, false, now)
				if dec.ShouldMove {
					committed.Add(1)
				}
			}(i)
		}
		close(start)
		wg.Wait()

		if got := committed.Load(); got != 1 {
			t.Fatalf("concurrent TryPreemptiveShed committed %d times within 20s pacing window, want exactly 1", got)
		}
	})
}

func TestQuotaBurnTracker_CalibrateStickyPoolIsolatesFreeTierAndStaleStates(t *testing.T) {
	antigravityrelay.ResetQuotaForTest()
	antigravityrelay.ResetIsolationForTest()
	t.Cleanup(func() {
		antigravityrelay.ResetQuotaForTest()
		antigravityrelay.ResetIsolationForTest()
	})

	now := time.Date(2026, 12, 30, 15, 0, 0, 0, time.UTC)
	restoreClock := antigravityrelay.SetQuotaClockForTest(func() time.Time { return now })
	t.Cleanup(restoreClock)

	antigravityrelay.CaptureQuota("ag-free", antigravityrelay.MethodLoadCodeAssist, []byte(`{"currentTier":{"id":"free-tier"}}`))
	antigravityrelay.CaptureQuota("ag-paid-1", antigravityrelay.MethodLoadCodeAssist, []byte(`{"paidTier":{"id":"g1-pro-tier"}}`))
	antigravityrelay.CaptureQuota("ag-paid-2", antigravityrelay.MethodLoadCodeAssist, []byte(`{"paidTier":{"id":"g1-pro-tier"}}`))

	tracker := newQuotaBurnTracker()
	mk := func(used5h float64, at time.Time) budgetWindowSnapshot {
		return budgetWindowSnapshot{
			Provider: "antigravity", BucketKey: "gemini", ObservedAt: at,
			WeeklyRunning: true, WeeklyResetAt: now.Add(48 * time.Hour), WeeklyRemaining: 0.80,
			HasFiveHour: true, FiveHourRunning: true, FiveHourResetAt: now.Add(4 * time.Hour), FiveHourRemaining: 1.0 - used5h,
		}
	}

	// Train free-tier with 30x higher burn-per-turn (0.60 / 100 = 0.006).
	tracker.Observe("ag-free", mk(0.0, now), now)
	for range 100 {
		tracker.RecordTurn("antigravity", "ag-free", "gemini", "s-free", now.Add(time.Minute))
	}
	snapFree := mk(0.60, now.Add(2*time.Minute))
	tracker.Observe("ag-free", snapFree, now.Add(2*time.Minute))

	// Train stale/disabled account in t.states with high bpt (0.50 / 50 = 0.01).
	tracker.Observe("ag-stale", mk(0.0, now), now)
	for range 50 {
		tracker.RecordTurn("antigravity", "ag-stale", "gemini", "s-stale", now.Add(time.Minute))
	}
	tracker.Observe("ag-stale", mk(0.50, now.Add(2*time.Minute)), now.Add(2*time.Minute))

	// Train paid-1 with empirical paid Gemini bpt (0.20 / 1000 = 0.0002).
	tracker.Observe("ag-paid-1", mk(0.0, now), now)
	for range 1000 {
		tracker.RecordTurn("antigravity", "ag-paid-1", "gemini", "s-paid", now.Add(time.Minute))
	}
	snapPaid1 := mk(0.20, now.Add(2*time.Minute))
	tracker.Observe("ag-paid-1", snapPaid1, now.Add(2*time.Minute))
	snapPaid2 := mk(0.0, now.Add(2*time.Minute))

	// 1. Calibration across paid allRanked ignores ag-free and ag-stale sitting in t.states.
	cohort := []scoredWeeklyCandidate{{auth: &Auth{ID: "ag-paid-2"}, snap: snapPaid2}}
	allRanked := []scoredWeeklyCandidate{
		{auth: &Auth{ID: "ag-paid-1"}, snap: snapPaid1},
		{auth: &Auth{ID: "ag-paid-2"}, snap: snapPaid2},
	}
	cal := tracker.CalibrateStickyPool(cohort, allRanked, now.Add(2*time.Minute))
	wantPaidBPT := 0.20 / 1000.0
	if math.Abs(cal.burnPerTurn-wantPaidBPT) > wantPaidBPT*0.05 {
		t.Fatalf("paid CalibrateStickyPool burnPerTurn = %g, want ~%g (polluted by free/stale states)", cal.burnPerTurn, wantPaidBPT)
	}

	// 2. Even if ag-free is passed inside allRanked alongside paid cohort, tier guard isolates paid calibration.
	mixedRanked := append(allRanked, scoredWeeklyCandidate{auth: &Auth{ID: "ag-free"}, snap: snapFree})
	calMixed := tracker.CalibrateStickyPool(cohort, mixedRanked, now.Add(2*time.Minute))
	if math.Abs(calMixed.burnPerTurn-wantPaidBPT) > wantPaidBPT*0.05 {
		t.Fatalf("paid CalibrateStickyPool with free in allRanked = %g, want ~%g", calMixed.burnPerTurn, wantPaidBPT)
	}
}

func TestWeekly5hScheduler_StartupPlace3ModelHintFiltersIneligibleShedTargets(t *testing.T) {
	antigravityrelay.ResetQuotaForTest()
	antigravityrelay.ResetIsolationForTest()
	t.Cleanup(func() {
		antigravityrelay.ResetQuotaForTest()
		antigravityrelay.ResetIsolationForTest()
	})

	now := time.Date(2026, 12, 30, 16, 0, 0, 0, time.UTC)
	curNow := now.Add(-20 * time.Minute)
	restoreClock := antigravityrelay.SetQuotaClockForTest(func() time.Time { return curNow })
	t.Cleanup(restoreClock)

	weeklySel := NewClaudeWeeklyResetFirstSelector(&RoundRobinSelector{})
	weeklySel.nowFunc = func() time.Time { return curNow }

	tWeekly := now.Add(48 * time.Hour).Format(time.RFC3339)
	t5h := now.Add(4 * time.Hour).Format(time.RFC3339)

	// ag-hot: preferred paid account burning hot on gemini 5h (0.20 -> 0.60 in 20m).
	antigravityrelay.CaptureQuota("ag-hot", antigravityrelay.MethodLoadCodeAssist, []byte(`{"paidTier":{"id":"g1-pro-tier"}}`))
	antigravityrelay.CaptureQuota("ag-hot", antigravityrelay.MethodFetchAvailableModels, []byte(`{"models":{"gemini-4-neon":{"quotaInfo":{"remainingFraction":0.8}}}}`))
	antigravityrelay.CaptureQuota("ag-hot", antigravityrelay.MethodRetrieveUserQuotaSummary, []byte(
		`{"groups":[{"displayName":"Gemini","buckets":[{"bucketId":"gemini-weekly","remainingFraction":0.85,"resetTime":"`+tWeekly+`"},{"bucketId":"gemini-5h","remainingFraction":0.80,"resetTime":"`+t5h+`"}]}]}`,
	))
	weeklySel.ObserveAntigravitySummary("ag-hot", curNow)

	// Advance clock by 20m and observe steep 5h burn on ag-hot.
	curNow = now
	antigravityrelay.CaptureQuota("ag-hot", antigravityrelay.MethodRetrieveUserQuotaSummary, []byte(
		`{"groups":[{"displayName":"Gemini","buckets":[{"bucketId":"gemini-weekly","remainingFraction":0.80,"resetTime":"`+tWeekly+`"},{"bucketId":"gemini-5h","remainingFraction":0.40,"resetTime":"`+t5h+`"}]}]}`,
	))
	weeklySel.ObserveAntigravitySummary("ag-hot", curNow)

	// ag-free: cool free-tier account that supports gemini-3-flash ONLY (lacks gemini-4-neon).
	antigravityrelay.CaptureQuota("ag-free", antigravityrelay.MethodLoadCodeAssist, []byte(`{"currentTier":{"id":"free-tier"}}`))
	antigravityrelay.CaptureQuota("ag-free", antigravityrelay.MethodFetchAvailableModels, []byte(`{"models":{"gemini-3-flash":{"quotaInfo":{"remainingFraction":1.0}}}}`))
	antigravityrelay.CaptureQuota("ag-free", antigravityrelay.MethodRetrieveUserQuotaSummary, []byte(
		`{"groups":[{"displayName":"Gemini","buckets":[{"bucketId":"gemini-weekly","remainingFraction":0.95,"resetTime":"`+tWeekly+`"},{"bucketId":"gemini-5h","remainingFraction":0.95,"resetTime":"`+t5h+`"}]}]}`,
	))
	weeklySel.ObserveAntigravitySummary("ag-free", curNow)

	// ag-429: cool paid account supporting gemini-4-neon, but in 429 cooldown on gemini-4-neon.
	antigravityrelay.CaptureQuota("ag-429", antigravityrelay.MethodLoadCodeAssist, []byte(`{"paidTier":{"id":"g1-pro-tier"}}`))
	antigravityrelay.CaptureQuota("ag-429", antigravityrelay.MethodFetchAvailableModels, []byte(`{"models":{"gemini-4-neon":{"quotaInfo":{"remainingFraction":0.95}}}}`))
	antigravityrelay.CaptureQuota("ag-429", antigravityrelay.MethodRetrieveUserQuotaSummary, []byte(
		`{"groups":[{"displayName":"Gemini","buckets":[{"bucketId":"gemini-weekly","remainingFraction":0.95,"resetTime":"`+tWeekly+`"},{"bucketId":"gemini-5h","remainingFraction":0.95,"resetTime":"`+t5h+`"}]}]}`,
	))
	weeklySel.ObserveAntigravitySummary("ag-429", curNow)

	// ag-peer: healthy, cool paid peer supporting gemini-4-neon.
	antigravityrelay.CaptureQuota("ag-peer", antigravityrelay.MethodLoadCodeAssist, []byte(`{"paidTier":{"id":"g1-pro-tier"}}`))
	antigravityrelay.CaptureQuota("ag-peer", antigravityrelay.MethodFetchAvailableModels, []byte(`{"models":{"gemini-4-neon":{"quotaInfo":{"remainingFraction":0.95}}}}`))
	antigravityrelay.CaptureQuota("ag-peer", antigravityrelay.MethodRetrieveUserQuotaSummary, []byte(
		`{"groups":[{"displayName":"Gemini","buckets":[{"bucketId":"gemini-weekly","remainingFraction":0.95,"resetTime":"`+tWeekly+`"},{"bucketId":"gemini-5h","remainingFraction":0.95,"resetTime":"`+t5h+`"}]}]}`,
	))
	weeklySel.ObserveAntigravitySummary("ag-peer", curNow)

	agHot := &Auth{ID: "ag-hot", Provider: "antigravity", Status: StatusActive}
	agFree := &Auth{ID: "ag-free", Provider: "antigravity", Status: StatusActive}
	ag429 := &Auth{
		ID:       "ag-429",
		Provider: "antigravity",
		Status:   StatusActive,
		ModelStates: map[string]*ModelState{
			"gemini-4-neon": {
				Unavailable:    true,
				NextRetryAfter: now.Add(5 * time.Minute),
				Quota: QuotaState{
					Exceeded:      true,
					NextRecoverAt: now.Add(5 * time.Minute),
				},
			},
		},
	}
	agPeer := &Auth{ID: "ag-peer", Provider: "antigravity", Status: StatusActive}

	makeStartupOpts := func(sessionID string) cliproxyexecutor.Options {
		return cliproxyexecutor.Options{
			Headers: http.Header{"X-Session-Id": {sessionID}},
			Metadata: map[string]any{
				cliproxyexecutor.PreferredAuthMetadataKey:               "ag-hot",
				cliproxyexecutor.AntigravityStartupModelHintMetadataKey: "gemini-4-neon",
			},
			Passthrough: &cliproxyexecutor.PassthroughRequest{
				API:  antigravityrelay.APICloudCode,
				Call: antigravityrelay.MethodLoadCodeAssist,
			},
		}
	}

	ctx := context.Background()

	// 1. With only ineligible peers (free lacking gemini-4-neon + paid in 429 cooldown),
	// Place 3 startup shed must keep preferred ag-hot instead of shedding onto either.
	gotNoTarget, err := weeklySel.Pick(ctx, "antigravity", "", makeStartupOpts("agy-relay:s:place3-none"), []*Auth{agHot, agFree, ag429})
	if err != nil {
		t.Fatalf("Pick without eligible shed target failed: %v", err)
	}
	if gotNoTarget == nil || gotNoTarget.ID != "ag-hot" {
		t.Fatalf("Place 3 startup Pick with only ineligible peers = %v, want ag-hot", gotNoTarget)
	}

	// 2. With a healthy eligible paid peer present, Place 3 sheds onto ag-peer (ignoring ag-free and ag-429).
	gotShed, err := weeklySel.Pick(ctx, "antigravity", "", makeStartupOpts("agy-relay:s:place3-peer"), []*Auth{agHot, agFree, ag429, agPeer})
	if err != nil {
		t.Fatalf("Pick with eligible shed target failed: %v", err)
	}
	if gotShed == nil || gotShed.ID != "ag-peer" {
		t.Fatalf("Place 3 startup Pick with healthy peer = %v, want ag-peer", gotShed)
	}
}

func TestQuotaBurnTracker_OutOfOrderStaleObserveDoesNotResetWindow(t *testing.T) {
	t.Parallel()

	tracker := newQuotaBurnTracker()
	t0 := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	t10m := t0.Add(10 * time.Minute)
	t20m := t0.Add(20 * time.Minute)
	fiveReset := t0.Add(5 * time.Hour)
	weeklyReset := t0.Add(48 * time.Hour)

	mkSnap := func(obsAt time.Time, resetAt time.Time, used5h, weeklyRem float64) budgetWindowSnapshot {
		return budgetWindowSnapshot{
			Provider:          "claude",
			BucketKey:         "default",
			ObservedAt:        obsAt,
			WeeklyRunning:     true,
			WeeklyResetAt:     weeklyReset,
			WeeklyRemaining:   weeklyRem,
			HasFiveHour:       true,
			FiveHourRunning:   true,
			FiveHourResetAt:   resetAt,
			FiveHourRemaining: 1.0 - used5h,
		}
	}

	// Establish running 5h window with a measured step slope and cumulative 5h burn.
	tracker.Observe("auth-ooo", mkSnap(t0, fiveReset, 0.10, 0.90), t0)
	tracker.Observe("auth-ooo", mkSnap(t20m, fiveReset, 0.40, 0.90), t20m)

	key := quotaBucketKey{provider: "claude", authID: "auth-ooo", bucket: "default"}
	tracker.mu.Lock()
	st := tracker.states[key]
	if st == nil || !st.hasStepSlope || st.stepSlopePerHr <= 0 {
		tracker.mu.Unlock()
		t.Fatalf("expected positive stepSlopePerHr after 20m step, got st=%+v", st)
	}
	st.shedBurnOffset = 0.25
	st.shedBurnOffsetAt = t20m
	wantSlope := st.stepSlopePerHr
	wantShedOff := st.shedBurnOffset
	wantCum5h := st.cum5hBurnSinceWeeklyStep
	wantSamples := len(st.samples)
	tracker.mu.Unlock()

	if math.Abs(wantCum5h-0.30) > 1e-9 {
		t.Fatalf("initial cum5hBurnSinceWeeklyStep = %v, want 0.30", wantCum5h)
	}

	// Deliver an out-of-order stale response (obsAt = t10m, used5h = 0.20) after t20m.
	tracker.Observe("auth-ooo", mkSnap(t10m, fiveReset, 0.20, 0.90), t20m.Add(5*time.Second))

	tracker.mu.Lock()
	gotHasSlope := st.hasStepSlope
	gotSlope := st.stepSlopePerHr
	gotShedOff := st.shedBurnOffset
	gotCum5h := st.cum5hBurnSinceWeeklyStep
	gotSamples := len(st.samples)
	gotLastAt := st.samples[len(st.samples)-1].at
	tracker.mu.Unlock()

	if !gotHasSlope || math.Abs(gotSlope-wantSlope) > 1e-9 {
		t.Fatalf("stale Observe clobbered stepSlopePerHr: has=%v got=%v want=%v", gotHasSlope, gotSlope, wantSlope)
	}
	if math.Abs(gotShedOff-wantShedOff) > 1e-9 {
		t.Fatalf("stale Observe clobbered shedBurnOffset: got=%v want=%v", gotShedOff, wantShedOff)
	}
	if math.Abs(gotCum5h-wantCum5h) > 1e-9 {
		t.Fatalf("stale Observe mutated cum5hBurnSinceWeeklyStep: got=%v want=%v", gotCum5h, wantCum5h)
	}
	if gotSamples != wantSamples || !gotLastAt.Equal(t20m) {
		t.Fatalf("stale Observe mutated samples: len=%d (want %d) lastAt=%v (want %v)", gotSamples, wantSamples, gotLastAt, t20m)
	}

	// A genuinely later observation with a downward utilization reset must still trigger newWindow.
	t25m := t0.Add(25 * time.Minute)
	tracker.Observe("auth-ooo", mkSnap(t25m, fiveReset.Add(5*time.Hour), 0.05, 0.90), t25m)
	tracker.mu.Lock()
	resetHasSlope := st.hasStepSlope
	resetShedOff := st.shedBurnOffset
	resetSamples := len(st.samples)
	tracker.mu.Unlock()
	if resetHasSlope || resetShedOff != 0 || resetSamples != 1 {
		t.Fatalf("later new-window Observe did not reset window state: hasSlope=%v shedOff=%v samples=%d", resetHasSlope, resetShedOff, resetSamples)
	}
}
