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
	cal := sel.ensureTracker().CalibrateStickyPool([]scoredWeeklyCandidate{{auth: authA, snap: snapA}, {auth: authB, snap: snapB}}, curNow)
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
	// Deterministic simulation-backed regression test reproducing a 2-account
	// close-deadline cohort (36h vs 40h) with heavy-tailed sticky sessions
	// (30..150 turns each), 12-minute quota poll lag, and bursty arrivals.
	// Verifies that:
	//   1. Both accounts share load smoothly with zero single-account 5h exhaustion.
	//   2. Neither account takes >75% of total turns.
	//   3. Gated deficit selection + sticky burn projection keep both accounts balanced
	//      while strictly keeping a third >12h-later account (60h) untouched.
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
	// Deterministic heavy-tailed session turn schedule (repeats across arrivals).
	// 90 sessions * ~62.5 avg turns ~= 5625 total turns; with turnsPer5h=3500 each
	// account has 3500 capacity (7000 combined), so single-account herd-in would
	// crash 5h=0 while balanced sticky placement keeps both accounts well under 100%.
	turnPattern := []int{25, 40, 35, 110, 30, 55, 180, 45, 30, 75}
	var sessions []*simSession
	nextSessID := 0

	const (
		simMinutes = 180 // 3 hours of bursty traffic
		turnsPer5h = 3500.0
	)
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
				turns := turnPattern[nextSessID%len(turnPattern)]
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
					turnsLeft:  turns,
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

	if accts[2].turns != 0 {
		t.Fatalf("outside-12h account acct-60h received %d turns while cohort was healthy, want 0", accts[2].turns)
	}
	if accts[0].exh5h > 0 || accts[1].exh5h > 0 {
		t.Fatalf("unexpected 5h exhaustion in balanced 2-account simulation: exh=%d/%d turns=%d/%d",
			accts[0].exh5h, accts[1].exh5h, accts[0].turns, accts[1].turns)
	}
	totalTurns := accts[0].turns + accts[1].turns
	share0 := float64(accts[0].turns) / float64(totalTurns)
	share1 := float64(accts[1].turns) / float64(totalTurns)
	if share0 > 0.72 || share1 < 0.28 {
		t.Fatalf("expected balanced sticky spread across 36h/40h cohort, got %.1f%%/%.1f%% (%d/%d turns)",
			100*share0, 100*share1, accts[0].turns, accts[1].turns)
	}
	if share0 < share1 {
		t.Fatalf("expected earlier-deadline acct-36h to carry >= acct-40h, got %.1f%%/%.1f%%", 100*share0, 100*share1)
	}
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

	cal1 := tracker.CalibrateStickyPool([]scoredWeeklyCandidate{{auth: &Auth{ID: "ag-q"}, snap: snapStep1}}, curNow)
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

	cal2 := tracker.CalibrateStickyPool([]scoredWeeklyCandidate{{auth: &Auth{ID: "ag-q"}, snap: snapStep2}}, curNow)
	wantBPT2 := 0.70*wantBPT1 + 0.30*(0.20/1050.0)
	if math.Abs(cal2.burnPerTurn-wantBPT2) > wantBPT2*0.05 {
		t.Fatalf("after second 20%% step across >60m plateau, burnPerTurn = %g, want ~%g", cal2.burnPerTurn, wantBPT2)
	}

	// Zero-turn external jump (0.40 -> 0.60) must re-anchor without distorting burnPerTurn.
	curNow = curNow.Add(2 * time.Minute)
	snapExt := makeSnap(0.60, curNow)
	tracker.Observe("ag-q", snapExt, curNow)
	calExt := tracker.CalibrateStickyPool([]scoredWeeklyCandidate{{auth: &Auth{ID: "ag-q"}, snap: snapExt}}, curNow)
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
	cal3 := tracker.CalibrateStickyPool([]scoredWeeklyCandidate{{auth: &Auth{ID: "ag-q"}, snap: snapStep3}}, curNow)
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

	curNow := time.Date(2026, 12, 29, 15, 0, 0, 0, time.UTC)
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
