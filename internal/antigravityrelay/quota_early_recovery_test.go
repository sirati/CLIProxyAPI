package antigravityrelay

import (
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

func TestCaptureQuota_NewerSummarySupersedesStaleModelsZeroAndNotifiesEarlyRecovery(t *testing.T) {
	ResetQuotaForTest()
	t.Cleanup(ResetQuotaForTest)

	baseNow := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	curNow := baseNow
	restore := SetQuotaClockForTest(func() time.Time { return curNow })
	defer restore()

	var (
		recoveredAuth   string
		recoveredTokens []string
		availNotifies   atomic.Int32
	)
	SetQuotaRecoveryCallback(func(authID string, models []string) {
		recoveredAuth = authID
		recoveredTokens = append([]string(nil), models...)
	})
	SetAvailabilityChangeCallback(func() {
		availNotifies.Add(1)
	})

	// 1. At 10:00, fetchAvailableModels reports gemini-4-neon-high exhausted until 16:00.
	modelsBody := []byte(`{"models":{
		"gemini-4-neon-high":{"displayName":"Gemini 4 Neon (High)","quotaInfo":{"remainingFraction":0,"resetTime":"2026-12-23T16:00:00Z"}},
		"claude-opus-5-5-high":{"displayName":"Claude Opus 5.5 (High)","quotaInfo":{"remainingFraction":0.8,"resetTime":"2026-12-28T00:00:00Z"}}
	}}`)
	if !CaptureQuota("ag-paid", MethodFetchAvailableModels, modelsBody) {
		t.Fatal("CaptureQuota(fetchAvailableModels) = false")
	}
	if _, exhausted := ModelQuotaExhaustedUntil("ag-paid", "gemini-4-neon-high", curNow); !exhausted {
		t.Fatal("expected gemini-4-neon-high exhausted at 10:00")
	}
	if _, exhausted := ModelQuotaExhaustedUntil("ag-paid", "claude-opus-5-5-high", curNow); exhausted {
		t.Fatal("expected claude-opus-5-5-high NOT exhausted at 10:00")
	}

	// Record a durable 429 exhaustion without prior summary (must infer gemini-weekly / gemini-5h bucket).
	RecordQuotaExhausted("ag-paid", "gemini-4-neon-high", baseNow.Add(6*time.Hour))

	// 2. At 11:00 (5h early!), agy usage --json captures a fresh retrieveUserQuotaSummary showing 100% Gemini quota.
	curNow = baseNow.Add(time.Hour)
	summaryBody := []byte(`{"groups":[{"displayName":"Gemini","buckets":[
		{"bucketId":"gemini-5h","window":"5H","remainingFraction":1.0,"resetTime":"2026-12-23T16:00:00Z"},
		{"bucketId":"gemini-weekly","window":"WEEKLY","remainingFraction":1.0,"resetTime":"2026-12-30T00:00:00Z"}
	]}]}`)
	if !CaptureQuota("ag-paid", MethodRetrieveUserQuotaSummary, summaryBody) {
		t.Fatal("CaptureQuota(retrieveUserQuotaSummary) = false")
	}

	// Newer summary MUST supersede the stale 10:00 fetchAvailableModels 0% item AND clear ex.models.
	if until, exhausted := ModelQuotaExhaustedUntil("ag-paid", "gemini-4-neon-high", curNow); exhausted {
		t.Fatalf("expected gemini-4-neon-high recovered early at 11:00, still exhausted until %s", until)
	}
	if _, exhausted, _ := WeeklyBucketReset("ag-paid", "gemini-4-neon-high", curNow); exhausted {
		t.Fatal("expected WeeklyBucketReset exhausted=false after early summary refresh")
	}
	if recoveredAuth != "ag-paid" {
		t.Fatalf("recoveredAuth = %q, want ag-paid", recoveredAuth)
	}
	if !slices.Contains(recoveredTokens, "gemini-4-neon-high") || !slices.Contains(recoveredTokens, "__family:gemini") {
		t.Fatalf("recoveredTokens = %v, want gemini-4-neon-high and __family:gemini", recoveredTokens)
	}
	if availNotifies.Load() == 0 {
		t.Fatal("expected availabilityChangeCallback to fire on quota capture")
	}
}

func TestSupportsModelAndIsFreeTier(t *testing.T) {
	ResetQuotaForTest()
	t.Cleanup(ResetQuotaForTest)

	// Unobserved account is unknown -> treated as eligible so initial calls can run.
	if supported, known := SupportsModel("ag-new", "gemini-4-neon-high"); !supported || known {
		t.Fatalf("unobserved SupportsModel = (%v, %v), want (true, false)", supported, known)
	}
	if isFree, known := IsFreeTier("ag-new"); isFree || known {
		t.Fatalf("unobserved IsFreeTier = (%v, %v), want (false, false)", isFree, known)
	}

	CaptureQuota("ag-free", MethodLoadCodeAssist, []byte(`{"currentTier":{"id":"free-tier"}}`))
	CaptureQuota("ag-free", MethodFetchAvailableModels, []byte(`{"models":{
		"gemini-3.5-flash-lite":{"displayName":"Gemini 3.5 Flash Lite","quotaInfo":{"remainingFraction":1.0}}
	}}`))

	CaptureQuota("ag-paid", MethodLoadCodeAssist, []byte(`{"paidTier":{"id":"g1-pro-tier"}}`))
	CaptureQuota("ag-paid", MethodFetchAvailableModels, []byte(`{"models":{
		"gemini-3.5-flash-lite":{"displayName":"Gemini 3.5 Flash Lite","quotaInfo":{"remainingFraction":1.0}},
		"gemini-4-neon-high":{"displayName":"Gemini 4 Neon (High)","quotaInfo":{"remainingFraction":1.0}},
		"claude-opus-5-5-high":{"displayName":"Claude Opus 5.5 (High)","quotaInfo":{"remainingFraction":1.0}}
	}}`))

	if isFree, known := IsFreeTier("ag-free"); !isFree || !known {
		t.Fatalf("ag-free IsFreeTier = (%v, %v), want (true, true)", isFree, known)
	}
	if isFree, known := IsFreeTier("ag-paid"); isFree || !known {
		t.Fatalf("ag-paid IsFreeTier = (%v, %v), want (false, true)", isFree, known)
	}

	// Free account supports Flash Lite, NOT Neon High or Opus High or bare Neon stem.
	if supported, known := SupportsModel("ag-free", "gemini-3.5-flash-lite"); !supported || !known {
		t.Fatalf("ag-free flash-lite = (%v, %v), want (true, true)", supported, known)
	}
	for _, paidOnly := range []string{"gemini-4-neon-high", "gemini-4-neon", "claude-opus-5-5-high"} {
		if supported, known := SupportsModel("ag-free", paidOnly); supported || !known {
			t.Fatalf("ag-free %s = (%v, %v), want (false, true)", paidOnly, supported, known)
		}
		if supported, known := SupportsModel("ag-paid", paidOnly); !supported || !known {
			t.Fatalf("ag-paid %s = (%v, %v), want (true, true)", paidOnly, supported, known)
		}
	}
}
