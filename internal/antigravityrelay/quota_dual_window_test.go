package antigravityrelay

import (
	"testing"
	"time"
)

func TestModelDualWindowQuota_IndependentBucketsAnd5hStates(t *testing.T) {
	ResetQuotaForTest()
	t.Cleanup(ResetQuotaForTest)

	base := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	restore := SetQuotaClockForTest(func() time.Time { return base })
	t.Cleanup(restore)

	gemWeekly := base.Add(37 * time.Hour).Format(time.RFC3339)
	gem5h := base.Add(3 * time.Hour).Format(time.RFC3339)
	p3Weekly := base.Add(20 * time.Hour).Format(time.RFC3339)
	p3Past5h := base.Add(-15 * time.Minute).Format(time.RFC3339)

	CaptureQuota("ag-1", MethodRetrieveUserQuotaSummary, []byte(`{
		"groups":[
			{"displayName":"Gemini","buckets":[
				{"bucketId":"gemini-weekly","remainingFraction":0.82,"resetTime":"`+gemWeekly+`"},
				{"bucketId":"gemini-5h","remainingFraction":0.45,"resetTime":"`+gem5h+`"}
			]},
			{"displayName":"3P","buckets":[
				{"bucketId":"3p-weekly","remainingFraction":0.60,"resetTime":"`+p3Weekly+`"},
				{"bucketId":"3p-5h","remainingFraction":1.0,"resetTime":"`+p3Past5h+`"}
			]}
		]
	}`))

	gemQ := ModelDualWindowQuota("ag-1", "gemini-4-neon-high", base)
	if gemQ.Exhausted || !gemQ.WeeklyRunning || !gemQ.HasFiveHour || !gemQ.FiveHourRunning {
		t.Fatalf("unexpected gemini dual window: %+v", gemQ)
	}
	if gemQ.WeeklyRemaining != 0.82 || gemQ.FiveHourRemaining != 0.45 {
		t.Fatalf("gemini remaining = (w=%v, 5h=%v), want (0.82, 0.45)", gemQ.WeeklyRemaining, gemQ.FiveHourRemaining)
	}
	if !gemQ.ObservedAt.Equal(base) {
		t.Fatalf("gemini observedAt = %v, want %v", gemQ.ObservedAt, base)
	}

	p3Q := ModelDualWindowQuota("ag-1", "claude-opus-5-5-high", base)
	if p3Q.Exhausted || !p3Q.WeeklyRunning || !p3Q.HasFiveHour || p3Q.FiveHourRunning {
		t.Fatalf("unexpected 3p dual window (5h should be unstarted/expired): %+v", p3Q)
	}
	if p3Q.WeeklyRemaining != 0.60 || p3Q.FiveHourRemaining != 1.0 {
		t.Fatalf("3p remaining = (w=%v, 5h=%v), want (0.60, 1.0)", p3Q.WeeklyRemaining, p3Q.FiveHourRemaining)
	}
	if !p3Q.FiveHourExpiredAt.Equal(base.Add(-15 * time.Minute)) {
		t.Fatalf("3p expired anchor = %v, want %v", p3Q.FiveHourExpiredAt, base.Add(-15*time.Minute))
	}

	// Exhausting gemini-5h must mark gemini exhausted without touching 3p.
	CaptureQuota("ag-1", MethodRetrieveUserQuotaSummary, []byte(`{
		"groups":[
			{"displayName":"Gemini","buckets":[
				{"bucketId":"gemini-weekly","remainingFraction":0.70,"resetTime":"`+gemWeekly+`"},
				{"bucketId":"gemini-5h","remainingFraction":0,"resetTime":"`+gem5h+`"}
			]},
			{"displayName":"3P","buckets":[
				{"bucketId":"3p-weekly","remainingFraction":0.60,"resetTime":"`+p3Weekly+`"},
				{"bucketId":"3p-5h","remainingFraction":1.0}
			]}
		]
	}`))
	if !ModelDualWindowQuota("ag-1", "gemini-4-neon-high", base).Exhausted {
		t.Fatal("expected gemini to be exhausted when gemini-5h is 0")
	}
	p3After := BucketDualWindowQuota("ag-1", "3p-weekly", "3p-5h", base)
	if p3After.Exhausted || !p3After.WeeklyRunning || !p3After.HasFiveHour || p3After.FiveHourRunning {
		t.Fatalf("3p bucket affected by gemini-5h exhaustion: %+v", p3After)
	}
}

func TestModelDualWindowQuota_RollingUnstartedGemini5hTreatedAsUnstarted(t *testing.T) {
	ResetQuotaForTest()
	t.Cleanup(ResetQuotaForTest)

	base := time.Date(2026, 12, 25, 12, 47, 45, 0, time.UTC)
	restore := SetQuotaClockForTest(func() time.Time { return base })
	t.Cleanup(restore)

	// Google's real wire format for an unstarted gemini-5h window:
	// remainingFraction=1 and resetTime=queriedAt+5h (advancing every poll).
	CaptureQuota("ag-rolling", MethodRetrieveUserQuotaSummary, []byte(`{
		"groups":[{"displayName":"Gemini","buckets":[
			{"bucketId":"gemini-weekly","remainingFraction":0.99,"resetTime":"`+base.Add(25*time.Hour).Format(time.RFC3339)+`"},
			{"bucketId":"gemini-5h","remainingFraction":1,"resetTime":"`+base.Add(5*time.Hour).Format(time.RFC3339)+`"}
		]}]
	}`))

	// Even 10 minutes after the poll, queriedAt+5h at 100% remaining is still unstarted.
	q := ModelDualWindowQuota("ag-rolling", "gemini-4-neon-high", base.Add(10*time.Minute))
	if q.Exhausted || !q.WeeklyRunning || !q.HasFiveHour || q.FiveHourRunning {
		t.Fatalf("rolling unstarted gemini-5h must report FiveHourRunning=false: %+v", q)
	}
	if !q.FiveHourExpiredAt.IsZero() {
		t.Fatalf("rolling unstarted gemini-5h must not pollute FiveHourExpiredAt: %v", q.FiveHourExpiredAt)
	}

	// Once real traffic consumes any quota (< 1.0), the window is running even near +5h.
	CaptureQuota("ag-rolling", MethodRetrieveUserQuotaSummary, []byte(`{
		"groups":[{"displayName":"Gemini","buckets":[
			{"bucketId":"gemini-weekly","remainingFraction":0.98,"resetTime":"`+base.Add(25*time.Hour).Format(time.RFC3339)+`"},
			{"bucketId":"gemini-5h","remainingFraction":0.998,"resetTime":"`+base.Add(5*time.Hour).Format(time.RFC3339)+`"}
		]}]
	}`))
	started := ModelDualWindowQuota("ag-rolling", "gemini-4-neon-high", base)
	if !started.FiveHourRunning || started.FiveHourRemaining != 0.998 {
		t.Fatalf("started gemini-5h with usage must report FiveHourRunning=true: %+v", started)
	}
}
