package antigravityrelay

import (
	"context"
	"net/http"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/kvstore"
)

func TestClientGate(t *testing.T) {
	versions := []string{"1.5.18"}
	allowed := "antigravity/cli/1.5.18 (aidev_client; os_type=linux; arch=amd64; cl=1030252320; auth_method=consumer; host_path=t3-code/0.0.1)"
	if !ClientAllowed(allowed, versions) {
		t.Fatalf("ClientAllowed(%q) = false, want true", allowed)
	}
	for _, ua := range []string{
		"",
		"antigravity/cli/1.5.17 (aidev_client; os_type=linux)",
		"antigravity/cli/ (aidev_client)",
		"antigravity/1.5.18",
		"curl/8.0",
		"Mozilla/5.0 antigravity/cli/1.5.18",
	} {
		if ClientAllowed(ua, versions) {
			t.Errorf("ClientAllowed(%q) = true, want false", ua)
		}
	}
	if got := NewestVersion([]string{"1.5.9", "1.5.18", "1.4.30"}); got != "1.5.18" {
		t.Fatalf("NewestVersion = %q, want 1.5.18", got)
	}
	want := `{"error":{"code":403,"message":"Make sure you use the official Antigravity client, latest supported version 1.5.18.","status":"PERMISSION_DENIED"}}`
	if got := string(RejectBody([]string{"1.5.9", "1.5.18"})); got != want {
		t.Fatalf("RejectBody = %s\nwant %s", got, want)
	}
}

func TestRequestHeadersDropHopByHopAndAuthorization(t *testing.T) {
	src := http.Header{
		"Accept-Encoding":   {"gzip"},
		"Authorization":     {"Bearer client-key"},
		"Content-Type":      {"application/json"},
		"User-Agent":        {"antigravity/cli/1.5.18 (x)"},
		"Connection":        {"keep-alive, X-Hop"},
		"X-Hop":             {"1"},
		"Keep-Alive":        {"timeout=5"},
		"Content-Length":    {"12"},
		"X-Forwarded-For":   {"10.0.0.1"},
		"Transfer-Encoding": {"chunked"},
		"X-Goog-Api-Key":    {"client-key"},
		"X-Api-Key":         {"client-key"},
		"Cookie":            {"session=1"},
	}
	dst := http.Header{}
	CopyRequestHeaders(dst, src)
	var names []string
	for name := range dst {
		names = append(names, name)
	}
	slices.Sort(names)
	if want := []string{"Accept-Encoding", "Content-Type", "User-Agent"}; !slices.Equal(names, want) {
		t.Fatalf("copied headers = %v, want %v", names, want)
	}
}

// A client key the proxy's key check reads from the query string must not
// travel on to Google; everything else stays as sent.
func TestForwardQueryDropsClientKeys(t *testing.T) {
	cases := map[string]string{
		"":                                      "",
		"alt=sse":                               "alt=sse",
		"alt=sse&key=client-key":                "alt=sse",
		"KEY=client-key&alt=sse&x=%20a":         "alt=sse&x=%20a",
		"api_key=a&auth_token=b&access_token=c": "",
		"k%65y=client-key&alt=sse":              "alt=sse",
		"alt=sse&keys=1":                        "alt=sse&keys=1",
	}
	for raw, want := range cases {
		if got := ForwardQuery(raw); got != want {
			t.Errorf("ForwardQuery(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestCaptureQuotaFromAllThreeResponses(t *testing.T) {
	ResetQuotaForTest()
	t.Cleanup(ResetQuotaForTest)
	clock := time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)
	t.Cleanup(SetQuotaClockForTest(func() time.Time { return clock }))

	empty := Quota("auth-1")
	if empty.Models.QueriedAt != nil || empty.Summary.QueriedAt != nil || empty.Credits.QueriedAt != nil {
		t.Fatalf("empty snapshot has queried_at set: %+v", empty)
	}

	models := `{"models":{
		"gemini-3-pro-high":{"displayName":"Gemini 3 Pro (High)","model":"MODEL_X","quotaInfo":{"remainingFraction":0.8,"resetTime":"2026-11-28T15:00:00.123Z"}},
		"claude-sonnet-4-5":{"displayName":"Claude Sonnet 4.5","quotaInfo":{"resetTime":"2026-11-28T16:00:00Z"}},
		"chat_internal":{"model":"MODEL_Y"}
	},"defaultAgentModelId":"gemini-3-pro-high","tieredModelIds":["gemini-3-pro-high"]}`
	if !CaptureQuota("auth-1", MethodFetchAvailableModels, []byte(models)) {
		t.Fatal("CaptureQuota(fetchAvailableModels) = false")
	}
	clock = clock.Add(time.Minute)
	summary := `{"groups":[{"displayName":"Gemini","description":"Gemini models","buckets":[
		{"bucketId":"g-weekly","displayName":"Weekly","description":"d","window":"WEEKLY","remainingFraction":0.5,"remainingAmount":"120","disabled":false,"resetTime":"2026-12-01T00:00:00Z"}
	]}],"buckets":[
		{"bucketId":"g-weekly","displayName":"Weekly"},
		{"bucketId":"loose","displayName":"Loose","remainingFraction":1,"disabled":true}
	],"modelAvailabilities":[],"bankedResets":[]}`
	if !CaptureQuota("auth-1", MethodRetrieveUserQuotaSummary, []byte(summary)) {
		t.Fatal("CaptureQuota(retrieveUserQuotaSummary) = false")
	}
	clock = clock.Add(time.Minute)
	load := `{"cloudaicompanionProject":"proj-1","currentTier":{"id":"standard-tier"},"paidTier":{"id":"g1-pro-tier","availableCredits":[{"creditType":"GOOGLE_ONE_AI","creditAmount":"500"}]}}`
	if !CaptureQuota("auth-1", MethodLoadCodeAssist, []byte(load)) {
		t.Fatal("CaptureQuota(loadCodeAssist) = false")
	}
	if CaptureQuota("auth-1", "listExperiments", []byte(`{}`)) || CaptureQuota("auth-1", MethodLoadCodeAssist, []byte(`not json`)) {
		t.Fatal("CaptureQuota accepted a method or body without quota")
	}

	raw, err := json.Marshal(Quota("auth-1"))
	if err != nil {
		t.Fatalf("marshal quota: %v", err)
	}
	want := `{"models":{"queried_at":"2026-11-28T10:00:00Z","items":[` +
		`{"model":"claude-sonnet-4-5","display_name":"Claude Sonnet 4.5","remaining_fraction":null,"reset_time":"2026-11-28T16:00:00Z"},` +
		`{"model":"gemini-3-pro-high","display_name":"Gemini 3 Pro (High)","remaining_fraction":0.8,"reset_time":"2026-11-28T15:00:01Z"}]},` +
		`"summary":{"queried_at":"2026-11-28T10:01:00Z","groups":[` +
		`{"display_name":"Gemini","description":"Gemini models","buckets":[{"bucket_id":"g-weekly","display_name":"Weekly","window":"WEEKLY","remaining_fraction":0.5,"remaining_amount":"120","reset_time":"2026-12-01T00:00:00Z","disabled":false}]},` +
		`{"display_name":"","description":"","buckets":[{"bucket_id":"loose","display_name":"Loose","window":"","remaining_fraction":1,"remaining_amount":null,"reset_time":null,"disabled":true}]}]},` +
		`"credits":{"queried_at":"2026-11-28T10:02:00Z","tier":"g1-pro-tier","available_credits":[{"creditType":"GOOGLE_ONE_AI","creditAmount":"500"}]}}`
	if string(raw) != want {
		t.Fatalf("quota JSON =\n%s\nwant\n%s", raw, want)
	}

	// A later response replaces only its own section.
	clock = clock.Add(time.Hour)
	CaptureQuota("auth-1", MethodFetchAvailableModels, []byte(`{"models":[{"id":"m1","quotaInfo":{"remainingFraction":"0.25"}}]}`))
	got := Quota("auth-1")
	if *got.Models.QueriedAt != "2026-11-28T11:02:00Z" || len(got.Models.Items) != 1 || *got.Models.Items[0].RemainingFraction != 0.25 {
		t.Fatalf("models after update = %+v", got.Models)
	}
	if *got.Summary.QueriedAt != "2026-11-28T10:01:00Z" || *got.Credits.QueriedAt != "2026-11-28T10:02:00Z" {
		t.Fatalf("other sections changed: %+v %+v", got.Summary, got.Credits)
	}
}

// Every header the relay must not forward: hop-by-hop headers, headers a
// reverse proxy adds, the new request's own framing, and anything that may
// carry the client's proxy key.
func TestRequestHeadersDropEveryNonClientHeader(t *testing.T) {
	src := http.Header{
		"User-Agent":          {"antigravity/cli/1.5.18 (x)"},
		"X-Goog-Api-Client":   {"gl-node/22"},
		"Connection":          {"keep-alive, X-Hop"},
		"X-Hop":               {"1"},
		"Proxy-Connection":    {"keep-alive"},
		"Keep-Alive":          {"timeout=5"},
		"Proxy-Authenticate":  {"Basic"},
		"Proxy-Authorization": {"Basic eDp5"},
		"Te":                  {"trailers"},
		"Trailer":             {"X-Checksum"},
		"Transfer-Encoding":   {"chunked"},
		"Upgrade":             {"h2c"},
		"Host":                {"proxy.local"},
		"Content-Length":      {"12"},
		"Authorization":       {"Bearer relay-token"},
		"Forwarded":           {"for=192.0.2.1"},
		"Via":                 {"1.1 front"},
		"X-Real-Ip":           {"192.0.2.1"},
		"X-Forwarded-For":     {"192.0.2.1"},
		"X-Forwarded-Host":    {"proxy.example"},
		"X-Goog-Api-Key":      {"main-key"},
		"X-Api-Key":           {"main-key"},
		"Cookie":              {"session=1"},
	}
	dst := http.Header{}
	CopyRequestHeaders(dst, src)
	var names []string
	for name := range dst {
		names = append(names, name)
	}
	slices.Sort(names)
	if want := []string{"User-Agent", "X-Goog-Api-Client"}; !slices.Equal(names, want) {
		t.Fatalf("copied headers = %v, want %v", names, want)
	}
}

func TestResponseHeadersDropHopByHop(t *testing.T) {
	src := http.Header{
		"Content-Type":                {"text/event-stream"},
		"X-Cloudaicompanion-Trace-Id": {"t-1"},
		"Connection":                  {"close, X-Hop"},
		"X-Hop":                       {"1"},
		"Transfer-Encoding":           {"chunked"},
	}
	dst := http.Header{}
	CopyResponseHeaders(dst, src)
	if len(dst) != 2 || dst.Get("Content-Type") != "text/event-stream" || dst.Get("X-Cloudaicompanion-Trace-Id") != "t-1" {
		t.Fatalf("copied response headers = %v", dst)
	}
}

func TestQuotaAndProjectSurviveARestartInTheKVStore(t *testing.T) {
	if errShutdown := kvstore.ShutdownLocal(); errShutdown != nil {
		t.Fatal(errShutdown)
	}
	if errConfigure := kvstore.ConfigureLocal(true, filepath.Join(t.TempDir(), "relay.db")); errConfigure != nil {
		t.Fatal(errConfigure)
	}
	t.Cleanup(func() {
		if errShutdown := kvstore.ShutdownLocal(); errShutdown != nil {
			t.Error(errShutdown)
		}
	})
	ResetQuotaForTest()
	t.Cleanup(ResetQuotaForTest)

	CaptureResponse("auth-kv", MethodLoadCodeAssist, []byte(`{"cloudaicompanionProject":{"id":"proj-kv"},"currentTier":{"id":"free-tier"}}`))
	CaptureResponse("auth-kv", MethodFetchAvailableModels, []byte(`{"models":{"m1":{"quotaInfo":{"remainingFraction":0.5}}}}`))
	// A restart drops what is in memory; the next read loads the KV copy.
	ResetQuotaForTest()
	got := Quota("auth-kv")
	if got.Credits.Tier == nil || *got.Credits.Tier != "free-tier" || len(got.Models.Items) != 1 || got.Models.Items[0].Model != "m1" {
		t.Fatalf("quota after restart = %+v", got)
	}
	if project := Project("auth-kv"); project != "proj-kv" {
		t.Fatalf("project after restart = %q, want proj-kv", project)
	}
}

func TestSessionInstance(t *testing.T) {
	key := SessionKey("abc123", "my-agy.1")
	if key != "agy-relay:abc123:my-agy.1" {
		t.Fatalf("SessionKey = %q", key)
	}
	if instance, ok := SessionInstance("header:" + key); !ok || instance != "my-agy.1" {
		t.Fatalf("SessionInstance = %q %v", instance, ok)
	}
	if instance, ok := SessionInstance("header:" + SessionKey("abc123", "")); !ok || instance != "" {
		t.Fatalf("bare route instance = %q %v", instance, ok)
	}
	for _, other := range []string{"agy-relay:abc:x", "header:codex:abc", "header:agy-relay:abc"} {
		if _, ok := SessionInstance(other); ok {
			t.Fatalf("SessionInstance(%q) accepted another identity", other)
		}
	}
}

func TestQuotaExhaustionStuckAtOnePercentPersistsAndRecoversAboveOnePercent(t *testing.T) {
	if errShutdown := kvstore.ShutdownLocal(); errShutdown != nil {
		t.Fatal(errShutdown)
	}
	if errConfigure := kvstore.ConfigureLocal(true, filepath.Join(t.TempDir(), "relay-exhausted.db")); errConfigure != nil {
		t.Fatal(errConfigure)
	}
	t.Cleanup(func() {
		if errShutdown := kvstore.ShutdownLocal(); errShutdown != nil {
			t.Error(errShutdown)
		}
	})
	ResetQuotaForTest()
	t.Cleanup(ResetQuotaForTest)

	base := time.Date(2026, 12, 8, 17, 0, 0, 0, time.UTC)
	now := base
	t.Cleanup(SetQuotaClockForTest(func() time.Time { return now }))

	weeklyReset := base.Add(112 * time.Hour)
	fiveHourReset := base.Add(2 * time.Hour)
	claudeReset := base.Add(5 * time.Hour)
	weeklyResetStr := weeklyReset.Format(time.RFC3339)
	fiveHourResetStr := fiveHourReset.Format(time.RFC3339)
	claudeResetStr := claudeReset.Format(time.RFC3339)

	// Capture Google's passive quota meter sitting at 0.04% (displayed as 1%).
	modelsBody := `{"models":{` +
		`"gemini-4-neon-xhigh":{"displayName":"Gemini 4 Neon (XHigh)","quotaInfo":{"remainingFraction":0.00040963417,"resetTime":"` + weeklyResetStr + `"}},` +
		`"gemini-4-neon-high":{"displayName":"Gemini 4 Neon (High)","quotaInfo":{"remainingFraction":0.00040963417,"resetTime":"` + weeklyResetStr + `"}},` +
		`"gemini-3.5-flash-lite":{"displayName":"Gemini 3.5 Flash Lite","quotaInfo":{"remainingFraction":0.00040963417,"resetTime":"` + weeklyResetStr + `"}},` +
		`"claude-opus-5-5-high":{"displayName":"Claude Opus 5.5 (High)","quotaInfo":{"remainingFraction":1,"resetTime":"` + claudeResetStr + `"}}` +
		`}}`
	summaryBody := `{"groups":[` +
		`{"displayName":"Gemini Models","buckets":[` +
		`{"bucketId":"gemini-weekly","window":"weekly","remainingFraction":0.00040963417,"resetTime":"` + weeklyResetStr + `"},` +
		`{"bucketId":"gemini-5h","window":"5h","remainingFraction":0.97,"resetTime":"` + fiveHourResetStr + `"}` +
		`]},` +
		`{"displayName":"Claude and GPT models","buckets":[` +
		`{"bucketId":"3p-weekly","window":"weekly","remainingFraction":0.27,"resetTime":"` + base.Add(120*time.Hour).Format(time.RFC3339) + `"}` +
		`]}]}`
	CaptureResponse("ag-1", MethodFetchAvailableModels, []byte(modelsBody))
	CaptureResponse("ag-1", MethodRetrieveUserQuotaSummary, []byte(summaryBody))

	// Before any 429 occurs, 0.04% (> 0) is still routable so the last 1% is not wasted.
	if _, exhausted := ModelQuotaExhaustedUntil("ag-1", "gemini-4-neon-xhigh", now); exhausted {
		t.Fatal("expected model at 0.04% to remain routable before an actual 429 failure")
	}
	if HasActiveQuotaExhaustion("ag-1", now) {
		t.Fatal("expected HasActiveQuotaExhaustion=false before any 429 failure")
	}

	// Recording 429 QUOTA_EXHAUSTED on gemini-4-neon-xhigh marks the entire shared
	// Gemini bucket exhausted while leaving Claude untouched.
	RecordQuotaExhausted("ag-1", "gemini-4-neon-xhigh", weeklyReset)

	for _, m := range []string{"gemini-4-neon-xhigh", "gemini-4-neon-high", "gemini-3.5-flash-lite"} {
		until, exhausted := ModelQuotaExhaustedUntil("ag-1", m, now)
		if !exhausted || !until.Equal(weeklyReset) {
			t.Fatalf("ModelQuotaExhaustedUntil(%q) = (%v, %v), want (%v, true)", m, until, exhausted, weeklyReset)
		}
	}
	if _, exhausted := ModelQuotaExhaustedUntil("ag-1", "claude-opus-5-5-high", now); exhausted {
		t.Fatal("Claude bucket must not be marked exhausted when only Gemini weekly quota failed")
	}
	if !HasActiveQuotaExhaustion("ag-1", now) {
		t.Fatal("expected HasActiveQuotaExhaustion=true after Gemini exhaustion")
	}

	// EffectiveQuota clamps exhausted models and the matching gemini-weekly bucket to 0,
	// leaving gemini-5h and Claude intact.
	eff := EffectiveQuota("ag-1", now)
	for _, item := range eff.Models.Items {
		if item.Model == "claude-opus-5-5-high" {
			if item.RemainingFraction == nil || *item.RemainingFraction != 1 {
				t.Fatalf("claude-opus-5-5-high effective fraction = %v, want 1", item.RemainingFraction)
			}
			continue
		}
		if item.RemainingFraction == nil || *item.RemainingFraction != 0 {
			t.Fatalf("%s effective fraction = %v, want 0", item.Model, item.RemainingFraction)
		}
	}
	for _, group := range eff.Summary.Groups {
		for _, bucket := range group.Buckets {
			switch bucket.BucketID {
			case "gemini-weekly":
				if bucket.RemainingFraction == nil || *bucket.RemainingFraction != 0 {
					t.Fatalf("gemini-weekly effective fraction = %v, want 0", bucket.RemainingFraction)
				}
			case "gemini-5h":
				if bucket.RemainingFraction == nil || *bucket.RemainingFraction != 0.97 {
					t.Fatalf("gemini-5h effective fraction = %v, want 0.97", bucket.RemainingFraction)
				}
			}
		}
	}

	// Restart (dropping in-memory state) reloads the durable exhaustion from KV.
	ResetQuotaForTest()
	var recoveredModels []string
	SetQuotaRecoveryCallback(func(authID string, models []string) {
		if authID == "ag-1" {
			recoveredModels = append(recoveredModels, models...)
		}
	})
	if until, exhausted := ModelQuotaExhaustedUntil("ag-1", "gemini-4-neon-high", now); !exhausted || !until.Equal(weeklyReset) {
		t.Fatalf("after restart ModelQuotaExhaustedUntil(gemini-4-neon-high) = (%v, %v), want (%v, true)", until, exhausted, weeklyReset)
	}

	// A newer snapshot still reporting <= 1% (0.9%) keeps the bucket marked empty.
	stillLowBody := `{"models":{` +
		`"gemini-4-neon-xhigh":{"quotaInfo":{"remainingFraction":0.009,"resetTime":"` + weeklyResetStr + `"}},` +
		`"gemini-4-neon-high":{"quotaInfo":{"remainingFraction":0.009,"resetTime":"` + weeklyResetStr + `"}},` +
		`"gemini-3.5-flash-lite":{"quotaInfo":{"remainingFraction":0.009,"resetTime":"` + weeklyResetStr + `"}}` +
		`}}`
	CaptureResponse("ag-1", MethodFetchAvailableModels, []byte(stillLowBody))
	if _, exhausted := ModelQuotaExhaustedUntil("ag-1", "gemini-4-neon-xhigh", now); !exhausted {
		t.Fatal("expected exhaustion to remain active while remainingFraction stays <= 1%")
	}
	if len(recoveredModels) != 0 {
		t.Fatalf("unexpected early recovery callback while <= 1%%: %v", recoveredModels)
	}

	// Once remainingFraction rises strictly above 1% (e.g. 2%), exhaustion clears immediately.
	recoveredBody := `{"models":{` +
		`"gemini-4-neon-xhigh":{"quotaInfo":{"remainingFraction":0.02,"resetTime":"` + base.Add(168*time.Hour).Format(time.RFC3339) + `"}},` +
		`"gemini-4-neon-high":{"quotaInfo":{"remainingFraction":0.02,"resetTime":"` + base.Add(168*time.Hour).Format(time.RFC3339) + `"}},` +
		`"gemini-3.5-flash-lite":{"quotaInfo":{"remainingFraction":0.02,"resetTime":"` + base.Add(168*time.Hour).Format(time.RFC3339) + `"}}` +
		`}}`
	CaptureResponse("ag-1", MethodFetchAvailableModels, []byte(recoveredBody))
	if _, exhausted := ModelQuotaExhaustedUntil("ag-1", "gemini-4-neon-xhigh", now); exhausted {
		t.Fatal("expected exhaustion to clear once remainingFraction rose above 1%")
	}
	if len(recoveredModels) != 3 {
		t.Fatalf("expected recovery callback for 3 models, got %v", recoveredModels)
	}
}

func TestGenerateBindingSeparatesControlPlaneAndSurvivesRestart(t *testing.T) {
	if errShutdown := kvstore.ShutdownLocal(); errShutdown != nil {
		t.Fatal(errShutdown)
	}
	if errConfigure := kvstore.ConfigureLocal(true, filepath.Join(t.TempDir(), "relay-genbind.db")); errConfigure != nil {
		t.Fatal(errConfigure)
	}
	t.Cleanup(func() {
		if errShutdown := kvstore.ShutdownLocal(); errShutdown != nil {
			t.Error(errShutdown)
		}
	})
	ResetQuotaForTest()
	t.Cleanup(ResetQuotaForTest)

	body := []byte(`{"request":{"labels":{"cascade_id":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"}}}`)
	RecordSessionBinding("header:agy-relay:s:inst1", "ag-1")
	if HasGenerateBinding("header:agy-relay:s:inst1", body, "ag-1") {
		t.Fatal("control-plane session binding must not count as a generate binding")
	}

	t1 := time.Date(2026, 12, 9, 5, 0, 0, 0, time.UTC)
	RecordGenerateBinding("header:agy-relay:s:inst1", body, "ag-1", t1)
	if gotAt, ok := LookupGenerateBinding("header:agy-relay:s:inst1", body, "ag-1"); !ok || !gotAt.Equal(t1) {
		t.Fatalf("LookupGenerateBinding = (%v, %v), want (%v, true)", gotAt, ok, t1)
	}
	t2 := t1.Add(45 * time.Second)
	RecordGenerateBinding("header:agy-relay:s:inst1", body, "ag-1", t2)
	ResetIsolationForTest()
	if gotAt, ok := LookupGenerateBinding("header:agy-relay:s:inst1", body, "ag-1"); !ok || !gotAt.Equal(t2) {
		t.Fatalf("after restart LookupGenerateBinding = (%v, %v), want (%v, true)", gotAt, ok, t2)
	}

	// EnsureSwitchoverGate with an anchor older than cooldown returns an elapsed
	// deadline without persisting a gate.
	nowAfterIdle := t2.Add(10 * time.Minute)
	if ready := EnsureSwitchoverGate("header:agy-relay:s:inst1", body, "ag-1", nowAfterIdle, t2, 5*time.Minute); ready.After(nowAfterIdle) {
		t.Fatalf("idle anchor readyAt = %v, want <= %v", ready, nowAfterIdle)
	}
	if _, exists := LookupSwitchoverGate("header:agy-relay:s:inst1", body, "ag-1"); exists {
		t.Fatal("expected no persisted switchover gate when anchor+cooldown already elapsed")
	}

	// Legacy KV records (written before last_generate_unix existed) still match with zero timestamp.
	legacyKey := "session_key:header:agy-relay:s:legacy"
	kvstore.KVSetJSONBestEffort(context.Background(), generateBindingKVPrefix+kvstore.HashKeyPart(legacyKey), persistedStringValue{Value: "ag-legacy"}, relayIsolationTTL)
	if gotAt, ok := LookupGenerateBinding("header:agy-relay:s:legacy", nil, "ag-legacy"); !ok || !gotAt.IsZero() {
		t.Fatalf("legacy LookupGenerateBinding = (%v, %v), want (zero, true)", gotAt, ok)
	}

	RecordGenerateBinding("header:agy-relay:s:inst1", body, "ag-2", nowAfterIdle)
	if HasGenerateBinding("header:agy-relay:s:inst1", body, "ag-1") {
		t.Fatal("expected generate binding for ag-1 to be replaced by ag-2")
	}
	if gotAt, ok := LookupGenerateBinding("header:agy-relay:s:inst1", body, "ag-2"); !ok || !gotAt.Equal(nowAfterIdle) {
		t.Fatalf("after switch LookupGenerateBinding = (%v, %v), want (%v, true)", gotAt, ok, nowAfterIdle)
	}
}

func TestStaleSummaryBucketClampedToZeroOnExhaustion(t *testing.T) {
	if errShutdown := kvstore.ShutdownLocal(); errShutdown != nil {
		t.Fatal(errShutdown)
	}
	if errConfigure := kvstore.ConfigureLocal(true, filepath.Join(t.TempDir(), "relay-stale-summary.db")); errConfigure != nil {
		t.Fatal(errConfigure)
	}
	t.Cleanup(func() {
		if errShutdown := kvstore.ShutdownLocal(); errShutdown != nil {
			t.Error(errShutdown)
		}
	})
	ResetQuotaForTest()
	t.Cleanup(ResetQuotaForTest)

	base := time.Date(2026, 12, 8, 19, 54, 27, 0, time.UTC)
	now := base
	t.Cleanup(SetQuotaClockForTest(func() time.Time { return now }))

	weeklyReset := time.Date(2026, 12, 13, 7, 1, 3, 0, time.UTC)
	summaryBody := `{"groups":[{"displayName":"Gemini Models","buckets":[` +
		`{"bucketId":"gemini-weekly","window":"weekly","remainingFraction":0.06338126,"resetTime":"` + weeklyReset.Format(time.RFC3339) + `"},` +
		`{"bucketId":"gemini-5h","window":"5h","remainingFraction":0.75,"resetTime":"` + base.Add(time.Hour).Format(time.RFC3339) + `"}` +
		`]}]}`
	CaptureResponse("ag-stale", MethodRetrieveUserQuotaSummary, []byte(summaryBody))

	// 9 hours later, models snapshot shows 0.13% and upstream returns 429 resetting 1s later.
	now = time.Date(2026, 12, 9, 5, 2, 23, 0, time.UTC)
	modelsBody := `{"models":{"gemini-4-neon-high":{"quotaInfo":{"remainingFraction":0.00128,"resetTime":"` + weeklyReset.Format(time.RFC3339) + `"}}}}`
	CaptureResponse("ag-stale", MethodFetchAvailableModels, []byte(modelsBody))
	RecordQuotaExhausted("ag-stale", "gemini-4-neon-high", weeklyReset.Add(time.Second))

	if recAt, ok := ModelQuotaExhaustedRecordedAt("ag-stale", "gemini-4-neon-high", now); !ok || !recAt.Equal(now) {
		t.Fatalf("ModelQuotaExhaustedRecordedAt = (%v, %v), want (%v, true)", recAt, ok, now)
	}

	eff := EffectiveQuota("ag-stale", now)
	for _, b := range eff.Summary.Groups[0].Buckets {
		if b.BucketID == "gemini-weekly" && (b.RemainingFraction == nil || *b.RemainingFraction != 0) {
			t.Fatalf("stale gemini-weekly effective fraction = %v, want 0", b.RemainingFraction)
		}
		if b.BucketID == "gemini-5h" && (b.RemainingFraction == nil || *b.RemainingFraction != 0.75) {
			t.Fatalf("gemini-5h effective fraction = %v, want 0.75", b.RemainingFraction)
		}
	}

	// Simulate a legacy persisted exhaustion record without bucket_id (written before this fix).
	quotaMu.Lock()
	ex := exhaustedEntryLocked("ag-stale")
	rec := ex.models["gemini-4-neon-high"]
	rec.BucketID = ""
	ex.models["gemini-4-neon-high"] = rec
	quotaMu.Unlock()

	effLegacy := EffectiveQuota("ag-stale", now)
	for _, b := range effLegacy.Summary.Groups[0].Buckets {
		if b.BucketID == "gemini-weekly" && (b.RemainingFraction == nil || *b.RemainingFraction != 0) {
			t.Fatalf("legacy bucket_id-empty gemini-weekly effective fraction = %v, want 0", b.RemainingFraction)
		}
	}
}

type countingRelayKVClient struct {
	kvstore.KVClient
	getCalls atomic.Int32
	setCalls atomic.Int32
	delCalls atomic.Int32
}

func (c *countingRelayKVClient) KVGet(ctx context.Context, key string) ([]byte, bool, error) {
	c.getCalls.Add(1)
	return c.KVClient.KVGet(ctx, key)
}

func (c *countingRelayKVClient) KVSet(ctx context.Context, key string, value []byte, opts kvstore.KVSetOptions) (bool, error) {
	c.setCalls.Add(1)
	return c.KVClient.KVSet(ctx, key, value, opts)
}

func (c *countingRelayKVClient) KVDel(ctx context.Context, keys ...string) (int64, error) {
	c.delCalls.Add(1)
	return c.KVClient.KVDel(ctx, keys...)
}

func TestCaptureQuotaSkipsRedundantKVWritesWhenContentUnchanged(t *testing.T) {
	baseStore, errOpen := kvstore.OpenBoltStore(filepath.Join(t.TempDir(), "quota-dedup.db"), kvstore.WithSweepInterval(0))
	if errOpen != nil {
		t.Fatal(errOpen)
	}
	t.Cleanup(func() { _ = baseStore.Close() })

	counting := &countingRelayKVClient{KVClient: baseStore}
	prevHome := kvstore.RegisterHomeProvider(func() (kvstore.KVClient, bool, error) {
		return counting, true, nil
	})
	t.Cleanup(func() { kvstore.RegisterHomeProvider(prevHome) })
	ResetQuotaForTest()
	t.Cleanup(ResetQuotaForTest)

	now := time.Date(2026, 12, 26, 20, 0, 0, 0, time.UTC)
	t.Cleanup(SetQuotaClockForTest(func() time.Time { return now }))

	bodyA := []byte(`{"models":{"gemini-4-neon-high":{"quotaInfo":{"remainingFraction":0.5,"resetTime":"2026-12-31T12:00:00Z"}}}}`)
	bodyB := []byte(`{"models":{"gemini-4-neon-high":{"quotaInfo":{"remainingFraction":0.48,"resetTime":"2026-12-31T12:00:00Z"}}}}`)

	if !CaptureQuota("ag-dedup", MethodFetchAvailableModels, bodyA) {
		t.Fatal("initial CaptureQuota returned false")
	}
	if got := counting.setCalls.Load(); got != 1 {
		t.Fatalf("initial KVSet calls = %d, want 1", got)
	}

	// Identical quota 30s later updates in-memory QueriedAt without rewriting KV.
	now = now.Add(30 * time.Second)
	if !CaptureQuota("ag-dedup", MethodFetchAvailableModels, bodyA) {
		t.Fatal("second CaptureQuota returned false")
	}
	if got := counting.setCalls.Load(); got != 1 {
		t.Fatalf("KVSet calls after unchanged CaptureQuota within 5m = %d, want 1", got)
	}
	if gotAt := Quota("ag-dedup").Models.QueriedAt; gotAt == nil || *gotAt != now.Format(time.RFC3339) {
		t.Fatalf("in-memory QueriedAt = %v, want %s", gotAt, now.Format(time.RFC3339))
	}

	// Semantic quota change persists immediately.
	now = now.Add(10 * time.Second)
	if !CaptureQuota("ag-dedup", MethodFetchAvailableModels, bodyB) {
		t.Fatal("changed CaptureQuota returned false")
	}
	if got := counting.setCalls.Load(); got != 2 {
		t.Fatalf("KVSet calls after semantic change = %d, want 2", got)
	}

	// Unchanged quota once the 5m refresh window elapses persists fresh QueriedAt.
	now = now.Add(quotaQueriedAtPersistInterval)
	if !CaptureQuota("ag-dedup", MethodFetchAvailableModels, bodyB) {
		t.Fatal("post-interval CaptureQuota returned false")
	}
	if got := counting.setCalls.Load(); got != 3 {
		t.Fatalf("KVSet calls after 5m refresh window = %d, want 3", got)
	}
}

func TestClearSwitchoverGateSkipsNotifyWhenAbsent(t *testing.T) {
	if errShutdown := kvstore.ShutdownLocal(); errShutdown != nil {
		t.Fatal(errShutdown)
	}
	if errConfigure := kvstore.ConfigureLocal(true, filepath.Join(t.TempDir(), "clear-gate.db")); errConfigure != nil {
		t.Fatal(errConfigure)
	}
	t.Cleanup(func() { _ = kvstore.ShutdownLocal() })
	ResetQuotaForTest()
	t.Cleanup(ResetQuotaForTest)

	var notifyCount atomic.Int32
	SetAvailabilityChangeCallback(func() { notifyCount.Add(1) })
	t.Cleanup(func() { SetAvailabilityChangeCallback(nil) })

	body := []byte(`{"request":{"labels":{"cascade_id":"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"}}}`)
	ClearSwitchoverGate("header:agy-relay:s:no-gate", body)
	if got := notifyCount.Load(); got != 0 {
		t.Fatalf("notifyAvailabilityChange calls when no gate existed = %d, want 0", got)
	}

	now := time.Date(2026, 12, 26, 20, 0, 0, 0, time.UTC)
	EnsureSwitchoverGate("header:agy-relay:s:no-gate", body, "ag-1", now, now, 5*time.Minute)
	notifyCount.Store(0)

	ClearSwitchoverGate("header:agy-relay:s:no-gate", body)
	if got := notifyCount.Load(); got != 1 {
		t.Fatalf("notifyAvailabilityChange calls when clearing active gate = %d, want 1", got)
	}
}

func TestLookupLatestGenerateBindingAcrossKeysAndForkParent(t *testing.T) {
	if errShutdown := kvstore.ShutdownLocal(); errShutdown != nil {
		t.Fatal(errShutdown)
	}
	if errConfigure := kvstore.ConfigureLocal(true, filepath.Join(t.TempDir(), "relay-latest-genbind.db")); errConfigure != nil {
		t.Fatal(errConfigure)
	}
	t.Cleanup(func() {
		if errShutdown := kvstore.ShutdownLocal(); errShutdown != nil {
			t.Error(errShutdown)
		}
	})
	ResetIsolationForTest()
	t.Cleanup(ResetIsolationForTest)

	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	t.Cleanup(SetIsolationNowForTest(func() time.Time { return now }))

	// Session key recorded first at t0, cascade recorded later at t0+10m.
	t0 := now
	RecordGenerateBinding("sk-main", nil, "ag-sk", time.Time{})
	now = t0.Add(10 * time.Minute)
	bodyCascade := []byte(`{"request":{"labels":{"cascade_id":"11111111-1111-4111-8111-111111111111"}}}`)
	RecordGenerateBinding("", bodyCascade, "ag-cid", time.Time{})

	authID, gotAt, ok := LookupLatestGenerateBinding("sk-main", bodyCascade)
	if !ok || authID != "ag-cid" || !gotAt.Equal(t0.Add(10*time.Minute)) {
		t.Fatalf("LookupLatestGenerateBinding(sk+cid) = (%q, %v, %v), want (ag-cid, %v, true)", authID, gotAt, ok, t0.Add(10*time.Minute))
	}

	// Newer session_key entry beats older cascade entry.
	now = t0.Add(20 * time.Minute)
	RecordGenerateBinding("sk-main", nil, "ag-sk-newer", time.Time{})
	authID, gotAt, ok = LookupLatestGenerateBinding("sk-main", bodyCascade)
	if !ok || authID != "ag-sk-newer" || !gotAt.Equal(t0.Add(20*time.Minute)) {
		t.Fatalf("LookupLatestGenerateBinding(newer sk) = (%q, %v, %v), want (ag-sk-newer, %v, true)", authID, gotAt, ok, t0.Add(20*time.Minute))
	}

	// Fork child discovers parent's timestamp via root_cascade_id before child has its own record.
	now = t0.Add(30 * time.Minute)
	parentBody := []byte(`{"request":{"labels":{"cascade_id":"22222222-2222-4222-8222-222222222222"}}}`)
	RecordGenerateBinding("sk-parent", parentBody, "ag-parent", time.Time{})

	forkBody := []byte(`{"request":{"labels":{"cascade_id":"33333333-3333-4333-8333-333333333333","root_cascade_id":"22222222-2222-4222-8222-222222222222"}}}`)
	authID, gotAt, ok = LookupLatestGenerateBinding("sk-fork", forkBody)
	if !ok || authID != "ag-parent" || !gotAt.Equal(t0.Add(30*time.Minute)) {
		t.Fatalf("LookupLatestGenerateBinding(fork parent) = (%q, %v, %v), want (ag-parent, %v, true)", authID, gotAt, ok, t0.Add(30*time.Minute))
	}

	// Once child generates, its newer timestamp supersedes root_cascade_id.
	now = t0.Add(40 * time.Minute)
	RecordGenerateBinding("sk-fork", forkBody, "ag-child", time.Time{})
	authID, gotAt, ok = LookupLatestGenerateBinding("sk-fork", forkBody)
	if !ok || authID != "ag-child" || !gotAt.Equal(t0.Add(40*time.Minute)) {
		t.Fatalf("LookupLatestGenerateBinding(fork child) = (%q, %v, %v), want (ag-child, %v, true)", authID, gotAt, ok, t0.Add(40*time.Minute))
	}

	// sessionId is recorded alongside session_key whenever cascade_id is empty.
	now = t0.Add(50 * time.Minute)
	sessionOnlyBody := []byte(`{"request":{"sessionId":"sid-only-1"}}`)
	RecordGenerateBinding("sk-sid-old", sessionOnlyBody, "ag-sid", time.Time{})
	authID, gotAt, ok = LookupLatestGenerateBinding("sk-sid-new", sessionOnlyBody)
	if !ok || authID != "ag-sid" || !gotAt.Equal(t0.Add(50*time.Minute)) {
		t.Fatalf("LookupLatestGenerateBinding(sessionId fallback) = (%q, %v, %v), want (ag-sid, %v, true)", authID, gotAt, ok, t0.Add(50*time.Minute))
	}
	if genAt, found := LookupGenerateBinding("sk-sid-new", sessionOnlyBody, "ag-sid"); !found || !genAt.Equal(t0.Add(50*time.Minute)) {
		t.Fatalf("LookupGenerateBinding(sessionId fallback) = (%v, %v), want (%v, true)", genAt, found, t0.Add(50*time.Minute))
	}
	if !HasAnyGenerateBinding("sk-sid-new", sessionOnlyBody) {
		t.Fatal("HasAnyGenerateBinding(sessionId fallback) = false, want true")
	}

	// When cascade_id is non-empty, sessionId key is not consulted.
	bodyWithCascadeAndSameSID := []byte(`{"request":{"sessionId":"sid-only-1","labels":{"cascade_id":"44444444-4444-4444-8444-444444444444"}}}`)
	if authID, gotAt, ok = LookupLatestGenerateBinding("sk-unrelated", bodyWithCascadeAndSameSID); ok {
		t.Fatalf("LookupLatestGenerateBinding(cascade present + unrelated sessionId) = (%q, %v, true), want false", authID, gotAt)
	}

	// Legacy record without LastGenerateUnix is ignored by LookupLatestGenerateBinding.
	legacyKey := "session_key:sk-legacy-latest"
	kvstore.KVSetJSONBestEffort(context.Background(), generateBindingKVPrefix+kvstore.HashKeyPart(legacyKey), persistedStringValue{Value: "ag-legacy"}, relayIsolationTTL)
	if authID, gotAt, ok = LookupLatestGenerateBinding("sk-legacy-latest", nil); ok {
		t.Fatalf("LookupLatestGenerateBinding(legacy zero unix) = (%q, %v, true), want false", authID, gotAt)
	}
}

func TestLookupLatestGenerateBindingColdKVFallbackAndThrottling(t *testing.T) {
	baseStore, errOpen := kvstore.OpenBoltStore(filepath.Join(t.TempDir(), "genbind-throttle.db"), kvstore.WithSweepInterval(0))
	if errOpen != nil {
		t.Fatal(errOpen)
	}
	t.Cleanup(func() { _ = baseStore.Close() })

	counting := &countingRelayKVClient{KVClient: baseStore}
	prevHome := kvstore.RegisterHomeProvider(func() (kvstore.KVClient, bool, error) {
		return counting, true, nil
	})
	t.Cleanup(func() { kvstore.RegisterHomeProvider(prevHome) })
	ResetIsolationForTest()
	t.Cleanup(ResetIsolationForTest)

	now := time.Date(2026, 12, 27, 15, 0, 0, 0, time.UTC)
	t.Cleanup(SetIsolationNowForTest(func() time.Time { return now }))

	body := []byte(`{"request":{"labels":{"cascade_id":"55555555-5555-4555-8555-555555555555"}}}`)
	RecordGenerateBinding("sk-throttle", body, "ag-1", time.Time{})
	if got := counting.setCalls.Load(); got != 2 {
		t.Fatalf("initial RecordGenerateBinding KVSet calls = %d, want 2", got)
	}

	// Within the same 30s KV bucket, RAM updates without extra KV writes.
	now = now.Add(10 * time.Second)
	RecordGenerateBinding("sk-throttle", body, "ag-1", time.Time{})
	if got := counting.setCalls.Load(); got != 2 {
		t.Fatalf("KVSet calls within 30s bucket = %d, want 2", got)
	}
	if authID, gotAt, ok := LookupLatestGenerateBinding("sk-throttle", body); !ok || authID != "ag-1" || !gotAt.Equal(now) {
		t.Fatalf("RAM LookupLatestGenerateBinding within bucket = (%q, %v, %v), want (ag-1, %v, true)", authID, gotAt, ok, now)
	}

	// Crossing the 30s KV bucket boundary persists the updated timestamp.
	now = now.Add(25 * time.Second)
	persistedAt := now
	RecordGenerateBinding("sk-throttle", body, "ag-1", time.Time{})
	if got := counting.setCalls.Load(); got != 4 {
		t.Fatalf("KVSet calls after 30s bucket roll = %d, want 4", got)
	}

	// Cold RAM reset falls back to KV, populates LRU, and performs zero KV writes.
	ResetIsolationForTest()
	counting.getCalls.Store(0)
	counting.setCalls.Store(0)
	counting.delCalls.Store(0)

	authID, gotAt, ok := LookupLatestGenerateBinding("sk-throttle", body)
	if !ok || authID != "ag-1" || !gotAt.Equal(persistedAt) {
		t.Fatalf("cold KV LookupLatestGenerateBinding = (%q, %v, %v), want (ag-1, %v, true)", authID, gotAt, ok, persistedAt)
	}
	getsAfterCold := counting.getCalls.Load()
	if getsAfterCold != 2 {
		t.Fatalf("cold LookupLatestGenerateBinding KVGet calls = %d, want 2", getsAfterCold)
	}
	if counting.setCalls.Load() != 0 || counting.delCalls.Load() != 0 {
		t.Fatalf("LookupLatestGenerateBinding mutated KV: set=%d del=%d", counting.setCalls.Load(), counting.delCalls.Load())
	}

	// Second lookup hits RAM LRU with zero additional KV reads or writes.
	authID, gotAt, ok = LookupLatestGenerateBinding("sk-throttle", body)
	if !ok || authID != "ag-1" || !gotAt.Equal(persistedAt) {
		t.Fatalf("warm LookupLatestGenerateBinding = (%q, %v, %v), want (ag-1, %v, true)", authID, gotAt, ok, persistedAt)
	}
	if got := counting.getCalls.Load(); got != getsAfterCold {
		t.Fatalf("warm LookupLatestGenerateBinding KVGet calls = %d, want %d (LRU hit)", got, getsAfterCold)
	}
	if counting.setCalls.Load() != 0 || counting.delCalls.Load() != 0 {
		t.Fatalf("warm LookupLatestGenerateBinding mutated KV: set=%d del=%d", counting.setCalls.Load(), counting.delCalls.Load())
	}
}
