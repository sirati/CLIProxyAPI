package antigravityrelay

import (
	"net/http"
	"path/filepath"
	"slices"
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
		`{"model":"gemini-3-pro-high","display_name":"Gemini 3 Pro (High)","remaining_fraction":0.8,"reset_time":"2026-11-28T15:00:00Z"}]},` +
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
