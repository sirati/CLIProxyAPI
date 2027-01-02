package auth

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/antigravityrelay"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

func sumRecentQuotaBuckets(t *testing.T, buckets []RecentRequestBucket) RecentRequestQuotaBuckets {
	t.Helper()
	var sum RecentRequestQuotaBuckets
	add := func(dst *RecentRequestCounts, src RecentRequestCounts) {
		dst.Success += src.Success
		dst.Failed += src.Failed
		dst.ProxyRejected += src.ProxyRejected
	}
	for _, b := range buckets {
		if b.QuotaBuckets == nil {
			t.Fatalf("bucket %q has no quota_buckets", b.Time)
		}
		add(&sum.General, b.QuotaBuckets.General)
		add(&sum.Gemini, b.QuotaBuckets.Gemini)
		add(&sum.ThirdParty, b.QuotaBuckets.ThirdParty)
	}
	return sum
}

func TestRecentRequestsSplitPerAntigravityQuotaBucket(t *testing.T) {
	ctx := context.Background()
	m := NewManager(nil, nil, nil)
	cred := &Auth{ID: "quota-split-cred", Provider: "antigravity", Status: StatusActive}
	if _, errRegister := m.Register(ctx, cred); errRegister != nil {
		t.Fatalf("Register error = %v", errRegister)
	}
	generate := cliproxyexecutor.Options{Passthrough: &cliproxyexecutor.PassthroughRequest{API: antigravityrelay.APICloudCode, Call: "streamGenerateContent"}}
	quarantine := resultErrorFromError(riskClassTestError{code: http.StatusServiceUnavailable, riskClass: "network_quarantine", msg: "quarantine"})
	upstream := &Error{HTTPStatus: http.StatusInternalServerError, Message: "backend error"}

	results := []Result{
		// General: control-plane success and failure.
		{Success: true, Options: cliproxyexecutor.Options{Passthrough: &cliproxyexecutor.PassthroughRequest{API: antigravityrelay.APIAICode, Call: antigravityrelay.MethodFetchConfig}}},
		{Success: false, Error: upstream, Options: cliproxyexecutor.Options{Passthrough: &cliproxyexecutor.PassthroughRequest{API: antigravityrelay.APIUserinfo}}},
		// General: a CLIProxy-internal weekly starter turn on a Gemini model.
		{Model: "gemini-3-flash", Success: true, Options: cliproxyexecutor.Options{
			Metadata:    map[string]any{cliproxyexecutor.InternalRequestMetadataKey: true},
			Passthrough: generate.Passthrough,
		}},
		// General: no model and a model outside both weekly buckets.
		{Success: false, Error: upstream},
		{Model: "tab_flash_lite_preview", Success: true},
		// Gemini: success, upstream failure, proxy rejection.
		{Model: "gemini-3-flash", Success: true, Options: generate},
		{Model: "gemini-3.1-pro-high", Success: false, Error: upstream},
		{Model: "gemini-3-flash", Success: false, Error: quarantine},
		// 3p: success and proxy rejection attributed through the requested model.
		{Model: "claude-opus-4-6-thinking", Success: true, Options: generate},
		{Success: false, Error: &Error{HTTPStatus: http.StatusTooManyRequests, Code: ErrorCodeAntigravityTOSPoolPaused, Message: "tos pause"}, Options: cliproxyexecutor.Options{
			Metadata: map[string]any{cliproxyexecutor.RequestedModelMetadataKey: "claude-sonnet-4-6"},
		}},
		{RouteModel: "gpt-oss-120b-medium", Success: false, Error: quarantine},
	}
	for _, result := range results {
		result.AuthID = cred.ID
		result.Provider = "antigravity"
		m.MarkResult(ctx, result)
	}

	got, _ := m.GetByID(cred.ID)
	buckets := got.RecentRequestsSnapshot(time.Now())
	sum := sumRecentQuotaBuckets(t, buckets)
	want := RecentRequestQuotaBuckets{
		General:    RecentRequestCounts{Success: 3, Failed: 2},
		Gemini:     RecentRequestCounts{Success: 1, Failed: 1, ProxyRejected: 1},
		ThirdParty: RecentRequestCounts{Success: 1, ProxyRejected: 2},
	}
	if sum != want {
		t.Fatalf("quota bucket sums = %+v, want %+v", sum, want)
	}

	// The legacy aggregate fields keep their meaning.
	var sumSuccess, sumFailed, sumCP, sumPR int64
	for _, b := range buckets {
		sumSuccess += b.Success
		sumFailed += b.Failed
		sumCP += b.ControlPlane
		sumPR += b.ProxyRejected
	}
	if sumSuccess != 4 || sumFailed != 2 || sumCP != 2 || sumPR != 3 {
		t.Fatalf("legacy sums = (success=%d failed=%d cp=%d pr=%d), want (4, 2, 2, 3)", sumSuccess, sumFailed, sumCP, sumPR)
	}
}

func TestRecentRequestsQuotaBucketsOnlyForAntigravity(t *testing.T) {
	ctx := context.Background()
	m := NewManager(nil, nil, nil)
	cred := &Auth{ID: "claude-direct-cred", Provider: "claude", Status: StatusActive}
	if _, errRegister := m.Register(ctx, cred); errRegister != nil {
		t.Fatalf("Register error = %v", errRegister)
	}
	m.MarkResult(ctx, Result{AuthID: cred.ID, Provider: "claude", Model: "claude-opus-4-6", Success: true})

	got, _ := m.GetByID(cred.ID)
	for _, b := range got.RecentRequestsSnapshot(time.Now()) {
		if b.QuotaBuckets != nil {
			t.Fatalf("non-Antigravity bucket %q has quota_buckets %+v", b.Time, *b.QuotaBuckets)
		}
	}
}

func TestRecentRequestsQuotaBucketsJSONShape(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	a := &Auth{Provider: "antigravity"}
	a.recordRecentRequest(now, true, recentQuotaGemini)
	a.recordRecentProxyRejected(now, recentQuotaThirdParty)
	a.recordRecentControlPlane(now, false, recentQuotaGeneral)

	snapshot := a.RecentRequestsSnapshot(now)
	raw, errMarshal := json.Marshal(snapshot[len(snapshot)-1])
	if errMarshal != nil {
		t.Fatalf("Marshal error = %v", errMarshal)
	}
	doc := ojson.ParseBytes(raw)
	checks := map[string]int64{
		"success":                         1,
		"failed":                          0,
		"control_plane":                   1,
		"proxy_rejected":                  1,
		"quota_buckets.general.failed":    1,
		"quota_buckets.gemini.success":    1,
		"quota_buckets.3p.proxy_rejected": 1,
		"quota_buckets.3p.success":        0,
	}
	for path, want := range checks {
		if got := doc.Get(path).Int(); got != want {
			t.Fatalf("%s = %d, want %d (json %s)", path, got, want, raw)
		}
	}

	// A new slot starts with zeroed per-bucket counts.
	next := now.Add(time.Duration(recentRequestBucketSeconds) * time.Second)
	a.recordRecentRequest(next, false, recentQuotaGemini)
	latest := a.RecentRequestsSnapshot(next)
	newest := latest[len(latest)-1].QuotaBuckets
	if newest == nil || newest.Gemini != (RecentRequestCounts{Failed: 1}) || newest.ThirdParty != (RecentRequestCounts{}) || newest.General != (RecentRequestCounts{}) {
		t.Fatalf("newest quota buckets = %+v, want only gemini failed=1", newest)
	}
}
