package antigravityrelay

import (
	"net/http"
	"testing"
	"time"
)

func TestControlPlaneCacheTTLBoundsAndPrecision(t *testing.T) {
	const (
		minTTL = controlPlaneCacheTTLBase - controlPlaneCacheTTLJitter
		maxTTL = controlPlaneCacheTTLBase + controlPlaneCacheTTLJitter
	)
	var sawSubSecond bool
	seen := make(map[time.Duration]struct{})
	for i := 0; i < 200; i++ {
		d := defaultControlPlaneCacheTTL()
		if d < minTTL || d > maxTTL {
			t.Fatalf("defaultControlPlaneCacheTTL() = %v, want within [%v, %v]", d, minTTL, maxTTL)
		}
		if d%time.Millisecond != 0 {
			t.Fatalf("defaultControlPlaneCacheTTL() = %v, want millisecond precision", d)
		}
		if d%time.Second != 0 {
			sawSubSecond = true
		}
		seen[d] = struct{}{}
	}
	if !sawSubSecond || len(seen) < 10 {
		t.Fatalf("expected randomized ms-precision TTLs, subSecond=%v distinct=%d", sawSubSecond, len(seen))
	}
}

func TestControlPlaneCachePerAccountIsolationAndExpiry(t *testing.T) {
	ClearControlPlaneCacheForTest()
	t.Cleanup(ClearControlPlaneCacheForTest)

	prevTTL := controlCacheTTLFunc
	controlCacheTTLFunc = func() time.Duration { return 5 * time.Minute }
	t.Cleanup(func() { controlCacheTTLFunc = prevTTL })

	now := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	hdr := http.Header{"Content-Type": []string{"application/json"}}
	StoreControlPlaneCache("ag-1", APIAICode, MethodFetchConfig, "", hdr, []byte(`{"account":"1"}`), now)
	StoreControlPlaneCache("ag-2", APIAICode, MethodFetchConfig, "", hdr, []byte(`{"account":"2"}`), now)

	gotHdr, gotBody, ok := LookupControlPlaneCache("ag-1", APIAICode, MethodFetchConfig, "", now.Add(4*time.Minute))
	if !ok || string(gotBody) != `{"account":"1"}` || gotHdr.Get("Content-Type") != "application/json" {
		t.Fatalf("ag-1 lookup = ok=%v body=%q hdr=%v", ok, gotBody, gotHdr)
	}
	_, gotBody2, ok2 := LookupControlPlaneCache("ag-2", APIAICode, MethodFetchConfig, "", now.Add(4*time.Minute))
	if !ok2 || string(gotBody2) != `{"account":"2"}` {
		t.Fatalf("ag-2 lookup = ok=%v body=%q", ok2, gotBody2)
	}
	if _, _, okExp := LookupControlPlaneCache("ag-1", APIAICode, MethodFetchConfig, "", now.Add(5*time.Minute)); okExp {
		t.Fatal("expected cache entry to expire at TTL boundary")
	}
	if IsCacheableControlPlaneCall(APICloudCode, MethodLoadCodeAssist) {
		t.Fatal("loadCodeAssist must not be treated as cacheable fetchConfig/fetchLicenses")
	}
}
