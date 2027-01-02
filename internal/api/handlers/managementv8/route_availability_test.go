package managementv8

import (
	"bufio"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/antigravityrelay"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/handoff"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestGetRouteAvailabilityAndWatchSSE_EarlyRefreshPush(t *testing.T) {
	gin.SetMode(gin.TestMode)
	antigravityrelay.ResetQuotaForTest()
	t.Cleanup(antigravityrelay.ResetQuotaForTest)

	baseNow := time.Now().UTC().Truncate(time.Second)
	curNow := baseNow
	restoreClock := antigravityrelay.SetQuotaClockForTest(func() time.Time { return curNow })
	defer restoreClock()

	manager := coreauth.NewManager(nil, &coreauth.FillFirstSelector{}, nil)
	manager.SetConfig(&config.Config{})
	antigravityrelay.SetQuotaRecoveryCallback(manager.ClearAntigravityModelQuotaCooldowns)
	antigravityrelay.SetAvailabilityChangeCallback(manager.NotifyAvailabilityChanged)

	paid := &coreauth.Auth{ID: "ag-paid-sse.json", FileName: "ag-paid-sse.json", Provider: "antigravity", Status: coreauth.StatusActive}
	free := &coreauth.Auth{ID: "ag-free-sse.json", FileName: "ag-free-sse.json", Provider: "antigravity", Status: coreauth.StatusActive}
	for _, a := range []*coreauth.Auth{paid, free} {
		if _, errReg := manager.Register(coreauth.WithSkipPersist(context.Background()), a); errReg != nil {
			t.Fatal(errReg)
		}
	}

	resetLater := baseNow.Add(6 * time.Hour).Format(time.RFC3339)
	antigravityrelay.CaptureQuota(paid.ID, antigravityrelay.MethodLoadCodeAssist, []byte(`{"paidTier":{"id":"g1-pro-tier"}}`))
	antigravityrelay.CaptureQuota(paid.ID, antigravityrelay.MethodFetchAvailableModels, []byte(`{"models":{
		"gemini-4-neon-high":{"displayName":"Gemini 4 Neon (High)","quotaInfo":{"remainingFraction":0,"resetTime":"`+resetLater+`"}},
		"claude-opus-5-5-high":{"displayName":"Claude Opus 5.5 (High)","quotaInfo":{"remainingFraction":0.8,"resetTime":"`+resetLater+`"}}
	}}`))
	antigravityrelay.CaptureQuota(free.ID, antigravityrelay.MethodLoadCodeAssist, []byte(`{"currentTier":{"id":"free-tier"}}`))
	antigravityrelay.CaptureQuota(free.ID, antigravityrelay.MethodFetchAvailableModels, []byte(`{"models":{
		"gemini-3.5-flash-lite":{"displayName":"Gemini 3.5 Flash Lite","quotaInfo":{"remainingFraction":1.0}}
	}}`))

	h := NewHandler(manager)
	engine := gin.New()
	engine.GET("/v8/management/routing/availability", h.GetRouteAvailability)
	engine.GET("/v8/management/routing/providers/:provider/models", h.GetProviderModels)

	// Missing parameters -> 400.
	recBad := httptest.NewRecorder()
	engine.ServeHTTP(recBad, httptest.NewRequest(http.MethodGet, "/v8/management/routing/availability?provider=antigravity", nil))
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("missing model status = %d, want 400", recBad.Code)
	}

	// JSON query: neon is waiting (free account does NOT poison eligibility); opus is available!
	recNeon := httptest.NewRecorder()
	engine.ServeHTTP(recNeon, httptest.NewRequest(http.MethodGet, "/v8/management/routing/availability?provider=antigravity&model=gemini-4-neon-high", nil))
	if recNeon.Code != http.StatusOK {
		t.Fatalf("neon status = %d, want 200; body=%s", recNeon.Code, recNeon.Body.String())
	}
	var neonPayload coreauth.RouteAvailabilityStatus
	if errUnmarshal := json.Unmarshal(recNeon.Body.Bytes(), &neonPayload); errUnmarshal != nil {
		t.Fatalf("unmarshal neon: %v", errUnmarshal)
	}
	if neonPayload.Available || neonPayload.State != "waiting" || neonPayload.Bucket != "gemini-weekly" || neonPayload.EligibleCredentials != 1 {
		t.Fatalf("unexpected neon payload: %+v", neonPayload)
	}

	// SSE ?watch=true: opens waiting, then wakes IMMEDIATELY when early summary refresh arrives!
	srv := httptest.NewServer(engine)
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, errReq := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/v8/management/routing/availability?provider=antigravity&model=gemini-4-neon-high&watch=true", nil)
	if errReq != nil {
		t.Fatal(errReq)
	}
	resp, errDo := http.DefaultClient.Do(req)
	if errDo != nil {
		t.Fatalf("watch SSE connect: %v", errDo)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("watch SSE headers = %d %q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}

	reader := bufio.NewReader(resp.Body)
	readEvent := func() (string, coreauth.RouteAvailabilityStatus) {
		t.Helper()
		var eventName, dataLine string
		for {
			line, errRead := reader.ReadString('\n')
			if errRead != nil {
				t.Fatalf("read SSE line: %v", errRead)
			}
			line = strings.TrimRight(line, "\r\n")
			if line == "" {
				if eventName != "" || dataLine != "" {
					break
				}
				continue
			}
			if v, ok := strings.CutPrefix(line, "event: "); ok {
				eventName = v
			} else if v, ok := strings.CutPrefix(line, "data: "); ok {
				dataLine = v
			}
		}
		var st coreauth.RouteAvailabilityStatus
		if errUnmarshal := json.Unmarshal([]byte(dataLine), &st); errUnmarshal != nil {
			t.Fatalf("unmarshal SSE data %q: %v", dataLine, errUnmarshal)
		}
		return eventName, st
	}

	ev1, st1 := readEvent()
	if ev1 != "waiting" || st1.Available || st1.State != "waiting" {
		t.Fatalf("first SSE event = (%q, %+v), want waiting", ev1, st1)
	}

	// Simulate early quota refresh (summary queried 10s later with 100% remaining).
	curNow = baseNow.Add(10 * time.Second)
	antigravityrelay.CaptureQuota(paid.ID, antigravityrelay.MethodRetrieveUserQuotaSummary, []byte(`{"groups":[
		{"displayName":"Gemini","buckets":[
			{"bucketId":"gemini-5h","window":"5H","remainingFraction":1.0,"resetTime":"`+resetLater+`"},
			{"bucketId":"gemini-weekly","window":"WEEKLY","remainingFraction":1.0,"resetTime":"`+baseNow.Add(7*24*time.Hour).Format(time.RFC3339)+`"}
		]}
	]}`))

	ev2, st2 := readEvent()
	if ev2 != "available" || !st2.Available || !st2.BudgetConfirmed || st2.State != "available" || st2.AvailableCredentials != 1 || st2.ConfirmedAvailableCredentials != 1 {
		t.Fatalf("second SSE event = (%q, %+v), want available+confirmed", ev2, st2)
	}

	// Aggregated provider models endpoint returns union across paid + free credentials!
	reg := registry.GetGlobalRegistry()
	_ = reg
	recModels := httptest.NewRecorder()
	engine.ServeHTTP(recModels, httptest.NewRequest(http.MethodGet, "/v8/management/routing/providers/antigravity/models", nil))
	if recModels.Code != http.StatusOK {
		t.Fatalf("provider models status = %d, want 200; body=%s", recModels.Code, recModels.Body.String())
	}
	var catalog coreauth.ProviderModelCatalog
	if errUnmarshal := json.Unmarshal(recModels.Body.Bytes(), &catalog); errUnmarshal != nil {
		t.Fatalf("unmarshal catalog: %v", errUnmarshal)
	}
	if catalog.Provider != "antigravity" || catalog.CredentialsEnabled != 2 || len(catalog.Models) != 3 {
		t.Fatalf("unexpected catalog: %+v", catalog)
	}
}

func TestGetRouteAvailabilitySSE_DoesNotWakeOnNewUnprobedOrFreeTierCredential(t *testing.T) {
	gin.SetMode(gin.TestMode)
	antigravityrelay.ResetQuotaForTest()
	t.Cleanup(antigravityrelay.ResetQuotaForTest)

	baseNow := time.Now().UTC().Truncate(time.Second)
	curNow := baseNow
	restoreClock := antigravityrelay.SetQuotaClockForTest(func() time.Time { return curNow })
	defer restoreClock()

	manager := coreauth.NewManager(nil, &coreauth.FillFirstSelector{}, nil)
	manager.SetConfig(&config.Config{})
	antigravityrelay.SetAvailabilityChangeCallback(manager.NotifyAvailabilityChanged)

	paid := &coreauth.Auth{ID: "ag-paid-exhausted.json", FileName: "ag-paid-exhausted.json", Provider: "antigravity", Status: coreauth.StatusActive}
	if _, errReg := manager.Register(coreauth.WithSkipPersist(context.Background()), paid); errReg != nil {
		t.Fatal(errReg)
	}
	resetLater := baseNow.Add(3 * time.Hour).Format(time.RFC3339)
	antigravityrelay.CaptureQuota(paid.ID, antigravityrelay.MethodLoadCodeAssist, []byte(`{"paidTier":{"id":"g1-pro-tier"}}`))
	antigravityrelay.CaptureQuota(paid.ID, antigravityrelay.MethodFetchAvailableModels, []byte(`{"models":{
		"gemini-4-neon-xhigh":{"displayName":"Gemini 4 Neon (XHigh)","quotaInfo":{"remainingFraction":0,"resetTime":"`+resetLater+`"}}
	}}`))

	h := NewHandler(manager)
	engine := gin.New()
	engine.GET("/v8/management/routing/availability", h.GetRouteAvailability)
	srv := httptest.NewServer(engine)
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, errReq := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/v8/management/routing/availability?provider=antigravity&model=gemini-4-neon-xhigh&watch=true", nil)
	if errReq != nil {
		t.Fatal(errReq)
	}
	resp, errDo := http.DefaultClient.Do(req)
	if errDo != nil {
		t.Fatalf("watch SSE connect: %v", errDo)
	}
	defer func() { _ = resp.Body.Close() }()

	type sseMsg struct {
		event string
		st    coreauth.RouteAvailabilityStatus
		err   error
	}
	events := make(chan sseMsg, 8)
	go func() {
		reader := bufio.NewReader(resp.Body)
		for {
			var eventName, dataLine string
			for {
				line, errRead := reader.ReadString('\n')
				if errRead != nil {
					events <- sseMsg{err: errRead}
					return
				}
				line = strings.TrimRight(line, "\r\n")
				if line == "" {
					if eventName != "" || dataLine != "" {
						break
					}
					continue
				}
				if v, ok := strings.CutPrefix(line, "event: "); ok {
					eventName = v
				} else if v, ok := strings.CutPrefix(line, "data: "); ok {
					dataLine = v
				}
			}
			var st coreauth.RouteAvailabilityStatus
			if errUnmarshal := json.Unmarshal([]byte(dataLine), &st); errUnmarshal != nil {
				events <- sseMsg{err: errUnmarshal}
				return
			}
			events <- sseMsg{event: eventName, st: st}
		}
	}()

	first := <-events
	if first.err != nil || first.event != "waiting" || first.st.Available || first.st.BudgetConfirmed || first.st.ConfirmedAvailableCredentials != 0 || first.st.Reason != "quota_exhausted" {
		t.Fatalf("initial SSE event = %+v, want waiting/quota_exhausted/budget_confirmed=false", first)
	}

	// Register brand-new unprobed credential (fires NotifyAvailabilityChanged immediately).
	newFree := &coreauth.Auth{ID: "ag-8091f336.json", FileName: "ag-8091f336.json", Provider: "antigravity", Status: coreauth.StatusActive}
	if _, errReg := manager.Register(coreauth.WithSkipPersist(context.Background()), newFree); errReg != nil {
		t.Fatal(errReg)
	}
	// Then probe it as free-tier without gemini-4-neon-xhigh.
	antigravityrelay.CaptureQuota(newFree.ID, antigravityrelay.MethodLoadCodeAssist, []byte(`{"currentTier":{"id":"free-tier"}}`))
	antigravityrelay.CaptureQuota(newFree.ID, antigravityrelay.MethodFetchAvailableModels, []byte(`{"models":{
		"gemini-helium":{"displayName":"Gemini Helium","quotaInfo":{"remainingFraction":1.0}}
	}}`))

	// Synchronous JSON poll MUST still report waiting/budget_confirmed=false.
	recCheck := httptest.NewRecorder()
	engine.ServeHTTP(recCheck, httptest.NewRequest(http.MethodGet, "/v8/management/routing/availability?provider=antigravity&model=gemini-4-neon-xhigh", nil))
	var checkStatus coreauth.RouteAvailabilityStatus
	if errUnmarshal := json.Unmarshal(recCheck.Body.Bytes(), &checkStatus); errUnmarshal != nil {
		t.Fatal(errUnmarshal)
	}
	if checkStatus.Available || checkStatus.BudgetConfirmed || checkStatus.ConfirmedAvailableCredentials != 0 || checkStatus.Reason != "quota_exhausted" {
		t.Fatalf("JSON check after unprobed+free cred = %+v, want waiting/quota_exhausted", checkStatus)
	}

	// Register a second brand-new paid credential and confirm positive budget for gemini-4-neon-xhigh.
	newPaid := &coreauth.Auth{ID: "ag-paid-new.json", FileName: "ag-paid-new.json", Provider: "antigravity", Status: coreauth.StatusActive}
	if _, errReg := manager.Register(coreauth.WithSkipPersist(context.Background()), newPaid); errReg != nil {
		t.Fatal(errReg)
	}
	antigravityrelay.CaptureQuota(newPaid.ID, antigravityrelay.MethodLoadCodeAssist, []byte(`{"paidTier":{"id":"g1-pro-tier"}}`))
	antigravityrelay.CaptureQuota(newPaid.ID, antigravityrelay.MethodFetchAvailableModels, []byte(`{"models":{
		"gemini-4-neon-xhigh":{"displayName":"Gemini 4 Neon (XHigh)","quotaInfo":{"remainingFraction":0.95,"resetTime":"`+resetLater+`"}}
	}}`))

	// The VERY NEXT SSE event must be available with budget_confirmed=true (no premature wakes before this).
	second := <-events
	if second.err != nil || second.event != "available" || !second.st.Available || !second.st.BudgetConfirmed || second.st.ConfirmedAvailableCredentials != 1 {
		t.Fatalf("wake SSE event = %+v, want available/budget_confirmed=true/confirmed=1", second)
	}
}

func TestGetRouteAvailabilityWatchExitsOnHandoffFreeze(t *testing.T) {
	gin.SetMode(gin.TestMode)
	handoff.Unfreeze()
	t.Cleanup(handoff.Unfreeze)
	antigravityrelay.ResetQuotaForTest()
	t.Cleanup(antigravityrelay.ResetQuotaForTest)

	baseNow := time.Now().UTC().Truncate(time.Second)
	manager := coreauth.NewManager(nil, &coreauth.FillFirstSelector{}, nil)
	manager.SetConfig(&config.Config{})

	paid := &coreauth.Auth{ID: "ag-freeze-sse.json", FileName: "ag-freeze-sse.json", Provider: "antigravity", Status: coreauth.StatusActive}
	if _, errReg := manager.Register(coreauth.WithSkipPersist(context.Background()), paid); errReg != nil {
		t.Fatal(errReg)
	}
	resetLater := baseNow.Add(6 * time.Hour).Format(time.RFC3339)
	antigravityrelay.CaptureQuota(paid.ID, antigravityrelay.MethodLoadCodeAssist, []byte(`{"paidTier":{"id":"g1-pro-tier"}}`))
	antigravityrelay.CaptureQuota(paid.ID, antigravityrelay.MethodFetchAvailableModels, []byte(`{"models":{
		"gemini-4-neon-high":{"displayName":"Gemini 4 Neon (High)","quotaInfo":{"remainingFraction":0,"resetTime":"`+resetLater+`"}}
	}}`))

	h := NewHandler(manager)
	engine := gin.New()
	engine.GET("/v8/management/routing/availability", h.GetRouteAvailability)
	srv := httptest.NewServer(engine)
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, errReq := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/v8/management/routing/availability?provider=antigravity&model=gemini-4-neon-high&watch=true", nil)
	if errReq != nil {
		t.Fatal(errReq)
	}
	resp, errDo := http.DefaultClient.Do(req)
	if errDo != nil {
		t.Fatalf("watch SSE connect: %v", errDo)
	}
	defer func() { _ = resp.Body.Close() }()

	reader := bufio.NewReader(resp.Body)
	var gotInitial bool
	for {
		line, errRead := reader.ReadString('\n')
		if errRead != nil {
			t.Fatalf("read initial SSE event: %v", errRead)
		}
		if strings.TrimSpace(line) == "" && gotInitial {
			break
		}
		if strings.HasPrefix(line, "event: waiting") {
			gotInitial = true
		}
	}

	eofCh := make(chan error, 1)
	go func() {
		for {
			_, errRead := reader.ReadString('\n')
			if errRead != nil {
				eofCh <- errRead
				return
			}
		}
	}()

	handoff.Freeze(nil)

	select {
	case errEOF := <-eofCh:
		if errEOF == nil {
			t.Fatal("expected EOF after handoff freeze")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("route availability SSE stream did not exit promptly after handoff.Freeze")
	}

	// A new ?watch=true request arriving while already frozen must return 503 and set RequestMarker.HitFrozen().
	frozenCtx, marker := handoff.WithRequestMarker(context.Background())
	rec := httptest.NewRecorder()
	frozenReq := httptest.NewRequest(http.MethodGet, "/v8/management/routing/availability?provider=antigravity&model=gemini-4-neon-high&watch=true", nil).WithContext(frozenCtx)
	engine.ServeHTTP(rec, frozenReq)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("frozen watch status = %d, want 503", rec.Code)
	}
	if !marker.HitFrozen() {
		t.Fatal("expected frozen watch request to mark RequestMarker.HitFrozen()")
	}
}
