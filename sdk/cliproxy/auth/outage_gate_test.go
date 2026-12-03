package auth

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/handoff"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/redisqueue"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

type outageTestError struct {
	status int
	msg    string
}

func (e outageTestError) Error() string   { return e.msg }
func (e outageTestError) StatusCode() int { return e.status }

func TestOutageGateBacksOffToFiveMinutesAndRampsBackUp(t *testing.T) {
	s := &outageGates{gates: map[string]*outageGate{}}
	const key = "auth\x00model"
	now := time.Unix(0, 0)
	a, b := s.newTicket(), s.newTicket()

	if next := s.admit(key, a, now); !next.dispatch || next.probe {
		t.Fatalf("open gate: %+v, want a free dispatch", next)
	}
	interval, _ := s.failed(key, a, false, now)
	if interval != time.Second {
		t.Fatalf("first failure: wait %s, want 1s", interval)
	}
	// Doubling up to five minutes, one probe at a time, rotating failed probes
	// to the back of the queue so one failing request cannot starve the next.
	front, back := a, b
	for _, want := range []time.Duration{2, 4, 8, 16, 32, 64, 128, 256, 300, 300} {
		if next := s.admit(key, back, now); next.dispatch {
			t.Fatalf("a newer request got ahead of the waiting one: %+v", next)
		}
		if next := s.admit(key, front, now); next.dispatch || next.wait != interval {
			t.Fatalf("before the wait: %+v, want to wait %s", next, interval)
		}
		now = now.Add(interval)
		if next := s.admit(key, front, now); !next.dispatch || !next.probe {
			t.Fatalf("after the wait: %+v, want the probe", next)
		}
		if next := s.admit(key, back, now); next.dispatch {
			t.Fatalf("a second request went out while the probe is out: %+v", next)
		}
		interval, _ = s.failed(key, front, true, now)
		if interval != want*time.Second {
			t.Fatalf("refused probe: wait %s, want %s", interval, want*time.Second)
		}
		front, back = back, front
	}
	// Each answered probe halves the wait; below a second the gate opens.
	for _, want := range []time.Duration{150 * time.Second, 75 * time.Second, 37500 * time.Millisecond, 18750 * time.Millisecond, 9375 * time.Millisecond, 4687500 * time.Microsecond, 2343750 * time.Microsecond, 1171875 * time.Microsecond, 0} {
		now = now.Add(interval)
		if next := s.admit(key, front, now); !next.dispatch || !next.probe {
			t.Fatalf("after the wait: %+v, want the probe", next)
		}
		interval, _ = s.answered(key, true, now)
		if interval != want {
			t.Fatalf("answered probe: wait %s, want %s", interval, want)
		}
		s.failed(key, front, false, now) // put the ticket back at the tail for the next round
		front, back = back, front
		if want == 0 {
			break
		}
	}
}

func TestOutageGateRequestsSentBeforeItClosedDoNotDoubleTheWait(t *testing.T) {
	s := &outageGates{gates: map[string]*outageGate{}}
	const key = "auth\x00model"
	now := time.Unix(0, 0)
	a, b, c := s.newTicket(), s.newTicket(), s.newTicket()
	for _, ticket := range []uint64{a, b, c} {
		if next := s.admit(key, ticket, now); !next.dispatch {
			t.Fatalf("open gate held a request: %+v", next)
		}
	}
	for _, ticket := range []uint64{a, b, c} {
		if interval, _ := s.failed(key, ticket, false, now); interval != time.Second {
			t.Fatalf("failure of a request sent while open: wait %s, want 1s", interval)
		}
	}
	if _, waiting := s.answered(key, false, now); waiting != 3 {
		t.Fatalf("%d waiting, want 3", waiting)
	}
}

func TestOutageGateAnsweredProbeOpensAndReleasesEveryone(t *testing.T) {
	s := &outageGates{gates: map[string]*outageGate{}}
	const key = "auth\x00model"
	now := time.Unix(0, 0)
	a, b := s.newTicket(), s.newTicket()
	s.admit(key, a, now)
	s.failed(key, a, false, now) // closed for 1s
	s.admit(key, b, now)         // b waits behind a
	now = now.Add(time.Second)
	if next := s.admit(key, a, now); !next.probe {
		t.Fatalf("want a as the probe: %+v", next)
	}
	if interval, _ := s.answered(key, true, now); interval != 0 {
		t.Fatalf("a probe answered after a 1s wait: wait %s, want the gate open", interval)
	}
	if next := s.admit(key, b, now); !next.dispatch || next.probe {
		t.Fatalf("open gate: %+v, want b to go", next)
	}
}

func TestIsOutageError(t *testing.T) {
	cases := []struct {
		err  error
		want bool
	}{
		{outageTestError{http.StatusServiceUnavailable, "No capacity available"}, true},
		{outageTestError{http.StatusInternalServerError, "internal"}, true},
		{outageTestError{http.StatusRequestTimeout, "timeout"}, true},
		{outageTestError{http.StatusTooManyRequests, `{"reason":"MODEL_CAPACITY_EXHAUSTED"}`}, true},
		{outageTestError{http.StatusTooManyRequests, `{"reason":"QUOTA_EXHAUSTED"}`}, false},
		{outageTestError{http.StatusBadRequest, "invalid argument"}, false},
		{outageTestError{http.StatusUnauthorized, "expired"}, false},
		{&url.Error{Op: "Post", URL: "https://example.com", Err: io.ErrUnexpectedEOF}, true},
		{errors.New("translator: bad payload"), false},
	}
	for _, tc := range cases {
		if got := isOutageError(tc.err); got != tc.want {
			t.Errorf("isOutageError(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}
}

func TestOutageBackoffsListsGatesThatAreNotOpen(t *testing.T) {
	m := NewManager(nil, nil, nil)
	auth := &Auth{ID: "backoff-view-auth", Provider: "antigravity", Status: StatusActive}
	if _, errRegister := m.Register(context.Background(), auth); errRegister != nil {
		t.Fatalf("register: %v", errRegister)
	}
	s := m.outageGates()
	now := time.Unix(1000, 0)
	open, closed := auth.ID+"\x00gemini-3.8-flash", auth.ID+"\x00gemini-4-neon"
	a, b := s.newTicket(), s.newTicket()
	s.admit(open, a, now)
	s.admit(closed, b, now)
	s.failed(closed, b, false, now)
	s.admit(closed, s.newTicket(), now)

	views := m.OutageBackoffs(now.Add(400 * time.Millisecond))
	if len(views) != 1 {
		t.Fatalf("views = %+v, want only the closed gate", views)
	}
	want := OutageBackoffView{AuthIndex: auth.EnsureIndex(), Model: "gemini-4-neon", IntervalMs: 1000, NextRetryInMs: 600, Waiting: 2}
	if views[0] != want {
		t.Fatalf("view = %+v, want %+v", views[0], want)
	}
}

func TestOutageBackoffsLeavesOutAGateThatHoldsNothingBack(t *testing.T) {
	m := NewManager(nil, nil, nil)
	s := m.outageGates()
	now := time.Unix(1000, 0)
	key, ticket := "auth\x00gemini-4-neon", s.newTicket()
	s.admit(key, ticket, now)
	s.failed(key, ticket, false, now)
	s.left(key, ticket, false) // the only waiting request went away
	if views := m.OutageBackoffs(now.Add(500 * time.Millisecond)); len(views) != 1 {
		t.Fatalf("views = %+v, want the gate while its try is due", views)
	}
	if views := m.OutageBackoffs(now.Add(2 * time.Second)); len(views) != 0 {
		t.Fatalf("views = %+v, want none once nobody waits and no try is due", views)
	}
}

func TestPacedOutageGateRespectsConfig(t *testing.T) {
	restore := SetOutageGateTimingForTest(time.Millisecond, 4*time.Millisecond)
	defer restore()
	m := NewManager(nil, nil, nil)
	opts := cliproxyexecutor.Options{Metadata: map[string]any{cliproxyexecutor.RequestedModelMetadataKey: "gpt-6.1-sol"}}
	calls := 0
	dispatch := func(context.Context) (string, error) {
		calls++
		if calls <= 3 {
			return "", outageTestError{http.StatusServiceUnavailable, `{"error":{"type":"service_unavailable_error","code":"server_is_overloaded","message":"Our servers are currently overloaded. Please try again later."}}`}
		}
		return "answer", nil
	}

	// Default config holds Codex requests through overloads.
	codexAuth := &Auth{ID: "paced-codex-auth", Provider: "codex", Status: StatusActive}
	out, err := paced(m, WithOutageHold(context.Background()), codexAuth, opts, dispatch)
	if err != nil || out != "answer" || calls != 4 {
		t.Fatalf("codex default held request: out = %q err = %v after %d calls, want answer after 4", out, err, calls)
	}

	// Only the probes of the closed gate are marked, so executors skip their
	// own quick retries for them and nothing else.
	calls = 0
	var probes []bool
	marked := func(ctx context.Context) (string, error) {
		probes = append(probes, IsOutageProbe(ctx))
		return dispatch(ctx)
	}
	if out, err := paced(m, WithOutageHold(context.Background()), codexAuth, opts, marked); err != nil || out != "answer" {
		t.Fatalf("out = %q err = %v, want the answer", out, err)
	}
	if want := []bool{false, true, true, true}; len(probes) != len(want) || probes[0] || !probes[1] || !probes[2] || !probes[3] {
		t.Fatalf("probe marks = %v, want %v", probes, want)
	}

	// Disabling Codex in routing.outage-hold.disabled-providers skips the gate
	// for Codex while still holding other providers.
	m.SetConfig(&internalconfig.Config{
		Routing: internalconfig.RoutingConfig{
			OutageHold: internalconfig.OutageHoldConfig{
				DisabledProviders: []string{"codex"},
			},
		},
	})
	calls = 0
	if _, err := paced(m, WithOutageHold(context.Background()), codexAuth, opts, dispatch); err == nil || calls != 1 {
		t.Fatalf("codex disabled-provider held request: err = %v after %d calls, want overload after 1", err, calls)
	}
	otherAuth := &Auth{ID: "paced-antigravity-auth", Provider: "antigravity", Status: StatusActive}
	calls = 0
	if out, err := paced(m, WithOutageHold(context.Background()), otherAuth, opts, dispatch); err != nil || out != "answer" || calls != 4 {
		t.Fatalf("other provider held request: out = %q err = %v after %d calls, want answer after 4", out, err, calls)
	}

	// Global routing.outage-hold.enabled=false skips the gate for every provider.
	falseVal := false
	m.SetConfig(&internalconfig.Config{
		Routing: internalconfig.RoutingConfig{
			OutageHold: internalconfig.OutageHoldConfig{
				Enabled: &falseVal,
			},
		},
	})
	calls = 0
	if _, err := paced(m, WithOutageHold(context.Background()), otherAuth, opts, dispatch); err == nil || calls != 1 {
		t.Fatalf("globally disabled held request: err = %v after %d calls, want overload after 1", err, calls)
	}

	// Unheld requests never wait regardless of config.
	m.SetConfig(&internalconfig.Config{})
	calls = 0
	if _, err := paced(m, context.Background(), otherAuth, opts, dispatch); err == nil || calls != 1 {
		t.Fatalf("an unheld request: err = %v after %d calls, want the overload after 1", err, calls)
	}
}

type outageStatsTestExecutor struct {
	provider      string
	execute       func(context.Context, *Auth, cliproxyexecutor.Request, cliproxyexecutor.Options) (cliproxyexecutor.Response, error)
	executeStream func(context.Context, *Auth, cliproxyexecutor.Request, cliproxyexecutor.Options) (*cliproxyexecutor.StreamResult, error)
}

func (e *outageStatsTestExecutor) Identifier() string { return e.provider }

func (e *outageStatsTestExecutor) Execute(ctx context.Context, auth *Auth, req cliproxyexecutor.Request, opts cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	if e.execute == nil {
		return cliproxyexecutor.Response{}, errors.New("not implemented")
	}
	return e.execute(ctx, auth, req, opts)
}

func (e *outageStatsTestExecutor) ExecuteStream(ctx context.Context, auth *Auth, req cliproxyexecutor.Request, opts cliproxyexecutor.Options) (*cliproxyexecutor.StreamResult, error) {
	if e.executeStream == nil {
		return nil, errors.New("not implemented")
	}
	return e.executeStream(ctx, auth, req, opts)
}

func (e *outageStatsTestExecutor) Refresh(_ context.Context, auth *Auth) (*Auth, error) {
	return auth, nil
}

func (e *outageStatsTestExecutor) CountTokens(context.Context, *Auth, cliproxyexecutor.Request, cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	return cliproxyexecutor.Response{}, errors.New("not implemented")
}

func (e *outageStatsTestExecutor) HttpRequest(context.Context, *Auth, *http.Request) (*http.Response, error) {
	return nil, errors.New("not implemented")
}

func TestOutageGateRecordsRetriedFailuresInCredentialStats(t *testing.T) {
	restore := SetOutageGateTimingForTest(time.Millisecond, 4*time.Millisecond)
	defer restore()

	prevQueueEnabled := redisqueue.Enabled()
	redisqueue.SetEnabled(true)
	t.Cleanup(func() { redisqueue.SetEnabled(prevQueueEnabled) })
	errCh, unsub := redisqueue.SubscribeErrors()
	defer unsub()

	m := NewManager(nil, nil, nil)
	registered, errRegister := m.Register(WithSkipPersist(context.Background()), &Auth{
		ID:       "antigravity-outage-stats",
		Provider: "antigravity",
		Status:   StatusActive,
	})
	if errRegister != nil {
		t.Fatalf("register: %v", errRegister)
	}
	const model = "gemini-4-neon-stats"
	registry.GetGlobalRegistry().RegisterClient(registered.ID, registered.Provider, []*registry.ModelInfo{{ID: model}})
	t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(registered.ID) })

	overloadErr := outageTestError{
		status: http.StatusServiceUnavailable,
		msg:    `{"error":{"type":"service_unavailable_error","code":"server_is_overloaded","message":"Our servers are currently overloaded. Please try again later."}}`,
	}
	streamAttempts := 0
	var midFailed, midSuccess int64
	var midCooled bool
	m.RegisterExecutor(&outageStatsTestExecutor{
		provider: "antigravity",
		executeStream: func(context.Context, *Auth, cliproxyexecutor.Request, cliproxyexecutor.Options) (*cliproxyexecutor.StreamResult, error) {
			streamAttempts++
			if streamAttempts <= 3 {
				return nil, overloadErr
			}
			// Before the final attempt answers, all three failed attempts must
			// already appear on the credential without cooling it down.
			if live, ok := m.GetByID(registered.ID); ok && live != nil {
				midSuccess = live.Success
				midFailed = live.Failed
				midCooled = live.Unavailable || live.Status != StatusActive || !live.NextRetryAfter.IsZero() || live.Quota.Exceeded || len(live.ModelStates) != 0
			}
			chunks := make(chan cliproxyexecutor.StreamChunk, 2)
			chunks <- cliproxyexecutor.StreamChunk{Payload: []byte("data: {\"type\":\"response.created\"}\n\n")}
			chunks <- cliproxyexecutor.StreamChunk{Payload: []byte("data: {\"type\":\"response.completed\"}\n\n")}
			close(chunks)
			return &cliproxyexecutor.StreamResult{Chunks: chunks}, nil
		},
	})

	req := cliproxyexecutor.Request{Model: model, Payload: []byte(`{}`)}
	opts := cliproxyexecutor.Options{Stream: true, Metadata: map[string]any{cliproxyexecutor.RequestedModelMetadataKey: model}}
	streamRes, errExec := m.ExecuteStream(WithOutageHold(context.Background()), []string{"antigravity"}, req, opts)
	if errExec != nil {
		t.Fatalf("ExecuteStream returned error: %v", errExec)
	}
	for range streamRes.Chunks {
	}
	if streamAttempts != 4 {
		t.Fatalf("streamAttempts = %d, want 4", streamAttempts)
	}
	if midSuccess != 0 || midFailed != 3 || midCooled {
		t.Fatalf("mid-outage state = success=%d failed=%d cooled=%v, want 0/3/false", midSuccess, midFailed, midCooled)
	}

	gotAuth, ok := m.GetByID(registered.ID)
	if !ok || gotAuth == nil {
		t.Fatalf("GetByID(%q) = (%v, %v)", registered.ID, gotAuth, ok)
	}
	if gotAuth.Success != 1 || gotAuth.Failed != 3 {
		t.Fatalf("totals = success=%d failed=%d, want 1/3", gotAuth.Success, gotAuth.Failed)
	}
	modelState := gotAuth.ModelStates[model]
	modelCooled := modelState != nil && (modelState.Unavailable || modelState.Status != StatusActive || !modelState.NextRetryAfter.IsZero() || modelState.Quota.Exceeded)
	if gotAuth.Unavailable || gotAuth.Status != StatusActive || !gotAuth.NextRetryAfter.IsZero() || gotAuth.Quota.Exceeded || modelCooled {
		t.Fatalf("credential cooled after outage hold: unavailable=%v status=%v nextRetry=%v quota=%+v modelState=%+v",
			gotAuth.Unavailable, gotAuth.Status, gotAuth.NextRetryAfter, gotAuth.Quota, modelState)
	}

	var bucketSuccess, bucketFailed int64
	for _, b := range gotAuth.RecentRequestsSnapshot(time.Now()) {
		bucketSuccess += b.Success
		bucketFailed += b.Failed
	}
	if bucketSuccess != 1 || bucketFailed != 3 {
		t.Fatalf("recent buckets = success=%d failed=%d, want 1/3", bucketSuccess, bucketFailed)
	}

	for i := range 3 {
		select {
		case payload := <-errCh:
			if got := ojson.GetBytesNoCopy(payload, "status_code").Int(); got != http.StatusServiceUnavailable {
				t.Fatalf("error event %d status_code = %d, want %d (%s)", i, got, http.StatusServiceUnavailable, string(payload))
			}
			if got := ojson.GetBytesNoCopy(payload, "model").String(); got != model {
				t.Fatalf("error event %d model = %q, want %s", i, got, model)
			}
		default:
			t.Fatalf("missing error event %d of 3", i+1)
		}
	}
}

func TestOutageGateRotatesFailedProbeBehindWaitingRequests(t *testing.T) {
	s := &outageGates{gates: map[string]*outageGate{}}
	const key = "auth\x00model"
	now := time.Unix(100, 0)
	a, b, c := s.newTicket(), s.newTicket(), s.newTicket()

	s.admit(key, a, now)
	s.failed(key, a, false, now) // closes gate for 1s, queue: [a]
	s.admit(key, b, now)         // queue: [a, b]
	s.admit(key, c, now)         // queue: [a, b, c]

	now = now.Add(time.Second)
	if next := s.admit(key, a, now); !next.dispatch || !next.probe {
		t.Fatalf("first probe = %+v, want a to probe", next)
	}
	// a fails its probe and must move behind b and c.
	s.failed(key, a, true, now)

	now = now.Add(2 * time.Second)
	if next := s.admit(key, a, now); next.dispatch {
		t.Fatalf("a cut ahead of b after failing its probe: %+v", next)
	}
	if next := s.admit(key, b, now); !next.dispatch || !next.probe {
		t.Fatalf("second probe = %+v, want b to probe next", next)
	}
	s.failed(key, b, true, now)

	now = now.Add(4 * time.Second)
	if next := s.admit(key, c, now); !next.dispatch || !next.probe {
		t.Fatalf("third probe = %+v, want c to probe next", next)
	}
}

func TestOutageHoldFailsOverToHealthyCredentialBeforeWaiting(t *testing.T) {
	restore := SetOutageGateTimingForTest(time.Hour, time.Hour)
	defer restore()

	selector := NewSessionAffinitySelectorWithConfig(SessionAffinityConfig{
		Fallback: &RoundRobinSelector{},
		TTL:      time.Hour,
		RebindOn: "quota",
	})
	m := NewManager(nil, selector, nil)

	const model = "gemini-4-neon-failover"
	authA, errA := m.Register(WithSkipPersist(context.Background()), &Auth{
		ID:         "gemini-primary-overloaded",
		Provider:   "gemini",
		Status:     StatusActive,
		Attributes: map[string]string{"priority": "1"},
	})
	if errA != nil {
		t.Fatalf("register primary: %v", errA)
	}
	authB, errB := m.Register(WithSkipPersist(context.Background()), &Auth{
		ID:       "gemini-secondary-healthy",
		Provider: "gemini",
		Status:   StatusActive,
	})
	if errB != nil {
		t.Fatalf("register secondary: %v", errB)
	}
	registry.GetGlobalRegistry().RegisterClient(authA.ID, authA.Provider, []*registry.ModelInfo{{ID: model}})
	registry.GetGlobalRegistry().RegisterClient(authB.ID, authB.Provider, []*registry.ModelInfo{{ID: model}})
	t.Cleanup(func() {
		registry.GetGlobalRegistry().UnregisterClient(authA.ID)
		registry.GetGlobalRegistry().UnregisterClient(authB.ID)
	})

	overloadErr := outageTestError{
		status: http.StatusServiceUnavailable,
		msg:    `{"error":{"type":"service_unavailable_error","code":"server_is_overloaded","message":"Our servers are currently overloaded. Please try again later."}}`,
	}
	var mu sync.Mutex
	callsByAuth := map[string]int{}
	primaryOverloaded := true
	m.RegisterExecutor(&outageStatsTestExecutor{
		provider: "gemini",
		executeStream: func(_ context.Context, auth *Auth, _ cliproxyexecutor.Request, _ cliproxyexecutor.Options) (*cliproxyexecutor.StreamResult, error) {
			mu.Lock()
			callsByAuth[auth.ID]++
			failPrimary := primaryOverloaded && auth.ID == authA.ID
			mu.Unlock()
			if failPrimary {
				return nil, overloadErr
			}
			chunks := make(chan cliproxyexecutor.StreamChunk, 1)
			chunks <- cliproxyexecutor.StreamChunk{Payload: []byte("data: {\"type\":\"response.completed\",\"auth\":\"" + auth.ID + "\"}\n\n")}
			close(chunks)
			return &cliproxyexecutor.StreamResult{Chunks: chunks}, nil
		},
	})

	req := cliproxyexecutor.Request{Model: model, Payload: []byte(`{"prompt_cache_key":"sess-failover-1"}`)}
	opts := cliproxyexecutor.Options{
		Stream:   true,
		Headers:  http.Header{"Session_id": []string{"sess-failover-1"}},
		Metadata: map[string]any{cliproxyexecutor.RequestedModelMetadataKey: model},
	}

	// First request hits overloaded primary (1h gate), immediately fails over to secondary without waiting.
	res1, err1 := m.ExecuteStream(WithOutageHold(context.Background()), []string{"gemini"}, req, opts)
	if err1 != nil {
		t.Fatalf("first ExecuteStream failed: %v", err1)
	}
	for range res1.Chunks {
	}

	// Second request sees primary's closed gate, skips it without sending an upstream call, and succeeds on secondary.
	res2, err2 := m.ExecuteStream(WithOutageHold(context.Background()), []string{"gemini"}, req, opts)
	if err2 != nil {
		t.Fatalf("second ExecuteStream failed: %v", err2)
	}
	for range res2.Chunks {
	}

	mu.Lock()
	gotPrimaryCalls := callsByAuth[authA.ID]
	gotSecondaryCalls := callsByAuth[authB.ID]
	mu.Unlock()
	if gotPrimaryCalls != 1 || gotSecondaryCalls != 2 {
		t.Fatalf("calls = primary:%d secondary:%d, want primary:1 secondary:2", gotPrimaryCalls, gotSecondaryCalls)
	}
	if liveA, ok := m.GetByID(authA.ID); !ok || liveA.Failed != 1 || liveA.Unavailable {
		t.Fatalf("primary state = %+v, want Failed=1 and uncooled", liveA)
	}

	// Advance primary's gate past nextAt and heal primary: the next request probes primary and succeeds on it.
	gates := m.outageGates()
	gates.mu.Lock()
	gates.gate(authA.ID + "\x00" + model).nextAt = time.Now().Add(-time.Second)
	primaryOverloaded = false
	gates.mu.Unlock()

	res3, err3 := m.ExecuteStream(WithOutageHold(context.Background()), []string{"gemini"}, req, opts)
	if err3 != nil {
		t.Fatalf("third ExecuteStream failed: %v", err3)
	}
	for range res3.Chunks {
	}
	mu.Lock()
	gotPrimaryCalls = callsByAuth[authA.ID]
	gotSecondaryCalls = callsByAuth[authB.ID]
	mu.Unlock()
	if gotPrimaryCalls != 2 || gotSecondaryCalls != 2 {
		t.Fatalf("after primary recovery calls = primary:%d secondary:%d, want primary:2 secondary:2", gotPrimaryCalls, gotSecondaryCalls)
	}
}

func TestOutageHoldWaitsAcrossAllCredentialsWhenAllOverloaded(t *testing.T) {
	restore := SetOutageGateTimingForTest(2*time.Millisecond, 4*time.Millisecond)
	defer restore()

	m := NewManager(nil, nil, nil)
	const model = "gemini-4-neon-all-overloaded"
	authA, errA := m.Register(WithSkipPersist(context.Background()), &Auth{
		ID:         "gemini-all-a",
		Provider:   "gemini",
		Status:     StatusActive,
		Attributes: map[string]string{"priority": "1"},
	})
	if errA != nil {
		t.Fatalf("register a: %v", errA)
	}
	authB, errB := m.Register(WithSkipPersist(context.Background()), &Auth{
		ID:       "gemini-all-b",
		Provider: "gemini",
		Status:   StatusActive,
	})
	if errB != nil {
		t.Fatalf("register b: %v", errB)
	}
	registry.GetGlobalRegistry().RegisterClient(authA.ID, authA.Provider, []*registry.ModelInfo{{ID: model}})
	registry.GetGlobalRegistry().RegisterClient(authB.ID, authB.Provider, []*registry.ModelInfo{{ID: model}})
	t.Cleanup(func() {
		registry.GetGlobalRegistry().UnregisterClient(authA.ID)
		registry.GetGlobalRegistry().UnregisterClient(authB.ID)
	})

	overloadErr := outageTestError{
		status: http.StatusServiceUnavailable,
		msg:    `{"error":{"type":"service_unavailable_error","code":"server_is_overloaded","message":"Our servers are currently overloaded. Please try again later."}}`,
	}
	var mu sync.Mutex
	calls := map[string]int{}
	m.RegisterExecutor(&outageStatsTestExecutor{
		provider: "gemini",
		execute: func(_ context.Context, auth *Auth, _ cliproxyexecutor.Request, _ cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
			mu.Lock()
			calls[auth.ID]++
			countB := calls[authB.ID]
			mu.Unlock()
			// authA stays overloaded; authB recovers on its second attempt (first probe).
			if auth.ID == authA.ID || countB < 2 {
				return cliproxyexecutor.Response{}, overloadErr
			}
			return cliproxyexecutor.Response{Payload: []byte(`{"status":"completed"}`)}, nil
		},
		executeStream: func(_ context.Context, auth *Auth, _ cliproxyexecutor.Request, _ cliproxyexecutor.Options) (*cliproxyexecutor.StreamResult, error) {
			mu.Lock()
			calls[auth.ID]++
			countB := calls[authB.ID]
			mu.Unlock()
			// authA stays overloaded; authB recovers on its second attempt (first probe).
			if auth.ID == authA.ID || countB < 2 {
				return nil, overloadErr
			}
			chunks := make(chan cliproxyexecutor.StreamChunk, 1)
			chunks <- cliproxyexecutor.StreamChunk{Payload: []byte("data: {\"type\":\"response.completed\"}\n\n")}
			close(chunks)
			return &cliproxyexecutor.StreamResult{Chunks: chunks}, nil
		},
	})

	req := cliproxyexecutor.Request{Model: model, Payload: []byte(`{}`)}
	opts := cliproxyexecutor.Options{Stream: true, Metadata: map[string]any{cliproxyexecutor.RequestedModelMetadataKey: model}}
	res, errStream := m.ExecuteStream(WithOutageHold(context.Background()), []string{"gemini"}, req, opts)
	if errStream != nil {
		t.Fatalf("ExecuteStream returned error while secondary recovered: %v", errStream)
	}
	for range res.Chunks {
	}

	// Non-streaming Execute must also fail over to authB without hanging on authA.
	mu.Lock()
	calls[authA.ID] = 0
	calls[authB.ID] = 0
	mu.Unlock()
	execOpts := cliproxyexecutor.Options{Metadata: map[string]any{cliproxyexecutor.RequestedModelMetadataKey: model}}
	if _, errExec := m.Execute(WithOutageHold(context.Background()), []string{"gemini"}, req, execOpts); errExec != nil {
		t.Fatalf("Execute returned error while secondary recovered: %v", errExec)
	}
}

func TestHandoffFrozenResultDoesNotCoolCredential(t *testing.T) {
	m := NewManager(nil, nil, nil)
	const model = "gpt-6.2-sol-handoff"
	registered, errRegister := m.Register(WithSkipPersist(context.Background()), &Auth{
		ID:       "codex-handoff-frozen",
		Provider: "codex",
		Status:   StatusActive,
	})
	if errRegister != nil {
		t.Fatalf("register: %v", errRegister)
	}
	registry.GetGlobalRegistry().RegisterClient(registered.ID, registered.Provider, []*registry.ModelInfo{{ID: model}})
	t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(registered.ID) })

	m.RegisterExecutor(&outageStatsTestExecutor{
		provider: "codex",
		executeStream: func(ctx context.Context, _ *Auth, _ cliproxyexecutor.Request, _ cliproxyexecutor.Options) (*cliproxyexecutor.StreamResult, error) {
			return nil, handoff.NoteFrozen(ctx)
		},
	})

	req := cliproxyexecutor.Request{Model: model, Payload: []byte(`{}`)}
	opts := cliproxyexecutor.Options{Stream: true, Metadata: map[string]any{cliproxyexecutor.RequestedModelMetadataKey: model}}
	_, errStream := m.ExecuteStream(WithOutageHold(context.Background()), []string{"codex"}, req, opts)
	if !errors.Is(errStream, handoff.ErrFrozen) {
		t.Fatalf("ExecuteStream err = %v, want handoff.ErrFrozen", errStream)
	}
	live, ok := m.GetByID(registered.ID)
	if !ok || live == nil {
		t.Fatalf("GetByID(%q) = (%v, %v)", registered.ID, live, ok)
	}
	if live.Unavailable || live.Failed != 0 || len(live.ModelStates) != 0 {
		t.Fatalf("handoff.ErrFrozen mutated credential state: unavailable=%v failed=%d modelStates=%+v",
			live.Unavailable, live.Failed, live.ModelStates)
	}

	// An older process forwarding handoff.ErrFrozen over the handoff stream must
	// also be ignored by ApplyHandoffResult in the new process.
	raw, errMarshal := json.Marshal(handoffResult{
		AuthID:   registered.ID,
		Provider: "codex",
		Model:    model,
		Success:  false,
		Error:    &Error{Message: handoff.ErrFrozen.Error()},
	})
	if errMarshal != nil {
		t.Fatalf("marshal handoffResult: %v", errMarshal)
	}
	if errApply := m.ApplyHandoffResult(context.Background(), raw); errApply != nil {
		t.Fatalf("ApplyHandoffResult: %v", errApply)
	}
	live, _ = m.GetByID(registered.ID)
	if live.Unavailable || live.Failed != 0 || len(live.ModelStates) != 0 {
		t.Fatalf("ApplyHandoffResult cooled credential on handoff.ErrFrozen: unavailable=%v failed=%d modelStates=%+v",
			live.Unavailable, live.Failed, live.ModelStates)
	}
}

func TestOutageGateNonOutageErrorDoesNotOpenGate(t *testing.T) {
	m := NewManager(nil, nil, nil)
	auth := &Auth{ID: "probe-non-outage-auth", Provider: "codex", Status: StatusActive}
	opts := cliproxyexecutor.Options{Metadata: map[string]any{cliproxyexecutor.RequestedModelMetadataKey: "gpt-6.1-sol"}}
	key := outageGateKey(auth, opts)

	gates := m.outageGates()
	gates.mu.Lock()
	g := gates.gate(key)
	g.interval = 64 * time.Second
	g.nextAt = time.Now().Add(-time.Second)
	gates.mu.Unlock()

	rateLimitErr := outageTestError{status: http.StatusTooManyRequests, msg: `{"error":{"code":"route_rate_limit_exceeded"}}`}
	_, err := throughOutages(m, withOutageFailoverPass(WithOutageHold(context.Background())), auth, opts, func(ctx context.Context) (string, error) {
		if !IsOutageProbe(ctx) {
			t.Errorf("expected probe context")
		}
		return "", rateLimitErr
	})
	if !errors.Is(err, rateLimitErr) {
		t.Fatalf("throughOutages err = %v, want %v", err, rateLimitErr)
	}

	gates.mu.Lock()
	gotInterval := gates.gate(key).interval
	gotProbing := gates.gate(key).probing
	gates.mu.Unlock()
	if gotProbing {
		t.Fatalf("gate still marked probing after non-outage error")
	}
	if gotInterval != 64*time.Second {
		t.Fatalf("gate interval = %s after 429 on probe, want unchanged 64s", gotInterval)
	}

	// Same behavior on the pre-admitted path.
	pre := &outagePreAdmitted{key: key, ticket: gates.newTicket(), probe: true}
	gates.mu.Lock()
	gates.gate(key).probing = true
	gates.mu.Unlock()
	authErr := outageTestError{status: http.StatusUnauthorized, msg: "invalid_token"}
	_, err = throughOutages(m, withOutagePreAdmitted(WithOutageHold(context.Background()), pre), auth, opts, func(ctx context.Context) (string, error) {
		return "", authErr
	})
	if !errors.Is(err, authErr) {
		t.Fatalf("pre-admitted throughOutages err = %v, want %v", err, authErr)
	}
	gates.mu.Lock()
	gotInterval = gates.gate(key).interval
	gotProbing = gates.gate(key).probing
	gates.mu.Unlock()
	if gotProbing || gotInterval != 64*time.Second {
		t.Fatalf("after 401 on pre-admitted probe: probing=%v interval=%s, want false / 64s", gotProbing, gotInterval)
	}
}

func TestOutageGateClearedOnResetRemoveRegisterAndToggle(t *testing.T) {
	m := NewManager(nil, nil, nil)
	ctx := WithSkipPersist(context.Background())
	authA, errA := m.Register(ctx, &Auth{
		ID:       "lifecycle-codex-a",
		Provider: "codex",
		Status:   StatusActive,
		Metadata: map[string]any{"access_token": "tok-1"},
	})
	if errA != nil {
		t.Fatalf("register: %v", errA)
	}

	seedGate := func(authID, model string) {
		t.Helper()
		s := m.outageGates()
		s.mu.Lock()
		g := s.gate(authID + "\x00" + model)
		g.interval = 60 * time.Second
		g.nextAt = time.Now().Add(60 * time.Second)
		s.mu.Unlock()
	}

	// 1. ResetQuota clears both outage gates and codexThrottle pace entries.
	seedGate(authA.ID, "gpt-6.2-sol")
	throttle := m.codexThrottle()
	throttle.mu.Lock()
	throttle.paces[authA.ID] = &codexPace{pausedUntil: time.Now().Add(time.Minute), pause: 10 * time.Second}
	throttle.mu.Unlock()

	if _, _, errReset := m.ResetQuota(ctx, authA.ID); errReset != nil {
		t.Fatalf("ResetQuota: %v", errReset)
	}
	if views := m.OutageBackoffs(time.Now()); len(views) != 0 {
		t.Fatalf("after ResetQuota backoffs = %+v, want none", views)
	}
	throttle.mu.Lock()
	_, paceExists := throttle.paces[authA.ID]
	throttle.mu.Unlock()
	if paceExists {
		t.Fatalf("codexThrottle pace entry was not cleared by ResetQuota")
	}

	// 2. Routine token refresh (updateModeRefresh) must NOT wipe an active outage gate,
	// while explicit credential replacement (Update / updateModeReplace) clears it.
	seedGate(authA.ID, "gpt-6.2-sol")
	refreshed := authA.Clone()
	refreshed.Metadata["access_token"] = "tok-refreshed"
	if _, errUpd := m.UpdateRefreshedAuth(ctx, authA, refreshed); errUpd != nil {
		t.Fatalf("routine refresh UpdateRefreshedAuth: %v", errUpd)
	}
	if views := m.OutageBackoffs(time.Now()); len(views) != 1 {
		t.Fatalf("after routine UpdateRefreshedAuth backoffs = %+v, want 1 preserved", views)
	}
	replaced := refreshed.Clone()
	replaced.Metadata["access_token"] = "tok-explicit-replace"
	if _, errUpd := m.Update(ctx, replaced); errUpd != nil {
		t.Fatalf("explicit replace Update: %v", errUpd)
	}
	if views := m.OutageBackoffs(time.Now()); len(views) != 0 {
		t.Fatalf("after explicit credential replacement Update backoffs = %+v, want none", views)
	}

	// 3. Toggling Disabled clears the outage gate.
	seedGate(authA.ID, "gpt-6.2-sol")
	disabled := replaced.Clone()
	disabled.Disabled = true
	if _, errUpd := m.Update(ctx, disabled); errUpd != nil {
		t.Fatalf("disable Update: %v", errUpd)
	}
	if views := m.OutageBackoffs(time.Now()); len(views) != 0 {
		t.Fatalf("after disable Update backoffs = %+v, want none", views)
	}

	// Re-enable, seed, then Register replacement clears the gate.
	enabled := disabled.Clone()
	enabled.Disabled = false
	if _, errUpd := m.Update(ctx, enabled); errUpd != nil {
		t.Fatalf("enable Update: %v", errUpd)
	}
	seedGate(authA.ID, "gpt-6.2-sol")
	replacement := enabled.Clone()
	replacement.Metadata["access_token"] = "tok-replaced"
	if _, errReg := m.Register(ctx, replacement); errReg != nil {
		t.Fatalf("Register replacement: %v", errReg)
	}
	if views := m.OutageBackoffs(time.Now()); len(views) != 0 {
		t.Fatalf("after Register replacement backoffs = %+v, want none", views)
	}

	// 4. Removing the credential clears its outage gate.
	seedGate(authA.ID, "gpt-6.2-sol")
	if !m.RemoveIf(ctx, authA.ID, nil) {
		t.Fatalf("RemoveIf returned false, want true")
	}
	if views := m.OutageBackoffs(time.Now()); len(views) != 0 {
		t.Fatalf("after RemoveIf backoffs = %+v, want none", views)
	}
}

func TestOutageHoldWakesImmediatelyWhenHealthyCredentialEnabled(t *testing.T) {
	restore := SetOutageGateTimingForTest(time.Hour, time.Hour)
	defer restore()

	m := NewManager(nil, nil, nil)
	ctx := WithSkipPersist(context.Background())
	const model = "gpt-6.2-sol-wake-enable"

	authA, errA := m.Register(ctx, &Auth{ID: "codex-wake-a", Provider: "codex", Status: StatusActive})
	if errA != nil {
		t.Fatalf("register a: %v", errA)
	}
	authB, errB := m.Register(ctx, &Auth{ID: "codex-wake-b", Provider: "codex", Status: StatusDisabled, Disabled: true})
	if errB != nil {
		t.Fatalf("register b: %v", errB)
	}
	registry.GetGlobalRegistry().RegisterClient(authA.ID, authA.Provider, []*registry.ModelInfo{{ID: model}})
	registry.GetGlobalRegistry().RegisterClient(authB.ID, authB.Provider, []*registry.ModelInfo{{ID: model}})
	t.Cleanup(func() {
		registry.GetGlobalRegistry().UnregisterClient(authA.ID)
		registry.GetGlobalRegistry().UnregisterClient(authB.ID)
	})

	overloadErr := outageTestError{status: http.StatusServiceUnavailable, msg: "server_is_overloaded"}
	hitA := make(chan struct{}, 1)
	m.RegisterExecutor(&outageStatsTestExecutor{
		provider: "codex",
		execute: func(_ context.Context, auth *Auth, _ cliproxyexecutor.Request, _ cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
			if auth.ID == authA.ID {
				select {
				case hitA <- struct{}{}:
				default:
				}
				return cliproxyexecutor.Response{}, overloadErr
			}
			return cliproxyexecutor.Response{Payload: []byte(`{"auth":"` + auth.ID + `"}`)}, nil
		},
	})

	reqCtx, cancel := context.WithTimeout(WithOutageHold(context.Background()), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := m.Execute(reqCtx, []string{"codex"}, cliproxyexecutor.Request{Model: model, Payload: []byte(`{}`)}, cliproxyexecutor.Options{
			Metadata: map[string]any{cliproxyexecutor.RequestedModelMetadataKey: model},
		})
		done <- err
	}()

	<-hitA
	// Wait until the waiter is queued on authA's gate before enabling authB.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if views := m.OutageBackoffs(time.Now()); len(views) == 1 && views[0].Waiting == 1 {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}

	startWake := time.Now()
	enabledB := authB.Clone()
	enabledB.Disabled = false
	enabledB.Status = StatusActive
	if _, errUpd := m.Update(ctx, enabledB); errUpd != nil {
		t.Fatalf("enable authB: %v", errUpd)
	}

	if err := <-done; err != nil {
		t.Fatalf("Execute returned error after enabling healthy authB: %v", err)
	}
	if elapsed := time.Since(startWake); elapsed >= time.Second {
		t.Fatalf("woke too slowly after enabling healthy authB: %s (should wake immediately, not wait for 5s outageGateRecheck)", elapsed)
	}
}

func TestOutageHoldStopsWaitingWhenOnlyCredentialDisabled(t *testing.T) {
	restore := SetOutageGateTimingForTest(time.Hour, time.Hour)
	defer restore()

	m := NewManager(nil, nil, nil)
	ctx := WithSkipPersist(context.Background())
	const model = "gpt-6.2-sol-stop-disabled"

	authA, errA := m.Register(ctx, &Auth{ID: "codex-disable-only", Provider: "codex", Status: StatusActive})
	if errA != nil {
		t.Fatalf("register a: %v", errA)
	}
	registry.GetGlobalRegistry().RegisterClient(authA.ID, authA.Provider, []*registry.ModelInfo{{ID: model}})
	t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(authA.ID) })

	overloadErr := outageTestError{status: http.StatusServiceUnavailable, msg: "server_is_overloaded"}
	hitA := make(chan struct{}, 1)
	m.RegisterExecutor(&outageStatsTestExecutor{
		provider: "codex",
		execute: func(_ context.Context, _ *Auth, _ cliproxyexecutor.Request, _ cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
			select {
			case hitA <- struct{}{}:
			default:
			}
			return cliproxyexecutor.Response{}, overloadErr
		},
	})

	reqCtx, cancel := context.WithTimeout(WithOutageHold(context.Background()), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := m.Execute(reqCtx, []string{"codex"}, cliproxyexecutor.Request{Model: model, Payload: []byte(`{}`)}, cliproxyexecutor.Options{
			Metadata: map[string]any{cliproxyexecutor.RequestedModelMetadataKey: model},
		})
		done <- err
	}()

	<-hitA
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if views := m.OutageBackoffs(time.Now()); len(views) == 1 && views[0].Waiting == 1 {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}

	startDisable := time.Now()
	disabledA := authA.Clone()
	disabledA.Disabled = true
	disabledA.Status = StatusDisabled
	if _, errUpd := m.Update(ctx, disabledA); errUpd != nil {
		t.Fatalf("disable authA: %v", errUpd)
	}

	err := <-done
	if err == nil {
		t.Fatalf("expected error after only credential was disabled")
	}
	if errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("request hung until context deadline after only credential was disabled")
	}
	if elapsed := time.Since(startDisable); elapsed >= time.Second {
		t.Fatalf("exit after disabling only credential took %s, want immediate wakeup", elapsed)
	}
}

func TestOutageHoldSkipsClosedGateAuthForNewSessions(t *testing.T) {
	restore := SetOutageGateTimingForTest(time.Hour, time.Hour)
	defer restore()

	selector := NewSessionAffinitySelectorWithConfig(SessionAffinityConfig{
		Fallback: &RoundRobinSelector{},
		TTL:      time.Hour,
		RebindOn: "quota",
	})
	m := NewManager(nil, selector, nil)
	ctx := WithSkipPersist(context.Background())
	const model = "gpt-6.2-sol-skip-closed"

	authA, errA := m.Register(ctx, &Auth{
		ID:         "codex-skip-primary",
		Provider:   "codex",
		Status:     StatusActive,
		Attributes: map[string]string{"priority": "1"},
	})
	if errA != nil {
		t.Fatalf("register a: %v", errA)
	}
	authB, errB := m.Register(ctx, &Auth{
		ID:       "codex-skip-secondary",
		Provider: "codex",
		Status:   StatusActive,
	})
	if errB != nil {
		t.Fatalf("register b: %v", errB)
	}
	registry.GetGlobalRegistry().RegisterClient(authA.ID, authA.Provider, []*registry.ModelInfo{{ID: model}})
	registry.GetGlobalRegistry().RegisterClient(authB.ID, authB.Provider, []*registry.ModelInfo{{ID: model}})
	t.Cleanup(func() {
		registry.GetGlobalRegistry().UnregisterClient(authA.ID)
		registry.GetGlobalRegistry().UnregisterClient(authB.ID)
	})

	overloadErr := outageTestError{status: http.StatusServiceUnavailable, msg: "server_is_overloaded"}
	var mu sync.Mutex
	calls := map[string]int{}
	primaryOverloaded := true
	m.RegisterExecutor(&outageStatsTestExecutor{
		provider: "codex",
		execute: func(_ context.Context, auth *Auth, _ cliproxyexecutor.Request, _ cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
			mu.Lock()
			calls[auth.ID]++
			fail := primaryOverloaded && auth.ID == authA.ID
			mu.Unlock()
			if fail {
				return cliproxyexecutor.Response{}, overloadErr
			}
			return cliproxyexecutor.Response{Payload: []byte(`{"auth":"` + auth.ID + `"}`)}, nil
		},
	})

	// Seed authA into a 1h closed gate via session-1 (which fails over to authB).
	for i, sess := range []string{"sess-brand-new-1", "sess-brand-new-2", "sess-brand-new-3"} {
		resp, err := m.Execute(WithOutageHold(context.Background()), []string{"codex"}, cliproxyexecutor.Request{
			Model:   model,
			Payload: []byte(`{"prompt_cache_key":"` + sess + `"}`),
		}, cliproxyexecutor.Options{
			Headers:  http.Header{"Session_id": []string{sess}},
			Metadata: map[string]any{cliproxyexecutor.RequestedModelMetadataKey: model},
		})
		if err != nil {
			t.Fatalf("request %d (%s) failed: %v", i, sess, err)
		}
		if !ojson.GetBytesNoCopy(resp.Payload, "auth").Exists() || ojson.GetBytesNoCopy(resp.Payload, "auth").String() != authB.ID {
			t.Fatalf("request %d (%s) served by %s, want %s", i, sess, string(resp.Payload), authB.ID)
		}
	}

	mu.Lock()
	gotA, gotB := calls[authA.ID], calls[authB.ID]
	mu.Unlock()
	if gotA != 1 || gotB != 3 {
		t.Fatalf("calls = primary:%d secondary:%d, want primary:1 secondary:3 (new sessions must skip closed gate)", gotA, gotB)
	}

	// Once authA's nextAt passes, a brand-new session can probe authA and recover it.
	gates := m.outageGates()
	gates.mu.Lock()
	gates.gate(authA.ID + "\x00" + model).nextAt = time.Now().Add(-time.Second)
	gates.mu.Unlock()
	mu.Lock()
	primaryOverloaded = false
	mu.Unlock()

	resp, err := m.Execute(WithOutageHold(context.Background()), []string{"codex"}, cliproxyexecutor.Request{
		Model:   model,
		Payload: []byte(`{"prompt_cache_key":"sess-probe-recovery"}`),
	}, cliproxyexecutor.Options{
		Headers:  http.Header{"Session_id": []string{"sess-probe-recovery"}},
		Metadata: map[string]any{cliproxyexecutor.RequestedModelMetadataKey: model},
	})
	if err != nil {
		t.Fatalf("recovery probe failed: %v", err)
	}
	if got := ojson.GetBytesNoCopy(resp.Payload, "auth").String(); got != authA.ID {
		t.Fatalf("recovery probe served by %q, want %q", got, authA.ID)
	}
}

func TestOutageHoldStrictAffinityWaitsOnBoundClosedGate(t *testing.T) {
	restore := SetOutageGateTimingForTest(2*time.Millisecond, 4*time.Millisecond)
	defer restore()

	selector := NewSessionAffinitySelectorWithConfig(SessionAffinityConfig{
		Fallback: &RoundRobinSelector{},
		TTL:      time.Hour,
		RebindOn: "never",
	})
	m := NewManager(nil, selector, nil)
	ctx := WithSkipPersist(context.Background())
	const model = "gemini-4-neon-strict-affinity"

	authA, errA := m.Register(ctx, &Auth{
		ID:         "antigravity-strict-a",
		Provider:   "antigravity",
		Status:     StatusActive,
		Attributes: map[string]string{"priority": "1"},
	})
	if errA != nil {
		t.Fatalf("register a: %v", errA)
	}
	authB, errB := m.Register(ctx, &Auth{
		ID:       "antigravity-strict-b",
		Provider: "antigravity",
		Status:   StatusActive,
	})
	if errB != nil {
		t.Fatalf("register b: %v", errB)
	}
	registry.GetGlobalRegistry().RegisterClient(authA.ID, authA.Provider, []*registry.ModelInfo{{ID: model}})
	registry.GetGlobalRegistry().RegisterClient(authB.ID, authB.Provider, []*registry.ModelInfo{{ID: model}})
	t.Cleanup(func() {
		registry.GetGlobalRegistry().UnregisterClient(authA.ID)
		registry.GetGlobalRegistry().UnregisterClient(authB.ID)
	})

	overloadErr := outageTestError{status: http.StatusServiceUnavailable, msg: "No capacity available"}
	var mu sync.Mutex
	callsA := 0
	callsB := 0
	m.RegisterExecutor(&outageStatsTestExecutor{
		provider: "antigravity",
		execute: func(_ context.Context, auth *Auth, _ cliproxyexecutor.Request, _ cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
			mu.Lock()
			if auth.ID == authA.ID {
				callsA++
				n := callsA
				mu.Unlock()
				// Call 1 binds the session; call 2 closes the gate; call 3 succeeds as probe.
				if n == 2 {
					return cliproxyexecutor.Response{}, overloadErr
				}
				return cliproxyexecutor.Response{Payload: []byte(`{"auth":"` + auth.ID + `"}`)}, nil
			}
			callsB++
			mu.Unlock()
			return cliproxyexecutor.Response{Payload: []byte(`{"auth":"` + auth.ID + `"}`)}, nil
		},
	})

	req := cliproxyexecutor.Request{Model: model, Payload: []byte(`{"prompt_cache_key":"strict-sess-1"}`)}
	opts := cliproxyexecutor.Options{
		Headers:  http.Header{"Session_id": []string{"strict-sess-1"}},
		Metadata: map[string]any{cliproxyexecutor.RequestedModelMetadataKey: model},
	}

	// Turn 1 binds strict-sess-1 to authA.
	resp1, err1 := m.Execute(WithOutageHold(context.Background()), []string{"antigravity"}, req, opts)
	if err1 != nil || ojson.GetBytesNoCopy(resp1.Payload, "auth").String() != authA.ID {
		t.Fatalf("turn 1 = (%s, %v), want %s", string(resp1.Payload), err1, authA.ID)
	}

	// Turn 2 hits overload on authA, falls back from closed-gate avoidance to strict-bound authA, waits out the probe, and succeeds on authA without moving to authB.
	resp2, err2 := m.Execute(WithOutageHold(context.Background()), []string{"antigravity"}, req, opts)
	if err2 != nil || ojson.GetBytesNoCopy(resp2.Payload, "auth").String() != authA.ID {
		t.Fatalf("turn 2 = (%s, %v), want %s", string(resp2.Payload), err2, authA.ID)
	}
	mu.Lock()
	gotA, gotB := callsA, callsB
	mu.Unlock()
	if gotA != 3 || gotB != 0 {
		t.Fatalf("calls = authA:%d authB:%d, want authA:3 authB:0", gotA, gotB)
	}
}

func TestOutageHoldConfigHotReload(t *testing.T) {
	restore := SetOutageGateTimingForTest(time.Hour, time.Hour)
	defer restore()

	m := NewManager(nil, nil, nil)
	ctx := WithSkipPersist(context.Background())
	const model = "gpt-6.2-sol-hot-reload"

	authA, errA := m.Register(ctx, &Auth{ID: "codex-reload-a", Provider: "codex", Status: StatusActive})
	if errA != nil {
		t.Fatalf("register a: %v", errA)
	}
	registry.GetGlobalRegistry().RegisterClient(authA.ID, authA.Provider, []*registry.ModelInfo{{ID: model}})
	t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(authA.ID) })

	overloadErr := outageTestError{status: http.StatusServiceUnavailable, msg: "server_is_overloaded"}
	hitA := make(chan struct{}, 1)
	m.RegisterExecutor(&outageStatsTestExecutor{
		provider: "codex",
		execute: func(_ context.Context, _ *Auth, _ cliproxyexecutor.Request, _ cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
			select {
			case hitA <- struct{}{}:
			default:
			}
			return cliproxyexecutor.Response{}, overloadErr
		},
	})

	// 1. Hot-reloading disabled-providers: ["codex"] clears the active gate and wakes the waiter immediately.
	reqCtx, cancel := context.WithTimeout(WithOutageHold(context.Background()), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := m.Execute(reqCtx, []string{"codex"}, cliproxyexecutor.Request{Model: model, Payload: []byte(`{}`)}, cliproxyexecutor.Options{
			Metadata: map[string]any{cliproxyexecutor.RequestedModelMetadataKey: model},
		})
		done <- err
	}()

	<-hitA
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if views := m.OutageBackoffs(time.Now()); len(views) == 1 && views[0].Waiting == 1 {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}

	startReload := time.Now()
	m.SetConfig(&internalconfig.Config{
		Routing: internalconfig.RoutingConfig{
			OutageHold: internalconfig.OutageHoldConfig{
				DisabledProviders: []string{"codex"},
			},
		},
	})
	err := <-done
	if err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("after hot-reloading disabled-providers err = %v, want immediate upstream overload error", err)
	}
	if elapsed := time.Since(startReload); elapsed >= time.Second {
		t.Fatalf("hot-reload wakeup took %s, want immediate", elapsed)
	}
	if views := m.OutageBackoffs(time.Now()); len(views) != 0 {
		t.Fatalf("after hot-reloading disabled-providers backoffs = %+v, want none", views)
	}

	// 2. Lowering max-backoff clamps existing gates immediately.
	restoreSmall := SetOutageGateTimingForTest(time.Second, 5*time.Minute)
	defer restoreSmall()
	m.SetConfig(&internalconfig.Config{})
	gates := m.outageGates()
	gates.mu.Lock()
	g := gates.gate(authA.ID + "\x00" + model)
	g.interval = 5 * time.Minute
	g.nextAt = time.Now().Add(5 * time.Minute)
	gates.mu.Unlock()

	m.SetConfig(&internalconfig.Config{
		Routing: internalconfig.RoutingConfig{
			OutageHold: internalconfig.OutageHoldConfig{
				MaxBackoff: "15s",
			},
		},
	})
	gates.mu.Lock()
	gotInterval := gates.gate(authA.ID + "\x00" + model).interval
	gotUntil := time.Until(gates.gate(authA.ID + "\x00" + model).nextAt)
	gates.mu.Unlock()
	if gotInterval != 15*time.Second || gotUntil > 16*time.Second {
		t.Fatalf("clamped gate = interval:%s until:%s, want <= 15s", gotInterval, gotUntil)
	}
}
