package auth

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/MoeForge/moego/ojson"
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
	// Doubling up to five minutes, one probe at a time, the oldest request first.
	for _, want := range []time.Duration{2, 4, 8, 16, 32, 64, 128, 256, 300, 300} {
		if next := s.admit(key, b, now); next.dispatch {
			t.Fatalf("a newer request got ahead of the waiting one: %+v", next)
		}
		if next := s.admit(key, a, now); next.dispatch || next.wait != interval {
			t.Fatalf("before the wait: %+v, want to wait %s", next, interval)
		}
		now = now.Add(interval)
		if next := s.admit(key, a, now); !next.dispatch || !next.probe {
			t.Fatalf("after the wait: %+v, want the probe", next)
		}
		if next := s.admit(key, b, now); next.dispatch {
			t.Fatalf("a second request went out while the probe is out: %+v", next)
		}
		interval, _ = s.failed(key, a, true, now)
		if interval != want*time.Second {
			t.Fatalf("refused probe: wait %s, want %s", interval, want*time.Second)
		}
	}
	// Each answered probe halves the wait; below a second the gate opens.
	for _, want := range []time.Duration{150 * time.Second, 75 * time.Second, 37500 * time.Millisecond, 18750 * time.Millisecond, 9375 * time.Millisecond, 4687500 * time.Microsecond, 2343750 * time.Microsecond, 1171875 * time.Microsecond, 0} {
		now = now.Add(interval)
		if next := s.admit(key, a, now); !next.dispatch || !next.probe {
			t.Fatalf("after the wait: %+v, want the probe", next)
		}
		interval, _ = s.answered(key, true, now)
		if interval != want {
			t.Fatalf("answered probe: wait %s, want %s", interval, want)
		}
		s.failed(key, a, false, now) // put a back in line for the next round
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

// A held request to a Codex account waits out overloads at the outage gate
// and still goes through the account's 429 pacer.
func TestPacedHoldsACodexRequestThroughOverloads(t *testing.T) {
	restore := SetOutageGateTimingForTest(time.Millisecond, 4*time.Millisecond)
	defer restore()
	m := NewManager(nil, nil, nil)
	auth := &Auth{ID: "paced-codex-auth", Provider: "codex", Status: StatusActive}
	opts := cliproxyexecutor.Options{Metadata: map[string]any{cliproxyexecutor.RequestedModelMetadataKey: "gpt-6.1-sol"}}
	calls := 0
	dispatch := func(context.Context) (string, error) {
		calls++
		if calls <= 3 {
			return "", outageTestError{http.StatusServiceUnavailable, `{"error":{"type":"service_unavailable_error","code":"server_is_overloaded","message":"Our servers are currently overloaded. Please try again later."}}`}
		}
		return "answer", nil
	}

	out, err := paced(m, WithOutageHold(context.Background()), auth, opts, dispatch)
	if err != nil || out != "answer" || calls != 4 {
		t.Fatalf("out = %q err = %v after %d calls, want the answer after 4", out, err, calls)
	}

	// Only the probes of the closed gate are marked, so executors skip their
	// own quick retries for them and nothing else.
	calls = 0
	var probes []bool
	marked := func(ctx context.Context) (string, error) {
		probes = append(probes, IsOutageProbe(ctx))
		return dispatch(ctx)
	}
	if out, err := paced(m, WithOutageHold(context.Background()), auth, opts, marked); err != nil || out != "answer" {
		t.Fatalf("out = %q err = %v, want the answer", out, err)
	}
	if want := []bool{false, true, true, true}; len(probes) != len(want) || probes[0] || !probes[1] || !probes[2] || !probes[3] {
		t.Fatalf("probe marks = %v, want %v", probes, want)
	}

	calls = 0
	if _, err := paced(m, context.Background(), auth, opts, dispatch); err == nil || calls != 1 {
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
		ID:       "codex-outage-stats",
		Provider: "codex",
		Status:   StatusActive,
	})
	if errRegister != nil {
		t.Fatalf("register: %v", errRegister)
	}
	const model = "gpt-6.2-sol"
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
		provider: "codex",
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
	streamRes, errExec := m.ExecuteStream(WithOutageHold(context.Background()), []string{"codex"}, req, opts)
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
