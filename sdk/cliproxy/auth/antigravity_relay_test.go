package auth

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/antigravityrelay"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

const relayRejectMessage = "Make sure you use the official Antigravity client, latest supported version 1.5.18."

func enableRelayBlockForTest(t *testing.T) {
	t.Helper()
	antigravityrelay.Configure(antigravityrelay.Settings{Enabled: true, BlockOtherClients: true, SupportedClientVersions: []string{"1.5.18"}})
	t.Cleanup(func() { antigravityrelay.Configure(antigravityrelay.Settings{}) })
}

type relayCountingExecutor struct {
	schedulerProviderTestExecutor
	calls atomic.Int32
}

func (e *relayCountingExecutor) Execute(context.Context, *Auth, cliproxyexecutor.Request, cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	e.calls.Add(1)
	return cliproxyexecutor.Response{Payload: []byte(e.provider)}, nil
}

func (e *relayCountingExecutor) ExecuteStream(context.Context, *Auth, cliproxyexecutor.Request, cliproxyexecutor.Options) (*cliproxyexecutor.StreamResult, error) {
	e.calls.Add(1)
	chunks := make(chan cliproxyexecutor.StreamChunk)
	close(chunks)
	return &cliproxyexecutor.StreamResult{Chunks: chunks}, nil
}

func (e *relayCountingExecutor) CountTokens(context.Context, *Auth, cliproxyexecutor.Request, cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	e.calls.Add(1)
	return cliproxyexecutor.Response{Payload: []byte(e.provider)}, nil
}

func (e *relayCountingExecutor) HttpRequest(context.Context, *Auth, *http.Request) (*http.Response, error) {
	e.calls.Add(1)
	return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
}

func TestAntigravityRelayBlocksOtherClientsButKeepsOtherProviders(t *testing.T) {
	ctx := context.Background()
	manager := NewManager(nil, &RoundRobinSelector{}, nil)
	antigravity := &relayCountingExecutor{schedulerProviderTestExecutor: schedulerProviderTestExecutor{provider: "antigravity"}}
	gemini := &relayCountingExecutor{schedulerProviderTestExecutor: schedulerProviderTestExecutor{provider: "gemini"}}
	manager.RegisterExecutor(antigravity)
	manager.RegisterExecutor(gemini)
	agAuth := &Auth{ID: "relay-block-ag", Provider: "antigravity", Status: StatusActive, Metadata: map[string]any{"access_token": "t"}}
	for _, auth := range []*Auth{agAuth, {ID: "relay-block-gm", Provider: "gemini", Status: StatusActive}} {
		if _, err := manager.Register(ctx, auth); err != nil {
			t.Fatalf("register %s: %v", auth.ID, err)
		}
	}
	registerSchedulerModels(t, "antigravity", "relay-shared-model", "relay-block-ag")
	registerSchedulerModels(t, "gemini", "relay-shared-model", "relay-block-gm")
	registerSchedulerModels(t, "antigravity", "relay-ag-only-model", "relay-block-ag")
	enableRelayBlockForTest(t)

	// A model another provider serves goes there, every time.
	for range 4 {
		resp, err := manager.Execute(ctx, []string{"antigravity", "gemini"}, cliproxyexecutor.Request{Model: "relay-shared-model"}, cliproxyexecutor.Options{})
		if err != nil || string(resp.Payload) != "gemini" {
			t.Fatalf("shared model: %q, %v; want gemini", resp.Payload, err)
		}
	}

	// A model only Antigravity serves fails at once, on every path.
	assertRejected := func(name string, err error) {
		t.Helper()
		var coder interface{ StatusCode() int }
		if err == nil || err.Error() != relayRejectMessage || !errors.As(err, &coder) || coder.StatusCode() != http.StatusForbidden || !IsRequestStopError(err) {
			t.Fatalf("%s: err = %v, want the relay rejection", name, err)
		}
	}
	_, err := manager.Execute(ctx, []string{"antigravity"}, cliproxyexecutor.Request{Model: "relay-ag-only-model"}, cliproxyexecutor.Options{})
	assertRejected("Execute", err)
	_, err = manager.ExecuteStream(ctx, []string{"antigravity"}, cliproxyexecutor.Request{Model: "relay-ag-only-model"}, cliproxyexecutor.Options{})
	assertRejected("ExecuteStream", err)
	_, err = manager.ExecuteCount(ctx, []string{"antigravity"}, cliproxyexecutor.Request{Model: "relay-ag-only-model"}, cliproxyexecutor.Options{})
	assertRejected("ExecuteCount", err)
	req, _ := http.NewRequest(http.MethodPost, "https://cloudcode.invalid/v1internal:fetchAvailableModels", nil)
	_, err = manager.HttpRequest(ctx, agAuth, req)
	assertRejected("HttpRequest", err)
	assertRejected("PrepareHttpRequest", manager.PrepareHttpRequest(ctx, agAuth, req))

	if got := antigravity.calls.Load(); got != 0 {
		t.Fatalf("antigravity executor calls = %d, want 0", got)
	}
	current, _ := manager.GetByID(agAuth.ID)
	if current.LastError != nil || current.Unavailable || len(current.ModelStates) != 0 {
		t.Fatalf("the rejection touched the credential: %+v", current)
	}

	// With the relay off, the same request reaches Antigravity again.
	antigravityrelay.Configure(antigravityrelay.Settings{})
	if _, err = manager.Execute(ctx, []string{"antigravity"}, cliproxyexecutor.Request{Model: "relay-ag-only-model"}, cliproxyexecutor.Options{}); err != nil || antigravity.calls.Load() != 1 {
		t.Fatalf("relay off: err = %v, antigravity calls = %d", err, antigravity.calls.Load())
	}
}

func TestAntigravityRelayLeavesAntigravityOutOfTheRefreshLoop(t *testing.T) {
	ctx := context.Background()
	manager := NewManager(nil, &RoundRobinSelector{}, nil)
	manager.RegisterExecutor(schedulerProviderTestExecutor{provider: "antigravity"})
	manager.RegisterExecutor(schedulerProviderTestExecutor{provider: "codex"})
	expiring := time.Now().Add(10 * time.Minute).Format(time.RFC3339)
	for _, auth := range []*Auth{
		{ID: "relay-refresh-ag", Provider: "antigravity", Metadata: map[string]any{"access_token": "a", "refresh_token": "r", "expired": expiring}},
		{ID: "relay-refresh-codex", Provider: "codex", Metadata: map[string]any{"access_token": "a", "refresh_token": "r", "expired": expiring}},
	} {
		if _, err := manager.Register(ctx, auth); err != nil {
			t.Fatalf("register %s: %v", auth.ID, err)
		}
	}
	scheduled := func() map[string]bool {
		loop := newAuthAutoRefreshLoop(manager, time.Second, 1)
		loop.rebuild(time.Now())
		out := map[string]bool{}
		for id := range loop.index {
			out[id] = true
		}
		return out
	}
	if got := scheduled(); !got["relay-refresh-ag"] || !got["relay-refresh-codex"] {
		t.Fatalf("relay off: scheduled = %v, want both", got)
	}
	enableRelayBlockForTest(t)
	if got := scheduled(); got["relay-refresh-ag"] || !got["relay-refresh-codex"] {
		t.Fatalf("relay on: scheduled = %v, want only codex", got)
	}
}

type relayOutageExecutor struct {
	schedulerProviderTestExecutor
	calls atomic.Int32
}

func (e *relayOutageExecutor) Relay(context.Context, *Auth, RelayRequest) (*http.Response, error) {
	switch e.calls.Add(1) {
	case 1:
		return nil, outageTestError{status: http.StatusServiceUnavailable, msg: "No capacity available"}
	case 2:
		return nil, &netTimeoutError{}
	}
	return &http.Response{StatusCode: http.StatusTooManyRequests, Body: http.NoBody}, nil
}

type netTimeoutError struct{}

func (*netTimeoutError) Error() string   { return "dial tcp: i/o timeout" }
func (*netTimeoutError) Timeout() bool   { return true }
func (*netTimeoutError) Temporary() bool { return true }

func TestManagerRelayHoldsOutagesButNotClientErrors(t *testing.T) {
	t.Cleanup(SetOutageGateTimingForTest(5*time.Millisecond, 20*time.Millisecond))
	ctx := context.Background()
	manager := NewManager(nil, &RoundRobinSelector{}, nil)
	exec := &relayOutageExecutor{schedulerProviderTestExecutor: schedulerProviderTestExecutor{provider: "antigravity"}}
	manager.RegisterExecutor(exec)
	auth := &Auth{ID: "relay-outage-ag", Provider: "antigravity", Status: StatusActive}
	if _, err := manager.Register(ctx, auth); err != nil {
		t.Fatal(err)
	}
	resp, err := manager.Relay(ctx, auth, RelayRequest{Method: http.MethodPost, RPC: "generateContent", Model: "gemini-3-flash"})
	if err != nil || resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("Relay() = %v, %v; want the 429 after two held outages", resp, err)
	}
	if got := exec.calls.Load(); got != 3 {
		t.Fatalf("relay calls = %d, want 3", got)
	}
}

// relayReportingExecutor passes a canned answer on and reports err the way the
// Antigravity executor reports a classified upstream error.
type relayReportingExecutor struct {
	schedulerProviderTestExecutor
	calls atomic.Int32
	err   error
}

func (e *relayReportingExecutor) Relay(ctx context.Context, _ *Auth, req RelayRequest) (*http.Response, error) {
	e.calls.Add(1)
	if e.err != nil && req.ReportFailure != nil {
		req.ReportFailure(ctx, e.err)
	}
	return &http.Response{StatusCode: http.StatusForbidden, Body: http.NoBody}, nil
}

func TestManagerRelayDisablesOnlyOnTerminalReportsAndThenRefusesLocally(t *testing.T) {
	ctx := context.Background()
	manager := NewManager(nil, &RoundRobinSelector{}, nil)
	exec := &relayReportingExecutor{schedulerProviderTestExecutor: schedulerProviderTestExecutor{provider: "antigravity"}}
	manager.RegisterExecutor(exec)
	auth := newTerminalTestAuth("relay-report-ag")
	if _, err := manager.Register(ctx, auth); err != nil {
		t.Fatal(err)
	}
	req := RelayRequest{Method: http.MethodPost, RPC: "generateContent", Model: "gemini-3-flash"}

	// A fingerprint-like 429 or a location refusal is only recorded by the
	// executor; the credential stays as it is.
	exec.err = &Error{HTTPStatus: http.StatusTooManyRequests, Message: "RESOURCE_EXHAUSTED"}
	if _, err := manager.Relay(ctx, auth, req); err != nil {
		t.Fatalf("Relay() error = %v", err)
	}
	if got, _ := manager.GetByID(auth.ID); got.Disabled || hasTerminalAccountSuspension(got) {
		t.Fatalf("a non-terminal report changed the credential: %+v", got)
	}

	exec.err = &Error{
		HTTPStatus: http.StatusForbidden,
		Code:       "tos_violation",
		Message:    "TOS_VIOLATION",
		Metadata:   map[string]string{"terminal_reason": "tos_violation", "tos_appeal_url": "https://support.google.com/appeal", "terminal_trace_id": "trace-7"},
	}
	if _, err := manager.Relay(ctx, auth, req); err != nil {
		t.Fatalf("Relay() error = %v", err)
	}
	got, _ := manager.GetByID(auth.ID)
	if !got.Disabled || got.StatusMessage != "tos_violation" || authMetadataString(got, "terminal_trace_id") != "trace-7" {
		t.Fatalf("terminal report: disabled=%v msg=%q metadata=%v", got.Disabled, got.StatusMessage, got.Metadata)
	}
	if manager.shouldRefresh(got, time.Now()) {
		t.Fatal("a credential suspended through the relay still refreshes in the background")
	}

	calls := exec.calls.Load()
	resp, err := manager.Relay(ctx, auth, req)
	var coder interface{ StatusCode() int }
	if resp != nil || !errors.As(err, &coder) || coder.StatusCode() != http.StatusForbidden || !strings.Contains(err.Error(), "https://support.google.com/appeal") {
		t.Fatalf("Relay() on a suspended credential = %v, %v; want a local 403", resp, err)
	}
	if exec.calls.Load() != calls {
		t.Fatal("the relay contacted the upstream for a suspended credential")
	}
}
