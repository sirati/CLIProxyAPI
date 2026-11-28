package auth

import (
	"context"
	"errors"
	"net/http"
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
