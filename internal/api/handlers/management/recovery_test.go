package management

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
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/handoff"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestRecoveryPollingAndSSE(t *testing.T) {
	gin.SetMode(gin.TestMode)
	m := coreauth.NewManager(nil, nil, nil)
	const model = "management-recovery-model"
	a := &coreauth.Auth{
		ID:       "recovery-management.json",
		Provider: "claude",
		Status:   coreauth.StatusActive,
		Metadata: map[string]any{"use_once": true, "use_once_retired": "stopped"},
		Quota: coreauth.QuotaState{
			Signals: map[string]string{
				"Anthropic-Ratelimit-Unified-5h-Status":      "allowed",
				"Anthropic-Ratelimit-Unified-5h-Utilization": "0.10",
				"Anthropic-Ratelimit-Unified-7d-Status":      "allowed",
				"Anthropic-Ratelimit-Unified-7d-Utilization": "0.20",
			},
		},
	}
	if _, err := m.Register(context.Background(), a); err != nil {
		t.Fatal(err)
	}
	registry.GetGlobalRegistry().RegisterClient(a.ID, "claude", []*registry.ModelInfo{{ID: model}})
	t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(a.ID) })
	err := m.TrackRecovery(&coreauth.Error{Code: "auth_unavailable", HTTPStatus: 503, Message: "unavailable"}, []string{"claude"}, model)
	id := strings.TrimSuffix(strings.TrimPrefix(coreauth.RecoveryMarker(err), " [cliproxy-recovery:"), "]")
	cfg := &config.Config{Routing: config.RoutingConfig{RecoveryNotifications: true}}
	h := NewHandlerWithoutConfigFilePath(cfg, m)
	router := gin.New()
	router.GET("/recovery/:id", h.GetRecovery)
	poll := httptest.NewRecorder()
	router.ServeHTTP(poll, httptest.NewRequest("GET", "/recovery/"+id, nil))
	if poll.Code != 200 || !strings.Contains(poll.Body.String(), `"state":"waiting"`) || !strings.Contains(poll.Body.String(), `"budget_confirmed":false`) {
		t.Fatalf("poll: %d %s", poll.Code, poll.Body.String())
	}
	server := httptest.NewServer(router)
	defer server.Close()
	resp, errGet := http.Get(server.URL + "/recovery/" + id + "?watch=true")
	if errGet != nil {
		t.Fatal(errGet)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("headers: %v", resp.Header)
	}
	scanner := bufio.NewScanner(resp.Body)
	readEvent := func() string {
		t.Helper()
		event := ""
		for scanner.Scan() {
			line := scanner.Text()
			if strings.HasPrefix(line, "event: ") {
				event = strings.TrimPrefix(line, "event: ")
			}
			if line == "" {
				return event
			}
		}
		t.Fatalf("stream closed before event: %v", scanner.Err())
		return ""
	}
	if event := readEvent(); event != "waiting" {
		t.Fatalf("initial event=%s", event)
	}
	// Release after subscription. No clock sleeps or model retries are needed.
	if _, _, errModify := m.Modify(context.Background(), a.ID, 0, func(current *coreauth.Auth) error { delete(current.Metadata, "use_once_retired"); return nil }); errModify != nil {
		t.Fatal(errModify)
	}
	if event := readEvent(); event != "available" {
		t.Fatalf("recovery event=%s", event)
	}
	// A reconnect after recovery immediately returns the current state with budget_confirmed=true.
	poll = httptest.NewRecorder()
	router.ServeHTTP(poll, httptest.NewRequest("GET", "/recovery/"+id+"?watch=true", nil))
	if !strings.Contains(poll.Body.String(), "event: available") || !strings.Contains(poll.Body.String(), `"budget_confirmed":true`) {
		t.Fatalf("reconnect: %s", poll.Body.String())
	}
	for _, tc := range []struct {
		enabled bool
		id      string
	}{{true, "unknown"}, {false, id}} {
		cfg.Routing.RecoveryNotifications = tc.enabled
		h.SetConfig(cfg)
		poll = httptest.NewRecorder()
		router.ServeHTTP(poll, httptest.NewRequest("GET", "/recovery/"+tc.id, nil))
		if poll.Code != 404 {
			t.Fatalf("disabled/unknown: %d", poll.Code)
		}
	}
	// Ensure JSON status never discloses credentials or provider account identity.
	status, _ := m.Recovery(id, time.Now())
	encoded, _ := json.Marshal(status)
	if strings.Contains(string(encoded), a.ID) {
		t.Fatal("credential identity leaked")
	}
}

func TestGetRecoveryWatchExitsOnHandoffFreeze(t *testing.T) {
	gin.SetMode(gin.TestMode)
	handoff.Unfreeze()
	t.Cleanup(handoff.Unfreeze)

	m := coreauth.NewManager(nil, nil, nil)
	const model = "management-recovery-freeze-model"
	a := &coreauth.Auth{
		ID:       "recovery-freeze.json",
		Provider: "claude",
		Status:   coreauth.StatusActive,
		Metadata: map[string]any{"use_once": true, "use_once_retired": "stopped"},
	}
	if _, err := m.Register(context.Background(), a); err != nil {
		t.Fatal(err)
	}
	registry.GetGlobalRegistry().RegisterClient(a.ID, "claude", []*registry.ModelInfo{{ID: model}})
	t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(a.ID) })

	errTrack := m.TrackRecovery(&coreauth.Error{Code: "auth_unavailable", HTTPStatus: 503, Message: "unavailable"}, []string{"claude"}, model)
	id := strings.TrimSuffix(strings.TrimPrefix(coreauth.RecoveryMarker(errTrack), " [cliproxy-recovery:"), "]")
	cfg := &config.Config{Routing: config.RoutingConfig{RecoveryNotifications: true}}
	h := NewHandlerWithoutConfigFilePath(cfg, m)
	router := gin.New()
	router.GET("/recovery/:id", h.GetRecovery)

	srv := httptest.NewServer(router)
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, errReq := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/recovery/"+id+"?watch=true", nil)
	if errReq != nil {
		t.Fatal(errReq)
	}
	resp, errDo := http.DefaultClient.Do(req)
	if errDo != nil {
		t.Fatalf("recovery watch SSE connect: %v", errDo)
	}
	defer func() { _ = resp.Body.Close() }()

	reader := bufio.NewReader(resp.Body)
	var gotInitial bool
	for {
		line, errRead := reader.ReadString('\n')
		if errRead != nil {
			t.Fatalf("read initial recovery SSE: %v", errRead)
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
		t.Fatal("recovery SSE stream did not exit promptly after handoff.Freeze")
	}

	frozenCtx, marker := handoff.WithRequestMarker(context.Background())
	rec := httptest.NewRecorder()
	frozenReq := httptest.NewRequest(http.MethodGet, "/recovery/"+id+"?watch=true", nil).WithContext(frozenCtx)
	router.ServeHTTP(rec, frozenReq)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("frozen recovery watch status = %d, want 503", rec.Code)
	}
	if !marker.HitFrozen() {
		t.Fatal("expected frozen recovery watch request to mark RequestMarker.HitFrozen()")
	}
}
