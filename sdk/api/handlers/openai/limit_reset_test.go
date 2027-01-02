package openai

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/MoeForge/moego/ojson"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/interfaces"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/api/handlers"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	sdkconfig "github.com/router-for-me/CLIProxyAPI/v8/sdk/config"
)

func codexCooldownMessage() *interfaces.ErrorMessage {
	return &interfaces.ErrorMessage{
		StatusCode: http.StatusTooManyRequests,
		Error:      coreauth.NewModelCooldownError("gpt-6.1-sol", "codex", 90*time.Minute),
	}
}

func TestResponsesWriteErrorResponseAnswersAUsageLimit(t *testing.T) {
	gin.SetMode(gin.TestMode)
	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	h := NewOpenAIResponsesAPIHandler(handlers.NewBaseAPIHandlers(&sdkconfig.SDKConfig{}, nil))

	h.WriteErrorResponse(c, codexCooldownMessage())

	body := recorder.Body.Bytes()
	if recorder.Code != http.StatusTooManyRequests || ojson.GetBytes(body, "error.type").String() != "usage_limit_reached" {
		t.Fatalf("status = %d, body = %s", recorder.Code, body)
	}
	if got := ojson.GetBytes(body, "error.resets_in_seconds").Int(); got != 5400 {
		t.Fatalf("resets_in_seconds = %d, want 5400", got)
	}
	resetsAt := ojson.GetBytes(body, "error.resets_at").String()
	if recorder.Header().Get("X-Codex-Primary-Used-Percent") != "100" || recorder.Header().Get("X-Codex-Primary-Reset-At") != resetsAt {
		t.Fatalf("headers = %v, want a full primary window resetting at %s", recorder.Header(), resetsAt)
	}
}

func TestResponsesWriteErrorResponseKeepsOtherErrors(t *testing.T) {
	gin.SetMode(gin.TestMode)
	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	h := NewOpenAIResponsesAPIHandler(handlers.NewBaseAPIHandlers(&sdkconfig.SDKConfig{}, nil))

	h.WriteErrorResponse(c, &interfaces.ErrorMessage{StatusCode: http.StatusBadGateway, Error: errors.New("upstream broke")})

	if recorder.Code != http.StatusBadGateway || recorder.Header().Get("X-Codex-Primary-Used-Percent") != "" {
		t.Fatalf("status = %d, headers = %v", recorder.Code, recorder.Header())
	}
}

func TestResponsesWebsocketAnswersAUsageLimit(t *testing.T) {
	manager := coreauth.NewManager(nil, nil, nil)
	msg := codexCooldownMessage()
	msg.Error = manager.TrackRecovery(msg.Error, []string{"codex"}, "gpt-6.1-sol")
	marker := coreauth.RecoveryMarker(msg.Error)
	if marker == "" {
		t.Fatal("missing websocket recovery ticket")
	}
	h := NewOpenAIResponsesAPIHandler(handlers.NewBaseAPIHandlers(&sdkconfig.SDKConfig{}, manager))
	serverErrCh := make(chan error, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := responsesWebsocketUpgrader.Upgrade(w, r, nil)
		if err != nil {
			serverErrCh <- err
			return
		}
		_, _, errWrite := h.writeResponsesWebsocketTerminalError(newResponsesWebsocketWriter(conn), nil, msg, nil)
		if !errors.Is(errWrite, websocket.ErrCloseSent) {
			serverErrCh <- errWrite
			return
		}
		serverErrCh <- nil
	}))
	defer server.Close()

	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http"), nil)
	if err != nil {
		t.Fatalf("dial websocket: %v", err)
	}
	defer func() { _ = conn.Close() }()
	_, payload, err := conn.ReadMessage()
	if err != nil {
		t.Fatalf("read websocket message: %v", err)
	}
	if errServer := <-serverErrCh; errServer != nil {
		t.Fatalf("server: %v", errServer)
	}

	// Codex reads this event as a 429 response: the error is its body, the
	// headers its rate-limit snapshot.
	if ojson.GetBytes(payload, "type").String() != "error" || ojson.GetBytes(payload, "status").Int() != http.StatusTooManyRequests {
		t.Fatalf("payload = %s", payload)
	}
	if ojson.GetBytes(payload, "error.type").String() != "usage_limit_reached" {
		t.Fatalf("payload = %s", payload)
	}
	if !strings.Contains(ojson.GetBytes(payload, "error.message").String(), marker) {
		t.Fatalf("websocket lost marker: %s", payload)
	}
	resetsAt := strconv.FormatInt(ojson.GetBytes(payload, "error.resets_at").Int(), 10)
	if ojson.GetBytes(payload, "headers.X-Codex-Primary-Used-Percent").String() != "100" ||
		ojson.GetBytes(payload, "headers.X-Codex-Primary-Reset-At").String() != resetsAt {
		t.Fatalf("payload = %s, want a full primary window resetting at %s", payload, resetsAt)
	}
}

func TestResponsesWriteErrorResponseAnswersAPacedRequestWithItsTurn(t *testing.T) {
	gin.SetMode(gin.TestMode)
	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	h := NewOpenAIResponsesAPIHandler(handlers.NewBaseAPIHandlers(&sdkconfig.SDKConfig{}, nil))

	h.WriteErrorResponse(c, &interfaces.ErrorMessage{StatusCode: http.StatusTooManyRequests, Error: coreauth.NewCodexPacedError(83500*time.Millisecond, false)})

	// A plain 429 with Retry-After: Codex sleeps until then and retries.
	body := recorder.Body.Bytes()
	if recorder.Code != http.StatusTooManyRequests || recorder.Header().Get("Retry-After") != "84" {
		t.Fatalf("status = %d, Retry-After = %q, body = %s", recorder.Code, recorder.Header().Get("Retry-After"), body)
	}
	if ojson.GetBytes(body, "error.type").String() == "usage_limit_reached" || recorder.Header().Get("X-Codex-Primary-Used-Percent") != "" {
		t.Fatalf("a paced request was answered as a usage limit: %s", body)
	}
}

func TestResponsesWriteErrorResponseTellsAnExhaustedRetryTheReset(t *testing.T) {
	gin.SetMode(gin.TestMode)
	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	h := NewOpenAIResponsesAPIHandler(handlers.NewBaseAPIHandlers(&sdkconfig.SDKConfig{}, nil))

	h.WriteErrorResponse(c, &interfaces.ErrorMessage{StatusCode: http.StatusTooManyRequests, Error: coreauth.NewCodexPacedError(3*time.Minute, true)})

	body := recorder.Body.Bytes()
	if ojson.GetBytes(body, "error.type").String() != "usage_limit_reached" || ojson.GetBytes(body, "error.resets_in_seconds").Int() != 180 {
		t.Fatalf("status = %d, body = %s; want a usage limit resetting in 180s", recorder.Code, body)
	}
}

func TestResponsesLimitPreservesRecoveryMarker(t *testing.T) {
	manager := coreauth.NewManager(nil, nil, nil)
	msg := codexCooldownMessage()
	msg.Error = manager.TrackRecovery(msg.Error, []string{"codex"}, "gpt-6.1-sol")
	marker := coreauth.RecoveryMarker(msg.Error)
	if marker == "" {
		t.Fatal("missing recovery ticket")
	}
	h := NewOpenAIResponsesAPIHandler(handlers.NewBaseAPIHandlers(&sdkconfig.SDKConfig{}, manager))
	detail, _, ok := h.codexLimit(msg)
	if !ok || !strings.Contains(detail.Message, marker) {
		t.Fatalf("marker lost from quota response: %+v", detail)
	}
	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	h.WriteErrorResponse(c, msg)
	if !strings.Contains(ojson.GetBytes(recorder.Body.Bytes(), "error.message").String(), marker) {
		t.Fatalf("marker lost from HTTP: %s", recorder.Body.String())
	}
}

func TestResponsesWriteErrorResponseHonorsCooldownStatusCodeOverride(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cfg := &sdkconfig.SDKConfig{CooldownStatusCode: 529}
	h := NewOpenAIResponsesAPIHandler(handlers.NewBaseAPIHandlers(cfg, nil))

	t.Run("long cooldown honors override instead of 429 usage_limit_reached", func(t *testing.T) {
		recorder := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(recorder)
		h.WriteErrorResponse(c, codexCooldownMessage())

		if recorder.Code != 529 {
			t.Fatalf("status = %d, want 529; body = %s", recorder.Code, recorder.Body.String())
		}
		if got := ojson.GetBytes(recorder.Body.Bytes(), "error.type").String(); got == "usage_limit_reached" {
			t.Fatalf("override dropped into usage_limit_reached rewrite: %s", recorder.Body.String())
		}
		if got := recorder.Header().Get("X-Codex-Primary-Used-Percent"); got != "" {
			t.Fatalf("unexpected Codex limit header %q when cooldown status code is overridden", got)
		}
	})

	t.Run("short cooldown honors override instead of 429 codexRetry", func(t *testing.T) {
		recorder := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(recorder)
		h.WriteErrorResponse(c, &interfaces.ErrorMessage{
			StatusCode: http.StatusTooManyRequests,
			Error:      coreauth.NewModelCooldownError("gpt-6.1-sol", "codex", 30*time.Second),
		})

		if recorder.Code != 529 {
			t.Fatalf("status = %d, want 529; body = %s", recorder.Code, recorder.Body.String())
		}
	})

	t.Run("paced non-cooldown request still answers with 429 Retry-After", func(t *testing.T) {
		recorder := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(recorder)
		h.WriteErrorResponse(c, &interfaces.ErrorMessage{
			StatusCode: http.StatusTooManyRequests,
			Error:      coreauth.NewCodexPacedError(45*time.Second, false),
		})

		if recorder.Code != http.StatusTooManyRequests || recorder.Header().Get("Retry-After") != "45" {
			t.Fatalf("status = %d, Retry-After = %q, want 429 and 45", recorder.Code, recorder.Header().Get("Retry-After"))
		}
	})
}
