package openai

import (
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/interfaces"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/api/handlers"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// Exhausted Codex credentials are answered the way the ChatGPT backend
// answers an exhausted account: a 429 usage_limit_reached with the reset, and
// x-codex-primary-* headers marking a full window. Codex then stops without
// retrying and reports the reset to its client, where T3 Code schedules the
// resume.

type codexLimitBody struct {
	Error codexLimitDetail `json:"error"`
}

type codexLimitDetail struct {
	Type            string `json:"type"`
	Message         string `json:"message"`
	ResetsAt        int64  `json:"resets_at"`
	ResetsInSeconds int64  `json:"resets_in_seconds"`
}

func (h *OpenAIResponsesAPIHandler) codexLimit(msg *interfaces.ErrorMessage) (codexLimitDetail, http.Header, bool) {
	if h == nil {
		return codexLimitDetail{}, nil, false
	}
	reset, answer := h.LimitReset(msg, "codex")
	if answer != handlers.LimitReached {
		return codexLimitDetail{}, nil, false
	}
	seconds := int64(reset.Round(time.Second).Seconds())
	resetsAt := time.Now().Unix() + seconds
	detail := codexLimitDetail{
		Type:            "usage_limit_reached",
		Message:         "Every Codex credential has reached its usage limit." + coreauth.RecoveryMarker(msg.Error),
		ResetsAt:        resetsAt,
		ResetsInSeconds: seconds,
	}
	headers := http.Header{}
	headers.Set("Content-Type", "application/json")
	headers.Set("Retry-After", strconv.FormatInt(seconds, 10))
	headers.Set("X-Codex-Primary-Used-Percent", "100")
	headers.Set("X-Codex-Primary-Window-Minutes", "300")
	headers.Set("X-Codex-Primary-Reset-At", strconv.FormatInt(resetsAt, 10))
	return detail, headers, true
}

// codexRetry answers a request the account is pacing, or one whose credentials
// free up within a minute, with a plain 429 and the wait: Codex sleeps exactly
// that long and retries, without failing the turn. Once a paced client has
// retried often enough that its own retries could run out, the wait is
// answered as a usage limit instead (codexLimit), which hands the resume to
// T3 Code.
func (h *OpenAIResponsesAPIHandler) codexRetry(msg *interfaces.ErrorMessage) (map[string]any, http.Header, bool) {
	if h == nil || msg == nil {
		return nil, nil, false
	}
	after, exhausted, paced := coreauth.CodexRetryAfter(msg.Error)
	if paced && exhausted {
		return nil, nil, false
	}
	if !paced {
		reset, answer := h.LimitReset(msg, "codex")
		if answer != handlers.RetrySoon {
			return nil, nil, false
		}
		after = reset
	}
	seconds := int64(math.Ceil(after.Seconds()))
	detail := map[string]any{
		"type":    "rate_limit_exceeded",
		"code":    "rate_limit_exceeded",
		"message": fmt.Sprintf("The Codex account is pacing requests; retry in %ds.", seconds) + coreauth.RecoveryMarker(msg.Error),
	}
	headers := http.Header{}
	headers.Set("Content-Type", "application/json")
	headers.Set("Retry-After", strconv.FormatInt(seconds, 10))
	return detail, headers, true
}

// mergeCodexLimitBody preserves upstream fields (such as plan_type) when msg
// already carries a usage_limit_reached JSON envelope, while updating its reset
// fields to the reconciled pool deadline.
func mergeCodexLimitBody(msg *interfaces.ErrorMessage, detail codexLimitDetail) []byte {
	var candidates [][]byte
	if msg != nil {
		if len(msg.Body) > 0 {
			candidates = append(candidates, msg.Body)
		}
		if msg.Error != nil {
			if raw := strings.TrimSpace(msg.Error.Error()); raw != "" {
				candidates = append(candidates, []byte(raw))
			}
		}
	}
	for _, raw := range candidates {
		if !ojson.ValidBytes(raw) {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(ojson.GetBytes(raw, "error.type").String()), "usage_limit_reached") {
			continue
		}
		doc := ojson.NewDoc(raw)
		if errSet := doc.Set("error.resets_at", detail.ResetsAt); errSet != nil {
			continue
		}
		if errSet := doc.Set("error.resets_in_seconds", detail.ResetsInSeconds); errSet != nil {
			continue
		}
		if marker := coreauth.RecoveryMarker(msg.Error); marker != "" {
			existingMsg := doc.Get("error.message").String()
			if !strings.Contains(existingMsg, marker) {
				_ = doc.Set("error.message", existingMsg+marker)
			}
		}
		return doc.Bytes()
	}
	body, _ := json.Marshal(codexLimitBody{Error: detail})
	return body
}

// mergeCodexLimitWebsocketPayload normalizes an upstream usage_limit_reached
// WebSocket frame (keeping upstream headers, plan_type, and sequence shifts)
// and applies the reconciled pool reset fields and Codex rate-limit headers.
func mergeCodexLimitWebsocketPayload(
	payload []byte,
	errMsg *interfaces.ErrorMessage,
	droppedSeq int64,
	limit codexLimitDetail,
	headers http.Header,
) ([]byte, bool) {
	if len(payload) == 0 || !ojson.ValidBytes(payload) {
		return nil, false
	}
	errType := strings.TrimSpace(ojson.GetBytes(payload, "error.type").String())
	if errType == "" {
		errType = strings.TrimSpace(ojson.GetBytes(payload, "response.error.type").String())
	}
	if !strings.EqualFold(errType, "usage_limit_reached") {
		return nil, false
	}
	normalized, errNorm := normalizeResponsesWebsocketTerminalErrorPayloadWithSeqShift(payload, errMsg, droppedSeq)
	if errNorm != nil || len(normalized) == 0 || !ojson.ValidBytes(normalized) {
		return nil, false
	}
	doc := ojson.NewDoc(normalized)
	if doc.Get("error").IsObject() {
		if errSet := doc.Set("error.resets_at", limit.ResetsAt); errSet != nil {
			return nil, false
		}
		if errSet := doc.Set("error.resets_in_seconds", limit.ResetsInSeconds); errSet != nil {
			return nil, false
		}
		if errMsg != nil {
			if marker := coreauth.RecoveryMarker(errMsg.Error); marker != "" {
				existingMsg := doc.Get("error.message").String()
				if !strings.Contains(existingMsg, marker) {
					_ = doc.Set("error.message", existingMsg+marker)
				}
			}
		}
	}
	if doc.Get("body.error").IsObject() {
		if doc.Get("body.error.resets_at").Exists() {
			_ = doc.Set("body.error.resets_at", limit.ResetsAt)
		}
		if doc.Get("body.error.resets_in_seconds").Exists() {
			_ = doc.Set("body.error.resets_in_seconds", limit.ResetsInSeconds)
		}
	}
	for _, key := range []string{
		"Retry-After",
		"X-Codex-Primary-Used-Percent",
		"X-Codex-Primary-Window-Minutes",
		"X-Codex-Primary-Reset-At",
	} {
		if val := headers.Get(key); val != "" {
			_ = doc.Set("headers."+key, val)
		}
	}
	if retryAfter := headers.Get("Retry-After"); retryAfter != "" {
		if doc.Get("error.headers.retry-after").Exists() {
			_ = doc.Set("error.headers.retry-after", retryAfter)
		}
		if doc.Get("body.headers.retry-after").Exists() {
			_ = doc.Set("body.headers.retry-after", retryAfter)
		}
		if doc.Get("body.error.headers.retry-after").Exists() {
			_ = doc.Set("body.error.headers.retry-after", retryAfter)
		}
	}
	return doc.Bytes(), true
}

// WriteErrorResponse answers a paced request with its turn, exhausted
// credentials with a Codex usage limit, and every other error as the base
// handler does.
func (h *OpenAIResponsesAPIHandler) WriteErrorResponse(c *gin.Context, msg *interfaces.ErrorMessage) {
	rawStatus := http.StatusInternalServerError
	var errCause error
	if msg != nil {
		if msg.StatusCode > 0 {
			rawStatus = msg.StatusCode
		}
		errCause = msg.Error
	}
	// Honor an explicit routing.cooldown.status-code override (e.g. 529)
	// instead of rewriting into a direct 429 Codex limit/retry response.
	if _, statusOverridden := h.ResolveCooldownStatusCode(rawStatus, errCause); !statusOverridden {
		if detail, headers, ok := h.codexRetry(msg); ok {
			body, _ := json.Marshal(map[string]any{"error": detail})
			msg = &interfaces.ErrorMessage{StatusCode: http.StatusTooManyRequests, DirectResponse: true, Body: body, Headers: headers}
		} else if detail, headers, ok := h.codexLimit(msg); ok {
			body := mergeCodexLimitBody(msg, detail)
			msg = &interfaces.ErrorMessage{StatusCode: http.StatusTooManyRequests, DirectResponse: true, Body: body, Headers: headers}
		}
	}
	h.BaseAPIHandler.WriteErrorResponse(c, msg)
}

// writeResponsesWebsocketTerminalError sends a paced request or exhausted
// credentials to the client in the websocket form of the HTTP answer, which a
// quota failure otherwise never shows: the client would reconnect and fail
// again.
func (h *OpenAIResponsesAPIHandler) writeResponsesWebsocketTerminalError(
	writer *responsesWebsocketWriter,
	wsTimelineLog websocketTimelineAppender,
	errMsg *interfaces.ErrorMessage,
	payload []byte,
) ([]byte, bool, error) {
	return h.writeResponsesWebsocketTerminalErrorWithSeqShift(writer, wsTimelineLog, errMsg, payload, 0)
}

func (h *OpenAIResponsesAPIHandler) writeResponsesWebsocketTerminalErrorWithSeqShift(
	writer *responsesWebsocketWriter,
	wsTimelineLog websocketTimelineAppender,
	errMsg *interfaces.ErrorMessage,
	payload []byte,
	droppedSeq int64,
) ([]byte, bool, error) {
	var detail any
	retry, headers, ok := h.codexRetry(errMsg)
	if ok {
		detail = retry
	} else if limit, limitHeaders, isLimit := h.codexLimit(errMsg); isLimit {
		if merged, okMerged := mergeCodexLimitWebsocketPayload(payload, errMsg, droppedSeq, limit, limitHeaders); okMerged {
			wrote, errClose := writer.closeWithPayload(merged)
			if wrote && wsTimelineLog != nil {
				wsTimelineLog.Append("response", merged, time.Now())
			}
			if errClose != nil {
				return merged, wrote, errClose
			}
			return merged, wrote, websocket.ErrCloseSent
		}
		detail, headers = limit, limitHeaders
	} else {
		return writeResponsesWebsocketTerminalErrorWithSeqShift(writer, wsTimelineLog, errMsg, payload, droppedSeq)
	}
	eventHeaders := make(map[string]string, len(headers))
	for key := range headers {
		eventHeaders[key] = headers.Get(key)
	}
	payload, _ = json.Marshal(map[string]any{
		"type":    wsEventTypeError,
		"status":  http.StatusTooManyRequests,
		"error":   detail,
		"headers": eventHeaders,
	})
	wrote, errClose := writer.closeWithPayload(payload)
	if wrote && wsTimelineLog != nil {
		wsTimelineLog.Append("response", payload, time.Now())
	}
	if errClose != nil {
		return payload, wrote, errClose
	}
	return payload, wrote, websocket.ErrCloseSent
}
