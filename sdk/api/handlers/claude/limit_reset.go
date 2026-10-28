package claude

import (
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/interfaces"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/api/handlers"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// claudeLimitError is a Claude error body. Its field order is part of the
// format: clients match the text `{"type":"error","error":{"type":...`.
type claudeLimitError struct {
	Type  string                 `json:"type"`
	Error claudeLimitErrorDetail `json:"error"`
}

type claudeLimitErrorDetail struct {
	Type    string `json:"type"`
	Message string `json:"message"`
}

// writeLimitResponse answers exhausted Claude credentials so that clients
// learn when to resume. Claude Code reads Anthropic's rate-limit headers only
// from a subscription or gateway login, so through a base URL the reset has to
// travel in the message: a 503 the client does not retry, carrying a wrapped
// 429 and "(reset after 5h 59m 30s)", which T3 Code turns into a timed resume.
func (h *ClaudeCodeAPIHandler) writeLimitResponse(c *gin.Context, msg *interfaces.ErrorMessage) bool {
	// The pool-wide resume response requires a manager that owns that pool.
	if h == nil || h.BaseAPIHandler == nil || h.AuthManager == nil {
		return false
	}
	rawStatus := http.StatusInternalServerError
	var errCause error
	if msg != nil {
		if msg.StatusCode > 0 {
			rawStatus = msg.StatusCode
		}
		errCause = msg.Error
	}
	// Honor an explicit routing.cooldown.status-code override (e.g. 529 overloaded_error).
	if _, statusOverridden := h.ResolveCooldownStatusCode(rawStatus, errCause); statusOverridden {
		return false
	}
	reset, answer := h.LimitReset(msg, "claude")
	if answer != handlers.LimitReached {
		return false
	}
	reset = reset.Round(time.Second)
	upstream, _ := json.Marshal(claudeLimitError{Type: "error", Error: claudeLimitErrorDetail{
		Type:    "rate_limit_error",
		Message: "Every Claude credential is rate limited or out of quota.",
	}})
	hours, minutes, seconds := int(reset.Hours()), int(reset.Minutes())%60, int(reset.Seconds())%60
	body, _ := json.Marshal(claudeLimitError{Type: "error", Error: claudeLimitErrorDetail{
		Type:    "rate_limit_error",
		Message: fmt.Sprintf("[cliproxy] [429]: %s (reset after %dh %dm %ds)", upstream, hours, minutes, seconds) + coreauth.RecoveryMarker(msg.Error),
	}})

	appendClaudeAPIResponse(c, body)
	// Clients that do read Anthropic's headers also get the synthesized
	// anthropic-ratelimit-unified-* window, under the usual passthrough rules.
	// Retry-After stays the pool-wide reset written below.
	if msg.Addon != nil && handlers.PassthroughHeadersEnabled(h.CurrentConfig()) {
		for key, values := range msg.Addon {
			if len(values) == 0 || handlers.IsCPAReservedResponseHeader(key) || http.CanonicalHeaderKey(key) == "Retry-After" {
				continue
			}
			c.Writer.Header().Del(key)
			for _, value := range values {
				c.Writer.Header().Add(key, value)
			}
		}
	}
	c.Header("Content-Type", "application/json")
	c.Header("Retry-After", strconv.Itoa(int(reset.Seconds())))
	c.Header("x-should-retry", "false")
	c.Status(http.StatusServiceUnavailable)
	_, _ = c.Writer.Write(body)
	return true
}
