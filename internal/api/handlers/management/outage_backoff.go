package management

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
)

// GetOutageBackoffs lists the credentials and models whose held requests are
// waiting out an upstream outage, for a live view in the panel.
func (h *Handler) GetOutageBackoffs(c *gin.Context) {
	if h.authManager == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "core auth manager unavailable"})
		return
	}
	now := time.Now()
	c.JSON(http.StatusOK, gin.H{
		"observed_at": now.UTC().Format(time.RFC3339Nano),
		"backoffs":    h.authManager.OutageBackoffs(now),
	})
}

// ResetOutageBackoffs clears active outage backoff gates and wakes waiting
// requests. Optional auth_index and model filters may be supplied via query
// parameters or a JSON request body; omitting both clears all active gates.
func (h *Handler) ResetOutageBackoffs(c *gin.Context) {
	if h.authManager == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "core auth manager unavailable"})
		return
	}
	authIndex := strings.TrimSpace(c.Query("auth_index"))
	model := strings.TrimSpace(c.Query("model"))
	if c.Request != nil && c.Request.Body != nil {
		rawBody, errRead := io.ReadAll(io.LimitReader(c.Request.Body, 1<<20))
		if errRead != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "failed to read request body"})
			return
		}
		if len(bytes.TrimSpace(rawBody)) > 0 {
			var req struct {
				AuthIndex string `json:"auth_index"`
				Model     string `json:"model"`
			}
			if errUnmarshal := json.Unmarshal(rawBody, &req); errUnmarshal != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body"})
				return
			}
			if authIndex == "" {
				authIndex = strings.TrimSpace(req.AuthIndex)
			}
			if model == "" {
				model = strings.TrimSpace(req.Model)
			}
		}
	}

	var authID string
	if authIndex != "" {
		auth := h.authByIndex(authIndex)
		if auth == nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "auth not found"})
			return
		}
		authID = auth.ID
		authIndex = auth.EnsureIndex()
	}

	cleared := h.authManager.ResetOutageBackoffs(authID, model)
	resp := gin.H{
		"status":  "ok",
		"cleared": cleared,
	}
	if authIndex != "" {
		resp["auth_index"] = authIndex
	}
	if model != "" {
		resp["model"] = model
	}
	c.JSON(http.StatusOK, resp)
}
