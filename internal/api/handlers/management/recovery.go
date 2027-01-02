package management

import (
	"fmt"
	"net/http"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/handoff"
)

// GetRecovery supports polling and a single long-lived SSE subscription. All
// availability checks are local; waiting never sends a request to a provider.
func (h *Handler) GetRecovery(c *gin.Context) {
	h.mu.Lock()
	cfg := h.cfg.CloneForRuntime()
	h.mu.Unlock()
	if cfg == nil || !cfg.Routing.RecoveryNotifications || cfg.Home.Enabled {
		c.JSON(http.StatusNotFound, gin.H{"error": "recovery notifications disabled"})
		return
	}
	if h.authManager == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "core auth manager unavailable"})
		return
	}
	status, ok := h.authManager.Recovery(c.Param("id"), time.Now())
	if !ok {
		c.JSON(http.StatusNotFound, gin.H{"error": "unknown or expired recovery ID"})
		return
	}
	c.Header("Cache-Control", "no-store")
	if c.Query("watch") != "true" {
		c.JSON(http.StatusOK, status)
		return
	}
	frozenCh := handoff.FrozenCh()
	if handoff.Frozen() {
		_ = handoff.NoteFrozen(c.Request.Context())
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "proxy is restarting"})
		return
	}
	c.Header("Content-Type", "text/event-stream")
	c.Header("X-Accel-Buffering", "no")
	send := func(event string, value any) bool {
		body, err := json.Marshal(value)
		if err != nil {
			return false
		}
		if _, errWrite := fmt.Fprintf(c.Writer, "event: %s\ndata: %s\n\n", event, body); errWrite != nil {
			return false
		}
		c.Writer.Flush()
		return true
	}
	if !send(status.State, status) || (status.State == "available" && status.BudgetConfirmed) {
		return
	}
	changes, unwatch := h.authManager.WatchAvailabilityChanges()
	defer unwatch()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	heartbeat := 0
	lastReason := status.Reason
	lastBudgetConfirmed := status.BudgetConfirmed
	var lastRetryAt time.Time
	if status.RetryAt != nil {
		lastRetryAt = status.RetryAt.UTC()
	}
	recheck := func(now time.Time, fromTick bool) (done bool) {
		status, ok = h.authManager.Recovery(c.Param("id"), now)
		if !ok {
			send("expired", gin.H{"id": c.Param("id")})
			return true
		}
		if status.State == "available" && status.BudgetConfirmed {
			send("available", status)
			return true
		}
		var nextRetryAt time.Time
		if status.RetryAt != nil {
			nextRetryAt = status.RetryAt.UTC()
		}
		if !nextRetryAt.Equal(lastRetryAt) || status.Reason != lastReason || status.BudgetConfirmed != lastBudgetConfirmed {
			lastRetryAt = nextRetryAt
			lastReason = status.Reason
			lastBudgetConfirmed = status.BudgetConfirmed
			heartbeat = 0
			return !send("waiting", status)
		}
		if fromTick {
			heartbeat++
			if heartbeat%15 == 0 && !send("waiting", status) {
				return true
			}
		}
		return false
	}
	for {
		select {
		case <-c.Request.Context().Done():
			return
		case <-frozenCh:
			return
		case _, open := <-changes:
			if !open {
				return
			}
			if recheck(time.Now(), false) {
				return
			}
		case now := <-ticker.C:
			if recheck(now, true) {
				return
			}
		}
	}
}
