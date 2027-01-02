package managementv8

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// GetRouteAvailability evaluates local scheduling availability and real next
// retry_at ETA for a single-provider (provider, model) route without issuing
// any upstream provider call. With ?watch=true it opens an SSE stream that
// pushes immediately when availability or retry_at changes (backed by Manager
// availability notifications and a 1-second timer) and closes on available.
func (h *Handler) GetRouteAvailability(c *gin.Context) {
	if h == nil || h.authManager == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "core auth manager unavailable"})
		return
	}
	if h.authManager.HomeEnabled() {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "route availability is managed by Home"})
		return
	}
	provider := strings.TrimSpace(c.Query("provider"))
	model := strings.TrimSpace(c.Query("model"))
	if provider == "" || model == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "provider and model are required"})
		return
	}
	query := coreauth.RouteAvailabilityQuery{
		Provider:         provider,
		Model:            model,
		SessionID:        strings.TrimSpace(c.Query("session_id")),
		PreferredAccount: strings.TrimSpace(c.Query("preferred_account")),
	}
	status := h.authManager.EvaluateRouteAvailability(c.Request.Context(), query, time.Now())
	c.Header("Cache-Control", "no-store")
	if c.Query("watch") != "true" {
		c.JSON(http.StatusOK, status)
		return
	}

	c.Header("Content-Type", "text/event-stream")
	c.Header("X-Accel-Buffering", "no")
	send := func(event string, value coreauth.RouteAvailabilityStatus) bool {
		body, errMarshal := json.Marshal(value)
		if errMarshal != nil {
			return false
		}
		if _, errWrite := fmt.Fprintf(c.Writer, "event: %s\ndata: %s\n\n", event, body); errWrite != nil {
			return false
		}
		c.Writer.Flush()
		return true
	}

	if !send(status.State, status) || (status.Available && status.BudgetConfirmed) {
		return
	}

	changes, unwatch := h.authManager.WatchAvailabilityChanges()
	defer unwatch()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()

	heartbeat := 0
	lastReason := status.Reason
	lastBucket := status.Bucket
	lastBudgetConfirmed := status.BudgetConfirmed
	lastConfirmedCreds := status.ConfirmedAvailableCredentials
	var lastRetryAt time.Time
	if status.RetryAt != nil {
		lastRetryAt = status.RetryAt.UTC()
	}

	recheck := func(now time.Time, fromTick bool) (done bool) {
		nextStatus := h.authManager.EvaluateRouteAvailability(c.Request.Context(), query, now)
		if nextStatus.Available && nextStatus.BudgetConfirmed {
			send("available", nextStatus)
			return true
		}
		var nextRetryAt time.Time
		if nextStatus.RetryAt != nil {
			nextRetryAt = nextStatus.RetryAt.UTC()
		}
		changed := !nextRetryAt.Equal(lastRetryAt) ||
			nextStatus.Reason != lastReason ||
			nextStatus.Bucket != lastBucket ||
			nextStatus.BudgetConfirmed != lastBudgetConfirmed ||
			nextStatus.ConfirmedAvailableCredentials != lastConfirmedCreds
		if changed {
			lastRetryAt = nextRetryAt
			lastReason = nextStatus.Reason
			lastBucket = nextStatus.Bucket
			lastBudgetConfirmed = nextStatus.BudgetConfirmed
			lastConfirmedCreds = nextStatus.ConfirmedAvailableCredentials
			heartbeat = 0
			return !send("waiting", nextStatus)
		}
		if fromTick {
			heartbeat++
			if heartbeat%15 == 0 && !send("waiting", nextStatus) {
				return true
			}
		}
		return false
	}

	for {
		select {
		case <-c.Request.Context().Done():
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

// GetProviderModels returns the aggregated union of models supported across all
// enabled credentials of one provider, including observed tiers, free-tier
// support, and live local availability, without making any upstream call.
func (h *Handler) GetProviderModels(c *gin.Context) {
	if h == nil || h.authManager == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "core auth manager unavailable"})
		return
	}
	provider := strings.TrimSpace(c.Param("provider"))
	if provider == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "provider is required"})
		return
	}
	c.Header("Cache-Control", "no-store")
	catalog := h.authManager.ProviderModelCatalog(c.Request.Context(), provider, time.Now())
	c.JSON(http.StatusOK, catalog)
}
