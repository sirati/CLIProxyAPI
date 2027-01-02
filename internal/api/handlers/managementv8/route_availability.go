package managementv8

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/constant"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/handoff"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/localmodels"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// RouteAvailabilityResponse extends RouteAvailabilityStatus with optional
// local-provider serving metadata when the queried route targets a local model.
type RouteAvailabilityResponse struct {
	coreauth.RouteAvailabilityStatus
	IsLocal       bool                       `json:"is_local,omitempty"`
	LocalProvider string                     `json:"local_provider,omitempty"`
	ServingState  localmodels.ServingState   `json:"serving_state,omitempty"`
	ServingDetail *localmodels.ServingDetail `json:"serving_detail,omitempty"`
}

// ProviderModelSummaryResponse extends ProviderModelSummary with optional
// local-provider serving state and harness launch configuration.
type ProviderModelSummaryResponse struct {
	coreauth.ProviderModelSummary
	IsLocal       bool                       `json:"is_local,omitempty"`
	LocalProvider string                     `json:"local_provider,omitempty"`
	ServingState  localmodels.ServingState   `json:"serving_state,omitempty"`
	ServingDetail *localmodels.ServingDetail `json:"serving_detail,omitempty"`
	Launch        *localmodels.LaunchConfig  `json:"launch,omitempty"`
}

// ProviderModelCatalogResponse is the JSON payload returned by
// GET /v8/management/routing/providers/:provider/models.
type ProviderModelCatalogResponse struct {
	Provider           string                         `json:"provider"`
	ObservedAt         time.Time                      `json:"observed_at"`
	CredentialsTotal   int                            `json:"credentials_total"`
	CredentialsEnabled int                            `json:"credentials_enabled"`
	Tiers              []string                       `json:"tiers"`
	Models             []ProviderModelSummaryResponse `json:"models"`
}

func localHarnessForProviderParam(provider string) (harness string, isLocalProvider bool, ok bool) {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case constant.Local:
		return "", true, true
	case "antigravity":
		return config.LocalHarnessAntigravity, false, true
	case "claude", "claude-code":
		return config.LocalHarnessClaudeCode, false, true
	case "codex":
		return config.LocalHarnessCodex, false, true
	case "openai":
		return config.LocalHarnessOpenAI, false, true
	case "gemini":
		return config.LocalHarnessGemini, false, true
	default:
		return "", false, false
	}
}

func localRouteAvailabilityResponse(provider string, dm localmodels.DiscoveredModel, now time.Time) RouteAvailabilityResponse {
	state := "waiting"
	reason := "local_provider_unreachable"
	creds := 0
	if dm.Reachable {
		state = "available"
		reason = "ready"
		creds = 1
	}
	return RouteAvailabilityResponse{
		RouteAvailabilityStatus: coreauth.RouteAvailabilityStatus{
			Provider:                      strings.ToLower(strings.TrimSpace(provider)),
			Model:                         dm.ID,
			State:                         state,
			Available:                     dm.Reachable,
			BudgetConfirmed:               dm.Reachable,
			Reason:                        reason,
			EligibleCredentials:           creds,
			AvailableCredentials:          creds,
			ConfirmedAvailableCredentials: creds,
			CheckedAt:                     now.UTC(),
		},
		IsLocal:       true,
		LocalProvider: dm.Provider,
		ServingState:  dm.ServingState,
		ServingDetail: dm.ServingDetail,
	}
}

func (h *Handler) evaluateRouteAvailability(ctx context.Context, query coreauth.RouteAvailabilityQuery, now time.Time) RouteAvailabilityResponse {
	if h.localModels != nil {
		if strings.EqualFold(strings.TrimSpace(query.Provider), constant.Local) {
			if dm, found := h.localModels.FindModelForHarness(query.Model, ""); found {
				return localRouteAvailabilityResponse(constant.Local, dm, now)
			}
		}
	}
	status := h.authManager.EvaluateRouteAvailability(ctx, query, now)
	if h.localModels != nil && status.EligibleCredentials == 0 {
		if harness, _, ok := localHarnessForProviderParam(query.Provider); ok && harness != "" {
			if dm, found := h.localModels.FindModelForHarness(query.Model, harness); found {
				return localRouteAvailabilityResponse(query.Provider, dm, now)
			}
		}
	}
	return RouteAvailabilityResponse{RouteAvailabilityStatus: status}
}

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
	c.Header("Cache-Control", "no-store")
	if c.Query("watch") != "true" {
		status := h.evaluateRouteAvailability(c.Request.Context(), query, time.Now())
		c.JSON(http.StatusOK, status)
		return
	}

	frozenCh := handoff.FrozenCh()
	if handoff.Frozen() {
		_ = handoff.NoteFrozen(c.Request.Context())
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "proxy is restarting"})
		return
	}

	changes, unwatch := h.authManager.WatchAvailabilityChanges()
	defer unwatch()
	var localChanges <-chan struct{}
	unwatchLocal := func() {}
	if h.localModels != nil {
		localChanges, unwatchLocal = h.localModels.Watch()
	}
	defer unwatchLocal()

	status := h.evaluateRouteAvailability(c.Request.Context(), query, time.Now())
	c.Header("Content-Type", "text/event-stream")
	c.Header("X-Accel-Buffering", "no")
	send := func(event string, value RouteAvailabilityResponse) bool {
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

	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()

	heartbeat := 0
	lastReason := status.Reason
	lastBucket := status.Bucket
	lastServingState := status.ServingState
	lastBudgetConfirmed := status.BudgetConfirmed
	lastConfirmedCreds := status.ConfirmedAvailableCredentials
	var lastRetryAt time.Time
	if status.RetryAt != nil {
		lastRetryAt = status.RetryAt.UTC()
	}

	recheck := func(now time.Time, fromTick bool) (done bool) {
		nextStatus := h.evaluateRouteAvailability(c.Request.Context(), query, now)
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
			nextStatus.ServingState != lastServingState ||
			nextStatus.BudgetConfirmed != lastBudgetConfirmed ||
			nextStatus.ConfirmedAvailableCredentials != lastConfirmedCreds
		if changed {
			lastRetryAt = nextRetryAt
			lastReason = nextStatus.Reason
			lastBucket = nextStatus.Bucket
			lastServingState = nextStatus.ServingState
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
		case <-frozenCh:
			return
		case _, open := <-changes:
			if !open {
				return
			}
			if recheck(time.Now(), false) {
				return
			}
		case _, open := <-localChanges:
			if !open {
				localChanges = nil
				continue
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
// support, live local availability, and provider-independent local models
// exposed to that harness, without making any upstream call.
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

	resp := ProviderModelCatalogResponse{
		Provider:           catalog.Provider,
		ObservedAt:         catalog.ObservedAt,
		CredentialsTotal:   catalog.CredentialsTotal,
		CredentialsEnabled: catalog.CredentialsEnabled,
		Tiers:              catalog.Tiers,
		Models:             make([]ProviderModelSummaryResponse, 0, len(catalog.Models)),
	}
	if resp.Tiers == nil {
		resp.Tiers = []string{}
	}

	harness, isLocalProvider, matchesHarness := localHarnessForProviderParam(provider)
	if !isLocalProvider {
		for _, m := range catalog.Models {
			resp.Models = append(resp.Models, ProviderModelSummaryResponse{ProviderModelSummary: m})
		}
	}

	if h.localModels != nil && matchesHarness {
		gatewayToken := ""
		if h.gatewayTokenFn != nil {
			gatewayToken = h.gatewayTokenFn()
		}
		snap := h.localModels.Snapshot(harness, gatewayToken)
		seenIDs := make(map[string]struct{}, len(resp.Models))
		for _, existing := range resp.Models {
			seenIDs[strings.ToLower(strings.TrimSpace(existing.ID))] = struct{}{}
		}
		for _, dm := range snap.Models {
			lowerID := strings.ToLower(strings.TrimSpace(dm.ID))
			if lowerID == "" {
				continue
			}
			if _, exists := seenIDs[lowerID]; exists {
				continue
			}
			seenIDs[lowerID] = struct{}{}
			creds := 0
			if dm.Reachable {
				creds = 1
			}
			launchCopy := dm.Launch.Clone()
			resp.Models = append(resp.Models, ProviderModelSummaryResponse{
				ProviderModelSummary: coreauth.ProviderModelSummary{
					ID:                    dm.ID,
					DisplayName:           dm.DisplayName,
					Available:             dm.Reachable,
					SupportingCredentials: creds,
					AvailableCredentials:  creds,
					Tiers:                 []string{"local"},
				},
				IsLocal:       true,
				LocalProvider: dm.Provider,
				ServingState:  dm.ServingState,
				ServingDetail: dm.ServingDetail,
				Launch:        &launchCopy,
			})
		}
	}

	c.JSON(http.StatusOK, resp)
}
