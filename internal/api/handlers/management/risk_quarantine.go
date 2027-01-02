package management

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/riskguard"
)

type networkQuarantineEntry struct {
	NetworkHash           string `json:"network_hash"`
	Until                 string `json:"until"`
	RemainingMS           int64  `json:"remaining_ms"`
	Reason                string `json:"reason"`
	TriggerCredentialHash string `json:"trigger_credential_hash,omitempty"`
}

// GetNetworkQuarantines lists active Antigravity risk-guard network quarantines.
func (h *Handler) GetNetworkQuarantines(c *gin.Context) {
	now := riskguard.Now()
	snapshot := riskguard.DefaultBreaker().Snapshot()
	items := make([]networkQuarantineEntry, 0, len(snapshot))
	for _, q := range snapshot {
		remaining := q.Until.Sub(now)
		if remaining < 0 {
			remaining = 0
		}
		items = append(items, networkQuarantineEntry{
			NetworkHash:           q.NetworkHash,
			Until:                 q.Until.UTC().Format(time.RFC3339),
			RemainingMS:           remaining.Milliseconds(),
			Reason:                q.Reason,
			TriggerCredentialHash: q.CredentialHash,
		})
	}
	c.JSON(http.StatusOK, gin.H{
		"observed_at": now.UTC().Format(time.RFC3339Nano),
		"quarantines": items,
	})
}

// ResetNetworkQuarantines clears active Antigravity risk-guard network
// quarantines (both in-memory and persisted in KV). An optional network_hash
// filter may be supplied via query parameter or JSON body; omitting it clears
// every active quarantine.
func (h *Handler) ResetNetworkQuarantines(c *gin.Context) {
	networkHash := strings.TrimSpace(c.Query("network_hash"))
	if c.Request != nil && c.Request.Body != nil {
		rawBody, errRead := io.ReadAll(io.LimitReader(c.Request.Body, 1<<20))
		if errRead != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "failed to read request body"})
			return
		}
		if len(bytes.TrimSpace(rawBody)) > 0 {
			var req struct {
				NetworkHash string `json:"network_hash"`
			}
			if errUnmarshal := json.Unmarshal(rawBody, &req); errUnmarshal != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body"})
				return
			}
			if networkHash == "" {
				networkHash = strings.TrimSpace(req.NetworkHash)
			}
		}
	}

	cleared := riskguard.DefaultBreaker().Clear(networkHash)
	if cleared > 0 && h.authManager != nil {
		h.authManager.NotifyAvailabilityChanged()
	}
	resp := gin.H{
		"status":  "ok",
		"cleared": cleared,
	}
	if networkHash != "" {
		resp["network_hash"] = networkHash
	}
	c.JSON(http.StatusOK, resp)
}
