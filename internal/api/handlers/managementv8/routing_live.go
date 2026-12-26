package managementv8

import (
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

// GetLiveRouting returns the proxy's exact live scheduling snapshot across all
// provider/bucket pools and, when ?model=<model> is provided, the live routing
// decision for that model. It makes no upstream calls and never mutates
// selector trackers or session affinity TTLs.
func (h *Handler) GetLiveRouting(c *gin.Context) {
	if h == nil || h.authManager == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "core auth manager unavailable"})
		return
	}
	model := strings.TrimSpace(c.Query("model"))
	snapshot := h.authManager.LiveRoutingSnapshot(c.Request.Context(), model, time.Now().UTC())
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, snapshot)
}
