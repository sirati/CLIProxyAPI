package management

import (
	"net/http"
	"slices"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/antigravityrelay"
)

// antigravityQuotaCredential is one Antigravity credential in the quota view.
type antigravityQuotaCredential struct {
	AuthIndex string `json:"auth_index"`
	AuthName  string `json:"auth_name"`
	Email     string `json:"email"`
	antigravityrelay.QuotaSnapshot
}

// GetAntigravityQuota lists the quota the Antigravity relay read from the
// Cloud Code responses it passed to the official Antigravity CLI. It makes no
// upstream call; a section nobody has fetched yet has queried_at null.
func (h *Handler) GetAntigravityQuota(c *gin.Context) {
	if h.authManager == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "core auth manager unavailable"})
		return
	}
	credentials := make([]antigravityQuotaCredential, 0)
	for _, auth := range h.authManager.List() {
		if auth == nil || !strings.EqualFold(strings.TrimSpace(auth.Provider), "antigravity") {
			continue
		}
		name := strings.TrimSpace(auth.FileName)
		if name == "" {
			name = auth.ID
		}
		credentials = append(credentials, antigravityQuotaCredential{
			AuthIndex:     auth.EnsureIndex(),
			AuthName:      name,
			Email:         authEmail(auth),
			QuotaSnapshot: antigravityrelay.Quota(auth.ID),
		})
	}
	slices.SortFunc(credentials, func(a, b antigravityQuotaCredential) int { return strings.Compare(a.AuthName, b.AuthName) })
	c.JSON(http.StatusOK, gin.H{"credentials": credentials})
}
