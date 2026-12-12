package management

import (
	"net/http"

	"github.com/gin-gonic/gin"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func (h *Handler) BankedReset(c *gin.Context) {
	index := c.Query("auth_index")
	a, ok := h.lookupAuthFile(c.Query("name"), index)
	if index == "" || !ok || (a.Provider != "claude" && a.Provider != "codex") || a.AuthKind() != coreauth.AuthKindOAuth {
		c.JSON(http.StatusNotFound, gin.H{"error": "Claude or Codex OAuth account required"})
		return
	}
	var edit *coreauth.BankedResetPlan
	if c.Request.Method == http.MethodPut {
		edit = &coreauth.BankedResetPlan{}
		if err := c.ShouldBindJSON(edit); err != nil || edit.Grants == nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid reset plan"})
			return
		}
	}
	plan, err := h.authManager.ConfigureBankedReset(c.Request.Context(), a, edit)
	if err != nil {
		c.JSON(http.StatusConflict, gin.H{"error": "reset plan unavailable or changed"})
		return
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, plan)
}
