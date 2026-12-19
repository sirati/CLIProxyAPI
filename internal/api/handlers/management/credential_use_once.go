package management

import (
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// StartUseOnce restarts routing for one window without changing the saved minimum.
// A plan runs ordered steps instead, such as use to 0%, redeem a weekly reset,
// use to 10%. A target without a plan is the one-step plan of earlier builds.
func (h *Handler) StartUseOnce(c *gin.Context) {
	var req struct {
		Name      string                     `json:"name"`
		AuthIndex string                     `json:"auth_index"`
		Target    *float64                   `json:"target"`
		Plan      []coreauth.UseOncePlanStep `json:"plan"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || req.Name == "" || (req.Target != nil && (math.IsNaN(*req.Target) || math.IsInf(*req.Target, 0) || *req.Target < 0 || *req.Target > 100)) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "name and a target from 0 to 100 are required"})
		return
	}
	for i := range req.Plan {
		req.Plan[i].Action = strings.ToLower(strings.TrimSpace(req.Plan[i].Action))
	}
	if req.Plan != nil {
		if errPlan := coreauth.ValidateUseOncePlan(req.Plan); errPlan != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid use-once plan: " + errPlan.Error()})
			return
		}
	}
	auth, ok := h.useOnceAuth(c, req.Name, req.AuthIndex)
	if !ok {
		return
	}
	updated, committed, errModify := h.authManager.Modify(c.Request.Context(), auth.ID, auth.RegistrationEpoch, func(current *coreauth.Auth) error {
		if current.Metadata == nil {
			current.Metadata = make(map[string]any)
		}
		current.Metadata[coreauth.MetadataUseOnce] = true
		coreauth.ClearUseOnceProgress(current.Metadata)
		if req.Target != nil {
			current.Metadata[coreauth.MetadataUseOnceTarget] = *req.Target
		}
		if len(req.Plan) > 0 {
			current.Metadata[coreauth.MetadataUseOncePlan] = coreauth.UseOncePlanMetadata(req.Plan)
			current.Metadata[coreauth.MetadataUseOnceStep] = 0
			if req.Plan[0].Action == coreauth.UseOnceStepUse {
				current.Metadata[coreauth.MetadataUseOnceTarget] = req.Plan[0].Target
			}
		}
		current.Disabled = false
		current.Metadata["disabled"] = false
		if current.Status == coreauth.StatusDisabled {
			current.Status = coreauth.StatusActive
		}
		if current.Quota.Reason == "credential_quota" && strings.HasPrefix(current.StatusMessage, "usage guard: ") {
			current.Quota = coreauth.QuotaState{}
			current.Unavailable = false
			current.NextRetryAfter = time.Time{}
		}
		if strings.HasPrefix(current.StatusMessage, "use once: ") || strings.HasPrefix(current.StatusMessage, "usage guard: ") {
			current.StatusMessage = ""
		}
		return nil
	})
	if !h.finishUseOnceModify(c, updated, committed, errModify) {
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": "ok", "disabled": false})
}

// CancelUseOnce ends use_once and its plan. The credential stays enabled and
// receives requests again under its saved minimum.
func (h *Handler) CancelUseOnce(c *gin.Context) {
	var req struct {
		Name      string `json:"name"`
		AuthIndex string `json:"auth_index"`
	}
	if errBind := c.ShouldBindJSON(&req); errBind != nil {
		req.Name, req.AuthIndex = c.Query("name"), c.Query("auth_index")
	}
	if req.Name == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "name is required"})
		return
	}
	auth, ok := h.useOnceAuth(c, req.Name, req.AuthIndex)
	if !ok {
		return
	}
	updated, committed, errModify := h.authManager.Modify(c.Request.Context(), auth.ID, auth.RegistrationEpoch, func(current *coreauth.Auth) error {
		if current.Metadata == nil {
			current.Metadata = make(map[string]any)
		}
		delete(current.Metadata, coreauth.MetadataUseOnce)
		coreauth.ClearUseOnceProgress(current.Metadata)
		if strings.HasPrefix(current.StatusMessage, "use once: ") {
			current.StatusMessage = ""
		}
		return nil
	})
	if !h.finishUseOnceModify(c, updated, committed, errModify) {
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": "ok"})
}

// SetCodexCreditUsage turns spending the Codex credit balance after a used-up
// window on or off for one credential. A null value falls back to the config.
func (h *Handler) SetCodexCreditUsage(c *gin.Context) {
	var req struct {
		Name      string `json:"name"`
		AuthIndex string `json:"auth_index"`
		Allow     *bool  `json:"allow"`
	}
	if errBind := c.ShouldBindJSON(&req); errBind != nil || req.Name == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "name and allow are required"})
		return
	}
	if h.authManager == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "core auth manager unavailable"})
		return
	}
	auth, _ := h.lookupAuthFile(req.Name, req.AuthIndex)
	if auth == nil || auth.AuthSourceKind() == coreauth.AuthSourceConfig {
		c.JSON(http.StatusNotFound, gin.H{"error": "auth file not found"})
		return
	}
	if coreauth.IsPluginVirtualAuth(auth) || auth.Provider != "codex" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "credit usage applies to Codex auth files"})
		return
	}
	updated, errSet := h.authManager.SetCodexCreditUsage(c.Request.Context(), auth.ID, req.Allow)
	if errSet != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to persist credit usage"})
		return
	}
	if h.postAuthPersistHook != nil {
		if errHook := h.postAuthPersistHook(c.Request.Context(), updated); errHook != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to publish credit usage"})
			return
		}
	}
	c.JSON(http.StatusOK, gin.H{
		"status":             "ok",
		"allow_credit_usage": h.authManager.CodexCreditUsageAllowed(updated),
		"credit_gate_held":   coreauth.CodexCreditGateHolding(updated, time.Now()),
	})
}

func (h *Handler) useOnceAuth(c *gin.Context, name, authIndex string) (*coreauth.Auth, bool) {
	if h.authManager == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "core auth manager unavailable"})
		return nil, false
	}
	auth, _ := h.lookupAuthFile(name, authIndex)
	if auth == nil || auth.AuthSourceKind() == coreauth.AuthSourceConfig {
		c.JSON(http.StatusNotFound, gin.H{"error": "auth file not found"})
		return nil, false
	}
	if coreauth.IsPluginVirtualAuth(auth) || (auth.Provider != "claude" && auth.Provider != "codex") {
		c.JSON(http.StatusBadRequest, gin.H{"error": "use once supports Claude and Codex auth files"})
		return nil, false
	}
	return auth, true
}

func (h *Handler) finishUseOnceModify(c *gin.Context, updated *coreauth.Auth, committed bool, errModify error) bool {
	if errModify != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to persist use once"})
		return false
	}
	if !committed {
		c.JSON(http.StatusNotFound, gin.H{"error": "auth file not found"})
		return false
	}
	if h.postAuthPersistHook != nil {
		if errHook := h.postAuthPersistHook(c.Request.Context(), updated); errHook != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to publish use once"})
			return false
		}
	}
	return true
}
