// Package managementv8 provides v8-only management API handlers isolated from
// the deprecated /v0/management handler package.
package managementv8

import (
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/localmodels"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxysession "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/session"
)

// Handler serves v8-only management operations.
type Handler struct {
	authManager    *coreauth.Manager
	localModels    *localmodels.Manager
	gatewayTokenFn func() string
}

// NewHandler creates a v8 management handler bound to authManager.
func NewHandler(authManager *coreauth.Manager) *Handler {
	return &Handler{authManager: authManager}
}

// SetLocalModels attaches the local model manager and scoped gateway token provider
// used to enrich provider catalogs and route availability with local LLM state.
func (h *Handler) SetLocalModels(mgr *localmodels.Manager, gatewayTokenFn func() string) {
	if h == nil {
		return
	}
	h.localModels = mgr
	h.gatewayTokenFn = gatewayTokenFn
}

func (h *Handler) lookupAuth(name, authIndex string) (*coreauth.Auth, bool) {
	name = strings.TrimSpace(name)
	authIndex = strings.TrimSpace(authIndex)
	if h == nil || h.authManager == nil || (name == "" && authIndex == "") {
		return nil, false
	}
	if authIndex == "" {
		if auth, ok := h.authManager.GetByID(name); ok && auth != nil {
			return auth, true
		}
		for _, auth := range h.authManager.List() {
			if auth != nil && strings.TrimSpace(auth.FileName) == name {
				return auth, true
			}
		}
		return nil, false
	}
	for _, auth := range h.authManager.List() {
		if auth == nil {
			continue
		}
		if name != "" && strings.TrimSpace(auth.ID) != name && strings.TrimSpace(auth.FileName) != name {
			continue
		}
		if strings.TrimSpace(auth.EnsureIndex()) == authIndex {
			return auth, true
		}
	}
	return nil, false
}

func sessionAffinityAuthEmail(auth *coreauth.Auth) string {
	if auth == nil {
		return ""
	}
	if auth.Metadata != nil {
		if email, ok := auth.Metadata["email"].(string); ok && strings.TrimSpace(email) != "" {
			return strings.TrimSpace(email)
		}
	}
	if auth.Attributes != nil {
		if email := strings.TrimSpace(auth.Attributes["email"]); email != "" {
			return email
		}
		if email := strings.TrimSpace(auth.Attributes["account_email"]); email != "" {
			return email
		}
	}
	return ""
}

// GetSessionAffinity looks up the live session-affinity binding for a harness
// session identifier (Claude session UUID, Codex thread/session ID, Antigravity
// relay instance or cascade ID, or an already-prefixed session key) without
// making any upstream provider call.
func (h *Handler) GetSessionAffinity(c *gin.Context) {
	if h == nil || h.authManager == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "core auth manager unavailable"})
		return
	}
	rawSessionID := strings.TrimSpace(c.Query("session_id"))
	if rawSessionID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "session_id is required"})
		return
	}
	var providers []string
	if p := strings.TrimSpace(c.Query("provider")); p != "" {
		providers = []string{p}
	}
	binding, auth, found := h.authManager.LookupSessionAffinityByRawID(c.Request.Context(), rawSessionID, "", false, providers...)
	if !found || auth == nil {
		c.JSON(http.StatusOK, gin.H{"bound": false})
		return
	}
	authName := strings.TrimSpace(auth.FileName)
	if authName == "" {
		authName = auth.ID
	}
	resp := gin.H{
		"bound":      true,
		"session_id": binding.SessionID,
		"auth_id":    auth.ID,
		"auth_index": auth.EnsureIndex(),
		"auth_name":  authName,
		"provider":   strings.TrimSpace(auth.Provider),
	}
	if email := sessionAffinityAuthEmail(auth); email != "" {
		resp["email"] = email
	}
	if !binding.LastUsedAt.IsZero() {
		resp["last_used_at"] = binding.LastUsedAt.UTC().Format(time.RFC3339)
	}
	if !binding.ExpiresAt.IsZero() {
		resp["expires_at"] = binding.ExpiresAt.UTC().Format(time.RFC3339)
	}
	c.JSON(http.StatusOK, resp)
}

// DeleteSessionAffinity releases session affinity bindings for either a single
// session (session_id) or every session bound to a single credential
// (auth_index and/or name). In-flight requests are unaffected.
func (h *Handler) DeleteSessionAffinity(c *gin.Context) {
	if h == nil || h.authManager == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "core auth manager unavailable"})
		return
	}

	rawSessionID, hasSessionParam := c.GetQuery("session_id")
	rawAuthIndex, hasAuthIndexParam := c.GetQuery("auth_index")
	rawName, hasNameParam := c.GetQuery("name")
	hasCredentialParam := hasAuthIndexParam || hasNameParam

	if hasSessionParam && hasCredentialParam {
		c.JSON(http.StatusBadRequest, gin.H{"error": "specify either session_id or credential (auth_index/name), not both"})
		return
	}
	if !hasSessionParam && !hasCredentialParam {
		c.JSON(http.StatusBadRequest, gin.H{"error": "session_id, auth_index, or name is required"})
		return
	}

	if hasSessionParam {
		sessionID := cliproxysession.NormalizeExplicitID(rawSessionID)
		if sessionID == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid session_id"})
			return
		}
		result := h.authManager.InvalidateSessionAffinity(sessionID)
		c.JSON(http.StatusOK, gin.H{
			"status":        "ok",
			"session_id":    sessionID,
			"removed":       result.Removed,
			"cache_removed": result.CacheRemoved,
			"lcp_removed":   result.LCPRemoved,
			"active":        result.Active,
		})
		return
	}

	authIndex := strings.TrimSpace(rawAuthIndex)
	name := strings.TrimSpace(rawName)
	if authIndex == "" && name == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "auth_index or name must not be empty"})
		return
	}

	targetAuth, okTarget := h.lookupAuth(name, authIndex)
	if !okTarget || targetAuth == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "auth not found"})
		return
	}
	resolvedIndex := strings.TrimSpace(targetAuth.EnsureIndex())
	result := h.authManager.InvalidateAuthSessionAffinity(targetAuth.ID)
	c.JSON(http.StatusOK, gin.H{
		"status":        "ok",
		"auth_index":    resolvedIndex,
		"removed":       result.Removed,
		"cache_removed": result.CacheRemoved,
		"lcp_removed":   result.LCPRemoved,
		"active":        result.Active,
	})
}
