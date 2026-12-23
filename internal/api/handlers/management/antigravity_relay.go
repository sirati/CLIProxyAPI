package management

import (
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/antigravityrelay"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// antigravityQuotaCredential is one Antigravity credential in the quota view.
type antigravityQuotaCredential struct {
	AuthIndex string `json:"auth_index"`
	AuthName  string `json:"auth_name"`
	Email     string `json:"email"`
	antigravityrelay.QuotaSnapshot
}

// GetAntigravityQuota lists the quota the Antigravity relay read from the
// Cloud Code answers it passed to the official Antigravity CLI
// (fetchAvailableModels, retrieveUserQuotaSummary, loadCodeAssist). It makes
// no upstream call; a section no answer has filled yet has queried_at null.
func (h *Handler) GetAntigravityQuota(c *gin.Context) {
	if h.authManager == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "core auth manager unavailable"})
		return
	}
	credentials := make([]antigravityQuotaCredential, 0)
	for _, auth := range h.authManager.List() {
		if !isAntigravityAuth(auth) {
			continue
		}
		credentials = append(credentials, antigravityQuotaCredential{
			AuthIndex:     auth.EnsureIndex(),
			AuthName:      antigravityAuthName(auth),
			Email:         authEmail(auth),
			QuotaSnapshot: antigravityrelay.EffectiveQuota(auth.ID, time.Now()),
		})
	}
	slices.SortFunc(credentials, func(a, b antigravityQuotaCredential) int { return strings.Compare(a.AuthName, b.AuthName) })
	c.JSON(http.StatusOK, gin.H{"credentials": credentials})
}

// antigravityRelaySession is one agy instance bound to a credential.
type antigravityRelaySession struct {
	Instance   string `json:"instance"`
	AuthID     string `json:"auth_id"`
	AuthIndex  string `json:"auth_index"`
	AuthName   string `json:"auth_name"`
	Email      string `json:"email"`
	LastUsedAt string `json:"last_used_at"`
	ExpiresAt  string `json:"expires_at"`
}

// GetAntigravityRelaySessions lists the live relay sessions from the
// session-affinity state: which credential each agy instance is bound to and
// until when. It never shows tokens. The list is empty while session affinity
// is off, because then no session is bound.
func (h *Handler) GetAntigravityRelaySessions(c *gin.Context) {
	if h.authManager == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "core auth manager unavailable"})
		return
	}
	filterInstance := strings.TrimSpace(c.Query("instance"))
	sessions := make([]antigravityRelaySession, 0)
	for _, binding := range h.authManager.SessionAffinityBindings(antigravityrelay.SessionCachePrefix) {
		instance, ok := antigravityrelay.SessionInstance(binding.SessionID)
		if !ok {
			continue
		}
		if filterInstance != "" && instance != filterInstance {
			continue
		}
		session := antigravityRelaySession{
			Instance:   instance,
			AuthID:     binding.AuthID,
			LastUsedAt: binding.LastUsedAt.UTC().Format(time.RFC3339),
			ExpiresAt:  binding.ExpiresAt.UTC().Format(time.RFC3339),
		}
		if auth, found := h.authManager.GetByID(binding.AuthID); found && auth != nil {
			session.AuthIndex = auth.EnsureIndex()
			session.AuthName = antigravityAuthName(auth)
			session.Email = authEmail(auth)
		}
		sessions = append(sessions, session)
	}
	slices.SortFunc(sessions, func(a, b antigravityRelaySession) int {
		if n := strings.Compare(a.Instance, b.Instance); n != 0 {
			return n
		}
		return strings.Compare(a.AuthName, b.AuthName)
	})
	c.JSON(http.StatusOK, gin.H{"sessions": sessions})
}

func isAntigravityAuth(auth *coreauth.Auth) bool {
	return auth != nil && strings.EqualFold(strings.TrimSpace(auth.Provider), "antigravity")
}

func antigravityAuthName(auth *coreauth.Auth) string {
	if name := strings.TrimSpace(auth.FileName); name != "" {
		return name
	}
	return auth.ID
}
