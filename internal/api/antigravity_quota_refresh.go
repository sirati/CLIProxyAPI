package api

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// An explicit refresh uses the same isolated, account-pinned AGY usage command as polling.
// The empty model selects usage only. Never start a conversation or change routing.
func (s *Server) antigravityQuotaRefresh(run func(context.Context, *auth.Auth, string) error) gin.HandlerFunc {
	var busy atomic.Bool
	return func(c *gin.Context) {
		cfg := s.getConfig()
		manager := s.relayAuthManager()
		if cfg == nil || !cfg.Antigravity.Relay.Enabled || manager == nil {
			c.AbortWithStatus(http.StatusNotFound)
			return
		}
		if !busy.CompareAndSwap(false, true) {
			c.AbortWithStatusJSON(http.StatusConflict, gin.H{"error": "quota refresh in progress"})
			return
		}
		defer busy.Store(false)
		pin := strings.TrimSpace(cfg.Antigravity.Relay.Credential)
		if pin != "" {
			pin = antigravityRelayPinnedCredential(manager, pin)
			if pin == "" {
				c.AbortWithStatus(http.StatusConflict)
				return
			}
		}
		ctx := c.Request.Context()
		var wg sync.WaitGroup
		var refreshed, failed atomic.Int32
		slots := make(chan struct{}, 4)
		for _, a := range manager.List() {
			if a == nil || a.Provider != "antigravity" || (pin != "" && pin != a.ID) || a.Disabled || a.Status == auth.StatusDisabled || a.RequiresSignIn || auth.RoutingStopped(a) || a.AuthKind() != auth.AuthKindOAuth {
				continue
			}
			if ctx.Err() != nil {
				break
			}
			select {
			case slots <- struct{}{}:
				wg.Go(func() {
					defer func() { <-slots }()
					if ctx.Err() != nil {
						return
					}
					if err := run(ctx, a, ""); err != nil {
						failed.Add(1)
					} else {
						refreshed.Add(1)
					}
				})
			case <-ctx.Done():
			}
		}
		wg.Wait()
		c.JSON(http.StatusOK, gin.H{"refreshed": refreshed.Load(), "failed": failed.Load()})
	}
}
