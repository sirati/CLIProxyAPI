package api

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/MoeForge/moego/ojson"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
)

const maxAntigravityRefreshBodyBytes = 8 * 1024

var errInvalidAntigravityRefreshBody = errors.New("invalid request body")

func isAntigravityRefreshEligible(a *auth.Auth, pin string) bool {
	return a != nil &&
		strings.EqualFold(strings.TrimSpace(a.Provider), "antigravity") &&
		(pin == "" || pin == a.ID) &&
		!a.Disabled &&
		a.Status != auth.StatusDisabled &&
		!a.RequiresSignIn &&
		!auth.RoutingStopped(a) &&
		a.AuthKind() == auth.AuthKindOAuth
}

func parseAntigravityRefreshTargets(c *gin.Context) ([]string, error) {
	var targets []string
	add := func(raw string) {
		val := strings.TrimSpace(raw)
		if val == "" {
			return
		}
		for _, existing := range targets {
			if existing == val {
				return
			}
		}
		targets = append(targets, val)
	}

	if c.Request != nil && c.Request.Body != nil {
		body, errRead := io.ReadAll(io.LimitReader(c.Request.Body, maxAntigravityRefreshBodyBytes+1))
		if errRead != nil {
			return nil, errInvalidAntigravityRefreshBody
		}
		if len(body) > maxAntigravityRefreshBodyBytes {
			return nil, errInvalidAntigravityRefreshBody
		}
		trimmed := bytes.TrimSpace(body)
		if len(trimmed) > 0 {
			if !ojson.ValidBytes(trimmed) {
				return nil, errInvalidAntigravityRefreshBody
			}
			parsed := ojson.ParseBytes(trimmed)
			if !parsed.IsObject() {
				return nil, errInvalidAntigravityRefreshBody
			}
			for _, key := range []string{"auth_index", "id", "name", "credential"} {
				if val := parsed.Get(key); val.Exists() && val.Type == ojson.String {
					add(val.String())
				}
			}
		}
	}

	for _, key := range []string{"auth_index", "id", "name", "credential"} {
		add(c.Query(key))
	}
	return targets, nil
}

// An explicit refresh uses the same isolated, account-pinned AGY usage command as polling.
// The empty model selects usage only. Never start a conversation or change routing.
func (s *Server) antigravityQuotaRefresh(run func(context.Context, *auth.Auth, string) error) gin.HandlerFunc {
	var mu sync.Mutex
	var batchBusy bool
	inFlight := make(map[string]bool)

	tryClaim := func(id string) bool {
		mu.Lock()
		defer mu.Unlock()
		if inFlight[id] {
			return false
		}
		inFlight[id] = true
		return true
	}
	release := func(id string) {
		mu.Lock()
		delete(inFlight, id)
		mu.Unlock()
	}

	return func(c *gin.Context) {
		cfg := s.getConfig()
		manager := s.relayAuthManager()
		if cfg == nil || !cfg.Antigravity.Relay.Enabled || manager == nil {
			c.AbortWithStatus(http.StatusNotFound)
			return
		}
		targets, errParse := parseAntigravityRefreshTargets(c)
		if errParse != nil {
			c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "invalid request body"})
			return
		}
		ctx := c.Request.Context()
		pin := strings.TrimSpace(cfg.Antigravity.Relay.Credential)
		if pin != "" {
			pin = antigravityRelayPinnedCredential(ctx, manager, pin)
			if pin == "" {
				c.AbortWithStatus(http.StatusConflict)
				return
			}
		}

		if len(targets) > 0 {
			var targetID string
			for _, candidate := range targets {
				if resolved := antigravityRelayPinnedCredential(ctx, manager, candidate); resolved != "" {
					targetID = resolved
					break
				}
			}
			if targetID == "" {
				c.AbortWithStatusJSON(http.StatusNotFound, gin.H{"error": "antigravity credential not found"})
				return
			}
			if pin != "" && pin != targetID {
				c.AbortWithStatusJSON(http.StatusConflict, gin.H{"error": "credential does not match pinned relay credential"})
				return
			}
			a, ok := manager.GetByID(targetID)
			if !ok || a == nil {
				c.AbortWithStatusJSON(http.StatusNotFound, gin.H{"error": "antigravity credential not found"})
				return
			}
			if !isAntigravityRefreshEligible(a, pin) {
				c.AbortWithStatusJSON(http.StatusConflict, gin.H{"error": "credential is not eligible for refresh"})
				return
			}
			if !tryClaim(a.ID) {
				c.AbortWithStatusJSON(http.StatusConflict, gin.H{"error": "quota refresh in progress"})
				return
			}
			defer release(a.ID)

			if errRun := run(ctx, a, ""); errRun != nil {
				if ctx.Err() != nil {
					return
				}
				log.WithField("auth_index", a.EnsureIndex()).WithError(errRun).Warn("antigravity quota refresh: CLI failed")
				c.JSON(http.StatusBadGateway, gin.H{"error": "antigravity quota refresh failed", "refreshed": 0, "failed": 1})
				return
			}
			c.JSON(http.StatusOK, gin.H{"refreshed": 1, "failed": 0})
			return
		}

		mu.Lock()
		if batchBusy {
			mu.Unlock()
			c.AbortWithStatusJSON(http.StatusConflict, gin.H{"error": "quota refresh in progress"})
			return
		}
		batchBusy = true
		mu.Unlock()
		defer func() {
			mu.Lock()
			batchBusy = false
			mu.Unlock()
		}()

		var wg sync.WaitGroup
		var refreshed, failed atomic.Int32
		slots := make(chan struct{}, 4)
		for _, a := range manager.List() {
			if !isAntigravityRefreshEligible(a, pin) {
				continue
			}
			if ctx.Err() != nil {
				break
			}
			if !tryClaim(a.ID) {
				continue
			}
			select {
			case slots <- struct{}{}:
				wg.Go(func() {
					defer release(a.ID)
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
				release(a.ID)
			}
		}
		wg.Wait()
		c.JSON(http.StatusOK, gin.H{"refreshed": refreshed.Load(), "failed": failed.Load()})
	}
}
