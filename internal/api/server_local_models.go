package api

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/api/middleware"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/constant"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/handoff"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/localmodels"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/api/handlers"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/api/handlers/gemini"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/api/handlers/openai"
	coreusage "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
)

const (
	localAgyGatewayTokenPrefix = "cpa-local-agy-"
	localModelsSSEKeepAlive    = 20 * time.Second
)

var (
	fallbackGatewaySecretOnce sync.Once
	fallbackGatewaySecretHex  string
)

func getFallbackLocalGatewaySecret() string {
	fallbackGatewaySecretOnce.Do(func() {
		buf := make([]byte, 32)
		if _, err := rand.Read(buf); err == nil {
			fallbackGatewaySecretHex = hex.EncodeToString(buf)
		} else {
			fallbackGatewaySecretHex = "fallback-local-agy-gateway-secret"
		}
	})
	return fallbackGatewaySecretHex
}

// localGatewayToken returns a deterministic token scoped strictly to /local/agy/*.
// It is derived via HMAC-SHA256 from the server ID and management secret material
// so live agy gateway processes survive seamless binary handoffs and restarts,
// while rotating automatically if the management secret changes.
func (s *Server) localGatewayToken() string {
	if s == nil {
		return ""
	}
	cfg := s.getConfig()
	serverID := ""
	secret := ""
	if cfg != nil {
		serverID = strings.TrimSpace(cfg.ServerID)
		secret = strings.TrimSpace(cfg.RemoteManagement.SecretKey)
	}
	if secret == "" {
		secret = strings.TrimSpace(os.Getenv("MANAGEMENT_PASSWORD"))
	}
	if secret == "" {
		secret = strings.TrimSpace(s.localPassword)
	}
	if secret == "" {
		// Fall back to a process-scoped random secret when no management key is
		// configured so /local/agy still gets a valid bearer token if queried.
		secret = getFallbackLocalGatewaySecret()
	}
	mac := hmac.New(sha256.New, []byte(serverID+":"+secret))
	_, _ = mac.Write([]byte("cliproxyapi-local-agy-gateway-v1"))
	sum := mac.Sum(nil)
	return localAgyGatewayTokenPrefix + hex.EncodeToString(sum)[:48]
}

func extractLocalAgyRequestToken(req *http.Request) string {
	if req == nil {
		return ""
	}
	if authHeader := strings.TrimSpace(req.Header.Get("Authorization")); authHeader != "" {
		parts := strings.SplitN(authHeader, " ", 2)
		if len(parts) == 2 && strings.EqualFold(parts[0], "bearer") {
			if tok := strings.TrimSpace(parts[1]); tok != "" {
				return tok
			}
		} else {
			return authHeader
		}
	}
	if key := strings.TrimSpace(req.Header.Get("x-goog-api-key")); key != "" {
		return key
	}
	if key := strings.TrimSpace(req.Header.Get("x-api-key")); key != "" {
		return key
	}
	if req.URL != nil {
		if key := strings.TrimSpace(req.URL.Query().Get("key")); key != "" {
			return key
		}
	}
	return ""
}

// localAgyAuthMiddleware authenticates /local/agy/* using either the scoped
// local Antigravity gateway token or a normal client API key. The scoped token
// is never accepted outside /local/agy/*.
func (s *Server) localAgyAuthMiddleware() gin.HandlerFunc {
	fallback := s.peerOrAccessAuthMiddleware(false)
	return func(c *gin.Context) {
		expected := s.localGatewayToken()
		candidate := extractLocalAgyRequestToken(c.Request)
		if expected != "" && candidate != "" && subtle.ConstantTimeCompare([]byte(candidate), []byte(expected)) == 1 {
			c.Set("userApiKey", "local-agy-gateway")
			c.Set("accessProvider", "local-agy-gateway")
			reqCtx := coreusage.WithAPIKey(c.Request.Context(), "local-agy-gateway")
			reqCtx = coreusage.WithAccessProvider(reqCtx, "local-agy-gateway")
			reqCtx = coreusage.WithIsNativeKey(reqCtx, true)
			c.Request = c.Request.WithContext(reqCtx)
			middleware.CaptureAuthenticatedRequestBody(c)
			if c.IsAborted() {
				return
			}
			c.Next()
			return
		}
		fallback(c)
	}
}

// registerLocalAgyRoutes attaches the isolated local-only Antigravity gateway
// (/local/agy/*). These routes never touch Google OAuth credentials, upstream
// Antigravity accounts, or /agy/:instance subscription relay state.
func (s *Server) registerLocalAgyRoutes(geminiHandlers *gemini.GeminiAPIHandler, openaiHandlers *openai.OpenAIAPIHandler) {
	if s == nil || s.engine == nil {
		return
	}
	localAgy := s.engine.Group("/local/agy")
	localAgy.Use(s.localAgyAuthMiddleware())
	{
		localAgy.GET("/v1beta/models", s.localAgyGeminiModelsList)
		localAgy.GET("/v1beta/models/*action", s.localAgyGeminiModelGet)
		localAgy.POST("/v1beta/models/*action", func(c *gin.Context) {
			c.Set(handlers.ForcedProviderContextKey, constant.Local)
			c.Set(handlers.LocalHarnessContextKey, config.LocalHarnessAntigravity)
			geminiHandlers.GeminiHandler(c)
		})
		localAgy.GET("/v1/models", s.localAgyOpenAIModelsList)
		localAgy.POST("/v1/chat/completions", func(c *gin.Context) {
			c.Set(handlers.ForcedProviderContextKey, constant.Local)
			c.Set(handlers.LocalHarnessContextKey, config.LocalHarnessAntigravity)
			openaiHandlers.ChatCompletions(c)
		})
	}
}

func (s *Server) localAgyGeminiModelMaps() []map[string]any {
	if s != nil && s.localModels != nil {
		snap := s.localModels.Snapshot(config.LocalHarnessAntigravity, "")
		if len(snap.Models) > 0 {
			out := make([]map[string]any, 0, len(snap.Models))
			for _, m := range snap.Models {
				inputLimit := m.ContextLength
				if inputLimit <= 0 {
					inputLimit = 131072
				}
				outputLimit := m.MaxOutputTokens
				if outputLimit <= 0 {
					outputLimit = 16384
				}
				displayName := m.DisplayName
				if displayName == "" {
					displayName = m.ID
				}
				description := m.Description
				if description == "" {
					description = "Local model (" + m.Provider + ")"
				}
				out = append(out, map[string]any{
					"name":                       "models/" + m.ID,
					"version":                    "1.0",
					"displayName":                displayName,
					"description":                description,
					"inputTokenLimit":            inputLimit,
					"outputTokenLimit":           outputLimit,
					"supportedGenerationMethods": []string{"generateContent", "streamGenerateContent", "countTokens"},
				})
			}
			return out
		}
	}
	models := registry.GetGlobalRegistry().GetAvailableModels("antigravity-local")
	if models == nil {
		return []map[string]any{}
	}
	return models
}

func (s *Server) localAgyGeminiModelsList(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{
		"models": s.localAgyGeminiModelMaps(),
	})
}

func (s *Server) localAgyGeminiModelGet(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	rawAction := strings.TrimPrefix(strings.TrimSpace(c.Param("action")), "/")
	rawAction = strings.TrimPrefix(rawAction, "models/")
	if rawAction == "" {
		c.JSON(http.StatusNotFound, gin.H{"error": gin.H{"code": http.StatusNotFound, "message": "model not found", "status": "NOT_FOUND"}})
		return
	}
	targetName := "models/" + rawAction
	for _, m := range s.localAgyGeminiModelMaps() {
		name, _ := m["name"].(string)
		if strings.EqualFold(name, targetName) || strings.EqualFold(strings.TrimPrefix(name, "models/"), rawAction) {
			c.JSON(http.StatusOK, m)
			return
		}
	}
	c.JSON(http.StatusNotFound, gin.H{
		"error": gin.H{
			"code":    http.StatusNotFound,
			"message": fmt.Sprintf("local model %q is not exposed to antigravity", rawAction),
			"status":  "NOT_FOUND",
		},
	})
}

func (s *Server) localAgyOpenAIModelsList(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	data := make([]map[string]any, 0)
	if s != nil && s.localModels != nil {
		snap := s.localModels.Snapshot(config.LocalHarnessAntigravity, "")
		for _, m := range snap.Models {
			item := map[string]any{
				"id":       m.ID,
				"object":   "model",
				"created":  m.Created,
				"owned_by": m.Provider,
			}
			if m.DisplayName != "" {
				item["display_name"] = m.DisplayName
			}
			data = append(data, item)
		}
	}
	c.JSON(http.StatusOK, gin.H{
		"object": "list",
		"data":   data,
	})
}

// getManagementLocalModels handles GET /v8/management/local/models (+ ?watch=true SSE).
// Because the endpoint is authenticated by the management secret, responses include
// launch.antigravity.api_key scoped strictly to /local/agy/*.
func (s *Server) getManagementLocalModels(c *gin.Context) {
	s.serveLocalModelsCatalog(c, true)
}

// getClientLocalModels handles GET /v1/local/models (+ ?watch=true SSE).
// It mirrors /v8/management/local/models for client-key callers while omitting
// launch.antigravity.api_key.
func (s *Server) getClientLocalModels(c *gin.Context) {
	s.serveLocalModelsCatalog(c, false)
}

func (s *Server) serveLocalModelsCatalog(c *gin.Context, includeGatewayToken bool) {
	c.Header("Cache-Control", "no-store")
	harness := strings.TrimSpace(c.Query("harness"))
	watch := strings.EqualFold(strings.TrimSpace(c.Query("watch")), "true") ||
		strings.Contains(strings.ToLower(c.GetHeader("Accept")), "text/event-stream")

	buildSnapshot := func() localmodels.Snapshot {
		token := ""
		if includeGatewayToken {
			token = s.localGatewayToken()
		}
		if s == nil || s.localModels == nil {
			return localmodels.Snapshot{
				ObservedAt: time.Now().UTC(),
				Providers:  []localmodels.ProviderSummary{},
				Models:     []localmodels.DiscoveredModel{},
			}
		}
		return s.localModels.Snapshot(harness, token)
	}

	if !watch {
		c.JSON(http.StatusOK, buildSnapshot())
		return
	}

	frozenCh := handoff.FrozenCh()
	if handoff.Frozen() {
		_ = handoff.NoteFrozen(c.Request.Context())
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "proxy is restarting"})
		return
	}

	c.Header("Content-Type", "text/event-stream")
	c.Header("Connection", "keep-alive")
	c.Header("X-Accel-Buffering", "no")

	sendEvent := func(eventName string, snap localmodels.Snapshot) bool {
		payload, errMarshal := json.Marshal(snap)
		if errMarshal != nil {
			return false
		}
		if _, errWrite := fmt.Fprintf(c.Writer, "id: %d\nevent: %s\ndata: %s\n\n", snap.Revision, eventName, payload); errWrite != nil {
			return false
		}
		c.Writer.Flush()
		return true
	}

	var watchCh <-chan struct{}
	unwatch := func() {}
	if s != nil && s.localModels != nil {
		watchCh, unwatch = s.localModels.Watch()
	}
	defer unwatch()

	initial := buildSnapshot()
	if !sendEvent("snapshot", initial) {
		return
	}
	lastRev := initial.Revision

	keepAlive := time.NewTicker(localModelsSSEKeepAlive)
	defer keepAlive.Stop()

	for {
		select {
		case <-c.Request.Context().Done():
			return
		case <-frozenCh:
			return
		case _, ok := <-watchCh:
			if !ok {
				return
			}
			next := buildSnapshot()
			if next.Revision == lastRev {
				continue
			}
			lastRev = next.Revision
			if !sendEvent("update", next) {
				return
			}
		case <-keepAlive.C:
			if _, errWrite := c.Writer.Write([]byte(": keep-alive\n\n")); errWrite != nil {
				return
			}
			c.Writer.Flush()
		}
	}
}
