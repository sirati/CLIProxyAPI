package api

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/api/middleware"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/handoff"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/peer"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/api/handlers"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	coreusage "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
	log "github.com/sirupsen/logrus"
)

const (
	peerInboundContextKey    = "cpa_peer_inbound"
	peerPinnedAuthContextKey = "cpa_peer_pinned_auth_id"
	peerSelectedCBContextKey = "cpa_peer_selected_auth_cb"
	peerSSEKeepAliveInterval = 20 * time.Second
)

// registerPeerRoutes attaches the peer-to-peer side-channel endpoints (/peer/v1/*).
// These endpoints are authenticated exclusively against peers.inbound tokens.
func (s *Server) registerPeerRoutes() {
	g := s.engine.Group("/peer/v1")
	g.Use(s.peerSideChannelAuthMiddleware())
	{
		g.GET("/ping", s.handlePeerPing)
		g.GET("/state", s.handlePeerState)
		g.GET("/events", s.handlePeerEvents)
	}
	s.registerPeerPairingRoutes()
}

// registerManagementV8PeerRoutes attaches the management v8 peer control endpoints.
func (s *Server) registerManagementV8PeerRoutes(v8 *gin.RouterGroup) {
	v8.GET("/peers", s.handleMgmtGetPeers)
	v8.PUT("/peers/settings", s.handleMgmtUpdatePeerSettings)
	v8.PUT("/peers/inbound/:id", s.handleMgmtUpsertInboundPeer)
	v8.DELETE("/peers/inbound/:id", s.handleMgmtDeleteInboundPeer)
	v8.POST("/peers/inbound/:id/rotate-token", s.handleMgmtRotateInboundPeerToken)
	v8.PUT("/peers/outbound/:id", s.handleMgmtUpsertOutboundPeer)
	v8.DELETE("/peers/outbound/:id", s.handleMgmtDeleteOutboundPeer)
	v8.POST("/peers/sync", s.handleMgmtSyncPeers)
	v8.GET("/peers/tailscale", s.handleMgmtGetTailscalePeers)
	v8.POST("/peers/tailscale/pair/start", s.handleMgmtStartTailscalePair)
	v8.POST("/peers/tailscale/pair/confirm", s.handleMgmtConfirmTailscalePair)
	v8.POST("/peers/tailscale/pair/cancel", s.handleMgmtCancelTailscalePair)
}

func extractRequestBearerOrAPIKey(c *gin.Context) string {
	if c == nil || c.Request == nil {
		return ""
	}
	if authz := strings.TrimSpace(c.GetHeader("Authorization")); authz != "" {
		if len(authz) > 7 && strings.EqualFold(authz[:7], "Bearer ") {
			return strings.TrimSpace(authz[7:])
		}
		return authz
	}
	if key := strings.TrimSpace(c.GetHeader("X-Api-Key")); key != "" {
		return key
	}
	if key := strings.TrimSpace(c.GetHeader("X-Goog-Api-Key")); key != "" {
		return key
	}
	if key := strings.TrimSpace(c.Query("key")); key != "" {
		return key
	}
	return ""
}

func (s *Server) peerSideChannelAuthMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		cfg := s.getConfig()
		token := extractRequestBearerOrAPIKey(c)
		inbound, ok := peer.AuthenticateInboundToken(cfg, token)
		if !ok {
			closeUnconsumedRequestOnAbort(c)
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
				"error":   "unauthorized_peer",
				"message": "valid peer token required",
			})
			return
		}
		c.Set(peerInboundContextKey, inbound)
		c.Next()
	}
}

func (s *Server) localServerID() string {
	if s != nil && s.peerManager != nil {
		if id := strings.TrimSpace(s.peerManager.ServerID()); id != "" {
			return id
		}
	}
	if cfg := s.getConfig(); cfg != nil {
		return strings.TrimSpace(cfg.ServerID)
	}
	return ""
}

// tryAuthenticateInboundPeer checks whether the incoming request carries a valid
// peers.inbound token. If so, it validates loop/hop guards, computes the strict
// per-peer exposure scope, resolves any X-CPA-Peer-Target pin, installs inline
// response header injection, and returns (inbound, handled=true).
// If handled=true and c.IsAborted(), the caller must stop immediately.
func (s *Server) tryAuthenticateInboundPeer(c *gin.Context, realtimeError bool) (*config.PeerInboundConfig, bool) {
	cfg := s.getConfig()
	if cfg == nil || len(cfg.Peers.Inbound) == 0 {
		return nil, false
	}
	token := extractRequestBearerOrAPIKey(c)
	inboundVal, ok := peer.AuthenticateInboundToken(cfg, token)
	if !ok {
		return nil, false
	}
	inbound := &inboundVal

	localID := s.localServerID()
	traversed := peer.ParsePathHeader(c.GetHeader(peer.HeaderPeerPath))
	if localID != "" && peer.PathContains(traversed, localID) {
		closeUnconsumedRequestOnAbort(c)
		c.AbortWithStatusJSON(http.StatusLoopDetected, gin.H{
			"error":   "peer_routing_loop",
			"message": "peer forwarding loop detected",
		})
		return inbound, true
	}

	hopLimit := cfg.Peers.EffectiveMaxHops()
	if rawHop := strings.TrimSpace(c.GetHeader(peer.HeaderPeerHopLimit)); rawHop != "" {
		parsed, errParse := strconv.Atoi(rawHop)
		if errParse != nil || parsed <= 0 {
			closeUnconsumedRequestOnAbort(c)
			c.AbortWithStatusJSON(http.StatusLoopDetected, gin.H{
				"error":   "peer_hop_limit_exceeded",
				"message": "peer forwarding hop limit exceeded",
			})
			return inbound, true
		}
		hopLimit = parsed
	}

	var allAuths []*coreauth.Auth
	if s.handlers != nil && s.handlers.AuthManager != nil {
		allAuths = s.handlers.AuthManager.List()
	}
	exposed := peer.FilterExposedAuths(*inbound, allAuths)
	allowedIDs := peer.AllowedAuthIDSet(*inbound, allAuths)

	scope := &coreauth.PeerScope{
		PeerID:         inbound.ID,
		AllowedAuthIDs: allowedIDs,
		TraversedPath:  traversed,
		HopLimit:       hopLimit,
	}
	reqCtx := coreauth.WithPeerScope(c.Request.Context(), scope)

	var pinnedAuthID string
	if targetRoute := strings.TrimSpace(c.GetHeader(peer.HeaderPeerTarget)); targetRoute != "" {
		target, okTarget := peer.ResolveTargetRouteID(localID, exposed, targetRoute)
		if !okTarget || target == nil {
			closeUnconsumedRequestOnAbort(c)
			c.AbortWithStatusJSON(http.StatusNotFound, gin.H{
				"error":   "peer_target_unavailable",
				"message": "requested peer account is not available or not exposed to this peer",
			})
			return inbound, true
		}
		pinnedAuthID = target.ID
		reqCtx = handlers.WithPinnedAuthID(reqCtx, pinnedAuthID)
		c.Set(peerPinnedAuthContextKey, pinnedAuthID)
	}

	var selMu sync.Mutex
	selectedAuthID := pinnedAuthID
	selectedCB := func(authID string) {
		selMu.Lock()
		selectedAuthID = authID
		selMu.Unlock()
	}
	reqCtx = handlers.WithSelectedAuthIDCallback(reqCtx, selectedCB)
	c.Set(peerSelectedCBContextKey, selectedCB)

	c.Writer = &peerHeaderResponseWriter{
		ResponseWriter: c.Writer,
		server:         s,
		getAuthID: func() string {
			selMu.Lock()
			defer selMu.Unlock()
			return selectedAuthID
		},
	}

	principal := "peer:" + inbound.ID
	c.Set(peerInboundContextKey, *inbound)
	c.Set("userApiKey", principal)
	c.Set("accessProvider", "peer")
	reqCtx = coreusage.WithAPIKey(reqCtx, principal)
	reqCtx = coreusage.WithAccessProvider(reqCtx, "peer")
	reqCtx = coreusage.WithIsNativeKey(reqCtx, false)
	c.Request = c.Request.WithContext(reqCtx)

	middleware.CaptureAuthenticatedRequestBody(c)
	_ = realtimeError
	return inbound, true
}

// peerOrAccessAuthMiddleware authenticates either an inbound linked peer (applying
// strict exposure scoping and inline state headers) or a normal client API key.
func (s *Server) peerOrAccessAuthMiddleware(realtimeError bool) gin.HandlerFunc {
	fallback := accessAuthMiddleware(s.accessManager, realtimeError)
	return func(c *gin.Context) {
		if _, handled := s.tryAuthenticateInboundPeer(c, realtimeError); handled {
			if c.IsAborted() {
				return
			}
			c.Next()
			return
		}
		fallback(c)
	}
}

// peerHeaderResponseWriter injects X-CPA-Peer-* inline coordination headers onto
// responses returned to linked peers right before status/headers hit the wire.
type peerHeaderResponseWriter struct {
	gin.ResponseWriter
	server     *Server
	getAuthID  func() string
	injected   bool
	injectOnce sync.Once
}

func (w *peerHeaderResponseWriter) injectHeaders() {
	w.injectOnce.Do(func() {
		w.injected = true
		if w.server == nil || w.server.peerManager == nil || w.getAuthID == nil {
			return
		}
		authID := strings.TrimSpace(w.getAuthID())
		if authID == "" {
			return
		}
		w.server.peerManager.WriteInlineResponseHeaders(w.Header(), authID)
	})
}

func (w *peerHeaderResponseWriter) WriteHeader(code int) {
	w.injectHeaders()
	w.ResponseWriter.WriteHeader(code)
}

func (w *peerHeaderResponseWriter) WriteHeaderNow() {
	w.injectHeaders()
	w.ResponseWriter.WriteHeaderNow()
}

func (w *peerHeaderResponseWriter) Write(data []byte) (int, error) {
	w.injectHeaders()
	return w.ResponseWriter.Write(data)
}

func (w *peerHeaderResponseWriter) WriteString(s string) (int, error) {
	w.injectHeaders()
	return w.ResponseWriter.WriteString(s)
}

func (w *peerHeaderResponseWriter) Flush() {
	w.injectHeaders()
	w.ResponseWriter.Flush()
}

// handlePeerPing responds to lightweight side-channel version/liveness checks.
func (s *Server) handlePeerPing(c *gin.Context) {
	inboundVal, _ := c.Get(peerInboundContextKey)
	inbound, _ := inboundVal.(config.PeerInboundConfig)
	c.JSON(http.StatusOK, gin.H{
		"ok":                     true,
		"protocol_version":       peer.ProtocolVersion,
		"min_compatible_version": peer.MinCompatibleProtocolVersion,
		"server_id":              s.localServerID(),
		"peer_id":                inbound.ID,
		"generated_at":           time.Now().UTC(),
	})
}

// handlePeerState serves the full exposed state snapshot for the authenticated peer.
func (s *Server) handlePeerState(c *gin.Context) {
	if s.peerManager == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "peer_manager_unavailable"})
		return
	}
	inboundVal, _ := c.Get(peerInboundContextKey)
	inbound, ok := inboundVal.(config.PeerInboundConfig)
	if !ok {
		c.AbortWithStatus(http.StatusUnauthorized)
		return
	}
	requesterPath := peer.ParsePathHeader(c.GetHeader(peer.HeaderPeerPath))
	snap := s.peerManager.BuildStateForInbound(inbound, requesterPath)
	payload, errMarshal := json.Marshal(snap)
	if errMarshal != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "marshal_failed"})
		return
	}
	c.Data(http.StatusOK, "application/json; charset=utf-8", payload)
}

// handlePeerEvents streams real-time state, backoff, quota, and session affinity updates via SSE.
func (s *Server) handlePeerEvents(c *gin.Context) {
	if s.peerManager == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "peer_manager_unavailable"})
		return
	}
	inboundVal, _ := c.Get(peerInboundContextKey)
	inbound, ok := inboundVal.(config.PeerInboundConfig)
	if !ok {
		c.AbortWithStatus(http.StatusUnauthorized)
		return
	}

	frozenCh := handoff.FrozenCh()
	if handoff.Frozen() {
		_ = handoff.NoteFrozen(c.Request.Context())
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "proxy is restarting"})
		return
	}

	c.Header("Content-Type", "text/event-stream")
	c.Header("Cache-Control", "no-cache")
	c.Header("Connection", "keep-alive")
	c.Header("X-Accel-Buffering", "no")
	c.Status(http.StatusOK)

	flusher, _ := c.Writer.(http.Flusher)
	requesterPath := peer.ParsePathHeader(c.GetHeader(peer.HeaderPeerPath))

	writeSnapshot := func() error {
		// Re-fetch current inbound config so hot-reloaded exposure changes apply immediately.
		currentInbound := inbound
		if cfg := s.getConfig(); cfg != nil {
			for _, in := range cfg.Peers.Inbound {
				if strings.EqualFold(in.ID, inbound.ID) {
					if !in.IsEnabled() {
						return fmt.Errorf("inbound peer disabled")
					}
					currentInbound = in
					break
				}
			}
		}
		snap := s.peerManager.BuildStateForInbound(currentInbound, requesterPath)
		evt := peer.EventMessage{
			ProtocolVersion: peer.ProtocolVersion,
			Type:            "state",
			ServerID:        snap.ServerID,
			Now:             snap.Now,
			State:           &snap,
		}
		data, errMarshal := json.Marshal(evt)
		if errMarshal != nil {
			return nil
		}
		if _, errWrite := fmt.Fprintf(c.Writer, "event: state\ndata: %s\n\n", string(data)); errWrite != nil {
			return errWrite
		}
		if flusher != nil {
			flusher.Flush()
		}
		return nil
	}

	if errInit := writeSnapshot(); errInit != nil {
		return
	}

	ch, unsub := s.peerManager.SubscribeEvents(inbound.ID)
	defer unsub()

	ticker := time.NewTicker(peerSSEKeepAliveInterval)
	defer ticker.Stop()

	ctx := c.Request.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case <-frozenCh:
			return
		case <-ticker.C:
			if _, errWrite := c.Writer.Write([]byte(": keep-alive\n\n")); errWrite != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
		case _, open := <-ch:
			if !open {
				return
			}
			if errSend := writeSnapshot(); errSend != nil {
				return
			}
		}
	}
}

// servePeerFilteredModels responds to /v1/models or /v1beta/models for a peer-scoped
// request, exposing ONLY the models backed by accounts allowed for that peer.
// This ensures exposure isolation holds even in native-fallback mode.
func (s *Server) servePeerFilteredModels(c *gin.Context, scope *coreauth.PeerScope, isAnthropic, isGemini bool) {
	if scope == nil {
		return
	}
	reg := registry.GetGlobalRegistry()
	seen := make(map[string]*registry.ModelInfo)
	ids := make([]string, 0)
	for authID := range scope.AllowedAuthIDs {
		for _, info := range reg.GetModelsForClient(authID) {
			if info == nil {
				continue
			}
			id := strings.TrimSpace(info.ID)
			if id == "" {
				continue
			}
			if _, ok := seen[id]; !ok {
				seen[id] = info
				ids = append(ids, id)
			}
		}
	}
	sort.Strings(ids)

	if isGemini {
		models := make([]map[string]any, 0, len(ids))
		for _, id := range ids {
			info := seen[id]
			display := info.DisplayName
			if display == "" {
				display = id
			}
			models = append(models, map[string]any{
				"name":             "models/" + id,
				"displayName":      display,
				"inputTokenLimit":  info.InputTokenLimit,
				"outputTokenLimit": info.OutputTokenLimit,
			})
		}
		c.JSON(http.StatusOK, gin.H{"models": models})
		return
	}

	if isAnthropic {
		data := make([]map[string]any, 0, len(ids))
		for _, id := range ids {
			info := seen[id]
			display := info.DisplayName
			if display == "" {
				display = id
			}
			data = append(data, map[string]any{
				"id":           id,
				"type":         "model",
				"display_name": display,
				"created_at":   time.Unix(info.Created, 0).UTC().Format(time.RFC3339),
			})
		}
		c.JSON(http.StatusOK, gin.H{
			"data":     data,
			"has_more": false,
		})
		return
	}

	data := make([]map[string]any, 0, len(ids))
	for _, id := range ids {
		info := seen[id]
		ownedBy := strings.TrimSpace(info.OwnedBy)
		if ownedBy == "" {
			ownedBy = strings.TrimSpace(info.Type)
		}
		if ownedBy == "" {
			ownedBy = "peer"
		}
		entry := map[string]any{
			"id":       id,
			"object":   "model",
			"created":  info.Created,
			"owned_by": ownedBy,
		}
		if info.DisplayName != "" {
			entry["display_name"] = info.DisplayName
		}
		if info.ContextLength > 0 {
			entry["context_length"] = info.ContextLength
		}
		data = append(data, entry)
	}
	c.JSON(http.StatusOK, gin.H{
		"object": "list",
		"data":   data,
	})
}

// --- Management v8 peer control handlers ---

type mgmtPeerInboundView struct {
	ID      string                  `json:"id"`
	Name    string                  `json:"name,omitempty"`
	Enabled bool                    `json:"enabled"`
	Token   string                  `json:"token"`
	Expose  config.PeerExposeConfig `json:"expose"`
	Exposed int                     `json:"exposed_accounts_count"`
}

type mgmtPeerOutboundView struct {
	ID             string               `json:"id"`
	Name           string               `json:"name,omitempty"`
	Enabled        bool                 `json:"enabled"`
	URL            string               `json:"url"`
	HasToken       bool                 `json:"has_token"`
	TokenPreview   string               `json:"token_preview,omitempty"`
	ProxyURL       string               `json:"proxy_url,omitempty"`
	Priority       int                  `json:"priority"`
	SyncInterval   string               `json:"sync_interval,omitempty"`
	FallbackModels []string             `json:"fallback_models,omitempty"`
	Status         *peer.PeerLinkStatus `json:"status,omitempty"`
}

type mgmtExposableAccountView struct {
	ID          string `json:"id"`
	Provider    string `json:"provider"`
	Label       string `json:"label"`
	IsPeer      bool   `json:"is_peer"`
	Hops        int    `json:"hops"`
	OriginPeer  string `json:"origin_peer,omitempty"`
	Disabled    bool   `json:"disabled"`
	ModelsCount int    `json:"models_count"`
}

type mgmtPeersResponse struct {
	ServerID           string                     `json:"server_id"`
	SyncInterval       string                     `json:"sync_interval"`
	MaxHops            int                        `json:"max_hops"`
	Inbound            []mgmtPeerInboundView      `json:"inbound"`
	Outbound           []mgmtPeerOutboundView     `json:"outbound"`
	Routes             []peer.RouteView           `json:"routes"`
	ExposableAccounts  []mgmtExposableAccountView `json:"exposable_accounts"`
	AvailableProviders []string                   `json:"available_providers"`
}

func maskPeerToken(token string) string {
	token = strings.TrimSpace(token)
	if token == "" {
		return ""
	}
	if len(token) <= 12 {
		return "****"
	}
	return token[:10] + "..." + token[len(token)-4:]
}

func (s *Server) buildMgmtPeersResponse() mgmtPeersResponse {
	cfg := s.getConfig()
	localID := s.localServerID()
	resp := mgmtPeersResponse{
		ServerID:           localID,
		SyncInterval:       config.DefaultPeerSyncInterval.String(),
		MaxHops:            config.DefaultPeerMaxHops,
		Inbound:            []mgmtPeerInboundView{},
		Outbound:           []mgmtPeerOutboundView{},
		Routes:             []peer.RouteView{},
		ExposableAccounts:  []mgmtExposableAccountView{},
		AvailableProviders: []string{},
	}
	if cfg != nil {
		resp.SyncInterval = cfg.Peers.EffectiveSyncInterval().String()
		resp.MaxHops = cfg.Peers.EffectiveMaxHops()
	}

	var allAuths []*coreauth.Auth
	if s.handlers != nil && s.handlers.AuthManager != nil {
		allAuths = s.handlers.AuthManager.List()
	}
	reg := registry.GetGlobalRegistry()
	provSet := make(map[string]struct{})
	for _, a := range allAuths {
		if a == nil {
			continue
		}
		prov := strings.ToLower(strings.TrimSpace(a.Provider))
		if prov != "" {
			provSet[prov] = struct{}{}
		}
		modelsCount := len(reg.GetModelsForClient(a.ID))
		resp.ExposableAccounts = append(resp.ExposableAccounts, mgmtExposableAccountView{
			ID:          a.ID,
			Provider:    prov,
			Label:       peer.SafeAccountLabel(a),
			IsPeer:      a.IsPeer(),
			Hops:        a.PeerHops(),
			OriginPeer:  a.PeerID(),
			Disabled:    a.Disabled,
			ModelsCount: modelsCount,
		})
	}
	sort.Slice(resp.ExposableAccounts, func(i, j int) bool {
		if resp.ExposableAccounts[i].Provider != resp.ExposableAccounts[j].Provider {
			return resp.ExposableAccounts[i].Provider < resp.ExposableAccounts[j].Provider
		}
		return resp.ExposableAccounts[i].Label < resp.ExposableAccounts[j].Label
	})
	for prov := range provSet {
		resp.AvailableProviders = append(resp.AvailableProviders, prov)
	}
	sort.Strings(resp.AvailableProviders)

	linkMap := make(map[string]peer.PeerLinkStatus)
	if s.peerManager != nil {
		st := s.peerManager.Status()
		resp.Routes = st.Routes
		if resp.Routes == nil {
			resp.Routes = []peer.RouteView{}
		}
		for _, ls := range st.Outbound {
			linkMap[ls.ID] = ls
		}
	}

	if cfg != nil {
		for _, in := range cfg.Peers.Inbound {
			exposedCount := len(peer.FilterExposedAuths(in, allAuths))
			resp.Inbound = append(resp.Inbound, mgmtPeerInboundView{
				ID:      in.ID,
				Name:    in.Name,
				Enabled: in.IsEnabled(),
				Token:   in.Token,
				Expose:  in.Expose,
				Exposed: exposedCount,
			})
		}
		for _, out := range cfg.Peers.Outbound {
			view := mgmtPeerOutboundView{
				ID:             out.ID,
				Name:           out.Name,
				Enabled:        out.IsEnabled(),
				URL:            out.URL,
				HasToken:       strings.TrimSpace(out.Token) != "",
				TokenPreview:   maskPeerToken(out.Token),
				ProxyURL:       out.ProxyURL,
				Priority:       out.Priority,
				SyncInterval:   out.SyncInterval,
				FallbackModels: append([]string(nil), out.FallbackModels...),
			}
			if ls, ok := linkMap[out.ID]; ok {
				lsCopy := ls
				view.Status = &lsCopy
			}
			resp.Outbound = append(resp.Outbound, view)
		}
	}
	return resp
}

func (s *Server) handleMgmtGetPeers(c *gin.Context) {
	payload, errMarshal := json.Marshal(s.buildMgmtPeersResponse())
	if errMarshal != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "marshal_failed"})
		return
	}
	c.Data(http.StatusOK, "application/json; charset=utf-8", payload)
}

func (s *Server) persistAndApplyPeersConfig(ctx context.Context, mutate func(cfg *config.Config) error) error {
	s.cfgMu.Lock()
	if s.cfg == nil {
		s.cfgMu.Unlock()
		return fmt.Errorf("server config unavailable")
	}
	nextCfg := s.cfg.CloneForRuntime()
	if errMut := mutate(nextCfg); errMut != nil {
		s.cfgMu.Unlock()
		return errMut
	}
	nextCfg.Peers.Normalize()
	if s.configFilePath != "" {
		if errSave := config.SaveConfigPreserveComments(s.configFilePath, nextCfg, true); errSave != nil {
			s.cfgMu.Unlock()
			return fmt.Errorf("save config: %w", errSave)
		}
	}
	s.cfg = nextCfg
	s.cfgMu.Unlock()

	if s.mgmt != nil {
		s.mgmt.SetConfig(nextCfg)
	}
	if s.peerManager != nil {
		s.peerManager.ApplyConfig(nextCfg)
	}
	if s.configReloadHook != nil {
		s.configReloadHook(ctx, nextCfg)
	}
	return nil
}

func (s *Server) handleMgmtUpdatePeerSettings(c *gin.Context) {
	var body struct {
		SyncInterval string `json:"sync_interval"`
		MaxHops      int    `json:"max_hops"`
	}
	raw, errRead := c.GetRawData()
	if errRead != nil || json.Unmarshal(raw, &body) != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
		return
	}
	if body.SyncInterval != "" {
		d, errParse := time.ParseDuration(strings.TrimSpace(body.SyncInterval))
		if errParse != nil || d < 2*time.Second {
			c.JSON(http.StatusBadRequest, gin.H{"error": "sync_interval must be a valid duration >= 2s"})
			return
		}
	}
	if body.MaxHops < 0 || body.MaxHops > 32 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "max_hops must be between 1 and 32"})
		return
	}

	if errSave := s.persistAndApplyPeersConfig(c.Request.Context(), func(cfg *config.Config) error {
		if body.SyncInterval != "" {
			cfg.Peers.SyncInterval = strings.TrimSpace(body.SyncInterval)
		}
		if body.MaxHops > 0 {
			cfg.Peers.MaxHops = body.MaxHops
		}
		return nil
	}); errSave != nil {
		log.Errorf("peers: save settings failed: %v", errSave)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errSave.Error()})
		return
	}
	s.handleMgmtGetPeers(c)
}

func (s *Server) handleMgmtUpsertInboundPeer(c *gin.Context) {
	id := strings.TrimSpace(c.Param("id"))
	if id == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "peer id is required"})
		return
	}
	var body struct {
		Name    string                  `json:"name"`
		Enabled *bool                   `json:"enabled"`
		Token   string                  `json:"token"`
		Expose  config.PeerExposeConfig `json:"expose"`
	}
	raw, errRead := c.GetRawData()
	if errRead != nil || json.Unmarshal(raw, &body) != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
		return
	}

	var resultToken string
	if errSave := s.persistAndApplyPeersConfig(c.Request.Context(), func(cfg *config.Config) error {
		idx := -1
		for i := range cfg.Peers.Inbound {
			if strings.EqualFold(cfg.Peers.Inbound[i].ID, id) {
				idx = i
				break
			}
		}
		token := strings.TrimSpace(body.Token)
		if token == "" {
			if idx >= 0 && strings.TrimSpace(cfg.Peers.Inbound[idx].Token) != "" {
				token = cfg.Peers.Inbound[idx].Token
			} else {
				generated, errGen := peer.GeneratePeerToken()
				if errGen != nil {
					return errGen
				}
				token = generated
			}
		}
		resultToken = token
		entry := config.PeerInboundConfig{
			ID:      id,
			Name:    strings.TrimSpace(body.Name),
			Token:   token,
			Enabled: body.Enabled,
			Expose:  body.Expose,
		}
		if idx >= 0 {
			cfg.Peers.Inbound[idx] = entry
		} else {
			cfg.Peers.Inbound = append(cfg.Peers.Inbound, entry)
		}
		return nil
	}); errSave != nil {
		log.Errorf("peers: upsert inbound peer %q failed: %v", id, errSave)
		c.JSON(http.StatusInternalServerError, gin.H{"error": errSave.Error()})
		return
	}
	resp := s.buildMgmtPeersResponse()
	payload, _ := json.Marshal(map[string]any{
		"peers": resp,
		"token": resultToken,
	})
	c.Data(http.StatusOK, "application/json; charset=utf-8", payload)
}

func (s *Server) handleMgmtRotateInboundPeerToken(c *gin.Context) {
	id := strings.TrimSpace(c.Param("id"))
	if id == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "peer id is required"})
		return
	}
	var newToken string
	if errSave := s.persistAndApplyPeersConfig(c.Request.Context(), func(cfg *config.Config) error {
		for i := range cfg.Peers.Inbound {
			if strings.EqualFold(cfg.Peers.Inbound[i].ID, id) {
				generated, errGen := peer.GeneratePeerToken()
				if errGen != nil {
					return errGen
				}
				cfg.Peers.Inbound[i].Token = generated
				newToken = generated
				return nil
			}
		}
		return fmt.Errorf("inbound peer %q not found", id)
	}); errSave != nil {
		if strings.Contains(errSave.Error(), "not found") {
			c.JSON(http.StatusNotFound, gin.H{"error": errSave.Error()})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": errSave.Error()})
		return
	}
	payload, _ := json.Marshal(map[string]any{
		"peers": s.buildMgmtPeersResponse(),
		"token": newToken,
	})
	c.Data(http.StatusOK, "application/json; charset=utf-8", payload)
}

func (s *Server) handleMgmtDeleteInboundPeer(c *gin.Context) {
	id := strings.TrimSpace(c.Param("id"))
	if id == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "peer id is required"})
		return
	}
	if errSave := s.persistAndApplyPeersConfig(c.Request.Context(), func(cfg *config.Config) error {
		filtered := make([]config.PeerInboundConfig, 0, len(cfg.Peers.Inbound))
		for _, in := range cfg.Peers.Inbound {
			if !strings.EqualFold(in.ID, id) {
				filtered = append(filtered, in)
			}
		}
		cfg.Peers.Inbound = filtered
		return nil
	}); errSave != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errSave.Error()})
		return
	}
	s.handleMgmtGetPeers(c)
}

func (s *Server) handleMgmtUpsertOutboundPeer(c *gin.Context) {
	id := strings.TrimSpace(c.Param("id"))
	if id == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "peer id is required"})
		return
	}
	var body struct {
		Name           string   `json:"name"`
		URL            string   `json:"url"`
		Token          string   `json:"token"`
		Enabled        *bool    `json:"enabled"`
		ProxyURL       string   `json:"proxy_url"`
		Priority       int      `json:"priority"`
		SyncInterval   string   `json:"sync_interval"`
		FallbackModels []string `json:"fallback_models"`
	}
	raw, errRead := c.GetRawData()
	if errRead != nil || json.Unmarshal(raw, &body) != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
		return
	}
	if strings.TrimSpace(body.URL) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "url is required"})
		return
	}

	if errSave := s.persistAndApplyPeersConfig(c.Request.Context(), func(cfg *config.Config) error {
		idx := -1
		for i := range cfg.Peers.Outbound {
			if strings.EqualFold(cfg.Peers.Outbound[i].ID, id) {
				idx = i
				break
			}
		}
		token := strings.TrimSpace(body.Token)
		if token == "" && idx >= 0 {
			token = cfg.Peers.Outbound[idx].Token
		}
		if token == "" {
			return fmt.Errorf("token is required for new outbound peer")
		}
		entry := config.PeerOutboundConfig{
			ID:             id,
			Name:           strings.TrimSpace(body.Name),
			URL:            strings.TrimRight(strings.TrimSpace(body.URL), "/"),
			Token:          token,
			Enabled:        body.Enabled,
			ProxyURL:       strings.TrimSpace(body.ProxyURL),
			Priority:       body.Priority,
			SyncInterval:   strings.TrimSpace(body.SyncInterval),
			FallbackModels: append([]string(nil), body.FallbackModels...),
		}
		if idx >= 0 {
			cfg.Peers.Outbound[idx] = entry
		} else {
			cfg.Peers.Outbound = append(cfg.Peers.Outbound, entry)
		}
		return nil
	}); errSave != nil {
		status := http.StatusInternalServerError
		if strings.Contains(errSave.Error(), "token is required") {
			status = http.StatusBadRequest
		}
		c.JSON(status, gin.H{"error": errSave.Error()})
		return
	}
	if s.peerManager != nil {
		s.peerManager.SyncAllNow(c.Request.Context())
	}
	s.handleMgmtGetPeers(c)
}

func (s *Server) handleMgmtDeleteOutboundPeer(c *gin.Context) {
	id := strings.TrimSpace(c.Param("id"))
	if id == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "peer id is required"})
		return
	}
	if errSave := s.persistAndApplyPeersConfig(c.Request.Context(), func(cfg *config.Config) error {
		filtered := make([]config.PeerOutboundConfig, 0, len(cfg.Peers.Outbound))
		for _, out := range cfg.Peers.Outbound {
			if !strings.EqualFold(out.ID, id) {
				filtered = append(filtered, out)
			}
		}
		cfg.Peers.Outbound = filtered
		return nil
	}); errSave != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": errSave.Error()})
		return
	}
	s.handleMgmtGetPeers(c)
}

func (s *Server) handleMgmtSyncPeers(c *gin.Context) {
	if s.peerManager != nil {
		s.peerManager.SyncAllNow(c.Request.Context())
	}
	s.handleMgmtGetPeers(c)
}
