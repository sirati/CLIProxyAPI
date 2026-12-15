package api

import (
	"context"
	"net/http"
	"os"
	"sort"
	"strings"

	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/peer"
	log "github.com/sirupsen/logrus"
)

func (s *Server) initTailscalePairing() {
	if s == nil {
		return
	}
	s.tailscalePairing = peer.NewTailscalePairingManager(peer.TailscalePairingOptions{
		ServerID: s.localServerID,
		LocalName: func() string {
			host, _ := os.Hostname()
			return strings.TrimSpace(host)
		},
		Config: s.getConfig,
		DefaultExpose: func() []string {
			return s.collectLocalProviderNames()
		},
		OnPaired: s.persistTailscalePairedPeer,
	})
}

// SetTailscalePairingManager replaces the Tailscale pairing manager (used by tests).
func (s *Server) SetTailscalePairingManager(mgr *peer.TailscalePairingManager) {
	if s == nil {
		return
	}
	s.tailscalePairing = mgr
}

// TailscalePairingManager returns the active Tailscale pairing manager.
func (s *Server) TailscalePairingManager() *peer.TailscalePairingManager {
	if s == nil {
		return nil
	}
	return s.tailscalePairing
}

func (s *Server) collectLocalProviderNames() []string {
	if s == nil || s.handlers == nil || s.handlers.AuthManager == nil {
		return nil
	}
	seen := make(map[string]struct{})
	out := make([]string, 0)
	for _, a := range s.handlers.AuthManager.List() {
		if a == nil || a.Disabled {
			continue
		}
		if a.Attributes != nil && a.Attributes["peer_id"] != "" {
			continue
		}
		prov := strings.ToLower(strings.TrimSpace(a.Provider))
		if prov == "" {
			continue
		}
		if _, ok := seen[prov]; ok {
			continue
		}
		seen[prov] = struct{}{}
		out = append(out, prov)
	}
	sort.Strings(out)
	return out
}

func (s *Server) persistTailscalePairedPeer(ctx context.Context, res peer.TailscalePairedResult) error {
	exposeProviders := res.ExposeProviders
	if len(exposeProviders) == 0 {
		exposeProviders = s.collectLocalProviderNames()
	}
	enabled := true
	errSave := s.persistAndApplyPeersConfig(ctx, func(cfg *config.Config) error {
		// Upsert inbound entry granting the paired Tailscale peer access with our freshly generated token.
		inEntry := config.PeerInboundConfig{
			ID:      res.PeerID,
			Name:    res.PeerName,
			Token:   res.InboundToken,
			Enabled: &enabled,
			Expose: config.PeerExposeConfig{
				Providers: append([]string(nil), exposeProviders...),
			},
		}
		inIdx := -1
		for i := range cfg.Peers.Inbound {
			if strings.EqualFold(cfg.Peers.Inbound[i].ID, res.PeerID) {
				inIdx = i
				break
			}
		}
		if inIdx >= 0 {
			cfg.Peers.Inbound[inIdx] = inEntry
		} else {
			cfg.Peers.Inbound = append(cfg.Peers.Inbound, inEntry)
		}

		// Upsert outbound entry pointing to the paired Tailscale peer with the token it issued us.
		outEntry := config.PeerOutboundConfig{
			ID:      res.PeerID,
			Name:    res.PeerName,
			URL:     strings.TrimRight(strings.TrimSpace(res.PeerURL), "/"),
			Token:   res.OutboundToken,
			Enabled: &enabled,
		}
		outIdx := -1
		for i := range cfg.Peers.Outbound {
			if strings.EqualFold(cfg.Peers.Outbound[i].ID, res.PeerID) {
				outIdx = i
				break
			}
		}
		if outIdx >= 0 {
			cfg.Peers.Outbound[outIdx] = outEntry
		} else {
			cfg.Peers.Outbound = append(cfg.Peers.Outbound, outEntry)
		}
		return nil
	})
	if errSave != nil {
		return errSave
	}
	log.WithFields(log.Fields{
		"peer_id":   res.PeerID,
		"peer_name": res.PeerName,
		"peer_url":  res.PeerURL,
	}).Info("tailscale pairing: saved mutual peer link")
	if s.peerManager != nil {
		s.peerManager.SyncAllNow(ctx)
	}
	return nil
}

// registerPeerPairingRoutes attaches the Tailscale SAS pairing endpoints under /peer/v1/pair/*.
// Every endpoint verifies the caller via tailscaled WhoIs so only nodes in the same tailnet can reach them.
func (s *Server) registerPeerPairingRoutes() {
	pairGroup := s.engine.Group("/peer/v1/pair")
	pairGroup.Use(s.tailscaleWhoIsMiddleware())
	{
		pairGroup.GET("/info", s.handlePeerPairInfo)
		pairGroup.POST("/propose", s.handlePeerPairPropose)
		pairGroup.POST("/confirm", s.handlePeerPairConfirm)
		pairGroup.POST("/cancel", s.handlePeerPairCancel)
	}
}

const tailscaleCallerContextKey = "cpa_tailscale_caller"

func (s *Server) tailscaleWhoIsMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		cfg := s.getConfig()
		if cfg == nil || !cfg.Peers.Tailscale.Enabled || s.tailscalePairing == nil {
			closeUnconsumedRequestOnAbort(c)
			c.AbortWithStatusJSON(http.StatusNotFound, gin.H{"error": "tailscale_pairing_disabled"})
			return
		}
		caller, err := s.tailscalePairing.VerifyTailscaleCaller(c.Request.Context(), c.Request.RemoteAddr)
		if err != nil {
			closeUnconsumedRequestOnAbort(c)
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
				"error":   "tailscale_caller_unverified",
				"message": "caller must belong to the same Tailscale tailnet",
			})
			return
		}
		c.Set(tailscaleCallerContextKey, caller)
		c.Next()
	}
}

func tailscaleCallerFromContext(c *gin.Context) *peer.TailscaleDevice {
	if c == nil {
		return nil
	}
	v, ok := c.Get(tailscaleCallerContextKey)
	if !ok {
		return nil
	}
	dev, _ := v.(*peer.TailscaleDevice)
	return dev
}

func (s *Server) handlePeerPairInfo(c *gin.Context) {
	info, err := s.tailscalePairing.LocalInfo(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": err.Error()})
		return
	}
	payload, _ := json.Marshal(info)
	c.Data(http.StatusOK, "application/json; charset=utf-8", payload)
}

func (s *Server) handlePeerPairPropose(c *gin.Context) {
	caller := tailscaleCallerFromContext(c)
	var req peer.TailscalePairProposeRequest
	raw, errRead := c.GetRawData()
	if errRead != nil || json.Unmarshal(raw, &req) != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
		return
	}
	resp, err := s.tailscalePairing.HandlePeerPropose(c.Request.Context(), caller, req)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	payload, _ := json.Marshal(resp)
	c.Data(http.StatusOK, "application/json; charset=utf-8", payload)
}

func (s *Server) handlePeerPairConfirm(c *gin.Context) {
	caller := tailscaleCallerFromContext(c)
	var req peer.TailscalePairConfirmRequest
	raw, errRead := c.GetRawData()
	if errRead != nil || json.Unmarshal(raw, &req) != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_json"})
		return
	}
	resp, err := s.tailscalePairing.HandlePeerConfirm(c.Request.Context(), caller, req)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	payload, _ := json.Marshal(resp)
	c.Data(http.StatusOK, "application/json; charset=utf-8", payload)
}

func (s *Server) handlePeerPairCancel(c *gin.Context) {
	caller := tailscaleCallerFromContext(c)
	s.tailscalePairing.HandlePeerCancel(caller)
	c.JSON(http.StatusOK, gin.H{"status": peer.PairStateCancelled})
}

// --- Management v8 Tailscale discovery & pairing endpoints ---

func (s *Server) handleMgmtGetTailscalePeers(c *gin.Context) {
	if s.tailscalePairing == nil {
		c.JSON(http.StatusOK, gin.H{"enabled": false, "peers": []any{}})
		return
	}
	resp := s.tailscalePairing.Discover(c.Request.Context())
	payload, _ := json.Marshal(resp)
	c.Data(http.StatusOK, "application/json; charset=utf-8", payload)
}

func (s *Server) handleMgmtStartTailscalePair(c *gin.Context) {
	if s.tailscalePairing == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "tailscale pairing unavailable"})
		return
	}
	var req struct {
		PeerNodeID      string   `json:"peer_node_id"`
		ExposeProviders []string `json:"expose_providers"`
	}
	raw, errRead := c.GetRawData()
	if errRead != nil || json.Unmarshal(raw, &req) != nil || strings.TrimSpace(req.PeerNodeID) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "peer_node_id is required"})
		return
	}
	sess, err := s.tailscalePairing.StartPairing(c.Request.Context(), req.PeerNodeID, req.ExposeProviders)
	if err != nil {
		payload, _ := json.Marshal(map[string]any{
			"error":   err.Error(),
			"session": sess,
		})
		c.Data(http.StatusBadGateway, "application/json; charset=utf-8", payload)
		return
	}
	payload, _ := json.Marshal(map[string]any{
		"session": sess,
	})
	c.Data(http.StatusOK, "application/json; charset=utf-8", payload)
}

func (s *Server) handleMgmtConfirmTailscalePair(c *gin.Context) {
	if s.tailscalePairing == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "tailscale pairing unavailable"})
		return
	}
	var req struct {
		PeerNodeID string `json:"peer_node_id"`
	}
	raw, errRead := c.GetRawData()
	if errRead != nil || json.Unmarshal(raw, &req) != nil || strings.TrimSpace(req.PeerNodeID) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "peer_node_id is required"})
		return
	}
	sess, err := s.tailscalePairing.ConfirmPairing(c.Request.Context(), req.PeerNodeID)
	if err != nil {
		payload, _ := json.Marshal(map[string]any{
			"error":   err.Error(),
			"session": sess,
		})
		c.Data(http.StatusBadGateway, "application/json; charset=utf-8", payload)
		return
	}
	payload, _ := json.Marshal(map[string]any{
		"session": sess,
		"peers":   s.buildMgmtPeersResponse(),
	})
	c.Data(http.StatusOK, "application/json; charset=utf-8", payload)
}

func (s *Server) handleMgmtCancelTailscalePair(c *gin.Context) {
	if s.tailscalePairing == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "tailscale pairing unavailable"})
		return
	}
	var req struct {
		PeerNodeID string `json:"peer_node_id"`
	}
	raw, errRead := c.GetRawData()
	if errRead != nil || json.Unmarshal(raw, &req) != nil || strings.TrimSpace(req.PeerNodeID) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "peer_node_id is required"})
		return
	}
	_ = s.tailscalePairing.CancelPairing(c.Request.Context(), req.PeerNodeID)
	c.JSON(http.StatusOK, gin.H{"status": peer.PairStateCancelled})
}
