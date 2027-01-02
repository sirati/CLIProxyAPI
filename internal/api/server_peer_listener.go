package api

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/peer"
	log "github.com/sirupsen/logrus"
)

const peerInterfacePollInterval = 5 * time.Second

type activePeerListener struct {
	addr     string
	listener net.Listener
	server   *http.Server
}

type peerListenerGroup struct {
	mu      sync.Mutex
	active  map[string]*activePeerListener
	stopCh  chan struct{}
	stopped bool
	started bool
}

func newPeerListenerGroup() *peerListenerGroup {
	return &peerListenerGroup{
		active: make(map[string]*activePeerListener),
		stopCh: make(chan struct{}),
	}
}

func extractTokenFromHTTPRequest(r *http.Request) string {
	if r == nil {
		return ""
	}
	if authz := strings.TrimSpace(r.Header.Get("Authorization")); authz != "" {
		if len(authz) > 7 && strings.EqualFold(authz[:7], "Bearer ") {
			return strings.TrimSpace(authz[7:])
		}
		return authz
	}
	if key := strings.TrimSpace(r.Header.Get("X-Api-Key")); key != "" {
		return key
	}
	if key := strings.TrimSpace(r.Header.Get("X-Goog-Api-Key")); key != "" {
		return key
	}
	if r.URL != nil {
		if key := strings.TrimSpace(r.URL.Query().Get("key")); key != "" {
			return key
		}
	}
	return ""
}

func isPeerDataPlanePath(path string) bool {
	return strings.HasPrefix(path, "/v1/") ||
		strings.HasPrefix(path, "/v1beta/") ||
		strings.HasPrefix(path, "/openai/v1/") ||
		strings.HasPrefix(path, "/backend-api/codex/") ||
		strings.HasPrefix(path, "/agy/")
}

// peerOnlyListenerHandler wraps s.engine for dedicated peer-only listeners so that
// management endpoints, panel assets, OAuth callbacks, and regular client API keys
// are never accessible over Tailscale or extra peer interfaces.
func (s *Server) peerOnlyListenerHandler() http.Handler {
	base := wrapUnconsumedRequestBodyHandler(s.engine)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := ""
		if r != nil && r.URL != nil {
			path = r.URL.Path
		}
		if strings.HasPrefix(path, "/peer/v1/") {
			base.ServeHTTP(w, r)
			return
		}
		if isPeerDataPlanePath(path) {
			cfg := s.getConfig()
			token := extractTokenFromHTTPRequest(r)
			if _, ok := peer.AuthenticateInboundToken(cfg, token); !ok {
				w.Header().Set("Content-Type", "application/json; charset=utf-8")
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"unauthorized_peer","message":"valid peer token required"}`))
				return
			}
			base.ServeHTTP(w, r)
			return
		}
		http.NotFound(w, r)
	})
}

func resolveInterfaceListenAddrs(ifaces []string, port int) []string {
	if len(ifaces) == 0 || port <= 0 {
		return nil
	}
	portStr := strconv.Itoa(port)
	seen := make(map[string]struct{})
	out := make([]string, 0, len(ifaces))
	for _, name := range ifaces {
		iface, err := net.InterfaceByName(strings.TrimSpace(name))
		if err != nil || iface == nil {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
				continue
			}
			addr := net.JoinHostPort(ip.String(), portStr)
			if _, ok := seen[addr]; ok {
				continue
			}
			seen[addr] = struct{}{}
			out = append(out, addr)
		}
	}
	sort.Strings(out)
	return out
}

func desiredPeerListenAddrs(cfg *config.Config) []string {
	if cfg == nil || !cfg.Peers.HasDedicatedPeerListener() {
		return nil
	}
	seen := make(map[string]struct{})
	out := make([]string, 0)
	add := func(addr string) {
		addr = strings.TrimSpace(addr)
		if addr == "" {
			return
		}
		if _, ok := seen[addr]; ok {
			return
		}
		seen[addr] = struct{}{}
		out = append(out, addr)
	}
	for _, explicit := range cfg.Peers.Listen {
		add(explicit)
	}
	for _, ifaceAddr := range resolveInterfaceListenAddrs(cfg.Peers.EffectiveListenInterfaces(), cfg.Peers.EffectiveListenPort()) {
		add(ifaceAddr)
	}
	sort.Strings(out)
	return out
}

func (s *Server) startPeerListeners() {
	if s == nil || s.peerListeners == nil {
		return
	}
	s.peerListeners.mu.Lock()
	if s.peerListeners.stopped || s.peerListeners.started {
		s.peerListeners.mu.Unlock()
		return
	}
	s.peerListeners.started = true
	stopCh := s.peerListeners.stopCh
	s.peerListeners.mu.Unlock()

	s.reconcilePeerListeners()

	go func() {
		ticker := time.NewTicker(peerInterfacePollInterval)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				s.reconcilePeerListeners()
			}
		}
	}()
}

func (s *Server) reconcilePeerListeners() {
	if s == nil || s.peerListeners == nil {
		return
	}
	cfg := s.getConfig()
	desiredList := desiredPeerListenAddrs(cfg)
	desired := make(map[string]struct{}, len(desiredList))
	for _, addr := range desiredList {
		desired[addr] = struct{}{}
	}

	g := s.peerListeners
	g.mu.Lock()
	if g.stopped {
		g.mu.Unlock()
		return
	}
	var toClose []*activePeerListener
	for addr, item := range g.active {
		if _, keep := desired[addr]; !keep {
			delete(g.active, addr)
			toClose = append(toClose, item)
		}
	}
	var toStart []string
	for _, addr := range desiredList {
		if _, running := g.active[addr]; !running {
			toStart = append(toStart, addr)
		}
	}
	g.mu.Unlock()

	for _, item := range toClose {
		log.Infof("peer listener: closing %s", item.addr)
		_ = item.server.Close()
		_ = item.listener.Close()
	}

	handler := s.peerOnlyListenerHandler()
	for _, addr := range toStart {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			log.Debugf("peer listener: unable to bind %s yet: %v", addr, err)
			continue
		}
		srv := &http.Server{
			Addr:              addr,
			Handler:           handler,
			ReadHeaderTimeout: muxSniffDeadline,
			IdleTimeout:       serverIdleTimeout,
		}
		item := &activePeerListener{
			addr:     addr,
			listener: ln,
			server:   srv,
		}
		g.mu.Lock()
		if g.stopped {
			g.mu.Unlock()
			_ = ln.Close()
			continue
		}
		g.active[addr] = item
		g.mu.Unlock()

		log.Infof("peer listener: serving peer-only endpoints on %s", ln.Addr().String())
		go func(activeItem *activePeerListener) {
			if errServe := activeItem.server.Serve(activeItem.listener); errServe != nil && !errors.Is(errServe, http.ErrServerClosed) && !errors.Is(errServe, net.ErrClosed) {
				log.Warnf("peer listener %s stopped: %v", activeItem.addr, errServe)
			}
			g.mu.Lock()
			if cur, ok := g.active[activeItem.addr]; ok && cur == activeItem {
				delete(g.active, activeItem.addr)
			}
			g.mu.Unlock()
		}(item)
	}
}

// StopPeerListeners shuts down dedicated peer-only listeners so a successor
// process taking over during seamless upgrade can bind them immediately.
func (s *Server) StopPeerListeners(ctx context.Context) {
	s.stopPeerListeners(ctx)
}

func (s *Server) stopPeerListeners(ctx context.Context) {
	if s == nil {
		return
	}
	if s.tailscalePairing != nil {
		s.tailscalePairing.Close()
	}
	if s.peerListeners == nil {
		return
	}
	g := s.peerListeners
	g.mu.Lock()
	if g.stopped {
		g.mu.Unlock()
		return
	}
	g.stopped = true
	close(g.stopCh)
	items := make([]*activePeerListener, 0, len(g.active))
	for addr, item := range g.active {
		delete(g.active, addr)
		items = append(items, item)
	}
	g.mu.Unlock()

	for _, item := range items {
		if err := item.server.Shutdown(ctx); err != nil && !errors.Is(err, http.ErrServerClosed) {
			_ = item.server.Close()
		}
		_ = item.listener.Close()
	}
}

// ActivePeerListenAddrs returns the currently bound peer-only listener addresses (useful for diagnostics and tests).
func (s *Server) ActivePeerListenAddrs() []string {
	if s == nil || s.peerListeners == nil {
		return nil
	}
	g := s.peerListeners
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]string, 0, len(g.active))
	for _, item := range g.active {
		if item.listener != nil {
			out = append(out, item.listener.Addr().String())
		} else {
			out = append(out, item.addr)
		}
	}
	sort.Strings(out)
	return out
}

// PeerOnlyHandler exposes the peer-only listener gatekeeper for unit testing.
func (s *Server) PeerOnlyHandler() http.Handler {
	return s.peerOnlyListenerHandler()
}

func formatListenError(addr string, err error) error {
	return fmt.Errorf("peer listener %s: %w", addr, err)
}
