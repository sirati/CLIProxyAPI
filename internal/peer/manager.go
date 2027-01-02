package peer

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/google/uuid"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/buildinfo"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/proxyutil"
	log "github.com/sirupsen/logrus"
)

const (
	// peerAuthIDPrefix namespaces virtual peer auth IDs inside auth.Manager.
	peerAuthIDPrefix = "peer:"

	// nativeFallbackReprobeInterval is how often a peer in native-fallback mode
	// re-checks GET /peer/v1/state to upgrade back to coordinated side-channel mode.
	nativeFallbackReprobeInterval = 60 * time.Second

	// transportFailureThreshold is how many consecutive transport failures demote a direct link
	// so multi-hop backup routes can immediately take over.
	transportFailureThreshold = 1
)

// PeerLinkStatus describes the runtime state of one configured outbound peer link.
type PeerLinkStatus struct {
	ID                  string   `json:"id"`
	Name                string   `json:"name"`
	URL                 string   `json:"url"`
	Enabled             bool     `json:"enabled"`
	Priority            int      `json:"priority"`
	Healthy             bool     `json:"healthy"`
	Mode                string   `json:"mode"`
	RemoteServerID      string   `json:"remote_server_id,omitempty"`
	RemoteVersion       string   `json:"remote_version,omitempty"`
	Capabilities        []string `json:"capabilities,omitempty"`
	RTTMs               int64    `json:"rtt_ms,omitempty"`
	ExposedAccounts     int      `json:"exposed_accounts"`
	ActiveAccounts      int      `json:"active_accounts"`
	LastSyncAt          string   `json:"last_sync_at,omitempty"`
	LastError           string   `json:"last_error,omitempty"`
	ConsecutiveFailures int      `json:"consecutive_failures,omitempty"`
}

// RouteView describes one active or standby route in the shortest-path peer route table.
type RouteView struct {
	CanonicalID    string   `json:"canonical_id"`
	AuthID         string   `json:"auth_id"`
	Provider       string   `json:"provider"`
	Label          string   `json:"label"`
	OriginServerID string   `json:"origin_server_id"`
	PeerID         string   `json:"peer_id"`
	PeerName       string   `json:"peer_name"`
	Hops           int      `json:"hops"`
	Path           []string `json:"path"`
	Mode           string   `json:"mode"`
	Available      bool     `json:"available"`
	ModelsCount    int      `json:"models_count"`
	StandbyRoutes  int      `json:"standby_routes"`
	BackoffUntil   string   `json:"backoff_until,omitempty"`
}

// StatusSnapshot is returned by GET /v8/management/peers.
type StatusSnapshot struct {
	ServerID string           `json:"server_id"`
	Outbound []PeerLinkStatus `json:"outbound"`
	Routes   []RouteView      `json:"routes"`
}

type routeCandidate struct {
	PeerID      string
	PeerName    string
	PeerURL     string
	PeerToken   string
	PeerProxy   string
	Priority    int
	RTTMs       int64
	Mode        string
	ClockOffset time.Duration
	Account     AccountSnapshot
	ObservedAt  time.Time
}

type peerLinkState struct {
	syncMu              sync.Mutex
	syncedOnce          bool
	cfg                 config.PeerOutboundConfig
	cancel              context.CancelFunc
	healthy             bool
	mode                string
	remoteServerID      string
	remoteVersion       string
	capabilities        []string
	rttMs               int64
	clockOffset         time.Duration
	lastSyncAt          time.Time
	lastSideProbeAt     time.Time
	lastError           string
	consecutiveFailures int
	sseUnsupported      bool
	routes              map[string]routeCandidate // canonicalID -> candidate
	sessions            []SessionBindingSnapshot
}

type activeRouteRecord struct {
	canonicalID string
	authID      string
	candidate   routeCandidate
	standby     int
}

type sseSubscriber struct {
	inboundID string
	notify    chan struct{}
}

// Manager coordinates peer-to-peer linking: outbound discovery & side-channel sync,
// shortest-path multi-hop route selection, automatic native endpoint fallback,
// joint session affinity, backoff/quota propagation, and inbound event fan-out.
type Manager struct {
	authManager *coreauth.Manager
	registry    *registry.ModelRegistry

	cfg      atomic.Pointer[config.Config]
	serverID atomic.Value // string

	nowFunc    func() time.Time
	httpClient *http.Client

	mu            sync.RWMutex
	recomputeMu   sync.Mutex
	upsertMu      sync.Mutex
	ctx           context.Context
	cancel        context.CancelFunc
	started       bool
	links         map[string]*peerLinkState
	activeRoutes  map[string]*activeRouteRecord // canonicalID -> active route
	authToCanon   map[string]string             // authID -> canonicalID
	subscribers   map[uint64]*sseSubscriber
	nextSubID     uint64
	removeHook    func()
	notifyTimerMu sync.Mutex
	notifyTimer   *time.Timer
}

// NewManager creates a new peer Manager bound to authManager and modelRegistry.
func NewManager(authManager *coreauth.Manager, modelRegistry *registry.ModelRegistry) *Manager {
	if modelRegistry == nil {
		modelRegistry = registry.GetGlobalRegistry()
	}
	m := &Manager{
		authManager:  authManager,
		registry:     modelRegistry,
		nowFunc:      time.Now,
		links:        make(map[string]*peerLinkState),
		activeRoutes: make(map[string]*activeRouteRecord),
		authToCanon:  make(map[string]string),
		subscribers:  make(map[uint64]*sseSubscriber),
	}
	m.serverID.Store(uuid.NewString())
	return m
}

// SetNowFunc overrides time.Now for deterministic tests.
func (m *Manager) SetNowFunc(fn func() time.Time) {
	if m == nil || fn == nil {
		return
	}
	m.mu.Lock()
	m.nowFunc = fn
	m.mu.Unlock()
}

// SetHTTPClient overrides the HTTP client used for peer side-channel requests in tests.
func (m *Manager) SetHTTPClient(client *http.Client) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.httpClient = client
	m.mu.Unlock()
}

func (m *Manager) now() time.Time {
	if m != nil && m.nowFunc != nil {
		return m.nowFunc()
	}
	return time.Now()
}

// ServerID returns this proxy's stable peer identity (config server.server-id or fallback UUID).
func (m *Manager) ServerID() string {
	if m == nil {
		return ""
	}
	if cfg := m.cfg.Load(); cfg != nil && strings.TrimSpace(cfg.ServerID) != "" {
		return strings.TrimSpace(cfg.ServerID)
	}
	if v, ok := m.serverID.Load().(string); ok {
		return v
	}
	return ""
}

// Start begins managing configured outbound peer links and observing auth changes for inbound fan-out.
func (m *Manager) Start(ctx context.Context, cfg *config.Config) {
	if m == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	m.mu.Lock()
	if m.started {
		m.mu.Unlock()
		m.ApplyConfig(cfg)
		return
	}
	runCtx, cancel := context.WithCancel(ctx)
	m.ctx = runCtx
	m.cancel = cancel
	m.started = true
	if m.authManager != nil {
		m.removeHook = m.authManager.AddHook(peerAuthHook{manager: m})
	}
	m.mu.Unlock()

	m.ApplyConfig(cfg)
}

// Stop tears down all outbound peer workers, removes virtual peer auths, and unhooks observers.
func (m *Manager) Stop() {
	if m == nil {
		return
	}
	m.recomputeMu.Lock()
	defer m.recomputeMu.Unlock()
	m.mu.Lock()
	for id, sub := range m.subscribers {
		delete(m.subscribers, id)
		if sub != nil && sub.notify != nil {
			close(sub.notify)
		}
	}
	if !m.started {
		m.mu.Unlock()
		return
	}
	m.started = false
	cancel := m.cancel
	m.cancel = nil
	removeHook := m.removeHook
	m.removeHook = nil
	for id, link := range m.links {
		if link.cancel != nil {
			link.cancel()
		}
		delete(m.links, id)
	}
	toRemove := make([]string, 0, len(m.activeRoutes))
	for canon, rec := range m.activeRoutes {
		toRemove = append(toRemove, rec.authID)
		delete(m.activeRoutes, canon)
	}
	m.authToCanon = make(map[string]string)
	m.mu.Unlock()

	if removeHook != nil {
		removeHook()
	}
	if cancel != nil {
		cancel()
	}
	m.notifyTimerMu.Lock()
	if m.notifyTimer != nil {
		m.notifyTimer.Stop()
		m.notifyTimer = nil
	}
	m.notifyTimerMu.Unlock()

	for _, authID := range toRemove {
		m.unregisterVirtualAuth(authID)
	}
}

// ApplyConfig reconciles outbound peer workers against cfg without interrupting unchanged healthy links.
func (m *Manager) ApplyConfig(cfg *config.Config) {
	if m == nil {
		return
	}
	if cfg != nil {
		cloned := cfg.CloneForRuntime()
		cloned.Peers.Normalize()
		if strings.TrimSpace(cloned.ServerID) != "" {
			m.serverID.Store(strings.TrimSpace(cloned.ServerID))
		}
		m.cfg.Store(cloned)
		cfg = cloned
	} else {
		m.cfg.Store(nil)
	}

	m.mu.Lock()
	if !m.started || m.ctx == nil {
		m.mu.Unlock()
		return
	}
	desired := make(map[string]config.PeerOutboundConfig)
	if cfg != nil {
		for _, out := range cfg.Peers.Outbound {
			id := strings.TrimSpace(out.ID)
			if id == "" || strings.TrimSpace(out.URL) == "" {
				continue
			}
			desired[id] = out
		}
	}

	// Stop removed or disabled or modified links.
	for id, link := range m.links {
		nextCfg, exists := desired[id]
		if !exists || !nextCfg.IsEnabled() || !sameOutboundPeerConfig(link.cfg, nextCfg) {
			if link.cancel != nil {
				link.cancel()
			}
			delete(m.links, id)
		}
	}

	// Start new or updated enabled links.
	toStart := make([]*peerLinkState, 0)
	for id, outCfg := range desired {
		if !outCfg.IsEnabled() {
			continue
		}
		if _, exists := m.links[id]; exists {
			continue
		}
		linkCtx, linkCancel := context.WithCancel(m.ctx)
		link := &peerLinkState{
			cfg:    outCfg,
			cancel: linkCancel,
			mode:   ModeDisconnected,
			routes: make(map[string]routeCandidate),
		}
		m.links[id] = link
		toStart = append(toStart, link)
		go m.runPeerWorker(linkCtx, link)
	}
	m.mu.Unlock()

	m.recomputeRoutes()
	m.scheduleSubscriberBroadcast()
	_ = toStart
}

func sameOutboundPeerConfig(a, b config.PeerOutboundConfig) bool {
	return a.ID == b.ID &&
		a.Name == b.Name &&
		a.URL == b.URL &&
		a.Token == b.Token &&
		a.IsEnabled() == b.IsEnabled() &&
		a.Priority == b.Priority &&
		a.ProxyURL == b.ProxyURL &&
		a.SyncInterval == b.SyncInterval &&
		slices.Equal(a.FallbackModels, b.FallbackModels)
}

// SyncAllNow synchronously triggers one sync pass against every enabled outbound peer.
func (m *Manager) SyncAllNow(ctx context.Context) {
	if m == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	m.mu.Lock()
	links := make([]*peerLinkState, 0, len(m.links))
	for _, l := range m.links {
		l.lastSideProbeAt = time.Time{}
		links = append(links, l)
	}
	m.mu.Unlock()

	var wg sync.WaitGroup
	for _, l := range links {
		wg.Add(1)
		go func(link *peerLinkState) {
			defer wg.Done()
			m.syncLinkOnce(ctx, link)
		}(l)
	}
	wg.Wait()
}

func (m *Manager) runPeerWorker(ctx context.Context, link *peerLinkState) {
	// Immediate initial sync so linked accounts appear right away unless
	// SyncAllNow already synchronized this link.
	m.syncLinkInitial(ctx, link)

	var sseCancel context.CancelFunc
	stopSSE := func() {
		if sseCancel != nil {
			sseCancel()
			sseCancel = nil
		}
	}
	defer stopSSE()

	ensureSSE := func() {
		m.mu.RLock()
		shouldRun := link.healthy && link.mode == ModeSideChannel && !link.sseUnsupported
		m.mu.RUnlock()
		if !shouldRun {
			stopSSE()
			return
		}
		if sseCancel != nil {
			return
		}
		subCtx, cancel := context.WithCancel(ctx)
		sseCancel = cancel
		go func() {
			m.runPeerEventStream(subCtx, link)
			cancel()
		}()
	}

	ensureSSE()

	for {
		interval := m.effectiveSyncInterval(link.cfg)
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
			m.syncLinkOnce(ctx, link)
			ensureSSE()
		}
	}
}

func (m *Manager) effectiveSyncInterval(out config.PeerOutboundConfig) time.Duration {
	if cfg := m.cfg.Load(); cfg != nil {
		return out.EffectiveSyncInterval(cfg.Peers)
	}
	return out.EffectiveSyncInterval(config.PeersConfig{})
}

// EffectiveMaxHops returns the configured maximum peer hop depth.
func (m *Manager) EffectiveMaxHops() int {
	return m.effectiveMaxHops()
}

func (m *Manager) effectiveMaxHops() int {
	if cfg := m.cfg.Load(); cfg != nil {
		return cfg.Peers.EffectiveMaxHops()
	}
	return config.DefaultPeerMaxHops
}

func (m *Manager) httpClientForLink(out config.PeerOutboundConfig) (*http.Client, func(), error) {
	m.mu.RLock()
	override := m.httpClient
	m.mu.RUnlock()
	if override != nil {
		return override, nil, nil
	}
	proxyURL := strings.TrimSpace(out.ProxyURL)
	if proxyURL == "" {
		if cfg := m.cfg.Load(); cfg != nil {
			proxyURL = strings.TrimSpace(cfg.ProxyURL)
		}
	}
	transport, _, err := proxyutil.BuildHTTPTransport(proxyURL)
	if err != nil {
		return nil, nil, err
	}
	client := &http.Client{}
	if transport != nil {
		client.Transport = transport
		return client, transport.CloseIdleConnections, nil
	}
	return client, nil, nil
}

// syncLinkOnce refreshes one outbound peer using the 3-level resilience ladder:
//  1. GET /peer/v1/state (side-channel with full quota/backoff/multi-hop/session coordination)
//  2. If side-channel is unavailable or incompatible: automatic native fallback via GET /v1/models
//     (or GET /v1beta/models / configured fallback-models), with periodic side-channel re-probing.
func (m *Manager) syncLinkInitial(ctx context.Context, link *peerLinkState) {
	if m == nil || link == nil {
		return
	}
	link.syncMu.Lock()
	defer link.syncMu.Unlock()
	if link.syncedOnce {
		return
	}
	m.syncLinkOnceLocked(ctx, link)
}

func (m *Manager) syncLinkOnce(ctx context.Context, link *peerLinkState) {
	if m == nil || link == nil {
		return
	}
	link.syncMu.Lock()
	defer link.syncMu.Unlock()
	m.syncLinkOnceLocked(ctx, link)
}

func (m *Manager) syncLinkOnceLocked(ctx context.Context, link *peerLinkState) {
	defer func() { link.syncedOnce = true }()
	outCfg := link.cfg
	now := m.now()

	m.mu.RLock()
	inFallback := link.mode == ModeNativeFallback
	lastSideProbe := link.lastSideProbeAt
	m.mu.RUnlock()

	trySideChannel := !inFallback || lastSideProbe.IsZero() || now.Sub(lastSideProbe) >= nativeFallbackReprobeInterval
	if trySideChannel {
		state, rttMs, incompatible, errSide := m.fetchPeerState(ctx, outCfg)
		if errSide == nil {
			m.applySideChannelState(link, state, rttMs, now)
			return
		}
		if incompatible {
			// Peer does not speak a compatible side-channel protocol (e.g. older or radically changed
			// version). Fall back cleanly to native endpoints without failing routing.
			if errNative := m.syncNativeFallback(ctx, link, now, errSide); errNative == nil {
				return
			}
		} else {
			// Transport or auth error on side-channel; still attempt native fallback if side-channel
			// returned an HTTP error, otherwise record link failure so backup paths can take over.
			if errNative := m.syncNativeFallback(ctx, link, now, errSide); errNative == nil {
				return
			}
			m.recordLinkFailure(link, errSide, now)
			return
		}
	}

	if errNative := m.syncNativeFallback(ctx, link, now, nil); errNative != nil {
		m.recordLinkFailure(link, errNative, now)
	}
}

func (m *Manager) fetchPeerState(ctx context.Context, out config.PeerOutboundConfig) (*StateResponse, int64, bool, error) {
	client, closeTransport, errClient := m.httpClientForLink(out)
	if errClient != nil {
		return nil, 0, false, errClient
	}
	if closeTransport != nil {
		defer closeTransport()
	}

	req, errReq := http.NewRequestWithContext(ctx, http.MethodGet, out.URL+"/peer/v1/state", nil)
	if errReq != nil {
		return nil, 0, false, errReq
	}
	req.Header.Set("Authorization", "Bearer "+out.Token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set(HeaderPeerProtocol, strconv.Itoa(ProtocolVersion))
	if selfID := m.ServerID(); selfID != "" {
		req.Header.Set(HeaderPeerPath, selfID)
	}

	start := m.now()
	resp, errDo := client.Do(req)
	if errDo != nil {
		return nil, 0, false, errDo
	}
	defer func() { _ = resp.Body.Close() }()
	rttMs := max(m.now().Sub(start).Milliseconds(), int64(0))

	body, errRead := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if errRead != nil {
		return nil, rttMs, false, errRead
	}

	switch resp.StatusCode {
	case http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusNotImplemented, http.StatusUpgradeRequired:
		return nil, rttMs, true, fmt.Errorf("peer side-channel unavailable (HTTP %d)", resp.StatusCode)
	case http.StatusUnauthorized, http.StatusForbidden:
		return nil, rttMs, false, fmt.Errorf("peer auth rejected (HTTP %d)", resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, rttMs, true, fmt.Errorf("peer state returned HTTP %d", resp.StatusCode)
	}

	var state StateResponse
	if errUnmarshal := json.Unmarshal(body, &state); errUnmarshal != nil {
		return nil, rttMs, true, fmt.Errorf("invalid peer state JSON: %w", errUnmarshal)
	}
	if state.MinCompatibleVersion > ProtocolVersion && state.MinCompatibleVersion > 0 {
		return nil, rttMs, true, fmt.Errorf("peer requires protocol >= %d (local=%d)", state.MinCompatibleVersion, ProtocolVersion)
	}
	if strings.TrimSpace(state.ServerID) == "" && len(state.Accounts) == 0 {
		return nil, rttMs, true, errors.New("peer state missing server_id and accounts")
	}
	return &state, rttMs, false, nil
}

func (m *Manager) applySideChannelState(link *peerLinkState, state *StateResponse, rttMs int64, now time.Time) {
	if link == nil || state == nil {
		return
	}
	selfID := m.ServerID()
	maxHops := m.effectiveMaxHops()

	var clockOffset time.Duration
	if !state.Now.IsZero() {
		clockOffset = now.Sub(state.Now)
	}

	nextRoutes := make(map[string]routeCandidate, len(state.Accounts))
	for _, acct := range state.Accounts {
		canon := strings.TrimSpace(acct.CanonicalID)
		provider := strings.ToLower(strings.TrimSpace(acct.Provider))
		if canon == "" || provider == "" {
			continue
		}
		// Loop prevention: reject any route whose path already contains our own server ID.
		if PathContains(acct.Path, selfID) || strings.EqualFold(strings.TrimSpace(acct.OriginServerID), selfID) {
			continue
		}
		hops := acct.Hops
		if hops <= 0 {
			hops = max(len(acct.Path), 1)
		}
		if hops > maxHops {
			continue
		}
		path := acct.Path
		if len(path) == 0 && strings.TrimSpace(state.ServerID) != "" {
			path = []string{strings.TrimSpace(state.ServerID)}
		}
		acct.Path = path
		acct.Hops = hops
		acct.Provider = provider

		nextRoutes[canon] = routeCandidate{
			PeerID:      link.cfg.ID,
			PeerName:    link.cfg.DisplayName(),
			PeerURL:     link.cfg.URL,
			PeerToken:   link.cfg.Token,
			PeerProxy:   link.cfg.ProxyURL,
			Priority:    link.cfg.Priority,
			RTTMs:       rttMs,
			Mode:        ModeSideChannel,
			ClockOffset: clockOffset,
			Account:     acct,
			ObservedAt:  now,
		}
	}

	supportsEvents := len(state.Capabilities) == 0 || slices.Contains(state.Capabilities, "events")

	m.mu.Lock()
	link.healthy = true
	link.remoteServerID = strings.TrimSpace(state.ServerID)
	link.remoteVersion = strings.TrimSpace(state.ProxyVersion)
	link.capabilities = append([]string(nil), state.Capabilities...)
	link.rttMs = rttMs
	link.clockOffset = clockOffset
	link.lastSyncAt = now
	link.lastSideProbeAt = now
	link.lastError = ""
	link.consecutiveFailures = 0
	if link.sseUnsupported || !supportsEvents {
		link.mode = ModeSideChannelPoll
	} else {
		link.mode = ModeSideChannel
	}
	for k, rc := range nextRoutes {
		rc.Mode = link.mode
		nextRoutes[k] = rc
	}
	link.routes = nextRoutes
	link.sessions = append([]SessionBindingSnapshot(nil), state.Sessions...)
	m.mu.Unlock()

	m.recomputeRoutes()
	m.importSessionsForLink(state.Sessions, clockOffset, now)
	m.scheduleSubscriberBroadcast()
}

func (m *Manager) syncNativeFallback(ctx context.Context, link *peerLinkState, now time.Time, sideErr error) error {
	out := link.cfg
	client, closeTransport, errClient := m.httpClientForLink(out)
	if errClient != nil {
		return errClient
	}
	if closeTransport != nil {
		defer closeTransport()
	}

	start := m.now()
	modelsByProvider, errDiscover := discoverNativeModels(ctx, client, out)
	rttMs := max(m.now().Sub(start).Milliseconds(), int64(0))
	if errDiscover != nil {
		if len(out.FallbackModels) == 0 {
			return errDiscover
		}
		modelsByProvider = groupModelsByInferredProvider(out.FallbackModels, nil)
	}

	nextRoutes := make(map[string]routeCandidate, len(modelsByProvider))
	for provider, models := range modelsByProvider {
		canon := "native:" + out.ID + ":" + provider
		nextRoutes[canon] = routeCandidate{
			PeerID:    out.ID,
			PeerName:  out.DisplayName(),
			PeerURL:   out.URL,
			PeerToken: out.Token,
			PeerProxy: out.ProxyURL,
			Priority:  out.Priority,
			RTTMs:     rttMs,
			Mode:      ModeNativeFallback,
			Account: AccountSnapshot{
				CanonicalID:    canon,
				OriginServerID: "native:" + out.ID,
				RouteID:        "",
				Provider:       provider,
				Label:          out.DisplayName() + " (" + provider + " fallback)",
				Path:           []string{"native:" + out.ID},
				Hops:           1,
				Available:      true,
				Protocols:      ProtocolsForProvider(provider),
				Models:         models,
			},
			ObservedAt: now,
		}
	}

	m.mu.Lock()
	link.healthy = true
	link.mode = ModeNativeFallback
	link.rttMs = rttMs
	link.lastSyncAt = now
	link.lastSideProbeAt = now
	link.consecutiveFailures = 0
	if sideErr != nil {
		link.lastError = "native fallback active: " + sideErr.Error()
	} else {
		link.lastError = ""
	}
	link.routes = nextRoutes
	link.sessions = nil
	m.mu.Unlock()

	m.recomputeRoutes()
	m.scheduleSubscriberBroadcast()
	return nil
}

func discoverNativeModels(ctx context.Context, client *http.Client, out config.PeerOutboundConfig) (map[string][]ModelSnapshot, error) {
	req, errReq := http.NewRequestWithContext(ctx, http.MethodGet, out.URL+"/v1/models", nil)
	if errReq != nil {
		return nil, errReq
	}
	req.Header.Set("Authorization", "Bearer "+out.Token)
	req.Header.Set("Accept", "application/json")

	resp, errDo := client.Do(req)
	if errDo != nil {
		return nil, errDo
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("native /v1/models returned HTTP %d", resp.StatusCode)
	}
	body, errRead := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if errRead != nil {
		return nil, errRead
	}
	data := ojson.GetBytesNoCopy(body, "data")
	if !data.Exists() || !data.IsArray() {
		return nil, errors.New("native /v1/models response missing data array")
	}

	var ids []string
	ownedBy := make(map[string]string)
	data.ForEach(func(_, item ojson.Result) bool {
		id := strings.TrimSpace(item.Get("id").String())
		if id == "" {
			return true
		}
		ids = append(ids, id)
		if owner := strings.TrimSpace(item.Get("owned_by").String()); owner != "" {
			ownedBy[id] = owner
		}
		return true
	})
	if len(ids) == 0 {
		return nil, errors.New("native /v1/models returned empty model list")
	}
	return groupModelsByInferredProvider(ids, ownedBy), nil
}

func groupModelsByInferredProvider(modelIDs []string, ownedBy map[string]string) map[string][]ModelSnapshot {
	grouped := make(map[string][]ModelSnapshot)
	seen := make(map[string]map[string]struct{})
	for _, rawID := range modelIDs {
		id := strings.TrimSpace(rawID)
		if id == "" {
			continue
		}
		provider := inferNativeProvider(id, ownedBy[id])
		if seen[provider] == nil {
			seen[provider] = make(map[string]struct{})
		}
		if _, dup := seen[provider][id]; dup {
			continue
		}
		seen[provider][id] = struct{}{}
		grouped[provider] = append(grouped[provider], ModelSnapshot{ID: id})
	}
	return grouped
}

func inferNativeProvider(modelID, owner string) string {
	lowerID := strings.ToLower(strings.TrimSpace(modelID))
	lowerOwner := strings.ToLower(strings.TrimSpace(owner))
	switch {
	case strings.Contains(lowerOwner, "anthropic") || strings.HasPrefix(lowerID, "claude"):
		return "claude"
	case strings.Contains(lowerOwner, "antigravity"):
		return "antigravity"
	case strings.Contains(lowerOwner, "google") || strings.HasPrefix(lowerID, "gemini"):
		return "gemini"
	case strings.Contains(lowerOwner, "xai") || strings.HasPrefix(lowerID, "grok"):
		return "xai"
	case strings.HasPrefix(lowerID, "gpt-") || strings.HasPrefix(lowerID, "o1") || strings.HasPrefix(lowerID, "o3") || strings.HasPrefix(lowerID, "o4") || strings.Contains(lowerID, "codex"):
		return "codex"
	default:
		if info := registry.LookupModelInfo(modelID); info != nil && strings.TrimSpace(info.Type) != "" {
			t := strings.ToLower(strings.TrimSpace(info.Type))
			if t == "openai" {
				return "codex"
			}
			return t
		}
		return "codex"
	}
}

func (m *Manager) recordLinkFailure(link *peerLinkState, err error, now time.Time) {
	if link == nil {
		return
	}
	m.mu.Lock()
	link.consecutiveFailures++
	if err != nil {
		link.lastError = err.Error()
	}
	demoted := false
	if link.consecutiveFailures >= transportFailureThreshold && link.healthy {
		link.healthy = false
		link.mode = ModeDisconnected
		demoted = true
	}
	link.lastSyncAt = now
	m.mu.Unlock()

	if demoted {
		m.recomputeRoutes()
		m.scheduleSubscriberBroadcast()
	}
}

// ReportTransportFailure records a data-plane transport failure against peerID,
// immediately promoting any lower-priority or multi-hop backup route for the same accounts.
func (m *Manager) ReportTransportFailure(peerID string, err error) {
	if m == nil || strings.TrimSpace(peerID) == "" {
		return
	}
	m.mu.RLock()
	link := m.links[peerID]
	m.mu.RUnlock()
	if link != nil {
		m.recordLinkFailure(link, err, m.now())
	}
}

// HandleInlineResponse applies synchronous X-CPA-Peer-Backoff and X-CPA-Peer-Quota
// headers returned on data-plane responses from a peer proxy.
func (m *Manager) HandleInlineResponse(peerID, authID string, headers http.Header, statusCode int) {
	if m == nil || len(headers) == 0 || strings.TrimSpace(authID) == "" {
		return
	}
	now := m.now()

	var clockOffset time.Duration
	m.mu.RLock()
	if link := m.links[peerID]; link != nil {
		clockOffset = link.clockOffset
	}
	m.mu.RUnlock()

	var backoffUpdate *coreauth.PeerBackoffUpdate
	if rawBackoff := headers.Get(HeaderPeerBackoff); rawBackoff != "" {
		var bs BackoffSnapshot
		if DecodeHeaderJSON(rawBackoff, &bs) {
			bu := backoffSnapshotToAuthUpdate(&bs, clockOffset, now)
			backoffUpdate = &bu
		}
	}

	var quotaUpdate *coreauth.PeerQuotaUpdate
	if rawQuota := headers.Get(HeaderPeerQuota); rawQuota != "" {
		var qs QuotaSnapshot
		if DecodeHeaderJSON(rawQuota, &qs) {
			quotaUpdate = &coreauth.PeerQuotaUpdate{
				Signals:        qs.Signals,
				Exhausted:      qs.Exhausted,
				RoutingStopped: qs.RoutingStopped,
			}
		}
	}

	if backoffUpdate != nil || quotaUpdate != nil {
		if m.authManager != nil && m.authManager.ApplyPeerState(authID, quotaUpdate, backoffUpdate, now) {
			m.scheduleSubscriberBroadcast()
		}
	}
	_ = statusCode
}

func (m *Manager) runPeerEventStream(ctx context.Context, link *peerLinkState) {
	out := link.cfg
	client, closeTransport, errClient := m.httpClientForLink(out)
	if errClient != nil {
		return
	}
	if closeTransport != nil {
		defer closeTransport()
	}

	req, errReq := http.NewRequestWithContext(ctx, http.MethodGet, out.URL+"/peer/v1/events", nil)
	if errReq != nil {
		return
	}
	req.Header.Set("Authorization", "Bearer "+out.Token)
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set(HeaderPeerProtocol, strconv.Itoa(ProtocolVersion))
	if selfID := m.ServerID(); selfID != "" {
		req.Header.Set(HeaderPeerPath, selfID)
	}

	resp, errDo := client.Do(req)
	if errDo != nil {
		return
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed || resp.StatusCode == http.StatusNotImplemented {
		m.mu.Lock()
		link.sseUnsupported = true
		if link.mode == ModeSideChannel {
			link.mode = ModeSideChannelPoll
		}
		m.mu.Unlock()
		return
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return
	}

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if payload == "" {
			continue
		}
		var evt EventMessage
		if errUnmarshal := json.Unmarshal([]byte(payload), &evt); errUnmarshal != nil {
			continue
		}
		if evt.Type == "state" && evt.State != nil {
			m.mu.RLock()
			rtt := link.rttMs
			m.mu.RUnlock()
			m.applySideChannelState(link, evt.State, rtt, m.now())
		}
	}
}

// recomputeRoutes builds the shortest-path active route table across all healthy outbound
// peers, ensuring each underlying canonical account is routed over its most direct path.
func (m *Manager) recomputeRoutes() {
	if m == nil {
		return
	}
	m.recomputeMu.Lock()
	defer m.recomputeMu.Unlock()
	now := m.now()

	m.mu.Lock()
	grouped := make(map[string][]routeCandidate)
	for _, link := range m.links {
		if !link.healthy {
			continue
		}
		for canon, cand := range link.routes {
			grouped[canon] = append(grouped[canon], cand)
		}
	}

	winners := make(map[string]*activeRouteRecord, len(grouped))
	for canon, cands := range grouped {
		sort.SliceStable(cands, func(i, j int) bool {
			return betterRouteCandidate(cands[i], cands[j])
		})
		best := cands[0]
		winners[canon] = &activeRouteRecord{
			canonicalID: canon,
			authID:      peerAuthIDPrefix + canon,
			candidate:   best,
			standby:     len(cands) - 1,
		}
	}

	var removedAuthIDs []string
	for canon, prev := range m.activeRoutes {
		if _, stillPresent := winners[canon]; !stillPresent {
			removedAuthIDs = append(removedAuthIDs, prev.authID)
		}
	}

	m.activeRoutes = winners
	m.authToCanon = make(map[string]string, len(winners))
	orderedWinners := make([]*activeRouteRecord, 0, len(winners))
	for canon, rec := range winners {
		m.authToCanon[rec.authID] = canon
		orderedWinners = append(orderedWinners, rec)
	}
	m.mu.Unlock()

	for _, authID := range removedAuthIDs {
		m.unregisterVirtualAuth(authID)
	}
	for _, rec := range orderedWinners {
		m.upsertVirtualAuth(rec, now)
	}
}

// betterRouteCandidate implements strict shortest-path preference:
// 1. Strictly fewer hops (most direct route always wins)
// 2. Coordinated side-channel mode over native-fallback when hops are equal
// 3. Higher outbound peer priority
// 4. Lower observed RTT (when both > 0), then deterministic peer ID
func betterRouteCandidate(a, b routeCandidate) bool {
	if a.Account.Hops != b.Account.Hops {
		return a.Account.Hops < b.Account.Hops
	}
	aFallback := a.Mode == ModeNativeFallback
	bFallback := b.Mode == ModeNativeFallback
	if aFallback != bFallback {
		return !aFallback
	}
	if a.Priority != b.Priority {
		return a.Priority > b.Priority
	}
	if a.RTTMs > 0 && b.RTTMs > 0 && a.RTTMs != b.RTTMs {
		return a.RTTMs < b.RTTMs
	}
	return a.PeerID < b.PeerID
}

func (m *Manager) upsertVirtualAuth(rec *activeRouteRecord, now time.Time) {
	if m == nil || m.authManager == nil || rec == nil {
		return
	}
	m.upsertMu.Lock()
	defer m.upsertMu.Unlock()
	c := rec.candidate
	acct := c.Account

	attrs := map[string]string{
		coreauth.AttributeRuntimeOnly:        "true",
		coreauth.AttributeAuthKind:           coreauth.AuthKindPeer,
		coreauth.AttributePeerID:             c.PeerID,
		coreauth.AttributePeerName:           c.PeerName,
		coreauth.AttributePeerURL:            c.PeerURL,
		coreauth.AttributePeerToken:          c.PeerToken,
		coreauth.AttributePeerCanonicalID:    rec.canonicalID,
		coreauth.AttributePeerOriginServerID: acct.OriginServerID,
		coreauth.AttributePeerRouteID:        acct.RouteID,
		coreauth.AttributePeerHops:           strconv.Itoa(acct.Hops),
		coreauth.AttributePeerPath:           strings.Join(acct.Path, ","),
		coreauth.AttributePeerMode:           c.Mode,
	}
	if c.PeerProxy != "" {
		attrs[coreauth.AttributePeerProxyURL] = c.PeerProxy
	}
	if acct.Weight > 0 {
		attrs[coreauth.AttributeWeight] = strconv.Itoa(acct.Weight)
	}
	if acct.Priority != 0 {
		attrs["priority"] = strconv.Itoa(acct.Priority)
	}
	if acct.Quota != nil && acct.Quota.RoutingStopped {
		attrs[coreauth.AttributePeerRoutingStopped] = "true"
	}

	label := acct.Label
	if label == "" {
		label = fmt.Sprintf("%s (%s, %dh)", acct.Provider, c.PeerName, acct.Hops)
	}

	status := coreauth.StatusActive
	unavailable := !acct.Available
	if !acct.Available {
		status = coreauth.StatusError
	}

	ctx := coreauth.WithSkipPersist(context.Background())
	existing, exists := m.authManager.GetByID(rec.authID)
	if !exists || existing == nil {
		a := &coreauth.Auth{
			ID:          rec.authID,
			Provider:    acct.Provider,
			Label:       label,
			Status:      status,
			Unavailable: unavailable,
			Attributes:  attrs,
			Metadata: map[string]any{
				"type":              acct.Provider,
				"peer_id":           c.PeerID,
				"peer_name":         c.PeerName,
				"peer_hops":         acct.Hops,
				"peer_path":         acct.Path,
				"peer_mode":         c.Mode,
				"peer_canonical_id": rec.canonicalID,
			},
			CreatedAt: now,
			UpdatedAt: now,
		}
		if _, errReg := m.authManager.Register(ctx, a); errReg != nil {
			log.WithError(errReg).Warnf("peer: register virtual auth %s failed", rec.authID)
			return
		}
	} else {
		updated := existing.Clone()
		updated.Provider = acct.Provider
		updated.Label = label
		updated.Attributes = attrs
		if updated.Metadata == nil {
			updated.Metadata = make(map[string]any)
		}
		updated.Metadata["type"] = acct.Provider
		updated.Metadata["peer_id"] = c.PeerID
		updated.Metadata["peer_name"] = c.PeerName
		updated.Metadata["peer_hops"] = acct.Hops
		updated.Metadata["peer_path"] = acct.Path
		updated.Metadata["peer_mode"] = c.Mode
		updated.Metadata["peer_canonical_id"] = rec.canonicalID
		if !acct.Available {
			updated.Unavailable = true
		}
		updated.UpdatedAt = now
		if _, errUpd := m.authManager.Update(ctx, updated); errUpd != nil {
			log.WithError(errUpd).Warnf("peer: update virtual auth %s failed", rec.authID)
		}
	}

	// Register models exposed by this account in the model registry.
	modelInfos := buildModelInfosFromSnapshots(acct.Provider, acct.Models)
	if m.registry != nil {
		if len(modelInfos) > 0 {
			m.registry.RegisterClient(rec.authID, acct.Provider, modelInfos)
		}
	}

	// Synchronize egress quota signals and backoff state onto the virtual auth.
	var quotaUpd *coreauth.PeerQuotaUpdate
	if acct.Quota != nil {
		quotaUpd = &coreauth.PeerQuotaUpdate{
			Signals:        maps.Clone(acct.Quota.Signals),
			Exhausted:      acct.Quota.Exhausted,
			RoutingStopped: acct.Quota.RoutingStopped,
		}
	}
	var backoffUpd *coreauth.PeerBackoffUpdate
	if c.Mode != ModeNativeFallback {
		// In side-channel mode, egress backoff is authoritative (including clear when nil).
		if acct.Backoff != nil {
			bu := backoffSnapshotToAuthUpdate(acct.Backoff, c.ClockOffset, now)
			backoffUpd = &bu
		} else {
			backoffUpd = &coreauth.PeerBackoffUpdate{}
		}
	}
	if quotaUpd != nil || backoffUpd != nil {
		m.authManager.ApplyPeerState(rec.authID, quotaUpd, backoffUpd, now)
	}
}

func (m *Manager) unregisterVirtualAuth(authID string) {
	if m.registry != nil {
		m.registry.UnregisterClient(authID)
	}
	if m.authManager != nil {
		m.authManager.Remove(coreauth.WithSkipPersist(context.Background()), authID)
	}
}

func buildModelInfosFromSnapshots(provider string, snapshots []ModelSnapshot) []*registry.ModelInfo {
	if len(snapshots) == 0 {
		return nil
	}
	out := make([]*registry.ModelInfo, 0, len(snapshots))
	for _, snap := range snapshots {
		id := strings.TrimSpace(snap.ID)
		if id == "" {
			continue
		}
		if base := registry.LookupStaticModelInfoByChannel(id, provider); base != nil {
			if snap.DisplayName != "" {
				base.DisplayName = snap.DisplayName
			}
			if snap.ContextLength > 0 {
				base.ContextLength = snap.ContextLength
			}
			if snap.MaxCompletionTokens > 0 {
				base.MaxCompletionTokens = snap.MaxCompletionTokens
			}
			out = append(out, base)
			continue
		}
		info := &registry.ModelInfo{
			ID:                         id,
			Object:                     "model",
			OwnedBy:                    provider,
			Type:                       provider,
			DisplayName:                snap.DisplayName,
			ContextLength:              snap.ContextLength,
			MaxCompletionTokens:        snap.MaxCompletionTokens,
			SupportConfigurationUpdate: snap.SupportConfigurationUpdate,
			SupportsWebSearch:          snap.SupportsWebSearch,
		}
		if len(snap.ThinkingLevels) > 0 || snap.ThinkingMin > 0 || snap.ThinkingMax > 0 {
			info.Thinking = &registry.ThinkingSupport{
				Min:            snap.ThinkingMin,
				Max:            snap.ThinkingMax,
				ZeroAllowed:    snap.ThinkingZeroAllowed,
				DynamicAllowed: snap.ThinkingDynamicAllowed,
				Levels:         append([]string(nil), snap.ThinkingLevels...),
			}
		}
		out = append(out, info)
	}
	return out
}

func backoffSnapshotToAuthUpdate(bs *BackoffSnapshot, clockOffset time.Duration, now time.Time) coreauth.PeerBackoffUpdate {
	if bs == nil {
		return coreauth.PeerBackoffUpdate{}
	}
	authUntil := ResolveDeadline(now, bs.RetryAfterMs, bs.AuthCooldownUntil, clockOffset)
	if outageUntil := ResolveDeadline(now, bs.OutageRetryMs, bs.OutageUntil, clockOffset); outageUntil.After(authUntil) {
		authUntil = outageUntil
	}
	if codexUntil := ResolveDeadline(now, bs.CodexPauseMs, bs.CodexPausedUntil, clockOffset); codexUntil.After(authUntil) {
		authUntil = codexUntil
	}
	upd := coreauth.PeerBackoffUpdate{
		AuthCooldownUntil: authUntil,
		QuotaExceeded:     bs.QuotaExceeded,
		Reason:            bs.Reason,
		StatusCode:        bs.StatusCode,
	}
	if len(bs.Models) > 0 {
		upd.Models = make(map[string]coreauth.PeerModelBackoffSnapshot, len(bs.Models))
		for model, ms := range bs.Models {
			until := ResolveDeadline(now, ms.RetryAfterMs, ms.Until, clockOffset)
			if !until.After(now) {
				continue
			}
			upd.Models[model] = coreauth.PeerModelBackoffSnapshot{
				Until:         until,
				QuotaExceeded: ms.QuotaExceeded,
				Reason:        ms.Reason,
				StatusCode:    ms.StatusCode,
			}
		}
	}
	return upd
}

func (m *Manager) importSessionsForLink(sessions []SessionBindingSnapshot, clockOffset time.Duration, now time.Time) {
	if m == nil || m.authManager == nil || len(sessions) == 0 {
		return
	}
	for _, s := range sessions {
		canon := strings.TrimSpace(s.CanonicalID)
		if canon == "" || strings.TrimSpace(s.SessionKey) == "" {
			continue
		}
		m.mu.RLock()
		rec := m.activeRoutes[canon]
		m.mu.RUnlock()
		if rec == nil {
			continue
		}
		exp := ResolveDeadline(now, s.ExpiresInMs, s.ExpiresAt, clockOffset)
		m.authManager.ImportPeerSessionBinding(s.SessionKey, rec.authID, exp, now)
	}
}

// BuildStateForInbound constructs the version-resilient StateResponse filtered strictly
// to the accounts allowed by inbound.Expose.
func (m *Manager) BuildStateForInbound(inbound config.PeerInboundConfig, requesterPath []string) StateResponse {
	now := m.now().UTC()
	selfID := m.ServerID()
	resp := StateResponse{
		ProtocolVersion:      ProtocolVersion,
		MinCompatibleVersion: MinCompatibleProtocolVersion,
		ServerID:             selfID,
		ProxyVersion:         buildinfo.Version,
		Capabilities:         []string{"accounts", "quota", "backoff", "session_affinity", "events", "antigravity_relay"},
		Now:                  now,
		Accounts:             []AccountSnapshot{},
	}
	if m == nil || m.authManager == nil || !inbound.IsEnabled() || !inbound.Expose.HasAnySelection() {
		return resp
	}

	exposed := FilterExposedAuths(inbound, m.authManager.List())
	allowedIDs := make(map[string]struct{}, len(exposed))
	authToCanonical := make(map[string]string, len(exposed))
	maxHops := m.effectiveMaxHops()

	for _, a := range exposed {
		if a == nil {
			continue
		}
		var originID, canonID string
		var path []string
		if a.IsPeer() {
			originID = a.PeerOriginServerID()
			canonID = a.PeerCanonicalID()
			path = AppendPath(a.PeerPath(), selfID)
			// Skip advertising back to a peer already in this route's path (split-horizon).
			if len(requesterPath) > 0 {
				skip := false
				for _, hop := range requesterPath {
					if PathContains(a.PeerPath(), hop) || strings.EqualFold(originID, hop) {
						skip = true
						break
					}
				}
				if skip {
					continue
				}
			}
		} else {
			originID = selfID
			canonID = CanonicalAccountID(selfID, a.ID)
			path = []string{selfID}
		}
		if len(path) > maxHops {
			continue
		}

		allowedIDs[a.ID] = struct{}{}
		authToCanonical[a.ID] = canonID

		models := m.snapshotModelsForAuth(a)
		backoff := m.buildBackoffSnapshot(a.ID, now)
		quota := buildQuotaSnapshot(a)

		acctSnap := AccountSnapshot{
			CanonicalID:    canonID,
			OriginServerID: originID,
			RouteID:        RouteID(selfID, a.ID),
			Provider:       strings.ToLower(strings.TrimSpace(a.Provider)),
			Label:          SafeAccountLabel(a),
			Path:           path,
			Hops:           len(path),
			Available:      !a.Disabled && a.Status != coreauth.StatusDisabled && !a.RequiresSignIn && !coreauth.RoutingStopped(a),
			Protocols:      ProtocolsForProvider(a.Provider),
			Models:         models,
			Quota:          quota,
			Backoff:        backoff,
		}
		resp.Accounts = append(resp.Accounts, acctSnap)
	}

	if inbound.Expose.SharesSessionAffinity() && len(allowedIDs) > 0 {
		bindings := m.authManager.ExportPeerSessionBindings(allowedIDs, 256, now)
		if len(bindings) > 0 {
			resp.Sessions = make([]SessionBindingSnapshot, 0, len(bindings))
			for _, b := range bindings {
				canon := authToCanonical[b.AuthID]
				if canon == "" {
					continue
				}
				exp := b.ExpiresAt.UTC()
				resp.Sessions = append(resp.Sessions, SessionBindingSnapshot{
					SessionKey:  b.SessionKey,
					CanonicalID: canon,
					Provider:    b.Provider,
					ExpiresInMs: max(exp.Sub(now).Milliseconds(), int64(0)),
					ExpiresAt:   &exp,
				})
			}
		}
	}

	return resp
}

func (m *Manager) snapshotModelsForAuth(a *coreauth.Auth) []ModelSnapshot {
	if a == nil || m.registry == nil {
		return nil
	}
	models := m.registry.GetModelsForClient(a.ID)
	if len(models) == 0 {
		return nil
	}
	out := make([]ModelSnapshot, 0, len(models))
	for _, info := range models {
		if info == nil || strings.TrimSpace(info.ID) == "" {
			continue
		}
		ms := ModelSnapshot{
			ID:                         info.ID,
			DisplayName:                info.DisplayName,
			ContextLength:              info.ContextLength,
			MaxCompletionTokens:        info.MaxCompletionTokens,
			SupportConfigurationUpdate: info.SupportConfigurationUpdate,
			SupportsWebSearch:          info.SupportsWebSearch,
		}
		if info.Thinking != nil {
			ms.ThinkingLevels = append([]string(nil), info.Thinking.Levels...)
			ms.ThinkingMin = info.Thinking.Min
			ms.ThinkingMax = info.Thinking.Max
			ms.ThinkingZeroAllowed = info.Thinking.ZeroAllowed
			ms.ThinkingDynamicAllowed = info.Thinking.DynamicAllowed
		}
		out = append(out, ms)
	}
	return out
}

// WriteInlineResponseHeaders writes X-CPA-Peer-Account, X-CPA-Peer-Backoff, and
// X-CPA-Peer-Quota headers for the auth that handled a peer-forwarded request.
func (m *Manager) WriteInlineResponseHeaders(hdr http.Header, authID string) {
	if m == nil || hdr == nil {
		return
	}
	authID = strings.TrimSpace(authID)
	if authID == "" || m.authManager == nil {
		return
	}
	a, ok := m.authManager.GetByID(authID)
	if !ok || a == nil {
		return
	}
	now := m.now()
	originID := m.ServerID()
	canonicalID := CanonicalAccountID(originID, a.ID)
	if a.IsPeer() {
		if cid := a.PeerCanonicalID(); cid != "" {
			canonicalID = cid
		}
	}
	hdr.Set(HeaderPeerAccount, canonicalID)
	if bs := m.buildBackoffSnapshot(a.ID, now); bs != nil {
		if enc := EncodeHeaderJSON(bs); enc != "" {
			hdr.Set(HeaderPeerBackoff, enc)
		}
	}
	if qs := buildQuotaSnapshot(a); qs != nil {
		if enc := EncodeHeaderJSON(qs); enc != "" {
			hdr.Set(HeaderPeerQuota, enc)
		}
	}
}

// BuildBackoffSnapshotForAuth constructs a BackoffSnapshot for inline response headers or state snapshots.
func (m *Manager) BuildBackoffSnapshotForAuth(authID string, now time.Time) *BackoffSnapshot {
	if m == nil {
		return nil
	}
	return m.buildBackoffSnapshot(authID, now)
}

func (m *Manager) buildBackoffSnapshot(authID string, now time.Time) *BackoffSnapshot {
	if m == nil || m.authManager == nil {
		return nil
	}
	snap := m.authManager.SnapshotAuthBackoff(authID, now)
	hasAny := snap.AuthCooldownUntil.After(now) || snap.OutageUntil.After(now) || snap.CodexPausedUntil.After(now) || len(snap.Models) > 0
	if !hasAny {
		return nil
	}
	authority := "egress"
	if a, ok := m.authManager.GetByID(authID); ok && a != nil && a.IsPeer() {
		authority = "intermediate"
	}
	updatedAt := now.UTC()
	out := &BackoffSnapshot{
		Authority:     authority,
		QuotaExceeded: snap.QuotaExceeded,
		Reason:        snap.Reason,
		StatusCode:    snap.StatusCode,
		UpdatedAt:     &updatedAt,
	}
	if snap.AuthCooldownUntil.After(now) {
		until := snap.AuthCooldownUntil.UTC()
		out.AuthCooldownUntil = &until
		out.RetryAfterMs = until.Sub(now).Milliseconds()
	}
	if snap.OutageUntil.After(now) {
		until := snap.OutageUntil.UTC()
		out.OutageUntil = &until
		out.OutageRetryMs = until.Sub(now).Milliseconds()
	}
	if snap.CodexPausedUntil.After(now) {
		until := snap.CodexPausedUntil.UTC()
		out.CodexPausedUntil = &until
		out.CodexPauseMs = until.Sub(now).Milliseconds()
	}
	if len(snap.Models) > 0 {
		out.Models = make(map[string]ModelBackoffSnapshot, len(snap.Models))
		for model, ms := range snap.Models {
			if !ms.Until.After(now) {
				continue
			}
			until := ms.Until.UTC()
			out.Models[model] = ModelBackoffSnapshot{
				Until:         &until,
				RetryAfterMs:  until.Sub(now).Milliseconds(),
				QuotaExceeded: ms.QuotaExceeded,
				Reason:        ms.Reason,
				StatusCode:    ms.StatusCode,
			}
		}
	}
	return out
}

// BuildQuotaSnapshotForAuth builds a QuotaSnapshot for inline response headers.
func BuildQuotaSnapshotForAuth(a *coreauth.Auth) *QuotaSnapshot {
	return buildQuotaSnapshot(a)
}

func buildQuotaSnapshot(a *coreauth.Auth) *QuotaSnapshot {
	if a == nil {
		return nil
	}
	signals := coreauth.ClonePeerQuotaSignals(a)
	stopped := coreauth.RoutingStopped(a)
	exhausted := a.Quota.Exceeded
	if len(signals) == 0 && !stopped && !exhausted {
		return nil
	}
	return &QuotaSnapshot{
		Exhausted:      exhausted,
		RoutingStopped: stopped,
		Signals:        signals,
	}
}

// SubscribeEvents registers an SSE subscriber for inbound peer state change notifications.
func (m *Manager) SubscribeEvents(inboundID string) (<-chan struct{}, func()) {
	if m == nil {
		ch := make(chan struct{})
		close(ch)
		return ch, func() {}
	}
	m.mu.Lock()
	m.nextSubID++
	id := m.nextSubID
	sub := &sseSubscriber{
		inboundID: inboundID,
		notify:    make(chan struct{}, 1),
	}
	m.subscribers[id] = sub
	m.mu.Unlock()

	return sub.notify, func() {
		m.mu.Lock()
		delete(m.subscribers, id)
		m.mu.Unlock()
	}
}

func (m *Manager) scheduleSubscriberBroadcast() {
	if m == nil {
		return
	}
	m.notifyTimerMu.Lock()
	if m.notifyTimer != nil {
		m.notifyTimerMu.Unlock()
		return
	}
	m.notifyTimer = time.AfterFunc(100*time.Millisecond, func() {
		m.notifyTimerMu.Lock()
		m.notifyTimer = nil
		m.notifyTimerMu.Unlock()
		m.broadcastSubscribersNow()
	})
	m.notifyTimerMu.Unlock()
}

func (m *Manager) broadcastSubscribersNow() {
	m.mu.RLock()
	for _, s := range m.subscribers {
		if s == nil || s.notify == nil {
			continue
		}
		select {
		case s.notify <- struct{}{}:
		default:
		}
	}
	m.mu.RUnlock()
}

// Status returns a live snapshot of outbound peer links and active shortest-path routes.
func (m *Manager) Status() StatusSnapshot {
	snap := StatusSnapshot{
		ServerID: m.ServerID(),
		Outbound: []PeerLinkStatus{},
		Routes:   []RouteView{},
	}
	if m == nil {
		return snap
	}

	m.mu.RLock()
	activeCountByPeer := make(map[string]int)
	for _, rec := range m.activeRoutes {
		activeCountByPeer[rec.candidate.PeerID]++
	}

	cfg := m.cfg.Load()
	configuredIDs := make(map[string]struct{})
	if cfg != nil {
		for _, out := range cfg.Peers.Outbound {
			configuredIDs[out.ID] = struct{}{}
			st := PeerLinkStatus{
				ID:       out.ID,
				Name:     out.DisplayName(),
				URL:      out.URL,
				Enabled:  out.IsEnabled(),
				Priority: out.Priority,
				Mode:     ModeDisconnected,
			}
			if link := m.links[out.ID]; link != nil {
				st.Healthy = link.healthy
				st.Mode = link.mode
				st.RemoteServerID = link.remoteServerID
				st.RemoteVersion = link.remoteVersion
				st.Capabilities = append([]string(nil), link.capabilities...)
				st.RTTMs = link.rttMs
				st.ExposedAccounts = len(link.routes)
				st.ActiveAccounts = activeCountByPeer[out.ID]
				if !link.lastSyncAt.IsZero() {
					st.LastSyncAt = link.lastSyncAt.UTC().Format(time.RFC3339)
				}
				st.LastError = link.lastError
				st.ConsecutiveFailures = link.consecutiveFailures
			}
			snap.Outbound = append(snap.Outbound, st)
		}
	}

	now := m.now()
	for _, rec := range m.activeRoutes {
		rv := RouteView{
			CanonicalID:    rec.canonicalID,
			AuthID:         rec.authID,
			Provider:       rec.candidate.Account.Provider,
			Label:          rec.candidate.Account.Label,
			OriginServerID: rec.candidate.Account.OriginServerID,
			PeerID:         rec.candidate.PeerID,
			PeerName:       rec.candidate.PeerName,
			Hops:           rec.candidate.Account.Hops,
			Path:           append([]string(nil), rec.candidate.Account.Path...),
			Mode:           rec.candidate.Mode,
			Available:      rec.candidate.Account.Available,
			ModelsCount:    len(rec.candidate.Account.Models),
			StandbyRoutes:  rec.standby,
		}
		if m.authManager != nil {
			bs := m.authManager.SnapshotAuthBackoff(rec.authID, now)
			if bs.AuthCooldownUntil.After(now) {
				rv.BackoffUntil = bs.AuthCooldownUntil.UTC().Format(time.RFC3339)
			}
		}
		snap.Routes = append(snap.Routes, rv)
	}
	m.mu.RUnlock()

	sort.Slice(snap.Routes, func(i, j int) bool {
		if snap.Routes[i].Provider != snap.Routes[j].Provider {
			return snap.Routes[i].Provider < snap.Routes[j].Provider
		}
		if snap.Routes[i].Hops != snap.Routes[j].Hops {
			return snap.Routes[i].Hops < snap.Routes[j].Hops
		}
		return snap.Routes[i].CanonicalID < snap.Routes[j].CanonicalID
	})

	_ = configuredIDs
	return snap
}

type peerAuthHook struct {
	manager *Manager
}

func (h peerAuthHook) OnAuthRegistered(_ context.Context, _ *coreauth.Auth) {
	if h.manager != nil {
		h.manager.scheduleSubscriberBroadcast()
	}
}

func (h peerAuthHook) OnAuthUpdated(_ context.Context, _ *coreauth.Auth) {
	if h.manager != nil {
		h.manager.scheduleSubscriberBroadcast()
	}
}

func (h peerAuthHook) OnResult(_ context.Context, _ coreauth.Result) {
	if h.manager != nil {
		h.manager.scheduleSubscriberBroadcast()
	}
}
