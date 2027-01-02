package localmodels

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/constant"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	log "github.com/sirupsen/logrus"
)

const (
	defaultQueueWaitTimeoutMS = int64(86400000)
	maxCatalogBodyBytes       = 8 * 1024 * 1024
	maxSSEScannerBytes        = 4 * 1024 * 1024
	initialReconnectBackoff   = 500 * time.Millisecond
	maxReconnectBackoff       = 10 * time.Second
)

// Manager discovers local LLM catalogs, tracks live serving states
// (serving / queued / inactive) via SSE ?watch=true or fallback polling,
// and fans out updates to both CLIProxyAPI's model registry and T3 watchers.
type Manager struct {
	mu               sync.RWMutex
	httpClient       *http.Client
	nowFunc          func() time.Time
	revision         uint64
	observedAt       time.Time
	providers        map[string]*providerRuntime
	providerOrder    []string
	watchers         map[uint64]chan struct{}
	nextWatcherID    uint64
	onCatalogChanged func(providerName string)
	onStateChanged   func()

	lifecycleMu sync.Mutex
	parentCtx   context.Context
	running     bool
}

type providerRuntime struct {
	cfg           config.LocalProviderConfig
	cancel        context.CancelFunc
	done          chan struct{}
	initialSynced chan struct{}
	syncOnce      sync.Once
	reachable     bool
	lastError     string
	models        []DiscoveredModel
	// structuralSig captures model IDs, metadata, harnesses, and API formats
	// (everything except live serving_state/serving_detail) so pure state
	// transitions do not churn GlobalModelRegistry.
	structuralSig string
	stateSig      string
}

func (rt *providerRuntime) markInitialSynced() {
	if rt == nil || rt.initialSynced == nil {
		return
	}
	rt.syncOnce.Do(func() {
		close(rt.initialSynced)
	})
}

// NewManager constructs a local models manager. Pass nil client for default.
func NewManager(httpClient *http.Client) *Manager {
	if httpClient == nil {
		// Dial timeout only; never impose post-connect response timeouts so
		// SSE ?watch=true streams stay open indefinitely.
		transport := &http.Transport{
			DialContext: (&net.Dialer{
				Timeout:   5 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			ForceAttemptHTTP2: false,
		}
		httpClient = &http.Client{Transport: transport}
	}
	return &Manager{
		httpClient: httpClient,
		nowFunc:    func() time.Time { return time.Now().UTC() },
		providers:  make(map[string]*providerRuntime),
		watchers:   make(map[uint64]chan struct{}),
	}
}

// SetOnCatalogChanged sets the callback invoked when a provider's model list,
// harnesses, or static metadata changes (triggering ModelRegistry updates).
func (m *Manager) SetOnCatalogChanged(fn func(providerName string)) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.onCatalogChanged = fn
	m.mu.Unlock()
}

// SetOnStateChanged sets the callback invoked on any catalog or serving-state
// revision bump (for waking routing availability SSE watchers).
func (m *Manager) SetOnStateChanged(fn func()) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.onStateChanged = fn
	m.mu.Unlock()
}

// Start activates background discovery/watch loops for all configured local providers.
func (m *Manager) Start(ctx context.Context, cfgs []config.LocalProviderConfig) {
	if m == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	m.lifecycleMu.Lock()
	m.parentCtx = ctx
	m.running = true
	m.lifecycleMu.Unlock()
	m.ApplyConfig(cfgs)
}

// Stop cancels all provider watch loops and waits for them to exit.
func (m *Manager) Stop() {
	if m == nil {
		return
	}
	m.lifecycleMu.Lock()
	m.running = false
	m.lifecycleMu.Unlock()

	m.mu.Lock()
	toStop := make([]*providerRuntime, 0, len(m.providers))
	for _, rt := range m.providers {
		if rt != nil && rt.cancel != nil {
			rt.cancel()
			toStop = append(toStop, rt)
		}
	}
	for id, ch := range m.watchers {
		delete(m.watchers, id)
		close(ch)
	}
	m.mu.Unlock()

	for _, rt := range toStop {
		if rt.done != nil {
			<-rt.done
		}
	}
}

// ApplyConfig reconciles running provider watchers against the latest config.
func (m *Manager) ApplyConfig(cfgs []config.LocalProviderConfig) {
	if m == nil {
		return
	}
	m.lifecycleMu.Lock()
	parentCtx := m.parentCtx
	running := m.running
	m.lifecycleMu.Unlock()

	desired := make(map[string]config.LocalProviderConfig, len(cfgs))
	order := make([]string, 0, len(cfgs))
	for _, raw := range cfgs {
		if raw.Disabled {
			continue
		}
		name := strings.TrimSpace(raw.Name)
		if name == "" || strings.TrimSpace(raw.BaseURL) == "" {
			continue
		}
		key := strings.ToLower(name)
		if _, dup := desired[key]; dup {
			continue
		}
		desired[key] = raw
		order = append(order, key)
	}

	var (
		toStop          []*providerRuntime
		toStart         []*providerRuntime
		changedCatalogs []string
		bumped          bool
	)

	m.mu.Lock()
	for key, existing := range m.providers {
		if _, keep := desired[key]; !keep {
			if existing.cancel != nil {
				existing.cancel()
				toStop = append(toStop, existing)
			}
			delete(m.providers, key)
			changedCatalogs = append(changedCatalogs, existing.cfg.Name)
			bumped = true
		}
	}

	for _, key := range order {
		cfg := desired[key]
		existing, ok := m.providers[key]
		if ok && localProviderConfigEqual(existing.cfg, cfg) {
			continue
		}
		if ok && existing.cancel != nil {
			existing.cancel()
			toStop = append(toStop, existing)
		}
		rt := &providerRuntime{
			cfg:           cfg,
			initialSynced: make(chan struct{}),
		}
		// Seed static fallback entries when overrides are explicitly listed.
		rt.models = buildStaticFallbackModels(cfg)
		rt.structuralSig = computeStructuralSig(rt.models)
		rt.stateSig = computeStateSig(rt.reachable, rt.lastError, rt.models)
		if running && parentCtx != nil {
			childCtx, cancel := context.WithCancel(parentCtx)
			rt.cancel = cancel
			rt.done = make(chan struct{})
			toStart = append(toStart, rt)
			go m.runProviderLoop(childCtx, key, rt)
		}
		m.providers[key] = rt
		changedCatalogs = append(changedCatalogs, cfg.Name)
		bumped = true
	}

	if !slices.Equal(m.providerOrder, order) {
		m.providerOrder = order
		bumped = true
	}
	if bumped {
		m.revision++
		m.observedAt = m.nowFunc()
		m.notifyWatchersLocked()
	}
	onCatalog := m.onCatalogChanged
	onState := m.onStateChanged
	m.mu.Unlock()

	_ = toStart
	for _, rt := range toStop {
		if rt.done != nil {
			<-rt.done
		}
	}
	if onCatalog != nil {
		for _, name := range changedCatalogs {
			onCatalog(name)
		}
	}
	if bumped && onState != nil {
		onState()
	}
}

// WaitInitialSync waits up to maxWait for all currently configured providers
// to complete their first catalog attempt (success or error), without imposing
// any timeout on the long-lived background SSE watch connections.
func (m *Manager) WaitInitialSync(ctx context.Context, maxWait time.Duration) {
	if m == nil || maxWait <= 0 {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	m.mu.RLock()
	waitChans := make([]<-chan struct{}, 0, len(m.providers))
	for _, rt := range m.providers {
		if rt != nil && rt.initialSynced != nil {
			waitChans = append(waitChans, rt.initialSynced)
		}
	}
	m.mu.RUnlock()
	if len(waitChans) == 0 {
		return
	}
	timer := time.NewTimer(maxWait)
	defer timer.Stop()
	for _, ch := range waitChans {
		select {
		case <-ch:
		case <-timer.C:
			return
		case <-ctx.Done():
			return
		}
	}
}

// Watch subscribes to revision changes (catalog additions/removals or
// serving_state transitions). The returned channel is buffered (size 1) and
// receives a signal on every revision bump.
func (m *Manager) Watch() (<-chan struct{}, func()) {
	if m == nil {
		ch := make(chan struct{})
		close(ch)
		return ch, func() {}
	}
	ch := make(chan struct{}, 1)
	m.mu.Lock()
	m.nextWatcherID++
	id := m.nextWatcherID
	m.watchers[id] = ch
	m.mu.Unlock()
	return ch, func() {
		m.mu.Lock()
		delete(m.watchers, id)
		m.mu.Unlock()
	}
}

func (m *Manager) notifyWatchersLocked() {
	for _, ch := range m.watchers {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// Snapshot returns an atomic view of all discovered local providers and models.
// If harnessFilter is non-empty, only models exposed to that harness are
// returned. If gatewayToken is non-empty, launch.antigravity.api_key is filled
// with it (management endpoint only; client-key mirror passes "").
func (m *Manager) Snapshot(harnessFilter string, gatewayToken string) Snapshot {
	if m == nil {
		return Snapshot{
			ObservedAt: time.Now().UTC(),
			Providers:  []ProviderSummary{},
			Models:     []DiscoveredModel{},
		}
	}
	normHarness := ""
	if strings.TrimSpace(harnessFilter) != "" {
		if canonical, ok := config.NormalizeLocalHarness(harnessFilter); ok {
			normHarness = canonical
		} else {
			normHarness = strings.ToLower(strings.TrimSpace(harnessFilter))
		}
	}

	m.mu.RLock()
	defer m.mu.RUnlock()

	obs := m.observedAt
	if obs.IsZero() {
		obs = m.nowFunc()
	}
	out := Snapshot{
		Revision:   m.revision,
		ObservedAt: obs,
		Providers:  make([]ProviderSummary, 0, len(m.providerOrder)),
		Models:     make([]DiscoveredModel, 0),
	}
	for _, key := range m.providerOrder {
		rt := m.providers[key]
		if rt == nil {
			continue
		}
		defaultHarnesses := effectiveProviderHarnesses(rt.cfg)
		apiFormat := rt.cfg.APIFormat
		if apiFormat == "" && len(rt.models) > 0 {
			apiFormat = rt.models[0].APIFormat
		}
		if apiFormat == "" {
			apiFormat = "anthropic"
		}
		out.Providers = append(out.Providers, ProviderSummary{
			ID:               rt.cfg.Name,
			Name:             rt.cfg.Name,
			Reachable:        rt.reachable,
			APIFormat:        apiFormat,
			DefaultHarnesses: defaultHarnesses,
			LastError:        rt.lastError,
		})
		for _, model := range rt.models {
			if normHarness != "" && !model.HasHarness(normHarness) {
				continue
			}
			cloned := model.Clone()
			if gatewayToken != "" && cloned.Launch.Antigravity != nil {
				cloned.Launch.Antigravity.APIKey = gatewayToken
			}
			out.Models = append(out.Models, cloned)
		}
	}
	return out
}

// FindModelForHarness resolves a local model by ID (or alias) when exposed to
// harness (empty harness matches any).
func (m *Manager) FindModelForHarness(modelID, harness string) (DiscoveredModel, bool) {
	if m == nil {
		return DiscoveredModel{}, false
	}
	target := strings.TrimSpace(modelID)
	if target == "" {
		return DiscoveredModel{}, false
	}
	normHarness := ""
	if strings.TrimSpace(harness) != "" {
		if canonical, ok := config.NormalizeLocalHarness(harness); ok {
			normHarness = canonical
		} else {
			normHarness = strings.ToLower(strings.TrimSpace(harness))
		}
	}

	m.mu.RLock()
	defer m.mu.RUnlock()

	for _, key := range m.providerOrder {
		rt := m.providers[key]
		if rt == nil {
			continue
		}
		for _, model := range rt.models {
			if normHarness != "" && !model.HasHarness(normHarness) {
				continue
			}
			if strings.EqualFold(model.ID, target) {
				return model.Clone(), true
			}
		}
	}
	for _, key := range m.providerOrder {
		rt := m.providers[key]
		if rt == nil {
			continue
		}
		for _, model := range rt.models {
			if normHarness != "" && !model.HasHarness(normHarness) {
				continue
			}
			for _, alias := range model.Aliases {
				if strings.EqualFold(alias, target) {
					return model.Clone(), true
				}
			}
		}
	}
	return DiscoveredModel{}, false
}

// ResolveRoute finds the discovered model entry for a specific local provider
// and requested model ID, used by LocalExecutor when dispatching upstream.
func (m *Manager) ResolveRoute(providerName, modelID string) (DiscoveredModel, bool) {
	if m == nil {
		return DiscoveredModel{}, false
	}
	key := strings.ToLower(strings.TrimSpace(providerName))
	target := strings.TrimSpace(modelID)
	if key == "" || target == "" {
		return DiscoveredModel{}, false
	}

	m.mu.RLock()
	defer m.mu.RUnlock()

	rt := m.providers[key]
	if rt == nil {
		return DiscoveredModel{}, false
	}
	for _, model := range rt.models {
		if strings.EqualFold(model.ID, target) || strings.EqualFold(model.UpstreamModelID, target) {
			return model.Clone(), true
		}
	}
	for _, model := range rt.models {
		for _, alias := range model.Aliases {
			if strings.EqualFold(alias, target) {
				return model.Clone(), true
			}
		}
	}
	return DiscoveredModel{}, false
}

// ModelsForProvider builds registry.ModelInfo entries for a local provider so
// Service can register them in GlobalModelRegistry with harness scoping.
func (m *Manager) ModelsForProvider(providerName string) []*registry.ModelInfo {
	if m == nil {
		return nil
	}
	key := strings.ToLower(strings.TrimSpace(providerName))
	if key == "" {
		return nil
	}

	m.mu.RLock()
	defer m.mu.RUnlock()

	rt := m.providers[key]
	if rt == nil || len(rt.models) == 0 {
		return nil
	}
	now := m.nowFunc().Unix()
	out := make([]*registry.ModelInfo, 0, len(rt.models))
	seenIDs := make(map[string]struct{}, len(rt.models))
	for _, dm := range rt.models {
		created := dm.Created
		if created <= 0 {
			created = now
		}
		display := dm.DisplayName
		if display == "" {
			display = dm.ID
		}
		toolSearch := dm.Capabilities.ToolSearch
		buildInfo := func(id string, aliasOnly bool) *registry.ModelInfo {
			info := &registry.ModelInfo{
				ID:                         id,
				SourceModelID:              dm.UpstreamModelID,
				Object:                     "model",
				Created:                    created,
				OwnedBy:                    dm.Provider,
				Type:                       constant.Local,
				DisplayName:                display,
				Name:                       "models/" + id,
				Description:                dm.Description,
				ContextLength:              dm.ContextLength,
				MaxContextLength:           dm.ContextLength,
				InputTokenLimit:            dm.ContextLength,
				OutputTokenLimit:           dm.MaxOutputTokens,
				MaxCompletionTokens:        dm.MaxOutputTokens,
				SupportedGenerationMethods: []string{"generateContent", "streamGenerateContent", "countTokens"},
				SupportedInputModalities:   append([]string(nil), dm.InputModalities...),
				SupportedOutputModalities:  append([]string(nil), dm.OutputModalities...),
				ExposedHarnesses:           append([]string(nil), dm.Harnesses...),
				LocalProvider:              dm.Provider,
				UserDefined:                true,
				AliasOnly:                  aliasOnly,
				NativeCapabilities: &registry.NativeCapabilities{
					ToolSearch: &toolSearch,
				},
			}
			if dm.Capabilities.Thinking || len(dm.Capabilities.ReasoningEfforts) > 0 {
				levels := append([]string(nil), dm.Capabilities.ReasoningEfforts...)
				info.Thinking = &registry.ThinkingSupport{
					Levels: levels,
				}
				info.ExplicitThinking = true
			}
			return info
		}
		lowerID := strings.ToLower(strings.TrimSpace(dm.ID))
		if lowerID != "" {
			seenIDs[lowerID] = struct{}{}
			out = append(out, buildInfo(dm.ID, false))
		}
		for _, alias := range dm.Aliases {
			trimmed := strings.TrimSpace(alias)
			lowerAlias := strings.ToLower(trimmed)
			if lowerAlias == "" {
				continue
			}
			if _, dup := seenIDs[lowerAlias]; dup {
				continue
			}
			seenIDs[lowerAlias] = struct{}{}
			out = append(out, buildInfo(trimmed, true))
		}
	}
	return out
}

// FetchOnce performs a single synchronous catalog fetch for one provider.
// Exposed for deterministic testing and immediate startup seeding.
func (m *Manager) FetchOnce(ctx context.Context, providerName string) error {
	if m == nil {
		return nil
	}
	key := strings.ToLower(strings.TrimSpace(providerName))
	m.mu.RLock()
	rt := m.providers[key]
	var cfg config.LocalProviderConfig
	if rt != nil {
		cfg = rt.cfg
	}
	m.mu.RUnlock()
	if rt == nil {
		return fmt.Errorf("local provider %q not found", providerName)
	}
	catalogURL := cfg.EffectiveCatalogURL()
	req, errReq := http.NewRequestWithContext(ctx, http.MethodGet, catalogURL, nil)
	if errReq != nil {
		return errReq
	}
	applyProviderHeaders(req, cfg, false)
	resp, errDo := m.httpClient.Do(req)
	if errDo != nil {
		m.recordProviderError(key, rt, errDo)
		return errDo
	}
	defer func() {
		if errClose := resp.Body.Close(); errClose != nil {
			log.Debugf("localmodels: close body for %s: %v", cfg.Name, errClose)
		}
	}()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		errStatus := fmt.Errorf("HTTP %d from %s", resp.StatusCode, catalogURL)
		m.recordProviderError(key, rt, errStatus)
		return errStatus
	}
	body, errRead := io.ReadAll(io.LimitReader(resp.Body, maxCatalogBodyBytes))
	if errRead != nil {
		m.recordProviderError(key, rt, errRead)
		return errRead
	}
	parsed, errParse := parseUpstreamCatalog(body)
	if errParse != nil {
		m.recordProviderError(key, rt, errParse)
		return errParse
	}
	m.applyProviderCatalog(key, rt, parsed)
	return nil
}

func (m *Manager) runProviderLoop(ctx context.Context, key string, rt *providerRuntime) {
	defer close(rt.done)

	backoff := initialReconnectBackoff
	sseUnsupported := false

	for {
		if ctx.Err() != nil {
			return
		}
		if !sseUnsupported {
			mode, errWatch := m.connectWatchOrFetch(ctx, key, rt)
			switch mode {
			case fetchModeSSECompleted:
				backoff = initialReconnectBackoff
				if errWatch != nil && ctx.Err() == nil {
					log.Debugf("localmodels: %s SSE watch ended: %v; reconnecting", rt.cfg.Name, errWatch)
				}
				if !sleepContext(ctx, backoff) {
					return
				}
				continue
			case fetchModeJSONSnapshot:
				// Provider answered with regular JSON (not SSE); fall back to polling.
				sseUnsupported = true
				backoff = initialReconnectBackoff
				if !sleepContext(ctx, rt.cfg.EffectivePollInterval()) {
					return
				}
				continue
			default:
				if ctx.Err() != nil {
					return
				}
				if errWatch != nil {
					m.recordProviderError(key, rt, errWatch)
				}
				if !sleepContext(ctx, backoff) {
					return
				}
				backoff = min(backoff*2, maxReconnectBackoff)
				continue
			}
		}

		// Polling mode for generic local servers without SSE ?watch=true.
		if errFetch := m.FetchOnce(ctx, rt.cfg.Name); errFetch != nil {
			if ctx.Err() != nil {
				return
			}
			if !sleepContext(ctx, backoff) {
				return
			}
			backoff = min(backoff*2, maxReconnectBackoff)
			continue
		}
		backoff = initialReconnectBackoff
		if !sleepContext(ctx, rt.cfg.EffectivePollInterval()) {
			return
		}
	}
}

type watchFetchMode int

const (
	fetchModeError watchFetchMode = iota
	fetchModeJSONSnapshot
	fetchModeSSECompleted
)

func (m *Manager) connectWatchOrFetch(ctx context.Context, key string, rt *providerRuntime) (watchFetchMode, error) {
	watchURL, errURL := withWatchQuery(rt.cfg.EffectiveCatalogURL())
	if errURL != nil {
		return fetchModeError, errURL
	}
	req, errReq := http.NewRequestWithContext(ctx, http.MethodGet, watchURL, nil)
	if errReq != nil {
		return fetchModeError, errReq
	}
	applyProviderHeaders(req, rt.cfg, true)

	resp, errDo := m.httpClient.Do(req)
	if errDo != nil {
		return fetchModeError, errDo
	}
	defer func() {
		if errClose := resp.Body.Close(); errClose != nil {
			log.Debugf("localmodels: close watch stream for %s: %v", rt.cfg.Name, errClose)
		}
	}()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fetchModeError, fmt.Errorf("HTTP %d from %s", resp.StatusCode, watchURL)
	}

	ct := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Type")))
	if strings.HasPrefix(ct, "text/event-stream") {
		errStream := m.consumeSSECatalogStream(ctx, key, rt, resp.Body)
		return fetchModeSSECompleted, errStream
	}

	body, errRead := io.ReadAll(io.LimitReader(resp.Body, maxCatalogBodyBytes))
	if errRead != nil {
		return fetchModeError, errRead
	}
	parsed, errParse := parseUpstreamCatalog(body)
	if errParse != nil {
		return fetchModeError, errParse
	}
	m.applyProviderCatalog(key, rt, parsed)
	return fetchModeJSONSnapshot, nil
}

func (m *Manager) consumeSSECatalogStream(ctx context.Context, key string, rt *providerRuntime, r io.Reader) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), maxSSEScannerBytes)
	var dataLines []string
	flush := func() {
		if len(dataLines) == 0 {
			return
		}
		payload := strings.Join(dataLines, "\n")
		dataLines = dataLines[:0]
		parsed, errParse := parseUpstreamCatalog([]byte(payload))
		if errParse != nil {
			log.Debugf("localmodels: %s SSE event parse error: %v", rt.cfg.Name, errParse)
			return
		}
		m.applyProviderCatalog(key, rt, parsed)
	}

	for scanner.Scan() {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		line := strings.TrimRight(scanner.Text(), "\r")
		if line == "" {
			flush()
			continue
		}
		if strings.HasPrefix(line, ":") {
			// SSE keep-alive comment.
			continue
		}
		if after, ok := strings.CutPrefix(line, "data:"); ok {
			dataLines = append(dataLines, strings.TrimSpace(after))
		}
	}
	flush()
	return scanner.Err()
}

func (m *Manager) recordProviderError(key string, rt *providerRuntime, err error) {
	rt.markInitialSynced()
	errText := ""
	if err != nil {
		errText = err.Error()
	}
	m.mu.Lock()
	cur := m.providers[key]
	if cur != rt {
		m.mu.Unlock()
		return
	}
	cur.reachable = false
	cur.lastError = errText
	for i := range cur.models {
		cur.models[i].Reachable = false
		cur.models[i].ServingState = ServingStateInactive
		cur.models[i].ServingDetail = &ServingDetail{
			Phase:  "UNREACHABLE",
			Reason: errText,
		}
	}
	newStateSig := computeStateSig(cur.reachable, cur.lastError, cur.models)
	changed := newStateSig != cur.stateSig
	if changed {
		cur.stateSig = newStateSig
		m.revision++
		m.observedAt = m.nowFunc()
		m.notifyWatchersLocked()
	}
	onState := m.onStateChanged
	m.mu.Unlock()

	if changed && onState != nil {
		onState()
	}
}

func (m *Manager) applyProviderCatalog(key string, rt *providerRuntime, items []upstreamModelItem) {
	built := buildDiscoveredModels(rt.cfg, items, true)
	newStructSig := computeStructuralSig(built)
	newStateSig := computeStateSig(true, "", built)

	m.mu.Lock()
	cur := m.providers[key]
	if cur != rt {
		m.mu.Unlock()
		rt.markInitialSynced()
		return
	}
	structChanged := newStructSig != cur.structuralSig
	stateChanged := newStateSig != cur.stateSig
	cur.reachable = true
	cur.lastError = ""
	cur.models = built
	cur.structuralSig = newStructSig
	cur.stateSig = newStateSig
	if structChanged || stateChanged {
		m.revision++
		m.observedAt = m.nowFunc()
		m.notifyWatchersLocked()
	}
	onCatalog := m.onCatalogChanged
	onState := m.onStateChanged
	providerName := cur.cfg.Name
	m.mu.Unlock()

	if structChanged && onCatalog != nil {
		onCatalog(providerName)
	}
	if (structChanged || stateChanged) && onState != nil {
		onState()
	}
	rt.markInitialSynced()
}

type upstreamCatalogEnvelope struct {
	Data   []upstreamModelItem `json:"data"`
	Models []upstreamModelItem `json:"models"`
}

type upstreamModelCapabilities struct {
	Thinking         *bool    `json:"thinking,omitempty"`
	ToolSearch       *bool    `json:"tool_search,omitempty"`
	Vision           *bool    `json:"vision,omitempty"`
	ReasoningEfforts []string `json:"reasoning_efforts,omitempty"`
}

type upstreamServingDetail struct {
	Phase            string `json:"phase,omitempty"`
	Reason           string `json:"reason,omitempty"`
	QueuePosition    *int   `json:"queue_position,omitempty"`
	InFlightRequests int    `json:"in_flight_requests,omitempty"`
	HeldRequests     int    `json:"held_requests,omitempty"`
	EstimatedStartAt string `json:"estimated_start_at,omitempty"`
}

type upstreamModelItem struct {
	ID                  string                     `json:"id"`
	Name                string                     `json:"name"`
	DisplayName         string                     `json:"display_name"`
	DisplayNameCamel    string                     `json:"displayName"`
	Description         string                     `json:"description"`
	Created             int64                      `json:"created"`
	CreatedAt           string                     `json:"created_at"`
	ContextLength       int                        `json:"context_length"`
	MaxContextLength    int                        `json:"max_context_length"`
	InputTokenLimit     int                        `json:"inputTokenLimit"`
	MaxOutputTokens     int                        `json:"max_output_tokens"`
	MaxCompletionTokens int                        `json:"max_completion_tokens"`
	OutputTokenLimit    int                        `json:"outputTokenLimit"`
	Aliases             []string                   `json:"aliases"`
	APIFormats          []string                   `json:"api_formats"`
	Capabilities        *upstreamModelCapabilities `json:"capabilities"`
	ServingState        string                     `json:"serving_state"`
	ServingDetail       *upstreamServingDetail     `json:"serving_detail"`
}

func parseUpstreamCatalog(raw []byte) ([]upstreamModelItem, error) {
	var env upstreamCatalogEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, err
	}
	if len(env.Data) > 0 {
		return env.Data, nil
	}
	if len(env.Models) > 0 {
		return env.Models, nil
	}
	// Accept an empty valid catalog (e.g., {"object":"list","data":[]}).
	return []upstreamModelItem{}, nil
}

func buildDiscoveredModels(cfg config.LocalProviderConfig, items []upstreamModelItem, reachable bool) []DiscoveredModel {
	defaultHarnesses := effectiveProviderHarnesses(cfg)
	overrideByName := make(map[string]config.LocalProviderModelOverride, len(cfg.Models))
	var wildcardOverride *config.LocalProviderModelOverride
	for i := range cfg.Models {
		ov := cfg.Models[i]
		name := strings.TrimSpace(ov.Name)
		if name == "*" {
			cp := ov
			wildcardOverride = &cp
			continue
		}
		if name != "" {
			overrideByName[strings.ToLower(name)] = ov
		}
	}

	out := make([]DiscoveredModel, 0, len(items))
	seenPublic := make(map[string]struct{}, len(items))

	for _, item := range items {
		upstreamID := strings.TrimSpace(item.ID)
		if upstreamID == "" {
			upstreamID = strings.TrimPrefix(strings.TrimSpace(item.Name), "models/")
		}
		if upstreamID == "" {
			continue
		}

		var ov *config.LocalProviderModelOverride
		if matched, ok := overrideByName[strings.ToLower(upstreamID)]; ok {
			cp := matched
			ov = &cp
		} else if wildcardOverride != nil {
			ov = wildcardOverride
		}
		if ov != nil && ov.Disabled {
			continue
		}

		publicID := upstreamID
		if ov != nil && ov.Alias != "" {
			publicID = ov.Alias
		}
		if cfg.Prefix != "" {
			publicID = cfg.Prefix + "/" + publicID
		}
		lowerPublic := strings.ToLower(publicID)
		if _, dup := seenPublic[lowerPublic]; dup {
			continue
		}
		seenPublic[lowerPublic] = struct{}{}

		harnesses := defaultHarnesses
		if ov != nil && len(ov.Harnesses) > 0 {
			harnesses = config.NormalizeLocalHarnesses(ov.Harnesses)
		}

		displayName := strings.TrimSpace(item.DisplayName)
		if displayName == "" {
			displayName = strings.TrimSpace(item.DisplayNameCamel)
		}
		if ov != nil && ov.DisplayName != "" {
			displayName = ov.DisplayName
		}
		if displayName == "" {
			displayName = publicID
		}

		contextLen := item.ContextLength
		if contextLen <= 0 {
			contextLen = item.MaxContextLength
		}
		if contextLen <= 0 {
			contextLen = item.InputTokenLimit
		}
		if ov != nil && ov.MaxContextLength > 0 {
			contextLen = ov.MaxContextLength
		}

		maxOutput := item.MaxOutputTokens
		if maxOutput <= 0 {
			maxOutput = item.MaxCompletionTokens
		}
		if maxOutput <= 0 {
			maxOutput = item.OutputTokenLimit
		}
		if ov != nil && ov.MaxOutputTokens > 0 {
			maxOutput = ov.MaxOutputTokens
		}

		apiFormats := make([]string, 0, len(item.APIFormats))
		for _, f := range item.APIFormats {
			nf := config.NormalizeLocalAPIFormat(f)
			if nf != "" && !slices.Contains(apiFormats, nf) {
				apiFormats = append(apiFormats, nf)
			}
		}
		apiFormat := ""
		if ov != nil && ov.APIFormat != "" {
			apiFormat = ov.APIFormat
		}
		if apiFormat == "" && cfg.APIFormat != "" {
			apiFormat = cfg.APIFormat
		}
		if apiFormat == "" && len(apiFormats) > 0 {
			apiFormat = apiFormats[0]
		}
		if apiFormat == "" {
			apiFormat = "anthropic"
		}
		if len(apiFormats) == 0 {
			apiFormats = []string{apiFormat}
		}

		caps := ModelCapabilities{}
		if item.Capabilities != nil {
			if item.Capabilities.Thinking != nil {
				caps.Thinking = *item.Capabilities.Thinking
			}
			if item.Capabilities.ToolSearch != nil {
				caps.ToolSearch = *item.Capabilities.ToolSearch
			}
			if item.Capabilities.Vision != nil {
				caps.Vision = *item.Capabilities.Vision
			}
			if len(item.Capabilities.ReasoningEfforts) > 0 {
				caps.ReasoningEfforts = append([]string(nil), item.Capabilities.ReasoningEfforts...)
			}
		}
		if ov != nil {
			if ov.ToolSearch != nil {
				caps.ToolSearch = *ov.ToolSearch
			}
			if ov.Thinking != nil {
				caps.Thinking = true
				if len(ov.Thinking.Levels) > 0 {
					caps.ReasoningEfforts = append([]string(nil), ov.Thinking.Levels...)
				}
			}
		}

		inputModalities := []string{"text"}
		if caps.Vision {
			inputModalities = []string{"text", "image"}
		}
		if ov != nil && len(ov.InputModalities) > 0 {
			inputModalities = append([]string(nil), ov.InputModalities...)
		}
		outputModalities := []string{"text"}
		if ov != nil && len(ov.OutputModalities) > 0 {
			outputModalities = append([]string(nil), ov.OutputModalities...)
		}

		servingState := NormalizeServingState(item.ServingState)
		if servingState == "" {
			if reachable {
				// Generic local servers (Ollama, vLLM) omit serving_state on 200 /v1/models.
				servingState = ServingStateServing
			} else {
				servingState = ServingStateInactive
			}
		}

		var detail *ServingDetail
		if item.ServingDetail != nil {
			d := &ServingDetail{
				Phase:            strings.TrimSpace(item.ServingDetail.Phase),
				Reason:           strings.TrimSpace(item.ServingDetail.Reason),
				InFlightRequests: item.ServingDetail.InFlightRequests,
				HeldRequests:     item.ServingDetail.HeldRequests,
			}
			if item.ServingDetail.QueuePosition != nil {
				v := *item.ServingDetail.QueuePosition
				d.QueuePosition = &v
			}
			if rawETA := strings.TrimSpace(item.ServingDetail.EstimatedStartAt); rawETA != "" {
				if parsedETA, errETA := time.Parse(time.RFC3339, rawETA); errETA == nil {
					utc := parsedETA.UTC()
					d.EstimatedStartAt = &utc
				}
			}
			detail = d
		}

		created := item.Created
		if created <= 0 && strings.TrimSpace(item.CreatedAt) != "" {
			if parsedCreated, errCreated := time.Parse(time.RFC3339, strings.TrimSpace(item.CreatedAt)); errCreated == nil {
				created = parsedCreated.Unix()
			}
		}

		aliases := make([]string, 0, len(item.Aliases))
		for _, a := range item.Aliases {
			ta := strings.TrimSpace(a)
			if ta != "" && !strings.EqualFold(ta, publicID) && !slices.Contains(aliases, ta) {
				aliases = append(aliases, ta)
			}
		}

		dm := DiscoveredModel{
			ID:               publicID,
			DisplayName:      displayName,
			Description:      strings.TrimSpace(item.Description),
			Provider:         cfg.Name,
			IsLocal:          true,
			Reachable:        reachable,
			Harnesses:        harnesses,
			Aliases:          aliases,
			APIFormat:        apiFormat,
			APIFormats:       apiFormats,
			ContextLength:    contextLen,
			MaxOutputTokens:  maxOutput,
			Capabilities:     caps,
			ServingState:     servingState,
			ServingDetail:    detail,
			Launch:           buildLaunchConfig(publicID, harnesses, contextLen, caps),
			UpstreamModelID:  upstreamID,
			Created:          created,
			InputModalities:  inputModalities,
			OutputModalities: outputModalities,
		}
		out = append(out, dm)
	}
	return out
}

func buildStaticFallbackModels(cfg config.LocalProviderConfig) []DiscoveredModel {
	if len(cfg.Models) == 0 {
		return nil
	}
	items := make([]upstreamModelItem, 0, len(cfg.Models))
	for _, ov := range cfg.Models {
		name := strings.TrimSpace(ov.Name)
		if name == "" || name == "*" || ov.Disabled {
			continue
		}
		items = append(items, upstreamModelItem{
			ID:           name,
			ServingState: string(ServingStateInactive),
		})
	}
	if len(items) == 0 {
		return nil
	}
	return buildDiscoveredModels(cfg, items, false)
}

func buildLaunchConfig(modelID string, harnesses []string, contextLength int, caps ModelCapabilities) LaunchConfig {
	var launch LaunchConfig
	for _, h := range harnesses {
		switch h {
		case config.LocalHarnessAntigravity:
			launch.Antigravity = &AntigravityLaunchConfig{
				Mode:               "gateway",
				GatewayURLPath:     "/local/agy",
				WireProtocol:       "gemini",
				ModelID:            modelID,
				DisableIdleTimeout: true,
				QueueWaitTimeoutMS: defaultQueueWaitTimeoutMS,
			}
		case config.LocalHarnessClaudeCode:
			launch.ClaudeCode = &ClaudeCodeLaunchConfig{
				BaseURLPath:        "",
				ModelID:            modelID,
				ProxyProvider:      constant.Local,
				DisableToolSearch:  !caps.ToolSearch,
				MaxContextTokens:   contextLength,
				DisableIdleTimeout: true,
				QueueWaitTimeoutMS: defaultQueueWaitTimeoutMS,
			}
		case config.LocalHarnessCodex:
			launch.Codex = &CodexLaunchConfig{
				BaseURLPath:        "/v1",
				ModelID:            modelID,
				ProxyProvider:      constant.Local,
				DisableIdleTimeout: true,
				QueueWaitTimeoutMS: defaultQueueWaitTimeoutMS,
			}
		case config.LocalHarnessOpenAI:
			launch.OpenAI = &GenericLaunchConfig{
				BaseURLPath:        "/v1",
				ModelID:            modelID,
				ProxyProvider:      constant.Local,
				DisableIdleTimeout: true,
				QueueWaitTimeoutMS: defaultQueueWaitTimeoutMS,
			}
		case config.LocalHarnessGemini:
			launch.Gemini = &GenericLaunchConfig{
				BaseURLPath:        "/v1beta",
				ModelID:            modelID,
				ProxyProvider:      constant.Local,
				DisableIdleTimeout: true,
				QueueWaitTimeoutMS: defaultQueueWaitTimeoutMS,
			}
		}
	}
	return launch
}

func effectiveProviderHarnesses(cfg config.LocalProviderConfig) []string {
	if len(cfg.Harnesses) > 0 {
		return config.NormalizeLocalHarnesses(cfg.Harnesses)
	}
	return config.AllLocalHarnesses()
}

func withWatchQuery(rawURL string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set("watch", "true")
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func applyProviderHeaders(req *http.Request, cfg config.LocalProviderConfig, sse bool) {
	if sse {
		req.Header.Set("Accept", "text/event-stream, application/json")
	} else {
		req.Header.Set("Accept", "application/json")
	}
	if key := cfg.EffectiveAPIKey(); key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
		req.Header.Set("x-api-key", key)
	}
	for k, v := range cfg.Headers {
		req.Header.Set(k, v)
	}
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func computeStructuralSig(models []DiscoveredModel) string {
	type sigItem struct {
		ID               string
		UpstreamModelID  string
		DisplayName      string
		Provider         string
		Harnesses        []string
		Aliases          []string
		APIFormat        string
		ContextLength    int
		MaxOutputTokens  int
		Capabilities     ModelCapabilities
		InputModalities  []string
		OutputModalities []string
	}
	items := make([]sigItem, 0, len(models))
	for _, dm := range models {
		items = append(items, sigItem{
			ID:               dm.ID,
			UpstreamModelID:  dm.UpstreamModelID,
			DisplayName:      dm.DisplayName,
			Provider:         dm.Provider,
			Harnesses:        dm.Harnesses,
			Aliases:          dm.Aliases,
			APIFormat:        dm.APIFormat,
			ContextLength:    dm.ContextLength,
			MaxOutputTokens:  dm.MaxOutputTokens,
			Capabilities:     dm.Capabilities,
			InputModalities:  dm.InputModalities,
			OutputModalities: dm.OutputModalities,
		})
	}
	b, _ := json.Marshal(items)
	return string(b)
}

func computeStateSig(reachable bool, lastError string, models []DiscoveredModel) string {
	type stateItem struct {
		ID            string
		Reachable     bool
		ServingState  ServingState
		ServingDetail *ServingDetail
	}
	items := make([]stateItem, 0, len(models))
	for _, dm := range models {
		items = append(items, stateItem{
			ID:            dm.ID,
			Reachable:     dm.Reachable,
			ServingState:  dm.ServingState,
			ServingDetail: dm.ServingDetail,
		})
	}
	payload := struct {
		Reachable bool
		LastError string
		Items     []stateItem
	}{
		Reachable: reachable,
		LastError: lastError,
		Items:     items,
	}
	b, _ := json.Marshal(payload)
	return string(b)
}

func localProviderConfigEqual(a, b config.LocalProviderConfig) bool {
	ab, _ := json.Marshal(a)
	bb, _ := json.Marshal(b)
	return string(ab) == string(bb)
}
