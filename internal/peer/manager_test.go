package peer

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func boolPtr(v bool) *bool { return &v }

func registerTestAuth(t *testing.T, mgr *coreauth.Manager, reg *registry.ModelRegistry, a *coreauth.Auth, models ...string) *coreauth.Auth {
	t.Helper()
	saved, err := mgr.Register(coreauth.WithSkipPersist(context.Background()), a)
	if err != nil {
		t.Fatalf("register auth %q: %v", a.ID, err)
	}
	var infos []*registry.ModelInfo
	for _, m := range models {
		infos = append(infos, &registry.ModelInfo{
			ID:      m,
			Object:  "model",
			OwnedBy: a.Provider,
			Type:    a.Provider,
		})
	}
	reg.RegisterClient(saved.ID, saved.Provider, infos)
	return saved
}

func TestExposureDefaultDenyAndFilters(t *testing.T) {
	localClaude := &coreauth.Auth{
		ID:       "claude-work.json",
		Provider: "claude",
		FileName: "claude-work.json",
		Metadata: map[string]any{"email": "work@example.com"},
	}
	localCodex := &coreauth.Auth{
		ID:       "codex-personal.json",
		Provider: "codex",
		FileName: "codex-personal.json",
		Metadata: map[string]any{"email": "me@example.com"},
	}
	peerClaude := &coreauth.Auth{
		ID:       "peer:canon-remote",
		Provider: "claude",
		Attributes: map[string]string{
			coreauth.AttributeAuthKind:    coreauth.AuthKindPeer,
			coreauth.AttributePeerID:      "node-c",
			coreauth.AttributePeerHops:    "1",
			coreauth.AttributeRuntimeOnly: "true",
		},
	}
	all := []*coreauth.Auth{localClaude, localCodex, peerClaude}

	// Default-deny when neither providers nor accounts is configured.
	inboundEmpty := config.PeerInboundConfig{ID: "p1", Token: "t1"}
	if got := FilterExposedAuths(inboundEmpty, all); len(got) != 0 {
		t.Fatalf("expected default-deny 0 exposed auths, got %d", len(got))
	}

	// Provider allowlist with transit enabled by default.
	inboundClaude := config.PeerInboundConfig{
		ID:    "p2",
		Token: "t2",
		Expose: config.PeerExposeConfig{
			Providers: []string{"claude"},
		},
	}
	got := FilterExposedAuths(inboundClaude, all)
	if len(got) != 2 {
		t.Fatalf("expected 2 claude auths (local + transit), got %d", len(got))
	}

	// Provider allowlist with allow-transit: false blocks peer auths.
	inboundNoTransit := config.PeerInboundConfig{
		ID:    "p3",
		Token: "t3",
		Expose: config.PeerExposeConfig{
			Providers:    []string{"claude"},
			AllowTransit: boolPtr(false),
		},
	}
	got = FilterExposedAuths(inboundNoTransit, all)
	if len(got) != 1 || got[0].ID != localClaude.ID {
		t.Fatalf("expected only local claude auth when allow-transit=false, got %+v", got)
	}

	// Specific account allowlist + exclude-accounts override.
	inboundSpecific := config.PeerInboundConfig{
		ID:    "p4",
		Token: "t4",
		Expose: config.PeerExposeConfig{
			Providers:       []string{"claude", "codex"},
			ExcludeAccounts: []string{"work@example.com"},
			AllowTransit:    boolPtr(false),
		},
	}
	got = FilterExposedAuths(inboundSpecific, all)
	if len(got) != 1 || got[0].ID != localCodex.ID {
		t.Fatalf("expected only codex auth after exclude-accounts, got %+v", got)
	}
}

// newTestPeerServer spins up an httptest.Server serving /peer/v1/state backed by mgr.
func newTestPeerServer(t *testing.T, mgr *Manager, inbound config.PeerInboundConfig, failFlag *atomic.Bool) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failFlag != nil && failFlag.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+inbound.Token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/peer/v1/state" {
			reqPath := ParsePathHeader(r.Header.Get(HeaderPeerPath))
			snap := mgr.BuildStateForInbound(inbound, reqPath)
			data, _ := json.Marshal(snap)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(data)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestTriangleShortestPathFailoverSwitchbackAndLoopPrevention(t *testing.T) {
	reg := registry.GetGlobalRegistry()

	authA := coreauth.NewManager(nil, nil, nil)
	authB := coreauth.NewManager(nil, nil, nil)
	authC := coreauth.NewManager(nil, nil, nil)
	t.Cleanup(func() {
		for _, m := range []*coreauth.Manager{authA, authB, authC} {
			for _, a := range m.List() {
				reg.UnregisterClient(a.ID)
			}
		}
	})

	// Node C owns the real Claude account.
	registerTestAuth(t, authC, reg, &coreauth.Auth{
		ID:       "claude-c-main-tri.json",
		Provider: "claude",
		Status:   coreauth.StatusActive,
		Metadata: map[string]any{"email": "c@example.com"},
	}, "claude-sonnet-4-6-tri")

	cfgC := &config.Config{
		ServerID: "server-c",
		Peers: config.PeersConfig{
			Inbound: []config.PeerInboundConfig{
				{
					ID:     "from-b",
					Token:  "tok-c-b",
					Expose: config.PeerExposeConfig{Providers: []string{"claude"}},
				},
				{
					ID:     "from-a",
					Token:  "tok-c-a",
					Expose: config.PeerExposeConfig{Providers: []string{"claude"}},
				},
			},
		},
	}
	mgrC := NewManager(authC, reg)
	mgrC.cfg.Store(cfgC)

	var failDirectAC atomic.Bool
	srvCForB := newTestPeerServer(t, mgrC, cfgC.Peers.Inbound[0], nil)
	srvCForA := newTestPeerServer(t, mgrC, cfgC.Peers.Inbound[1], &failDirectAC)

	// Node B connects to Node C (1 hop) and re-exports transitively to Node A.
	cfgB := &config.Config{
		ServerID: "server-b",
		Peers: config.PeersConfig{
			Inbound: []config.PeerInboundConfig{
				{
					ID:     "from-a",
					Token:  "tok-b-a",
					Expose: config.PeerExposeConfig{Providers: []string{"claude"}, AllowTransit: boolPtr(true)},
				},
			},
			Outbound: []config.PeerOutboundConfig{
				{ID: "to-c", URL: srvCForB.URL, Token: "tok-c-b"},
			},
		},
	}
	mgrB := NewManager(authB, reg)
	mgrB.Start(context.Background(), cfgB)
	defer mgrB.Stop()
	mgrB.SyncAllNow(context.Background())

	// Verify B learned C's account at hops=1.
	canonID := CanonicalAccountID("server-c", "claude-c-main-tri.json")
	virtualID := "peer:" + canonID
	bAuth, ok := authB.GetByID(virtualID)
	if !ok || bAuth == nil {
		t.Fatalf("expected Node B to register virtual auth %q", virtualID)
	}
	if bAuth.PeerHops() != 1 {
		t.Fatalf("Node B virtual auth hops = %d, want 1", bAuth.PeerHops())
	}

	srvBForA := newTestPeerServer(t, mgrB, cfgB.Peers.Inbound[0], nil)

	// Node A connects to BOTH B (2 hops to C) and C (1 hop direct to C).
	cfgA := &config.Config{
		ServerID: "server-a",
		Peers: config.PeersConfig{
			Outbound: []config.PeerOutboundConfig{
				{ID: "via-b", URL: srvBForA.URL, Token: "tok-b-a", Priority: 100},  // higher priority, but 2 hops
				{ID: "direct-c", URL: srvCForA.URL, Token: "tok-c-a", Priority: 1}, // lower priority, but 1 hop -> MUST WIN
			},
		},
	}
	mgrA := NewManager(authA, reg)
	mgrA.Start(context.Background(), cfgA)
	defer mgrA.Stop()
	mgrA.SyncAllNow(context.Background())

	aAuth, ok := authA.GetByID(virtualID)
	if !ok || aAuth == nil {
		t.Fatalf("expected Node A to register virtual auth %q", virtualID)
	}
	if aAuth.PeerID() != "direct-c" || aAuth.PeerHops() != 1 {
		t.Fatalf("expected Node A to pick shortest path direct-c (hops=1), got peer=%q hops=%d", aAuth.PeerID(), aAuth.PeerHops())
	}
	// Verify standby route via-b is tracked in Status().
	st := mgrA.Status()
	if len(st.Routes) != 1 || st.Routes[0].StandbyRoutes != 1 {
		t.Fatalf("expected 1 active route with 1 standby, got %+v", st.Routes)
	}

	// Simulate direct link A -> C failing: A MUST instantly fail over to via-b (hops=2)
	// while keeping the exact same virtual auth ID.
	failDirectAC.Store(true)
	mgrA.ReportTransportFailure("direct-c", http.ErrHandlerTimeout)

	aAuth, _ = authA.GetByID(virtualID)
	if aAuth.PeerID() != "via-b" || aAuth.PeerHops() != 2 {
		t.Fatalf("expected instant failover to via-b (hops=2), got peer=%q hops=%d", aAuth.PeerID(), aAuth.PeerHops())
	}

	// Recover direct link A -> C: A MUST switch back to direct-c (hops=1).
	failDirectAC.Store(false)
	mgrA.SyncAllNow(context.Background())

	aAuth, _ = authA.GetByID(virtualID)
	if aAuth.PeerID() != "direct-c" || aAuth.PeerHops() != 1 {
		t.Fatalf("expected switchback to direct-c (hops=1), got peer=%q hops=%d", aAuth.PeerID(), aAuth.PeerHops())
	}

	// Loop prevention: if Node B somehow advertised an account whose path already contains "server-a",
	// Node A must ignore it completely.
	loopState := &StateResponse{
		ProtocolVersion: ProtocolVersion,
		ServerID:        "server-b",
		Now:             time.Now().UTC(),
		Accounts: []AccountSnapshot{
			{
				CanonicalID:    CanonicalAccountID("server-a", "own-auth"),
				OriginServerID: "server-a",
				RouteID:        "loop-route",
				Provider:       "claude",
				Hops:           1,
				Path:           []string{"server-a", "server-b"},
				Models:         []ModelSnapshot{{ID: "claude-sonnet-4-6-tri"}},
			},
		},
	}
	mgrA.mu.Lock()
	linkB := mgrA.links["via-b"]
	mgrA.mu.Unlock()
	mgrA.applySideChannelState(linkB, loopState, 5, time.Now())
	if _, exists := authA.GetByID("peer:" + CanonicalAccountID("server-a", "own-auth")); exists {
		t.Fatalf("loop route containing local server-a must be rejected")
	}
}

func TestVersionMismatchAutomaticNativeFallbackAndUpgrade(t *testing.T) {
	regA := registry.GetGlobalRegistry()
	authA := coreauth.NewManager(nil, nil, nil)
	t.Cleanup(func() {
		for _, a := range authA.List() {
			regA.UnregisterClient(a.ID)
		}
	})

	var mode atomic.Int32 // 0 = old proxy (404 on /peer/v1/state), 1 = incompatible min_compatible_version, 2 = modern side-channel with unknown future fields
	srvOld := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/peer/v1/state":
			switch mode.Load() {
			case 0:
				w.WriteHeader(http.StatusNotFound)
			case 1:
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"protocol_version":99,"min_compatible_version":99,"server_id":"future-node","accounts":[]}`))
			case 2:
				w.Header().Set("Content-Type", "application/json")
				// Include unknown future JSON fields to verify forward-tolerant decoding.
				_, _ = w.Write([]byte(`{
					"protocol_version": 2,
					"min_compatible_version": 1,
					"server_id": "upgraded-node",
					"generated_at": "` + time.Now().UTC().Format(time.RFC3339) + `",
					"future_extension_field": {"nested": [1, 2, 3]},
					"accounts": [{
						"canonical_id": "canon-upgraded-claude",
						"origin_server_id": "upgraded-node",
						"route_id": "route-upgraded-claude",
						"provider": "claude",
						"label": "upgraded-claude",
						"hops": 0,
						"path": ["upgraded-node"],
						"unknown_account_metric": 42,
						"models": [{"id": "claude-sonnet-4-6", "future_flag": true}]
					}]
				}`))
			}
		case "/v1/models":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"object":"list","data":[{"id":"claude-sonnet-4-6","object":"model","owned_by":"anthropic"},{"id":"gpt-5.4","object":"model","owned_by":"openai"}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srvOld.Close()

	cfgA := &config.Config{
		ServerID: "server-a",
		Peers: config.PeersConfig{
			Outbound: []config.PeerOutboundConfig{
				{ID: "legacy-peer", URL: srvOld.URL, Token: "legacy-api-key"},
			},
		},
	}
	mgrA := NewManager(authA, regA)
	mgrA.Start(context.Background(), cfgA)
	defer mgrA.Stop()
	mgrA.SyncAllNow(context.Background())

	// Mode 0 (404) -> must fall back to ModeNativeFallback and register inferred provider virtual auths.
	st := mgrA.Status()
	if len(st.Outbound) != 1 || st.Outbound[0].Mode != ModeNativeFallback || !st.Outbound[0].Healthy {
		t.Fatalf("expected ModeNativeFallback healthy on 404, got %+v", st.Outbound)
	}
	if len(authA.List()) != 2 {
		t.Fatalf("expected 2 native-fallback virtual auths (claude + codex), got %d", len(authA.List()))
	}

	// Mode 1 (incompatible min_compatible_version=99) -> must ALSO stay in ModeNativeFallback cleanly!
	mode.Store(1)
	mgrA.SyncAllNow(context.Background())
	st = mgrA.Status()
	if st.Outbound[0].Mode != ModeNativeFallback || !st.Outbound[0].Healthy {
		t.Fatalf("expected ModeNativeFallback on incompatible min_compatible_version, got %+v", st.Outbound[0])
	}

	// Mode 2 (peer upgraded with unknown future fields) -> must automatically upgrade to ModeSideChannel!
	mode.Store(2)
	mgrA.SyncAllNow(context.Background())
	st = mgrA.Status()
	if st.Outbound[0].Mode != ModeSideChannel || !st.Outbound[0].Healthy {
		t.Fatalf("expected auto-upgrade to ModeSideChannel, got %+v", st.Outbound[0])
	}
	upgradedAuth, ok := authA.GetByID("peer:canon-upgraded-claude")
	if !ok || upgradedAuth == nil || upgradedAuth.PeerRouteID() != "route-upgraded-claude" {
		t.Fatalf("expected upgraded side-channel virtual auth, got %+v", upgradedAuth)
	}
}

func TestInlineBackoffQuotaAndClockSkewImmunity(t *testing.T) {
	regA := registry.GetGlobalRegistry()
	authA := coreauth.NewManager(nil, nil, nil)
	t.Cleanup(func() {
		for _, a := range authA.List() {
			regA.UnregisterClient(a.ID)
		}
	})

	nowMu := sync.Mutex{}
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	getNow := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/peer/v1/state" {
			// Intentionally skew remote server clock by +3 hours!
			snap := StateResponse{
				ProtocolVersion:      ProtocolVersion,
				MinCompatibleVersion: MinCompatibleProtocolVersion,
				ServerID:             "remote-skewed",
				Now:                  getNow().Add(3 * time.Hour),
				Accounts: []AccountSnapshot{
					{
						CanonicalID:    "canon-claude-skew",
						OriginServerID: "remote-skewed",
						RouteID:        "route-1",
						Provider:       "claude",
						Hops:           0,
						Path:           []string{"remote-skewed"},
						Models:         []ModelSnapshot{{ID: "claude-sonnet-4-6-skew"}},
					},
				},
			}
			data, _ := json.Marshal(snap)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(data)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	mgrA := NewManager(authA, regA)
	mgrA.SetNowFunc(getNow)
	mgrA.Start(context.Background(), &config.Config{
		ServerID: "local-a",
		Peers: config.PeersConfig{
			Outbound: []config.PeerOutboundConfig{
				{ID: "p1", URL: srv.URL, Token: "tok"},
			},
		},
	})
	defer mgrA.Stop()
	mgrA.SyncAllNow(context.Background())

	// Simulate an inline 429 response carrying backoff (retry_after_ms = 90s) and quota snapshot.
	hdr := make(http.Header)
	hdr.Set(HeaderPeerBackoff, EncodeHeaderJSON(&BackoffSnapshot{
		QuotaExceeded: true,
		RetryAfterMs:  90_000,
		Reason:        "rate_limit",
		StatusCode:    http.StatusTooManyRequests,
	}))
	hdr.Set(HeaderPeerQuota, EncodeHeaderJSON(&QuotaSnapshot{
		Signals: map[string]string{
			"claude_7d_util": "0.72",
			"claude_5h_util": "0.99",
		},
	}))

	mgrA.HandleInlineResponse("p1", "peer:canon-claude-skew", hdr, http.StatusTooManyRequests)

	updated, ok := authA.GetByID("peer:canon-claude-skew")
	if !ok || updated == nil {
		t.Fatalf("missing virtual auth after inline response")
	}
	// Backoff deadline must be ~now+90s (NOT shifted by the +3h clock skew!).
	diff := updated.NextRetryAfter.Sub(getNow())
	if diff < 85*time.Second || diff > 95*time.Second {
		t.Fatalf("expected cooldown ~90s despite clock skew, got %v", diff)
	}
	if updated.Quota.Signals["claude_7d_util"] != "0.72" {
		t.Fatalf("expected propagated claude_7d_util=0.72, got %q", updated.Quota.Signals["claude_7d_util"])
	}
}

func TestPeerManagerStopConcurrentBroadcastSubscribersRaceFree(t *testing.T) {
	mgr := NewManager(nil, nil)
	mgr.Start(context.Background(), &config.Config{ServerID: "race-node"})

	subCh, unsub := mgr.SubscribeEvents("inbound-1")
	defer unsub()

	stopCh := make(chan struct{})
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stopCh:
					return
				default:
					mgr.broadcastSubscribersNow()
				}
			}
		}()
	}

	mgr.Stop()
	close(stopCh)
	wg.Wait()

	// Drain any buffered signal and confirm the subscriber channel was closed by Stop.
	for {
		select {
		case _, open := <-subCh:
			if !open {
				return
			}
		case <-time.After(2 * time.Second):
			t.Fatal("subscriber channel was not closed by Manager.Stop()")
		}
	}
}
