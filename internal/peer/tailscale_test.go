package peer

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

func TestLocalTailscaleClientUnixSocket(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "tailscaled.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer func() { _ = ln.Close() }()

	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/localapi/v0/status":
				_, _ = w.Write([]byte(`{
					"BackendState": "Running",
					"Self": {"ID":"node-self","HostName":"papa","DNSName":"papa.tail.ts.net.","TailscaleIPs":["100.64.0.1"],"OS":"linux","Online":true},
					"Peer": {
						"k2": {"ID":"node-b","HostName":"laptop","DNSName":"laptop.tail.ts.net.","TailscaleIPs":["100.64.0.2"],"OS":"linux","Online":true},
						"k1": {"ID":"node-c","HostName":"offline-box","DNSName":"offline.tail.ts.net.","TailscaleIPs":["100.64.0.3"],"OS":"macos","Online":false}
					}
				}`))
			case "/localapi/v0/whois":
				addr := r.URL.Query().Get("addr")
				if !strings.HasPrefix(addr, "100.64.0.2:") {
					http.Error(w, "unknown", http.StatusNotFound)
					return
				}
				_, _ = w.Write([]byte(`{
					"Node": {
						"StableID": "node-b",
						"Name": "laptop.tail.ts.net.",
						"Addresses": ["100.64.0.2/32"],
						"Hostinfo": {"Hostname": "laptop", "OS": "linux"}
					}
				}`))
			default:
				http.NotFound(w, r)
			}
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()

	client := NewLocalTailscaleClient(sockPath)
	st, err := client.Status(context.Background())
	if err != nil {
		t.Fatalf("Status() error = %v", err)
	}
	if st.BackendState != "Running" || st.Self == nil || st.Self.PrimaryIP() != "100.64.0.1" {
		t.Fatalf("unexpected status: %+v", st)
	}
	if len(st.Peers) != 2 || st.Peers[0].NodeID != "node-b" || !st.Peers[0].Online {
		t.Fatalf("expected online peer first, got %+v", st.Peers)
	}

	caller, err := client.WhoIs(context.Background(), "100.64.0.2:54321")
	if err != nil {
		t.Fatalf("WhoIs() error = %v", err)
	}
	if caller.NodeID != "node-b" || caller.HostName != "laptop" || caller.PrimaryIP() != "100.64.0.2" {
		t.Fatalf("unexpected whois caller: %+v", caller)
	}
	if _, err := client.WhoIs(context.Background(), "192.168.1.9:1234"); err == nil {
		t.Fatal("expected WhoIs error for non-tailnet address")
	}
}

type fakeTailscaleClient struct {
	status *TailscaleStatus
	caller *TailscaleDevice
}

func (f *fakeTailscaleClient) Status(context.Context) (*TailscaleStatus, error) {
	return f.status, nil
}

func (f *fakeTailscaleClient) WhoIs(context.Context, string) (*TailscaleDevice, error) {
	return f.caller, nil
}

func TestTailscaleMutualSASPairingFlow(t *testing.T) {
	devA := TailscaleDevice{NodeID: "node-a", HostName: "desktop", DNSName: "desktop.tail.ts.net", TailscaleIPs: []string{"100.64.0.10"}, Online: true}
	devB := TailscaleDevice{NodeID: "node-b", HostName: "laptop", DNSName: "laptop.tail.ts.net", TailscaleIPs: []string{"100.64.0.20"}, Online: true}

	cfgA := &config.Config{Peers: config.PeersConfig{Tailscale: config.PeersTailscaleConfig{Enabled: true, PeerPort: 8318}}}
	cfgB := &config.Config{Peers: config.PeersConfig{Tailscale: config.PeersTailscaleConfig{Enabled: true, PeerPort: 8318}}}

	var mu sync.Mutex
	var pairedA, pairedB *TailscalePairedResult
	var srvA, srvB *httptest.Server

	var mgrA, mgrB *TailscalePairingManager
	makePairHandler := func(getMgr func() *TailscalePairingManager, caller TailscaleDevice) http.Handler {
		mux := http.NewServeMux()
		mux.HandleFunc("/peer/v1/pair/info", func(w http.ResponseWriter, r *http.Request) {
			info, err := getMgr().LocalInfo(r.Context())
			if err != nil {
				http.Error(w, err.Error(), http.StatusServiceUnavailable)
				return
			}
			raw, _ := json.Marshal(info)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(raw)
		})
		mux.HandleFunc("/peer/v1/pair/propose", func(w http.ResponseWriter, r *http.Request) {
			var req TailscalePairProposeRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			resp, err := getMgr().HandlePeerPropose(r.Context(), &caller, req)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			raw, _ := json.Marshal(resp)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(raw)
		})
		mux.HandleFunc("/peer/v1/pair/confirm", func(w http.ResponseWriter, r *http.Request) {
			var req TailscalePairConfirmRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			resp, err := getMgr().HandlePeerConfirm(r.Context(), &caller, req)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			raw, _ := json.Marshal(resp)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(raw)
		})
		mux.HandleFunc("/peer/v1/pair/cancel", func(w http.ResponseWriter, r *http.Request) {
			getMgr().HandlePeerCancel(&caller)
			_, _ = w.Write([]byte(`{"status":"cancelled"}`))
		})
		return mux
	}

	srvA = httptest.NewServer(makePairHandler(func() *TailscalePairingManager { return mgrA }, devB))
	defer srvA.Close()
	srvB = httptest.NewServer(makePairHandler(func() *TailscalePairingManager { return mgrB }, devA))
	defer srvB.Close()

	urlMap := map[string]string{
		devA.PrimaryIP(): srvA.URL,
		devB.PrimaryIP(): srvB.URL,
	}

	mgrA = NewTailscalePairingManager(TailscalePairingOptions{
		Client:          &fakeTailscaleClient{status: &TailscaleStatus{BackendState: "Running", Self: &devA, Peers: []TailscaleDevice{devB}}, caller: &devB},
		ServerID:        func() string { return "srv-a" },
		Config:          func() *config.Config { return cfgA },
		DefaultExpose:   func() []string { return []string{"claude", "codex"} },
		PeerURLOverride: func(ip string, _ int) string { return urlMap[ip] },
		OnPaired: func(_ context.Context, res TailscalePairedResult) error {
			mu.Lock()
			r := res
			pairedA = &r
			mu.Unlock()
			return nil
		},
	})
	mgrB = NewTailscalePairingManager(TailscalePairingOptions{
		Client:          &fakeTailscaleClient{status: &TailscaleStatus{BackendState: "Running", Self: &devB, Peers: []TailscaleDevice{devA}}, caller: &devA},
		ServerID:        func() string { return "srv-b" },
		Config:          func() *config.Config { return cfgB },
		DefaultExpose:   func() []string { return []string{"antigravity"} },
		PeerURLOverride: func(ip string, _ int) string { return urlMap[ip] },
		OnPaired: func(_ context.Context, res TailscalePairedResult) error {
			mu.Lock()
			r := res
			pairedB = &r
			mu.Unlock()
			return nil
		},
	})

	ctx := context.Background()

	// 1. Discovery detects the peer's CLIProxyAPI service.
	discA := mgrA.Discover(ctx)
	if !discA.Enabled || len(discA.Peers) != 1 || !discA.Peers[0].CLIProxyDetected {
		t.Fatalf("unexpected discovery on A: %+v", discA)
	}

	// 2. Node A clicks Enable Direct Peering -> waits for Node B.
	sessA, err := mgrA.StartPairing(ctx, "node-b", nil)
	if err != nil {
		t.Fatalf("StartPairing(A) error = %v", err)
	}
	if sessA.State != PairStateWaitingForPeer || sessA.SASCode != "" {
		t.Fatalf("expected waiting_for_peer on A, got %+v", sessA)
	}

	// Node B discovery sees incoming_request from Node A.
	discB := mgrB.Discover(ctx)
	if discB.Peers[0].PairSession == nil || discB.Peers[0].PairSession.State != PairStateIncomingRequest {
		t.Fatalf("expected incoming_request on B, got %+v", discB.Peers[0].PairSession)
	}

	// 3. Node B clicks Enable Direct Peering -> BOTH compute the exact same 6-digit code.
	sessB, err := mgrB.StartPairing(ctx, "node-a", nil)
	if err != nil {
		t.Fatalf("StartPairing(B) error = %v", err)
	}
	discA = mgrA.Discover(ctx)
	if discA.Peers[0].PairSession == nil {
		t.Fatal("missing session on A after B started")
	}
	sasA := discA.Peers[0].PairSession.SASCode
	sasB := sessB.SASCode
	if len(sasA) != 6 || sasA != sasB {
		t.Fatalf("6-digit SAS mismatch: A=%q B=%q", sasA, sasB)
	}
	if discA.Peers[0].PairSession.State != PairStateVerifyCode || sessB.State != PairStateVerifyCode {
		t.Fatalf("expected verify_code on both sides, got A=%s B=%s", discA.Peers[0].PairSession.State, sessB.State)
	}

	// Wrong SAS code is rejected on confirm.
	if _, errWrong := mgrB.HandlePeerConfirm(ctx, &devA, TailscalePairConfirmRequest{SASCode: "999999", Ciphertext: "AA==", IV: "AA=="}); errWrong == nil {
		t.Fatal("expected error on wrong SAS code")
	}

	// 4. Node A confirms -> waits for B; neither persisted yet.
	confA, err := mgrA.ConfirmPairing(ctx, "node-b")
	if err != nil {
		t.Fatalf("ConfirmPairing(A) error = %v", err)
	}
	if confA.State != PairStateWaitingForConfirm {
		t.Fatalf("expected waiting_for_confirm on A, got %+v", confA)
	}
	if pairedA != nil || pairedB != nil {
		t.Fatal("pairing finalized before both sides confirmed")
	}

	// 5. Node B confirms -> BOTH finalize with symmetric exchanged cpapeer_* tokens.
	confB, err := mgrB.ConfirmPairing(ctx, "node-a")
	if err != nil {
		t.Fatalf("ConfirmPairing(B) error = %v", err)
	}
	if confB.State != PairStatePaired {
		t.Fatalf("expected paired on B, got %+v", confB)
	}
	if pairedA == nil || pairedB == nil {
		t.Fatalf("expected both OnPaired callbacks to fire: A=%+v B=%+v", pairedA, pairedB)
	}
	if !strings.HasPrefix(pairedA.InboundToken, "cpapeer_") || !strings.HasPrefix(pairedB.InboundToken, "cpapeer_") {
		t.Fatalf("expected cpapeer_ tokens, got A=%q B=%q", pairedA.InboundToken, pairedB.InboundToken)
	}
	if pairedA.InboundToken != pairedB.OutboundToken || pairedB.InboundToken != pairedA.OutboundToken {
		t.Fatalf("token symmetry mismatch: A=(in:%s out:%s) B=(in:%s out:%s)", pairedA.InboundToken, pairedA.OutboundToken, pairedB.InboundToken, pairedB.OutboundToken)
	}

	// 6. Cancel flow clears both sides.
	if _, err := mgrA.StartPairing(ctx, "node-b", nil); err != nil {
		t.Fatalf("second StartPairing error = %v", err)
	}
	if err := mgrA.CancelPairing(ctx, "node-b"); err != nil {
		t.Fatalf("CancelPairing error = %v", err)
	}
	if d := mgrB.Discover(ctx); d.Peers[0].PairSession != nil {
		t.Fatalf("expected B session cleared after cancel, got %+v", d.Peers[0].PairSession)
	}
}

func startUnixStatusServer(t *testing.T, name string) (sockPath string, opened *atomic.Int32, closedCh chan struct{}) {
	t.Helper()
	sockPath = filepath.Join(t.TempDir(), name)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix %s: %v", sockPath, err)
	}
	opened = &atomic.Int32{}
	closedCh = make(chan struct{}, 8)

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"BackendState": "Running",
			"Self": {"ID":"node-self","HostName":"papa","DNSName":"papa.tail.ts.net.","TailscaleIPs":["100.64.0.1"],"OS":"linux","Online":true},
			"Peer": {}
		}`))
	}))
	srv.Listener = ln
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		switch state {
		case http.StateNew:
			opened.Add(1)
		case http.StateClosed:
			select {
			case closedCh <- struct{}{}:
			default:
			}
		}
	}
	srv.Start()
	t.Cleanup(srv.Close)
	return sockPath, opened, closedCh
}

func TestLocalTailscaleClientTransportSettingsAndClose(t *testing.T) {
	sockPath, opened, closedCh := startUnixStatusServer(t, "tailscaled.sock")

	client := NewLocalTailscaleClient(sockPath)
	defer client.Close()

	if client.transport == nil {
		t.Fatal("expected non-nil transport on LocalTailscaleClient")
	}
	if client.transport.IdleConnTimeout != 30*time.Second {
		t.Fatalf("IdleConnTimeout = %v, want 30s", client.transport.IdleConnTimeout)
	}
	if client.transport.MaxIdleConns != 2 || client.transport.MaxIdleConnsPerHost != 2 {
		t.Fatalf("MaxIdleConns=%d MaxIdleConnsPerHost=%d, want 2/2", client.transport.MaxIdleConns, client.transport.MaxIdleConnsPerHost)
	}

	ctx := context.Background()
	for i := 0; i < 2; i++ {
		if _, err := client.Status(ctx); err != nil {
			t.Fatalf("Status call %d failed: %v", i+1, err)
		}
	}
	if got := opened.Load(); got != 1 {
		t.Fatalf("opened Unix connections = %d, want 1 (keep-alive reuse)", got)
	}

	client.Close()
	select {
	case <-closedCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for idle Unix connection to close after client.Close()")
	}
}

func TestTailscalePairingManagerCachesAndClosesClient(t *testing.T) {
	sockA, openedA, closedA := startUnixStatusServer(t, "tailscaled-a.sock")
	sockB, openedB, closedB := startUnixStatusServer(t, "tailscaled-b.sock")

	var cfgMu sync.RWMutex
	activeCfg := &config.Config{
		Peers: config.PeersConfig{
			Tailscale: config.PeersTailscaleConfig{
				Enabled:  true,
				Socket:   sockA,
				PeerPort: 8318,
			},
		},
	}

	mgr := NewTailscalePairingManager(TailscalePairingOptions{
		ServerID: func() string { return "srv-cache-test" },
		Config: func() *config.Config {
			cfgMu.RLock()
			defer cfgMu.RUnlock()
			return activeCfg
		},
	})
	defer mgr.Close()

	ctx := context.Background()
	for i := 0; i < 3; i++ {
		info, err := mgr.LocalInfo(ctx)
		if err != nil {
			t.Fatalf("LocalInfo call %d on sockA failed: %v", i+1, err)
		}
		if info.NodeID != "node-self" {
			t.Fatalf("NodeID = %q, want node-self", info.NodeID)
		}
	}
	if got := openedA.Load(); got != 1 {
		t.Fatalf("sockA opened connections = %d, want 1", got)
	}

	cfgMu.Lock()
	activeCfg = &config.Config{
		Peers: config.PeersConfig{
			Tailscale: config.PeersTailscaleConfig{
				Enabled:  true,
				Socket:   sockB,
				PeerPort: 8318,
			},
		},
	}
	cfgMu.Unlock()

	if _, err := mgr.LocalInfo(ctx); err != nil {
		t.Fatalf("LocalInfo on sockB failed: %v", err)
	}
	select {
	case <-closedA:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for sockA connection to close on socket switch")
	}
	if got := openedB.Load(); got != 1 {
		t.Fatalf("sockB opened connections = %d, want 1", got)
	}

	mgr.Close()
	select {
	case <-closedB:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for sockB connection to close on mgr.Close()")
	}
}
