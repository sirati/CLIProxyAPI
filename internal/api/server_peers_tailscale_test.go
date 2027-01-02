package api

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/peer"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	sdkconfig "github.com/router-for-me/CLIProxyAPI/v8/sdk/config"
)

func TestDedicatedPeerOnlyListenerIsolation(t *testing.T) {
	cfg := &config.Config{
		SDKConfig: sdkconfig.SDKConfig{
			APIKeys: []string{"client-secret-key"},
		},
		ServerID: "srv-isolated",
		Host:     "127.0.0.1",
		Port:     8317,
		RemoteManagement: config.RemoteManagement{
			SecretKey: "mgmt-secret-key",
		},
		Peers: config.PeersConfig{
			Inbound: []config.PeerInboundConfig{
				{
					ID:    "peer-1",
					Token: "cpapeer_valid_token",
					Expose: config.PeerExposeConfig{
						Providers: []string{"claude"},
					},
				},
			},
		},
	}
	manager := coreauth.NewManager(nil, nil, nil)
	pm := peer.NewManager(manager, registry.GetGlobalRegistry())
	pm.ApplyConfig(cfg)
	srv := NewServer(cfg, manager, nil, filepath.Join(t.TempDir(), "config.yaml"), WithPeerManager(pm))

	peerSrv := httptest.NewServer(srv.PeerOnlyHandler())
	defer peerSrv.Close()

	// 1. Management API and root must be 404 on the dedicated peer listener.
	for _, path := range []string{"/v8/management/peers", "/v0/management/config", "/management.html", "/"} {
		req, _ := http.NewRequest(http.MethodGet, peerSrv.URL+path, nil)
		req.Header.Set("Authorization", "Bearer mgmt-secret-key")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET %s error = %v", path, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("peer listener GET %s = %d, want 404", path, resp.StatusCode)
		}
	}

	// 2. Regular client API key must be rejected (401) on data-plane routes via peer listener.
	reqClient, _ := http.NewRequest(http.MethodGet, peerSrv.URL+"/v1/models", nil)
	reqClient.Header.Set("Authorization", "Bearer client-secret-key")
	respClient, err := http.DefaultClient.Do(reqClient)
	if err != nil {
		t.Fatalf("GET /v1/models with client key error = %v", err)
	}
	_ = respClient.Body.Close()
	if respClient.StatusCode != http.StatusUnauthorized {
		t.Fatalf("peer listener /v1/models with client key = %d, want 401", respClient.StatusCode)
	}

	// 3. Valid inbound peer token succeeds on /peer/v1/ping and /v1/models.
	for _, path := range []string{"/peer/v1/ping", "/v1/models"} {
		reqPeer, _ := http.NewRequest(http.MethodGet, peerSrv.URL+path, nil)
		reqPeer.Header.Set("Authorization", "Bearer cpapeer_valid_token")
		respPeer, err := http.DefaultClient.Do(reqPeer)
		if err != nil {
			t.Fatalf("GET %s with peer token error = %v", path, err)
		}
		_ = respPeer.Body.Close()
		if respPeer.StatusCode != http.StatusOK {
			t.Fatalf("peer listener %s with valid peer token = %d, want 200", path, respPeer.StatusCode)
		}
	}
}

type testTSClient struct {
	status *peer.TailscaleStatus
	caller *peer.TailscaleDevice
}

func (c *testTSClient) Status(context.Context) (*peer.TailscaleStatus, error) { return c.status, nil }
func (c *testTSClient) WhoIs(context.Context, string) (*peer.TailscaleDevice, error) {
	return c.caller, nil
}

func TestTwoServersTailscalePairingEndToEnd(t *testing.T) {
	devA := peer.TailscaleDevice{NodeID: "ts-a", HostName: "alpha", DNSName: "alpha.ts.net", TailscaleIPs: []string{"100.64.1.1"}, Online: true}
	devB := peer.TailscaleDevice{NodeID: "ts-b", HostName: "beta", DNSName: "beta.ts.net", TailscaleIPs: []string{"100.64.1.2"}, Online: true}

	makeNode := func(serverID string) (*Server, *httptest.Server, *httptest.Server) {
		cfg := &config.Config{
			ServerID: serverID,
			Host:     "127.0.0.1",
			Port:     8317,
			RemoteManagement: config.RemoteManagement{
				SecretKey: "mgmt-pass",
			},
			Peers: config.PeersConfig{
				Tailscale: config.PeersTailscaleConfig{
					Enabled:  true,
					PeerPort: 8318,
				},
			},
		}
		am := coreauth.NewManager(nil, nil, nil)
		pm := peer.NewManager(am, registry.GetGlobalRegistry())
		pm.ApplyConfig(cfg)
		cfgPath := filepath.Join(t.TempDir(), "config.yaml")
		if errWrite := os.WriteFile(cfgPath, []byte("config-version: 8\n"), 0o600); errWrite != nil {
			t.Fatalf("write temp config.yaml: %v", errWrite)
		}
		s := NewServer(cfg, am, nil, cfgPath, WithPeerManager(pm), WithLocalManagementPassword("mgmt-pass"))
		mainSrv := httptest.NewServer(s.Handler())
		peerSrv := httptest.NewServer(s.PeerOnlyHandler())
		return s, mainSrv, peerSrv
	}

	srvA, mainA, peerA := makeNode("server-alpha")
	defer mainA.Close()
	defer peerA.Close()
	srvB, mainB, peerB := makeNode("server-beta")
	defer mainB.Close()
	defer peerB.Close()

	urls := map[string]string{
		devA.PrimaryIP(): peerA.URL,
		devB.PrimaryIP(): peerB.URL,
	}

	srvA.SetTailscalePairingManager(peer.NewTailscalePairingManager(peer.TailscalePairingOptions{
		Client:          &testTSClient{status: &peer.TailscaleStatus{BackendState: "Running", Self: &devA, Peers: []peer.TailscaleDevice{devB}}, caller: &devB},
		ServerID:        srvA.localServerID,
		Config:          srvA.getConfig,
		DefaultExpose:   func() []string { return []string{"claude"} },
		PeerURLOverride: func(ip string, _ int) string { return urls[ip] },
		OnPaired:        srvA.persistTailscalePairedPeer,
	}))
	srvB.SetTailscalePairingManager(peer.NewTailscalePairingManager(peer.TailscalePairingOptions{
		Client:          &testTSClient{status: &peer.TailscaleStatus{BackendState: "Running", Self: &devB, Peers: []peer.TailscaleDevice{devA}}, caller: &devA},
		ServerID:        srvB.localServerID,
		Config:          srvB.getConfig,
		DefaultExpose:   func() []string { return []string{"codex"} },
		PeerURLOverride: func(ip string, _ int) string { return urls[ip] },
		OnPaired:        srvB.persistTailscalePairedPeer,
	}))

	postMgmt := func(base, path string, payload any) map[string]any {
		raw, _ := json.Marshal(payload)
		req, _ := http.NewRequest(http.MethodPost, base+path, bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer mgmt-pass")
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST %s error = %v", path, err)
		}
		defer func() { _ = resp.Body.Close() }()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("POST %s status = %d body = %+v", path, resp.StatusCode, out)
		}
		return out
	}

	// Start on A -> Start on B -> Confirm on A -> Confirm on B.
	postMgmt(mainA.URL, "/v8/management/peers/tailscale/pair/start", map[string]any{"peer_node_id": "ts-b"})
	startB := postMgmt(mainB.URL, "/v8/management/peers/tailscale/pair/start", map[string]any{"peer_node_id": "ts-a"})
	sessB, _ := startB["session"].(map[string]any)
	if sessB["state"] != peer.PairStateVerifyCode || len(sessB["sas_code"].(string)) != 6 {
		t.Fatalf("unexpected B start session: %+v", sessB)
	}

	postMgmt(mainA.URL, "/v8/management/peers/tailscale/pair/confirm", map[string]any{"peer_node_id": "ts-b"})
	postMgmt(mainB.URL, "/v8/management/peers/tailscale/pair/confirm", map[string]any{"peer_node_id": "ts-a"})

	// Verify both servers persisted mutual inbound+outbound peer links and can ping each other over the peer-only listener!
	cfgA := srvA.getConfig()
	cfgB := srvB.getConfig()
	if len(cfgA.Peers.Inbound) != 1 || len(cfgA.Peers.Outbound) != 1 || len(cfgB.Peers.Inbound) != 1 || len(cfgB.Peers.Outbound) != 1 {
		t.Fatalf("expected 1 inbound & 1 outbound on both nodes; A=(%d,%d) B=(%d,%d)", len(cfgA.Peers.Inbound), len(cfgA.Peers.Outbound), len(cfgB.Peers.Inbound), len(cfgB.Peers.Outbound))
	}

	reqPing, _ := http.NewRequest(http.MethodGet, cfgA.Peers.Outbound[0].URL+"/peer/v1/ping", nil)
	reqPing.Header.Set("Authorization", "Bearer "+cfgA.Peers.Outbound[0].Token)
	respPing, err := http.DefaultClient.Do(reqPing)
	if err != nil {
		t.Fatalf("peer ping A->B error = %v", err)
	}
	_ = respPing.Body.Close()
	if respPing.StatusCode != http.StatusOK {
		t.Fatalf("peer ping A->B status = %d, want 200", respPing.StatusCode)
	}
}
