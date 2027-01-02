package api

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/peer"
)

type fakeTailscaleFunnelClient struct {
	mu          sync.Mutex
	status      *peer.TailscaleStatus
	serveCfg    *peer.TailscaleServeConfig
	etag        string
	setCalls    int
	certCalls   int
	certHost    string
	certBlockCh chan struct{}
	certDoneCh  chan string
}

func (f *fakeTailscaleFunnelClient) EnsureCert(_ context.Context, domain string) error {
	f.mu.Lock()
	blockCh := f.certBlockCh
	f.mu.Unlock()
	if blockCh != nil {
		<-blockCh
	}
	f.mu.Lock()
	f.certCalls++
	f.certHost = domain
	ch := f.certDoneCh
	f.mu.Unlock()
	if ch != nil {
		select {
		case ch <- domain:
		default:
		}
	}
	return nil
}

func (f *fakeTailscaleFunnelClient) Status(context.Context) (*peer.TailscaleStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.status, nil
}

func (f *fakeTailscaleFunnelClient) GetServeConfig(context.Context) (*peer.TailscaleServeConfig, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.serveCfg == nil {
		return peer.NewTailscaleServeConfig(), f.etag, nil
	}
	raw, _ := json.Marshal(f.serveCfg.Raw)
	var cloned map[string]any
	_ = json.Unmarshal(raw, &cloned)
	return &peer.TailscaleServeConfig{Raw: cloned}, f.etag, nil
}

func (f *fakeTailscaleFunnelClient) SetServeConfig(_ context.Context, cfg *peer.TailscaleServeConfig, _ string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.setCalls++
	raw, _ := json.Marshal(cfg.Raw)
	var cloned map[string]any
	_ = json.Unmarshal(raw, &cloned)
	f.serveCfg = &peer.TailscaleServeConfig{Raw: cloned}
	f.etag = `"updated"`
	return nil
}

func TestServerRemoteOAuthIsolatedListenerAndFunnelReconcile(t *testing.T) {
	cfg := &config.Config{
		Host:    "127.0.0.1",
		Port:    8317,
		AuthDir: t.TempDir(),
		RemoteManagement: config.RemoteManagement{
			SecretKey: "test-secret",
		},
		RemoteOAuth: config.RemoteOAuthConfig{
			Enabled:             true,
			Listen:              "127.0.0.1:0",
			TailscaleFunnel:     true,
			TailscaleFunnelPort: 443,
		},
	}

	srv := NewServer(cfg, nil, nil, "", WithLocalManagementPassword("test-secret"))
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		srv.StopRemoteOAuthListener(ctx)
	}()

	certBlock := make(chan struct{})
	fakeTS := &fakeTailscaleFunnelClient{
		status: &peer.TailscaleStatus{
			BackendState: "Running",
			CertDomains:  []string{"cliproxyapi.tail.ts.net"},
			Capabilities: []string{"https", "funnel"},
			Self: &peer.TailscaleDevice{
				DNSName: "cliproxyapi.tail.ts.net",
				Online:  true,
			},
		},
		etag:        `"v1"`,
		certBlockCh: certBlock,
		certDoneCh:  make(chan string, 4),
	}
	srv.SetRemoteOAuthFunnelClientFactory(func(string) peer.TailscaleFunnelClient {
		return fakeTS
	})

	srv.ReconcileRemoteOAuthListenerNow()
	stProv := srv.RemoteOAuthRuntimeStatus()
	if !stProv.Enabled || !stProv.ListenerActive || !stProv.FunnelActive || !stProv.CertProvisioning || stProv.CertReady || stProv.Ready {
		t.Fatalf("expected cert_provisioning=true while EnsureCert is in flight: %+v", stProv)
	}
	if stProv.PublicBaseURL != "https://cliproxyapi.tail.ts.net" {
		t.Fatalf("PublicBaseURL = %q, want https://cliproxyapi.tail.ts.net", stProv.PublicBaseURL)
	}
	if fakeTS.setCalls != 1 {
		t.Fatalf("SetServeConfig calls = %d, want 1", fakeTS.setCalls)
	}

	// Unblock EnsureCert -> status must transition to cert_ready=true, ready=true.
	close(certBlock)
	select {
	case gotDomain := <-fakeTS.certDoneCh:
		if gotDomain != "cliproxyapi.tail.ts.net" {
			t.Fatalf("EnsureCert domain = %q, want cliproxyapi.tail.ts.net", gotDomain)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for async EnsureCert")
	}

	// Reconcile again (or inspect status) -> idempotent and ready=true.
	srv.ReconcileRemoteOAuthListenerNow()
	st := srv.RemoteOAuthRuntimeStatus()
	if !st.CertReady || st.CertProvisioning || !st.Ready {
		t.Fatalf("expected cert_ready=true ready=true after EnsureCert completed: %+v", st)
	}
	fakeTS.mu.Lock()
	gotSet, gotCert := fakeTS.setCalls, fakeTS.certCalls
	fakeTS.mu.Unlock()
	if gotSet != 1 || gotCert != 1 {
		t.Fatalf("second reconcile called SetServeConfig=%d EnsureCert=%d, want 1/1", gotSet, gotCert)
	}

	// Verify the isolated TCP listener answers 404 on root and management routes.
	client := &http.Client{Timeout: 2 * time.Second}
	for _, path := range []string{"/", "/v8/management/config", "/v1/models", "/management.html"} {
		resp, err := client.Get("http://" + st.ListenerAddr + path)
		if err != nil {
			t.Fatalf("GET %s failed: %v", path, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("isolated listener GET %s = %d, want 404", path, resp.StatusCode)
		}
	}

	// Create an invite via the main management API and verify it is reachable on the isolated listener.
	createReq := httptest.NewRequest(http.MethodPost, "/v8/management/oauth/remote-invites", bytes.NewBufferString(`{"provider":"claude"}`))
	createReq.RemoteAddr = "127.0.0.1:12345"
	createReq.Header.Set("Authorization", "Bearer test-secret")
	createReq.Header.Set("Content-Type", "application/json")
	createRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createRec, createReq)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create invite via main server = %d body = %s", createRec.Code, createRec.Body.String())
	}
	var created struct {
		Invite struct {
			ID   string `json:"id"`
			URL  string `json:"url"`
			Code string `json:"code"`
		} `json:"invite"`
	}
	if err := json.Unmarshal(createRec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode create response: %v", err)
	}
	if created.Invite.URL != "https://cliproxyapi.tail.ts.net/"+created.Invite.ID {
		t.Fatalf("invite URL = %q", created.Invite.URL)
	}

	respPage, errPage := client.Get("http://" + st.ListenerAddr + "/" + created.Invite.ID)
	if errPage != nil {
		t.Fatalf("GET active invite on isolated listener: %v", errPage)
	}
	_ = respPage.Body.Close()
	if respPage.StatusCode != http.StatusOK {
		t.Fatalf("GET active invite status = %d, want 200", respPage.StatusCode)
	}

	// Disabling RemoteOAuth stops the isolated listener and removes the managed Funnel route.
	disabledCfg := cfg.CloneForRuntime()
	disabledCfg.RemoteOAuth.Enabled = false
	srv.cfgMu.Lock()
	srv.cfg = disabledCfg
	srv.cfgMu.Unlock()
	srv.ReconcileRemoteOAuthListenerNow()

	stDisabled := srv.RemoteOAuthRuntimeStatus()
	if stDisabled.Enabled || stDisabled.ListenerActive || stDisabled.FunnelActive {
		t.Fatalf("expected disabled status, got %+v", stDisabled)
	}
	if fakeTS.serveCfg.HasFunnelProxy(443, "cliproxyapi.tail.ts.net:443", "http://"+st.ListenerAddr) {
		t.Fatal("expected managed Funnel proxy route to be removed when disabled")
	}
}

func TestServerRemoteOAuthWaitsForCapabilitiesBeforeEnablingFunnel(t *testing.T) {
	cfg := &config.Config{
		Host:    "127.0.0.1",
		Port:    8317,
		AuthDir: t.TempDir(),
		RemoteOAuth: config.RemoteOAuthConfig{
			Enabled:             true,
			Listen:              "127.0.0.1:0",
			TailscaleFunnel:     true,
			TailscaleFunnelPort: 443,
		},
	}

	srv := NewServer(cfg, nil, nil, "")
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		srv.StopRemoteOAuthListener(ctx)
	}()

	// Pre-populate a premature Funnel route while Funnel capability is still missing.
	premature := peer.NewTailscaleServeConfig()
	fakeTS := &fakeTailscaleFunnelClient{
		status: &peer.TailscaleStatus{
			BackendState: "Running",
			CertDomains:  []string{"cliproxyapi.tail.ts.net"},
			Capabilities: []string{"https"},
			Self: &peer.TailscaleDevice{
				NodeID:  "nTestNode123CNTRL",
				DNSName: "cliproxyapi.tail.ts.net",
				Online:  true,
			},
		},
		serveCfg:   premature,
		etag:       `"v1"`,
		certDoneCh: make(chan string, 4),
	}
	srv.SetRemoteOAuthFunnelClientFactory(func(string) peer.TailscaleFunnelClient {
		return fakeTS
	})

	srv.ReconcileRemoteOAuthListenerNow()
	st := srv.RemoteOAuthRuntimeStatus()
	if st.FunnelActive || st.Ready {
		t.Fatalf("expected Funnel not active when funnel capability is missing: %+v", st)
	}
	if !strings.Contains(st.FunnelError, "https://login.tailscale.com/f/funnel?node=nTestNode123CNTRL") {
		t.Fatalf("expected Funnel enable URL in FunnelError, got %q", st.FunnelError)
	}
	if st.NodeID != "nTestNode123CNTRL" || len(st.SetupLinks) != 1 || st.SetupLinks[0].URL != "https://login.tailscale.com/f/funnel?node=nTestNode123CNTRL" {
		t.Fatalf("expected structured SetupLinks for Funnel confirmation, got nodeID=%q links=%+v", st.NodeID, st.SetupLinks)
	}
	if fakeTS.serveCfg.HasFunnelProxy(443, "cliproxyapi.tail.ts.net:443", "http://"+st.ListenerAddr) {
		t.Fatal("must not set AllowFunnel before funnel capability is granted")
	}

	// Grant funnel capability -> reconciler now sets Funnel immediately and verifies TLS cert asynchronously.
	fakeTS.mu.Lock()
	fakeTS.status.Capabilities = []string{"https", "funnel"}
	fakeTS.mu.Unlock()
	srv.ReconcileRemoteOAuthListenerNow()

	select {
	case <-fakeTS.certDoneCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for async EnsureCert after capability granted")
	}
	// Even without another reconcile tick, fast EnsureCert completion must update status without being clobbered.
	deadline := time.Now().Add(2 * time.Second)
	for {
		stReady := srv.RemoteOAuthRuntimeStatus()
		if stReady.FunnelActive && stReady.CertReady && !stReady.CertProvisioning && stReady.Ready {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected Funnel active + cert ready immediately after fast EnsureCert: status=%+v", stReady)
		}
		runtime.Gosched()
	}
}
