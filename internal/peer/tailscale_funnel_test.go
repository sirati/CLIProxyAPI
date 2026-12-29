package peer

import (
	"context"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"sync"
	"testing"

	"github.com/MoeForge/moego/json"
)

func TestTailscaleServeConfigMutationAndPreservation(t *testing.T) {
	cfg := &TailscaleServeConfig{
		Raw: map[string]any{
			"TCP": map[string]any{
				"8443": map[string]any{"HTTPS": true},
			},
			"Web": map[string]any{
				"cliproxy.tail.ts.net:8443": map[string]any{
					"Handlers": map[string]any{
						"/other": map[string]any{"Proxy": "http://127.0.0.1:9999"},
					},
				},
			},
			"Services": map[string]any{"keep": true},
		},
	}

	if changed := cfg.SetFunnelProxy(443, "cliproxy.tail.ts.net:443", "http://127.0.0.1:8319"); !changed {
		t.Fatal("SetFunnelProxy() changed = false, want true")
	}
	if !cfg.HasFunnelProxy(443, "cliproxy.tail.ts.net:443", "http://127.0.0.1:8319") {
		t.Fatal("HasFunnelProxy() = false after SetFunnelProxy")
	}
	if changedAgain := cfg.SetFunnelProxy(443, "cliproxy.tail.ts.net:443", "http://127.0.0.1:8319"); changedAgain {
		t.Fatal("second identical SetFunnelProxy() reported changed = true, want false")
	}
	if _, ok := cfg.Raw["Services"]; !ok {
		t.Fatal("SetFunnelProxy dropped unrelated Services field")
	}

	// Removing with non-matching proxy target must be a no-op.
	if removed := cfg.RemoveFunnelProxy(443, "cliproxy.tail.ts.net:443", "http://127.0.0.1:9999"); removed {
		t.Fatal("RemoveFunnelProxy removed mismatched proxy")
	}
	if removed := cfg.RemoveFunnelProxy(443, "cliproxy.tail.ts.net:443", "http://127.0.0.1:8319"); !removed {
		t.Fatal("RemoveFunnelProxy() = false, want true")
	}
	if cfg.HasFunnelProxy(443, "cliproxy.tail.ts.net:443", "http://127.0.0.1:8319") {
		t.Fatal("HasFunnelProxy() still true after removal")
	}
	if _, ok := stringMap(cfg.Raw, "Web")["cliproxy.tail.ts.net:8443"]; !ok {
		t.Fatal("RemoveFunnelProxy dropped unrelated Web host entry")
	}
}

func TestLocalTailscaleClientFunnelLocalAPI(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "tailscaled.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer func() { _ = ln.Close() }()

	var (
		mu          sync.Mutex
		stored      = []byte("null")
		etag        = `"v1"`
		lastIfMatch string
	)

	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/localapi/v0/status":
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{
					"BackendState": "Running",
					"CertDomains": ["cliproxyapi.tail1234.ts.net"],
					"Self": {
						"ID": "self-1",
						"HostName": "cliproxyapi",
						"DNSName": "cliproxyapi.tail1234.ts.net.",
						"TailscaleIPs": ["100.64.0.10"],
						"Online": true,
						"Capabilities": ["https"],
						"CapMap": {"funnel": null, "funnel-ports?ports=443,8443,10000": null}
					}
				}`))
			case "/localapi/v0/serve-config":
				mu.Lock()
				defer mu.Unlock()
				if r.Method == http.MethodGet {
					w.Header().Set("Content-Type", "application/json")
					w.Header().Set("ETag", etag)
					_, _ = w.Write(stored)
					return
				}
				if r.Method == http.MethodPost {
					lastIfMatch = r.Header.Get("If-Match")
					body, _ := io.ReadAll(r.Body)
					stored = append([]byte(nil), body...)
					etag = `"v2"`
					w.WriteHeader(http.StatusOK)
					return
				}
				w.WriteHeader(http.StatusMethodNotAllowed)
			case "/localapi/v0/cert/cliproxyapi.tail1234.ts.net":
				w.Header().Set("Content-Type", "application/x-pem-file")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n"))
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()

	client := NewLocalTailscaleClient(sockPath)
	ctx := context.Background()

	status, errStatus := client.Status(ctx)
	if errStatus != nil {
		t.Fatalf("Status() error: %v", errStatus)
	}
	if !status.HasHTTPS() {
		t.Fatal("HasHTTPS() = false, want true")
	}
	if !status.HasFunnelCapability() {
		t.Fatal("HasFunnelCapability() = false, want true")
	}
	if len(status.CertDomains) != 1 || status.CertDomains[0] != "cliproxyapi.tail1234.ts.net" {
		t.Fatalf("CertDomains = %#v", status.CertDomains)
	}

	serveCfg, gotETag, errGet := client.GetServeConfig(ctx)
	if errGet != nil {
		t.Fatalf("GetServeConfig() error: %v", errGet)
	}
	if gotETag != `"v1"` {
		t.Fatalf("etag = %q, want %q", gotETag, `"v1"`)
	}
	serveCfg.SetFunnelProxy(443, "cliproxyapi.tail1234.ts.net:443", "http://127.0.0.1:8319")
	if errSet := client.SetServeConfig(ctx, serveCfg, gotETag); errSet != nil {
		t.Fatalf("SetServeConfig() error: %v", errSet)
	}

	mu.Lock()
	if lastIfMatch != `"v1"` {
		t.Fatalf("If-Match = %q, want %q", lastIfMatch, `"v1"`)
	}
	var persisted map[string]any
	if errUnmarshal := json.Unmarshal(stored, &persisted); errUnmarshal != nil {
		t.Fatalf("stored serve-config invalid JSON: %v", errUnmarshal)
	}
	mu.Unlock()

	reloaded, gotETag2, errGet2 := client.GetServeConfig(ctx)
	if errGet2 != nil {
		t.Fatalf("second GetServeConfig() error: %v", errGet2)
	}
	if gotETag2 != `"v2"` {
		t.Fatalf("etag2 = %q, want %q", gotETag2, `"v2"`)
	}
	if !reloaded.HasFunnelProxy(443, "cliproxyapi.tail1234.ts.net:443", "http://127.0.0.1:8319") {
		t.Fatalf("reloaded ServeConfig did not preserve Funnel proxy: %#v", reloaded.Raw)
	}
	if errCert := client.EnsureCert(ctx, "cliproxyapi.tail1234.ts.net"); errCert != nil {
		t.Fatalf("EnsureCert() error: %v", errCert)
	}
}
