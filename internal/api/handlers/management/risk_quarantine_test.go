package management

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/kvstore"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/riskguard"
)

func TestGetAndResetNetworkQuarantines(t *testing.T) {
	gin.SetMode(gin.TestMode)
	dbPath := filepath.Join(t.TempDir(), "kv.db")
	if err := kvstore.ConfigureLocal(true, dbPath); err != nil {
		t.Fatalf("ConfigureLocal: %v", err)
	}
	now := time.Date(2026, 12, 16, 16, 0, 0, 0, time.UTC)
	restoreClock := riskguard.SetClock(func() time.Time { return now })
	riskguard.Reset()
	t.Cleanup(func() {
		restoreClock()
		riskguard.Reset()
		_ = kvstore.ShutdownLocal()
	})

	settings := riskguard.BreakerSettings{Enabled: true, Quarantine: 30 * time.Minute, Threshold: 3, Window: 10 * time.Minute}
	netA := riskguard.NetworkHash("")
	netB := riskguard.NetworkHash("http://proxy-b.example:8080")
	riskguard.DefaultBreaker().RecordTerminal(netA, "cred-a", riskguard.ClassTOSViolation, settings)
	riskguard.DefaultBreaker().RecordTerminal(netB, "cred-b", riskguard.ClassTOSViolation, settings)

	h := &Handler{}

	// GET lists both active quarantines.
	rec := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(rec)
	ctx.Request = httptest.NewRequest(http.MethodGet, "/v8/management/routing/network-quarantine", nil)
	h.GetNetworkQuarantines(ctx)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var listResp struct {
		ObservedAt  string                   `json:"observed_at"`
		Quarantines []networkQuarantineEntry `json:"quarantines"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("unmarshal GET: %v", err)
	}
	if len(listResp.Quarantines) != 2 {
		t.Fatalf("GET quarantines len = %d, want 2: %+v", len(listResp.Quarantines), listResp.Quarantines)
	}
	if listResp.Quarantines[0].RemainingMS != int64((30 * time.Minute).Milliseconds()) {
		t.Fatalf("remaining_ms = %d, want %d", listResp.Quarantines[0].RemainingMS, (30 * time.Minute).Milliseconds())
	}

	// DELETE with malformed body returns 400.
	rec = httptest.NewRecorder()
	ctx, _ = gin.CreateTestContext(rec)
	ctx.Request = httptest.NewRequest(http.MethodDelete, "/v8/management/routing/network-quarantine", strings.NewReader("{bad"))
	h.ResetNetworkQuarantines(ctx)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid JSON DELETE status = %d, want 400", rec.Code)
	}

	// DELETE with specific network_hash clears only netA.
	rec = httptest.NewRecorder()
	ctx, _ = gin.CreateTestContext(rec)
	ctx.Request = httptest.NewRequest(http.MethodDelete, "/v8/management/routing/network-quarantine", strings.NewReader(`{"network_hash":"`+netA+`"}`))
	h.ResetNetworkQuarantines(ctx)
	if rec.Code != http.StatusOK {
		t.Fatalf("filtered DELETE status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var delResp struct {
		Status      string `json:"status"`
		Cleared     int    `json:"cleared"`
		NetworkHash string `json:"network_hash"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &delResp); err != nil {
		t.Fatalf("unmarshal DELETE: %v", err)
	}
	if delResp.Cleared != 1 || delResp.NetworkHash != netA {
		t.Fatalf("filtered DELETE resp = %+v, want cleared=1 network_hash=%s", delResp, netA)
	}
	if _, ok := riskguard.DefaultBreaker().Quarantined(netA); ok {
		t.Fatal("netA still quarantined after DELETE")
	}
	if _, ok := riskguard.DefaultBreaker().Quarantined(netB); !ok {
		t.Fatal("netB unexpectedly cleared")
	}

	// DELETE without filter clears remaining netB (including KV persistence across restart).
	rec = httptest.NewRecorder()
	ctx, _ = gin.CreateTestContext(rec)
	ctx.Request = httptest.NewRequest(http.MethodDelete, "/v8/management/routing/network-quarantine", nil)
	h.ResetNetworkQuarantines(ctx)
	if rec.Code != http.StatusOK {
		t.Fatalf("clear-all DELETE status = %d, body = %s", rec.Code, rec.Body.String())
	}
	delResp = struct {
		Status      string `json:"status"`
		Cleared     int    `json:"cleared"`
		NetworkHash string `json:"network_hash"`
	}{}
	if err := json.Unmarshal(rec.Body.Bytes(), &delResp); err != nil {
		t.Fatalf("unmarshal clear-all DELETE: %v", err)
	}
	if delResp.Cleared != 1 {
		t.Fatalf("clear-all DELETE cleared = %d, want 1", delResp.Cleared)
	}

	// Simulate restart: neither netA nor netB returns from KV.
	riskguard.Reset()
	if snap := riskguard.DefaultBreaker().Snapshot(); len(snap) != 0 {
		t.Fatalf("quarantines returned after restart: %+v", snap)
	}
}
