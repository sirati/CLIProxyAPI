package misc

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestAntigravityVersionFetchPausedMakesNoRequest(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte("version: 2.35.2\n"))
	}))
	defer server.Close()
	t.Cleanup(OverrideAntigravityHubManifestURLForTest(server.URL))
	t.Cleanup(func() { SetAntigravityVersionFetchPaused(false) })

	SetAntigravityVersionFetchPaused(true)
	refreshAntigravityVersion(context.Background())
	if got := calls.Load(); got != 0 {
		t.Fatalf("manifest requests while paused = %d, want 0", got)
	}
	SetAntigravityVersionFetchPaused(false)
	refreshAntigravityVersion(context.Background())
	if calls.Load() != 1 {
		t.Fatalf("manifest requests after resuming = %d, want 1", calls.Load())
	}
}
