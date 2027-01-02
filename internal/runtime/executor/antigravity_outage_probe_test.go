package executor

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

// TestAntigravityOutageProbeSkipsTPUMicroRetries checks that a probe of a
// closed outage gate reaches the upstream once: the gate already retries a
// refused probe, so the executor's own micro-retries would multiply every
// probe during an outage.
func TestAntigravityOutageProbeSkipsTPUMicroRetries(t *testing.T) {
	reqPayload := []byte(`{"request":{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}}`)
	err503 := `{"error":{"code":503,"status":"UNAVAILABLE","message":"PREFILL_QUEUE_OVERLOADED"}}`
	for _, stream := range []bool{false, true} {
		t.Run(fmt.Sprintf("stream=%t", stream), func(t *testing.T) {
			sleeps := installFakeTPUSleeper(t, nil)
			var attempts atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.ReadAll(r.Body)
				attempts.Add(1)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(err503))
			}))
			defer server.Close()

			exec := NewAntigravityExecutor(&config.Config{})
			auth := newIssue7882Auth(fmt.Sprintf("tpu-outage-probe-%t", stream), server.URL)
			t.Cleanup(func() { closeAntigravityAuthIdleTransports(auth) })
			ctx := cliproxyauth.WithOutageProbe(context.Background())
			req := cliproxyexecutor.Request{Model: "gemini-4-argon", Payload: reqPayload}
			opts := cliproxyexecutor.Options{SourceFormat: sdktranslator.FormatAntigravity, ResponseFormat: sdktranslator.FormatAntigravity}
			var errExec error
			if stream {
				_, errExec = exec.ExecuteStream(ctx, auth, req, opts)
			} else {
				_, errExec = exec.Execute(ctx, auth, req, opts)
			}
			if errExec == nil {
				t.Fatal("probe succeeded, want the 503")
			}
			if got := attempts.Load(); got != 1 {
				t.Fatalf("attempts = %d, want 1 for an outage probe", got)
			}
			if len(*sleeps) != 0 {
				t.Fatalf("sleeps = %v, want none", *sleeps)
			}
		})
	}
}
