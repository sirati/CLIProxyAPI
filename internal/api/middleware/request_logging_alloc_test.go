package middleware

import (
	"bytes"
	"io"
	"net/http"
	"os"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/logging"
)

func TestDeferredRequestBodyCaptureReleasesMemBufWithoutDiskSpill(t *testing.T) {
	payload := bytes.Repeat([]byte("Z"), (1<<20)+512*1024)
	logsDir := t.TempDir()
	logger := logging.NewFileRequestLogger(false, logsDir, "", 10)
	req, errReq := http.NewRequest(http.MethodPost, "http://example.com/v1/responses", io.NopCloser(bytes.NewReader(payload)))
	if errReq != nil {
		t.Fatalf("NewRequest: %v", errReq)
	}
	req.ContentLength = int64(len(payload))
	info := &RequestInfo{}
	capture := attachDeferredRequestBodyCapture(req, logger, info, false, false)
	if capture == nil {
		t.Fatal("expected deferredRequestBodyCapture")
	}
	defer capture.Cleanup()

	readAll, errRead := io.ReadAll(req.Body)
	if errRead != nil {
		t.Fatalf("ReadAll: %v", errRead)
	}
	if !bytes.Equal(readAll, payload) {
		t.Fatalf("read %d bytes, want %d", len(readAll), len(payload))
	}
	if entries, errDir := os.ReadDir(logsDir); errDir != nil || len(entries) != 0 {
		t.Fatalf("expected zero disk spool files in logsDir, got entries=%d err=%v", len(entries), errDir)
	}

	gotBytes, marker, errBytes := capture.Bytes()
	if errBytes != nil {
		t.Fatalf("capture.Bytes: %v", errBytes)
	}
	if marker != "" {
		t.Fatalf("unexpected status marker: %q", marker)
	}
	if !bytes.Equal(gotBytes, payload) {
		t.Fatalf("captured bytes mismatch: len=%d want=%d", len(gotBytes), len(payload))
	}

	capture.ReleaseMemoryForStreamingOK()
	if gotCap := capture.memBuf.Cap(); gotCap != 0 {
		t.Fatalf("memBuf.Cap() after ReleaseMemoryForStreamingOK = %d, want 0 so backing slice is reclaimable", gotCap)
	}

	capture.Cleanup()
	if gotCap := capture.memBuf.Cap(); gotCap != 0 {
		t.Fatalf("memBuf.Cap() after Cleanup = %d, want 0", gotCap)
	}
}
