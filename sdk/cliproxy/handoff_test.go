package cliproxy

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/api"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/handoff"
	sdkhandlers "github.com/router-for-me/CLIProxyAPI/v8/sdk/api/handlers"
	sdkhandoff "github.com/router-for-me/CLIProxyAPI/v8/sdk/handoff"
)

func TestBeginHandoffTakeoverBuffersEarlyConnectionItems(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "handoff.sock")
	ln, errListen := net.ListenUnix("unix", &net.UnixAddr{Name: sockPath, Net: "unix"})
	if errListen != nil {
		t.Fatalf("ListenUnix: %v", errListen)
	}
	t.Cleanup(func() { _ = ln.Close() })

	// Create a real TCP socket pair to send as an early KindConnHTTP1 item before TypeStateEnd.
	tcpLn, errTCP := net.Listen("tcp", "127.0.0.1:0")
	if errTCP != nil {
		t.Fatalf("tcp listen: %v", errTCP)
	}
	t.Cleanup(func() { _ = tcpLn.Close() })

	clientConn, errDial := net.Dial("tcp", tcpLn.Addr().String())
	if errDial != nil {
		t.Fatalf("tcp dial: %v", errDial)
	}
	t.Cleanup(func() { _ = clientConn.Close() })

	serverConn, errAcceptTCP := tcpLn.Accept()
	if errAcceptTCP != nil {
		t.Fatalf("tcp accept: %v", errAcceptTCP)
	}
	t.Cleanup(func() { _ = serverConn.Close() })

	serverTCP, ok := serverConn.(*net.TCPConn)
	if !ok {
		t.Fatalf("expected *net.TCPConn, got %T", serverConn)
	}
	connFile, errFile := serverTCP.File()
	if errFile != nil {
		t.Fatalf("serverTCP.File: %v", errFile)
	}
	t.Cleanup(func() { _ = connFile.Close() })

	peerErrCh := make(chan error, 1)
	go func() {
		raw, errAcc := ln.AcceptUnix()
		if errAcc != nil {
			peerErrCh <- errAcc
			return
		}
		peerConn := sdkhandoff.NewConn(raw)
		defer func() { _ = peerConn.Close() }()

		msg, files, errRecv := peerConn.Recv()
		closeFiles(files)
		if errRecv != nil {
			peerErrCh <- errRecv
			return
		}
		if msg.Type != sdkhandoff.TypeHello {
			peerErrCh <- os.ErrInvalid
			return
		}
		if errSend := peerConn.SendJSON(sdkhandoff.TypeHello, "", "", handoffHello("old-binary")); errSend != nil {
			peerErrCh <- errSend
			return
		}
		msg, files, errRecv = peerConn.Recv()
		closeFiles(files)
		if errRecv != nil {
			peerErrCh <- errRecv
			return
		}
		if msg.Type != sdkhandoff.TypeTakeover {
			peerErrCh <- os.ErrInvalid
			return
		}
		// Send an in-flight connection BEFORE TypeStateEnd (mirrors ErrFrozen firing between Freeze and TypeStateEnd).
		if errSend := peerConn.SendJSON(sdkhandoff.TypeItem, sdkhandoff.KindConnHTTP1, "early-1", map[string]any{"carry": ""}, connFile); errSend != nil {
			peerErrCh <- errSend
			return
		}
		if errEnd := peerConn.Send(sdkhandoff.Message{Type: sdkhandoff.TypeStateEnd}); errEnd != nil {
			peerErrCh <- errEnd
			return
		}
		peerErrCh <- nil
	}()

	prevEnabled := handoff.Enabled()
	svc := &Service{}
	svc.EnableHandoff(HandoffConfig{
		SocketPath: sockPath,
		Takeover:   true,
		Binary:     "new-binary",
	})
	t.Cleanup(func() {
		handoff.SetEnabled(prevEnabled)
		svc.handoff.closeEarlyItems()
		if svc.handoff.ctrl != nil {
			_ = svc.handoff.ctrl.Close()
		}
	})

	if errTakeover := svc.beginHandoffTakeover(); errTakeover != nil {
		t.Fatalf("beginHandoffTakeover: %v", errTakeover)
	}
	select {
	case errPeer := <-peerErrCh:
		if errPeer != nil {
			t.Fatalf("mock old process error: %v", errPeer)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for mock old process")
	}

	if len(svc.handoff.earlyItems) != 1 {
		t.Fatalf("len(earlyItems) = %d, want 1", len(svc.handoff.earlyItems))
	}
	item := svc.handoff.earlyItems[0]
	if item.msg.Kind != sdkhandoff.KindConnHTTP1 || item.msg.ID != "early-1" {
		t.Fatalf("earlyItem = (%q, %q), want (%q, %q)", item.msg.Kind, item.msg.ID, sdkhandoff.KindConnHTTP1, "early-1")
	}
	if len(item.files) != 1 {
		t.Fatalf("len(earlyItem.files) = %d, want 1", len(item.files))
	}
	// Verify the buffered socket FD is still alive (not closed by receiveStateItem).
	adopted, errNet := net.FileConn(item.files[0])
	if errNet != nil {
		t.Fatalf("buffered socket FD was closed or invalid: %v", errNet)
	}
	_ = adopted.Close()

	// Verify reportTakeover(err) releases any remaining early item FDs.
	svc.reportTakeover(os.ErrClosed)
	if len(svc.handoff.earlyItems) != 0 {
		t.Fatalf("earlyItems not cleared on reportTakeover(err): %d", len(svc.handoff.earlyItems))
	}
}

func newUnixConnPair(t *testing.T) (*sdkhandoff.Conn, *sdkhandoff.Conn) {
	t.Helper()
	fds, errPair := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if errPair != nil {
		t.Fatalf("Socketpair: %v", errPair)
	}
	makeUnixConn := func(fd int, name string) *sdkhandoff.Conn {
		f := os.NewFile(uintptr(fd), name)
		defer func() { _ = f.Close() }()
		nc, errFC := net.FileConn(f)
		if errFC != nil {
			t.Fatalf("FileConn(%s): %v", name, errFC)
		}
		uc, ok := nc.(*net.UnixConn)
		if !ok {
			_ = nc.Close()
			t.Fatalf("expected *net.UnixConn, got %T", nc)
		}
		return sdkhandoff.NewConn(uc)
	}
	a := makeUnixConn(fds[0], "handoff-pair-a")
	b := makeUnixConn(fds[1], "handoff-pair-b")
	t.Cleanup(func() {
		_ = a.Close()
		_ = b.Close()
	})
	return a, b
}

func TestDrainAfterHandoffBoundedTimeoutExitsWhenConnWedged(t *testing.T) {
	gin.SetMode(gin.TestMode)
	prevEnabled := handoff.Enabled()
	handoff.SetEnabled(true)
	t.Cleanup(func() { handoff.SetEnabled(prevEnabled) })

	ln, errListen := net.Listen("tcp", "127.0.0.1:0")
	if errListen != nil {
		t.Fatalf("listen tcp: %v", errListen)
	}

	inHandler := make(chan struct{}, 1)
	releaseHandler := make(chan struct{})
	cfg := &config.Config{Host: "127.0.0.1", Port: 0}
	srv := api.NewServer(cfg, nil, nil, "", api.WithRouterConfigurator(func(e *gin.Engine, _ *sdkhandlers.BaseAPIHandler, _ *config.Config) {
		e.GET("/hold-conn", func(c *gin.Context) {
			select {
			case inHandler <- struct{}{}:
			default:
			}
			select {
			case <-releaseHandler:
			case <-c.Request.Context().Done():
			}
			c.String(http.StatusOK, "released")
		})
	}))
	srv.SetInheritedListener(ln)

	startDone := make(chan error, 1)
	go func() { startDone <- srv.Start() }()
	t.Cleanup(func() {
		close(releaseHandler)
		stopCtx, cancelStop := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancelStop()
		_ = srv.Stop(stopCtx)
		<-startDone
	})

	reqCtx, cancelReq := context.WithCancel(context.Background())
	t.Cleanup(cancelReq)
	clientDone := make(chan struct{})
	go func() {
		defer close(clientDone)
		req, _ := http.NewRequestWithContext(reqCtx, http.MethodGet, "http://"+ln.Addr().String()+"/hold-conn", nil)
		resp, errDo := http.DefaultClient.Do(req)
		if errDo == nil {
			_ = resp.Body.Close()
		}
	}()

	select {
	case <-inHandler:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for busy HTTP request to enter handler")
	}
	if rem := srv.HandoffIdleConns(); rem != 1 {
		t.Fatalf("expected 1 busy tracked HTTP conn, got %d", rem)
	}

	ctrlOld, ctrlNew := newUnixConnPair(t)
	runCtx, runCancel := context.WithCancel(context.Background())
	defer runCancel()

	svc := &Service{
		server:    srv,
		runCancel: runCancel,
	}

	sweepCh := make(chan time.Time)
	timeoutCh := make(chan time.Time)
	var waitRelaysCalls atomic.Int32
	drainDone := make(chan bool, 1)
	go func() {
		drainDone <- svc.drainAfterHandoffWith(ctrlOld, sweepCh, timeoutCh, 10*time.Minute, func() {
			waitRelaysCalls.Add(1)
		})
	}()

	// Two synchronous sends on unbuffered sweepCh prove the drain loop kept waiting
	// across sweeps while the HTTP connection remained wedged.
	for i := 0; i < 2; i++ {
		select {
		case sweepCh <- time.Time{}:
		case <-time.After(2 * time.Second):
			t.Fatalf("sweep %d blocked unexpectedly", i+1)
		}
	}

	// Trigger bounded drain timeout.
	select {
	case timeoutCh <- time.Time{}:
	case <-time.After(2 * time.Second):
		t.Fatal("timeout channel send blocked")
	}

	msg, files, errRecv := ctrlNew.Recv()
	closeFiles(files)
	if errRecv != nil {
		t.Fatalf("ctrlNew.Recv: %v", errRecv)
	}
	if msg.Type != sdkhandoff.TypeDone {
		t.Fatalf("received message type = %q, want %q", msg.Type, sdkhandoff.TypeDone)
	}

	select {
	case timedOut := <-drainDone:
		if !timedOut {
			t.Fatal("expected drainAfterHandoffWith to report timedOut=true")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("drainAfterHandoffWith did not exit after timeout")
	}

	if runCtx.Err() == nil {
		t.Fatal("expected runCancel to be called on drain timeout")
	}
	if got := waitRelaysCalls.Load(); got != 0 {
		t.Fatalf("waitRelaysCalls = %d, want 0 on hard drain timeout", got)
	}
}

func TestDrainAfterHandoffCleanExitCallsWaitRelays(t *testing.T) {
	cfg := &config.Config{Host: "127.0.0.1", Port: 0}
	srv := api.NewServer(cfg, nil, nil, "")
	ctrlOld, ctrlNew := newUnixConnPair(t)
	runCtx, runCancel := context.WithCancel(context.Background())
	defer runCancel()

	svc := &Service{
		server:    srv,
		runCancel: runCancel,
	}

	sweepCh := make(chan time.Time)
	timeoutCh := make(chan time.Time)
	var waitRelaysCalls atomic.Int32

	timedOut := svc.drainAfterHandoffWith(ctrlOld, sweepCh, timeoutCh, 10*time.Minute, func() {
		waitRelaysCalls.Add(1)
	})
	if timedOut {
		t.Fatal("expected timedOut=false when 0 connections remain")
	}

	msg, files, errRecv := ctrlNew.Recv()
	closeFiles(files)
	if errRecv != nil {
		t.Fatalf("ctrlNew.Recv: %v", errRecv)
	}
	if msg.Type != sdkhandoff.TypeDone {
		t.Fatalf("received message type = %q, want %q", msg.Type, sdkhandoff.TypeDone)
	}
	if got := waitRelaysCalls.Load(); got != 1 {
		t.Fatalf("waitRelaysCalls = %d, want 1", got)
	}
	if runCtx.Err() == nil {
		t.Fatal("expected runCancel to be called on clean drain exit")
	}
}
