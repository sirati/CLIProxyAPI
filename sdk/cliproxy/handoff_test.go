package cliproxy

import (
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/handoff"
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
