package handoff

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

func runNotifyBarrierSocketTest(t *testing.T, listenName, envVal string, holdOpen bool) error {
	t.Helper()
	ln, errListen := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: listenName, Net: "unixgram"})
	if errListen != nil {
		t.Fatalf("ListenUnixgram(%q): %v", listenName, errListen)
	}
	t.Cleanup(func() { _ = ln.Close() })
	t.Setenv("NOTIFY_SOCKET", envVal)

	type recvResult struct {
		payload string
		fds     []int
		err     error
	}
	recvCh := make(chan recvResult, 1)
	go func() {
		buf := make([]byte, 256)
		oob := make([]byte, syscall.CmsgSpace(4))
		_ = ln.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, oobn, _, _, errRead := ln.ReadMsgUnix(buf, oob)
		if errRead != nil {
			recvCh <- recvResult{err: errRead}
			return
		}
		msgs, errParse := syscall.ParseSocketControlMessage(oob[:oobn])
		if errParse != nil {
			recvCh <- recvResult{err: errParse}
			return
		}
		var fds []int
		for _, m := range msgs {
			got, errRights := syscall.ParseUnixRights(&m)
			if errRights != nil {
				recvCh <- recvResult{err: errRights}
				return
			}
			fds = append(fds, got...)
		}
		if !holdOpen {
			for _, fd := range fds {
				_ = syscall.Close(fd)
			}
			fds = nil
		}
		recvCh <- recvResult{payload: string(buf[:n]), fds: fds}
	}()

	timeout := 2 * time.Second
	if holdOpen {
		timeout = 40 * time.Millisecond
	}
	errBarrier := NotifyBarrier(timeout)

	res := <-recvCh
	if len(res.fds) > 0 {
		t.Cleanup(func() {
			for _, fd := range res.fds {
				_ = syscall.Close(fd)
			}
		})
	}
	if res.err != nil {
		t.Fatalf("receiver ReadMsgUnix failed: %v", res.err)
	}
	if res.payload != "BARRIER=1" {
		t.Fatalf("received payload = %q, want %q", res.payload, "BARRIER=1")
	}
	return errBarrier
}

func TestNotifyBarrierOverUnixgramSocket(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "notify.sock")
	if err := runNotifyBarrierSocketTest(t, sockPath, sockPath, false); err != nil {
		t.Fatalf("NotifyBarrier over pathname unixgram socket failed: %v", err)
	}
}

func TestNotifyBarrierOverAbstractUnixgramSocket(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("abstract unix sockets are Linux-only")
	}
	name := fmt.Sprintf("cpa-test-sdnotify-%d-%d", os.Getpid(), time.Now().UnixNano())
	if err := runNotifyBarrierSocketTest(t, "\x00"+name, "@"+name, false); err != nil {
		t.Fatalf("NotifyBarrier over abstract unixgram socket failed: %v", err)
	}
}

func TestNotifyBarrierTimeoutWhenUnconfirmed(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "notify-timeout.sock")
	err := runNotifyBarrierSocketTest(t, sockPath, sockPath, true)
	if err == nil {
		t.Fatal("expected NotifyBarrier timeout error when barrier fd stays open")
	}
	if !strings.Contains(err.Error(), "did not confirm") {
		t.Fatalf("unexpected NotifyBarrier timeout error: %v", err)
	}
}
