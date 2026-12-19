package harness

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

func withFakeFS(t *testing.T, inPath map[string]string, files map[string]bool) {
	t.Helper()
	oldLook, oldStat := lookPath, stat
	lookPath = func(file string) (string, error) {
		if p, ok := inPath[file]; ok {
			return p, nil
		}
		return "", errors.New("not found")
	}
	dir := t.TempDir()
	stat = func(name string) (fs.FileInfo, error) {
		if files[name] {
			p := filepath.Join(dir, filepath.Base(name))
			if err := os.WriteFile(p, nil, 0o755); err != nil {
				t.Fatal(err)
			}
			return os.Stat(p)
		}
		return nil, fs.ErrNotExist
	}
	resetCache()
	t.Cleanup(func() {
		lookPath, stat = oldLook, oldStat
		resetCache()
	})
}

func agyConfig() *config.Config {
	cfg := &config.Config{}
	cfg.Antigravity.Relay.Enabled = true
	cfg.Routing.AgyUsagePolling = true
	return cfg
}

func TestAgyFallsBackToSecurityWrappers(t *testing.T) {
	withFakeFS(t, nil, map[string]bool{"/run/wrappers/bin/agy-namespace": true})
	st := Inspect(agyConfig(), Agy)
	if !st.Available || !st.Runnable || st.Path != "/run/wrappers/bin/agy-namespace" || st.Sandboxed == nil || !*st.Sandboxed {
		t.Fatalf("unexpected status %+v", st)
	}
	if len(st.Features) != 1 || st.Features[0] != "agy-usage-polling" {
		t.Fatalf("features = %v", st.Features)
	}
}

func TestUnsandboxedAgyNeedsOptIn(t *testing.T) {
	withFakeFS(t, map[string]string{"agy": "/usr/bin/agy"}, nil)
	cfg := agyConfig()
	cfg.Routing.Harness.AgyCommand = "agy"
	st := Inspect(cfg, Agy)
	if !st.Available || st.Runnable || st.Sandboxed == nil || *st.Sandboxed {
		t.Fatalf("unsandboxed agy must not run: %+v", st)
	}
	if _, err := Resolve(cfg, Agy); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Resolve error = %v", err)
	}
	cfg.Routing.Harness.AllowUnsandboxedAgy = true
	if path, err := Resolve(cfg, Agy); err != nil || path != "/usr/bin/agy" {
		t.Fatalf("Resolve = %q, %v", path, err)
	}
}

func TestMissingCodex(t *testing.T) {
	withFakeFS(t, nil, nil)
	cfg := &config.Config{}
	cfg.Routing.CodexWeeklyStarter = "gpt"
	st := Inspect(cfg, Codex)
	if st.Available || st.Runnable || st.Error == "" || len(st.Features) != 1 {
		t.Fatalf("unexpected status %+v", st)
	}
	if Runnable(cfg, Codex) {
		t.Fatal("missing codex reported runnable")
	}
}

func TestAbsoluteCommand(t *testing.T) {
	withFakeFS(t, nil, map[string]bool{"/opt/codex/bin/codex": true})
	cfg := &config.Config{}
	cfg.Routing.Harness.CodexCommand = "/opt/codex/bin/codex"
	if path, err := Resolve(cfg, Codex); err != nil || path != "/opt/codex/bin/codex" {
		t.Fatalf("Resolve = %q, %v", path, err)
	}
	if got := Features(cfg, Codex); len(got) != 0 {
		t.Fatalf("no feature configured, got %v", got)
	}
}

func TestCacheExpires(t *testing.T) {
	found := false
	withFakeFS(t, nil, nil)
	lookPath = func(string) (string, error) {
		if found {
			return "/bin/codex", nil
		}
		return "", errors.New("not found")
	}
	now := time.Unix(1000, 0)
	oldNow := nowFunc
	nowFunc = func() time.Time { return now }
	t.Cleanup(func() { nowFunc = oldNow })
	if Inspect(nil, Codex).Available {
		t.Fatal("expected missing")
	}
	found = true
	if Inspect(nil, Codex).Available {
		t.Fatal("cache should hold within TTL")
	}
	now = now.Add(cacheTTL)
	if !Inspect(nil, Codex).Available {
		t.Fatal("cache should expire")
	}
}

func TestOverride(t *testing.T) {
	restore := SetResolverOverride(func(name, command string) (string, error) { return "/fake/" + command, nil })
	defer restore()
	if path, err := Resolve(nil, Agy); err != nil || path != "/fake/agy-namespace" {
		t.Fatalf("Resolve = %q, %v", path, err)
	}
}
