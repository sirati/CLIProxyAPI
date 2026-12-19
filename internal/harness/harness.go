// Package harness resolves the external CLI binaries (Codex CLI and the
// sandboxed Antigravity CLI) that the weekly starters and agy usage polling
// run, and reports whether they are available.
package harness

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	log "github.com/sirupsen/logrus"
)

const (
	// Codex names the Codex CLI harness.
	Codex = "codex"
	// Agy names the Antigravity CLI harness.
	Agy = "agy"

	// DefaultCodexCommand is looked up in PATH when no codex-command is set.
	DefaultCodexCommand = "codex"
	// DefaultAgyCommand is the sandbox launcher built by nixosModules.agy.
	DefaultAgyCommand = "agy-namespace"
	// SecurityWrappersDir holds NixOS security.wrappers such as agy-namespace.
	SecurityWrappersDir = "/run/wrappers/bin"
)

// ErrUnavailable reports a harness binary that cannot be run.
var ErrUnavailable = errors.New("harness binary unavailable")

// Status describes one harness binary.
type Status struct {
	Name string `json:"name"`
	// Command is the configured command, or the default when unset.
	Command string `json:"command"`
	// Path is the resolved executable, empty when not found.
	Path      string `json:"path,omitempty"`
	Available bool   `json:"available"`
	// Sandboxed reports, for agy, whether the command is the agy-namespace
	// launcher. Nil for other harnesses.
	Sandboxed *bool `json:"sandboxed,omitempty"`
	// Runnable is Available and, for agy, sandboxed or explicitly allowed
	// unsandboxed. The proxy only runs runnable harnesses.
	Runnable bool `json:"runnable"`
	// Features lists the configured features that run this harness. Empty
	// means the proxy never starts it.
	Features []string `json:"features"`
	Error    string   `json:"error,omitempty"`
}

// lookPath and stat are replaced in tests.
var (
	lookPath = exec.LookPath
	stat     = os.Stat

	resolveOverride atomic.Pointer[func(name, command string) (string, error)]
)

// SetResolverOverride replaces binary resolution, for tests of packages whose
// fakes never start a real CLI. It returns a function restoring the default.
func SetResolverOverride(fn func(name, command string) (string, error)) (restore func()) {
	resolveOverride.Store(&fn)
	resetCache()
	return func() {
		resolveOverride.Store(nil)
		resetCache()
	}
}

func resetCache() {
	cacheMu.Lock()
	clear(cache)
	cacheMu.Unlock()
}

func harnessConfig(cfg *config.Config) config.HarnessConfig {
	if cfg == nil {
		return config.HarnessConfig{}
	}
	return cfg.Routing.Harness
}

// Command returns the configured command for name, or its default.
func Command(cfg *config.Config, name string) string {
	h := harnessConfig(cfg)
	switch name {
	case Codex:
		if c := strings.TrimSpace(h.CodexCommand); c != "" {
			return c
		}
		return DefaultCodexCommand
	case Agy:
		if c := strings.TrimSpace(h.AgyCommand); c != "" {
			return c
		}
		return DefaultAgyCommand
	}
	return ""
}

// Features lists the configured features that run the named harness.
func Features(cfg *config.Config, name string) []string {
	features := []string{}
	if cfg == nil {
		return features
	}
	switch name {
	case Codex:
		if strings.TrimSpace(cfg.Routing.CodexWeeklyStarter) != "" {
			features = append(features, "codex-weekly-starter")
		}
	case Agy:
		if !cfg.Antigravity.Relay.Enabled {
			return features
		}
		if cfg.Routing.AgyUsagePolling {
			features = append(features, "agy-usage-polling")
		}
		if strings.TrimSpace(cfg.Routing.GeminiWeeklyStarter) != "" {
			features = append(features, "gemini-weekly-starter")
		}
		if strings.TrimSpace(cfg.Routing.Agy3PWeeklyStarter) != "" {
			features = append(features, "agy-3p-weekly-starter")
		}
	}
	return features
}

func executable(path string) bool {
	info, err := stat(path)
	return err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0
}

func resolve(name, command string) (string, error) {
	if override := resolveOverride.Load(); override != nil {
		return (*override)(name, command)
	}
	if strings.ContainsRune(command, filepath.Separator) {
		if executable(command) {
			return command, nil
		}
		return "", fmt.Errorf("%s not found or not executable", command)
	}
	if path, err := lookPath(command); err == nil {
		return path, nil
	}
	if name == Agy {
		wrapped := filepath.Join(SecurityWrappersDir, command)
		if executable(wrapped) {
			return wrapped, nil
		}
		return "", fmt.Errorf("%s not found in PATH or %s", command, SecurityWrappersDir)
	}
	return "", fmt.Errorf("%s not found in PATH", command)
}

type cacheKey struct {
	name, command string
	allow         bool
}

type cacheEntry struct {
	status Status
	at     time.Time
}

// cacheTTL bounds how long a resolution is reused. Hot paths (every Codex
// success checks the weekly starter) must not walk PATH per request.
const cacheTTL = 30 * time.Second

var (
	cacheMu sync.Mutex
	cache   = map[cacheKey]cacheEntry{}
	nowFunc = time.Now
)

// Inspect reports the status of the named harness.
func Inspect(cfg *config.Config, name string) Status {
	key := cacheKey{name: name, command: Command(cfg, name), allow: harnessConfig(cfg).AllowUnsandboxedAgy}
	now := nowFunc()
	cacheMu.Lock()
	entry, ok := cache[key]
	cacheMu.Unlock()
	if !ok || now.Sub(entry.at) >= cacheTTL || now.Before(entry.at) {
		entry = cacheEntry{status: inspect(cfg, name), at: now}
		cacheMu.Lock()
		cache[key] = entry
		cacheMu.Unlock()
	}
	st := entry.status
	st.Features = Features(cfg, name)
	if st.Sandboxed != nil {
		sandboxed := *st.Sandboxed
		st.Sandboxed = &sandboxed
	}
	return st
}

func inspect(cfg *config.Config, name string) Status {
	command := Command(cfg, name)
	st := Status{Name: name, Command: command, Features: Features(cfg, name)}
	path, err := resolve(name, command)
	if err != nil {
		st.Error = err.Error()
	} else {
		st.Path = path
		st.Available = true
	}
	st.Runnable = st.Available
	if name == Agy {
		sandboxed := filepath.Base(command) == DefaultAgyCommand
		st.Sandboxed = &sandboxed
		if st.Available && !sandboxed && !harnessConfig(cfg).AllowUnsandboxedAgy {
			st.Runnable = false
			st.Error = "agy-command is not the agy-namespace sandbox launcher; set routing.harness.allow-unsandboxed-agy to run it anyway"
		}
	}
	return st
}

// InspectAll reports every harness.
func InspectAll(cfg *config.Config) []Status {
	return []Status{Inspect(cfg, Codex), Inspect(cfg, Agy)}
}

// Resolve returns the executable to run for the named harness, or an error
// wrapping ErrUnavailable when it is missing or not allowed to run.
func Resolve(cfg *config.Config, name string) (string, error) {
	st := Inspect(cfg, name)
	if !st.Runnable {
		return "", fmt.Errorf("%w: %s: %s", ErrUnavailable, name, st.Error)
	}
	return st.Path, nil
}

var (
	warnMu   sync.Mutex
	lastWarn = map[string]string{}
)

// Runnable reports whether the named harness can run. When a configured
// feature needs a harness that cannot run, it logs one warning per distinct
// reason instead of one per check.
func Runnable(cfg *config.Config, name string) bool {
	st := Inspect(cfg, name)
	reason := ""
	if !st.Runnable && len(st.Features) > 0 {
		reason = st.Error
	}
	warnMu.Lock()
	changed := lastWarn[name] != reason
	lastWarn[name] = reason
	warnMu.Unlock()
	if changed && reason != "" {
		log.Warnf("harness %s disabled for %s: %s", name, strings.Join(st.Features, ", "), reason)
	}
	return st.Runnable
}
