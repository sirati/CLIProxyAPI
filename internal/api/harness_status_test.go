package api

import (
	"errors"
	"sync/atomic"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/harness"
)

func TestWeeklyCLIRefusesMissingHarness(t *testing.T) {
	restore := harness.SetResolverOverride(func(name, command string) (string, error) {
		return "", errors.New("not installed")
	})
	defer restore()
	var answered atomic.Int32
	for _, provider := range []string{"codex", "antigravity"} {
		err := weeklyCLI(t.Context(), &config.Config{}, provider, "m", "http://127.0.0.1:1", "k", &answered)
		if !errors.Is(err, harness.ErrUnavailable) {
			t.Fatalf("%s: err = %v, want ErrUnavailable", provider, err)
		}
	}
}

func TestWeeklyCLIRefusesUnsandboxedAgy(t *testing.T) {
	restore := harness.SetResolverOverride(func(name, command string) (string, error) {
		return "/usr/bin/" + command, nil
	})
	defer restore()
	cfg := &config.Config{}
	cfg.Routing.Harness.AgyCommand = "agy"
	var answered atomic.Int32
	if err := weeklyCLI(t.Context(), cfg, "antigravity", "", "http://127.0.0.1:1", "k", &answered); !errors.Is(err, harness.ErrUnavailable) {
		t.Fatalf("err = %v, want ErrUnavailable", err)
	}
}
