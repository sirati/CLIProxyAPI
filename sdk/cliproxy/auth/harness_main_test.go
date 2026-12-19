package auth

import (
	"os"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/harness"
)

// The weekly starter tests replace the harness runner with fakes, so they
// only need the harness binaries to look installed.
func TestMain(m *testing.M) {
	restore := harness.SetResolverOverride(func(name, command string) (string, error) {
		return "/nonexistent/" + command, nil
	})
	code := m.Run()
	restore()
	os.Exit(code)
}
