package api

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/harness"
)

// getHarnesses reports the external CLI binaries (Codex CLI, sandboxed agy)
// that the weekly starters and agy usage polling run: the configured command,
// where it resolves, whether it may run, and which configured features need it.
func (s *Server) getHarnesses(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"harnesses": harness.InspectAll(s.getConfig())})
}
