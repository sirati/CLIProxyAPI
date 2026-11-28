package cliproxy

import (
	"github.com/router-for-me/CLIProxyAPI/v8/internal/antigravityrelay"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/misc"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/config"
	log "github.com/sirupsen/logrus"
)

// applyAntigravityRelayConfig publishes the relay settings that the auth
// manager, the Antigravity executor and the background workers consult. While
// the relay is on, the proxy makes no Cloud Code calls of its own with
// Antigravity credentials: no model probes, no proactive token refresh, no
// project or credits lookups and no Hub version lookups.
func (s *Service) applyAntigravityRelayConfig(cfg *config.Config) {
	if cfg == nil {
		return
	}
	relay := cfg.Antigravity.Relay
	wasEnabled := antigravityrelay.Enabled()
	antigravityrelay.Configure(antigravityrelay.Settings{
		Enabled:                 relay.Enabled,
		BlockOtherClients:       relay.BlocksOtherClients(),
		SupportedClientVersions: relay.EffectiveSupportedClientVersions(),
	})
	misc.SetAntigravityVersionFetchPaused(relay.Enabled)
	if wasEnabled == relay.Enabled {
		return
	}
	if relay.Enabled {
		log.Infof("antigravity relay enabled (block other clients: %v)", relay.BlocksOtherClients())
	} else {
		log.Info("antigravity relay disabled")
	}
	if s != nil && s.coreManager != nil {
		s.coreManager.RescheduleAutoRefresh()
	}
	if !relay.Enabled {
		s.signalAntigravityModelRefresh()
	}
}
