package config

// HarnessConfig selects the external CLI binaries that proxy features run
// (routing.codex-weekly-starter, routing.gemini-weekly-starter,
// routing.agy-3p-weekly-starter and routing.agy-usage-polling).
type HarnessConfig struct {
	// CodexCommand is the Codex CLI. A bare name is looked up in PATH.
	// Default: "codex".
	CodexCommand string `yaml:"codex-command,omitempty" json:"codex-command,omitempty"`

	// AgyCommand is the sandbox launcher that starts the Antigravity CLI in a
	// private mount namespace whose /etc/hosts sends direct Google hosts to
	// loopback (agy-namespace from the fork's nixosModules.agy). A bare name is
	// looked up in PATH and then in /run/wrappers/bin. Default: "agy-namespace".
	AgyCommand string `yaml:"agy-command,omitempty" json:"agy-command,omitempty"`

	// AllowUnsandboxedAgy permits an agy-command that is not agy-namespace.
	// The relay environment variables redirect agy's Cloud Code, AICode and
	// userinfo calls, but not its telemetry (play.googleapis.com), so an
	// unsandboxed agy still contacts Google directly. Default: false.
	AllowUnsandboxedAgy bool `yaml:"allow-unsandboxed-agy,omitempty" json:"allow-unsandboxed-agy,omitempty"`
}
