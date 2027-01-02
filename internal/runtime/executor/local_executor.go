package executor

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/constant"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/localmodels"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/thinking"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

// LocalExecutor dispatches requests for provider-independent local LLM servers
// configured under local-providers. It delegates to the built-in Anthropic
// (ClaudeExecutor), OpenAI-compatible (OpenAICompatExecutor), or Gemini
// (GeminiExecutor) executor based on the discovered model and provider api-format,
// preserving cross-protocol translation and final payload-config enforcement.
type LocalExecutor struct {
	cfg         *config.Config
	localModels *localmodels.Manager
	claudeExec  *ClaudeExecutor
	openaiExec  *OpenAICompatExecutor
	geminiExec  *GeminiExecutor
}

// NewLocalExecutor creates an executor for provider-independent local LLM providers.
func NewLocalExecutor(cfg *config.Config, localModels *localmodels.Manager) *LocalExecutor {
	claudeExec := NewClaudeExecutor(cfg)
	claudeExec.requestLogProvider = constant.Local
	return &LocalExecutor{
		cfg:         cfg,
		localModels: localModels,
		claudeExec:  claudeExec,
		openaiExec:  NewOpenAICompatExecutor(constant.Local, cfg),
		geminiExec:  NewGeminiExecutor(cfg),
	}
}

// Identifier implements cliproxyauth.ProviderExecutor.
func (e *LocalExecutor) Identifier() string { return constant.Local }

// UsesConfig reports whether the executor is bound to cfg.
func (e *LocalExecutor) UsesConfig(cfg *config.Config) bool {
	return e != nil && e.cfg == cfg
}

// WithConfig returns a copy bound to cfg while preserving the local model manager.
func (e *LocalExecutor) WithConfig(cfg *config.Config) *LocalExecutor {
	if e == nil {
		return NewLocalExecutor(cfg, nil)
	}
	var claudeExec *ClaudeExecutor
	if e.claudeExec != nil {
		claudeExec = e.claudeExec.WithConfig(cfg)
	} else {
		claudeExec = NewClaudeExecutor(cfg)
	}
	claudeExec.requestLogProvider = constant.Local
	return &LocalExecutor{
		cfg:         cfg,
		localModels: e.localModels,
		claudeExec:  claudeExec,
		openaiExec:  NewOpenAICompatExecutor(constant.Local, cfg),
		geminiExec:  NewGeminiExecutor(cfg),
	}
}

// SupportsApplyPatch reports whether the executor accepts apply_patch tool payloads.
func (e *LocalExecutor) SupportsApplyPatch() bool { return e != nil }

// RequestToFormat reports the upstream protocol format used for req.Model.
func (e *LocalExecutor) RequestToFormat(req cliproxyexecutor.Request, opts cliproxyexecutor.Options) sdktranslator.Format {
	apiFormat := e.resolveModelFormat("", req.Model, "")
	return localFormatToTranslator(apiFormat)
}

// Execute runs a non-streaming request against the local provider.
func (e *LocalExecutor) Execute(ctx context.Context, auth *cliproxyauth.Auth, req cliproxyexecutor.Request, opts cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	delegate, effAuth, effReq := e.resolveTarget(auth, req)
	if delegate == nil {
		return cliproxyexecutor.Response{}, fmt.Errorf("local executor: no upstream delegate available")
	}
	return delegate.Execute(ctx, effAuth, effReq, opts)
}

// ExecuteStream runs a streaming request against the local provider.
func (e *LocalExecutor) ExecuteStream(ctx context.Context, auth *cliproxyauth.Auth, req cliproxyexecutor.Request, opts cliproxyexecutor.Options) (*cliproxyexecutor.StreamResult, error) {
	delegate, effAuth, effReq := e.resolveTarget(auth, req)
	if delegate == nil {
		return nil, fmt.Errorf("local executor: no upstream delegate available")
	}
	return delegate.ExecuteStream(ctx, effAuth, effReq, opts)
}

// CountTokens counts tokens against the local provider.
func (e *LocalExecutor) CountTokens(ctx context.Context, auth *cliproxyauth.Auth, req cliproxyexecutor.Request, opts cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	delegate, effAuth, effReq := e.resolveTarget(auth, req)
	if delegate == nil {
		return cliproxyexecutor.Response{}, fmt.Errorf("local executor: no upstream delegate available")
	}
	return delegate.CountTokens(ctx, effAuth, effReq, opts)
}

// Refresh is a no-op because local providers do not use expiring OAuth tokens.
func (e *LocalExecutor) Refresh(_ context.Context, auth *cliproxyauth.Auth) (*cliproxyauth.Auth, error) {
	return auth, nil
}

// HttpRequest executes an authenticated HTTP request using the provider's configured format delegate.
func (e *LocalExecutor) HttpRequest(ctx context.Context, auth *cliproxyauth.Auth, req *http.Request) (*http.Response, error) {
	delegate, effAuth, _ := e.resolveTarget(auth, cliproxyexecutor.Request{})
	if delegate == nil {
		return nil, fmt.Errorf("local executor: no upstream delegate available")
	}
	return delegate.HttpRequest(ctx, effAuth, req)
}

func (e *LocalExecutor) resolveTarget(auth *cliproxyauth.Auth, req cliproxyexecutor.Request) (cliproxyauth.ProviderExecutor, *cliproxyauth.Auth, cliproxyexecutor.Request) {
	providerName := localProviderNameFromAuth(auth)
	defaultFormat := localAPIFormatFromAuth(auth)

	effReq := req
	parsed := thinking.ParseSuffix(strings.TrimSpace(req.Model))
	baseModel := strings.TrimSpace(parsed.ModelName)

	apiFormat := defaultFormat
	if e != nil && e.localModels != nil && baseModel != "" {
		if dm, ok := e.localModels.ResolveRoute(providerName, baseModel); ok {
			if dm.UpstreamModelID != "" && !strings.EqualFold(dm.UpstreamModelID, baseModel) {
				if parsed.HasSuffix {
					effReq.Model = dm.UpstreamModelID + "(" + parsed.RawSuffix + ")"
				} else {
					effReq.Model = dm.UpstreamModelID
				}
			}
			apiFormat = chooseLocalAPIFormat(dm.APIFormats, defaultFormat)
		} else {
			apiFormat = e.resolveModelFormat(providerName, req.Model, defaultFormat)
		}
	}

	effAuth := normalizeLocalAuthForFormat(auth, apiFormat)
	switch apiFormat {
	case config.LocalAPIFormatOpenAI:
		return e.openaiExec, effAuth, effReq
	case config.LocalAPIFormatGemini:
		return e.geminiExec, effAuth, effReq
	default:
		return e.claudeExec, effAuth, effReq
	}
}

func (e *LocalExecutor) resolveModelFormat(providerName, modelID, fallback string) string {
	fallback = config.NormalizeLocalAPIFormat(fallback)
	if fallback == "" {
		fallback = config.LocalAPIFormatAnthropic
	}
	if e == nil || e.localModels == nil {
		return fallback
	}
	baseModel := strings.TrimSpace(thinking.ParseSuffix(strings.TrimSpace(modelID)).ModelName)
	if baseModel == "" {
		return fallback
	}
	if providerName != "" {
		if dm, ok := e.localModels.ResolveRoute(providerName, baseModel); ok {
			return chooseLocalAPIFormat(dm.APIFormats, fallback)
		}
	}
	if dm, ok := e.localModels.FindModelForHarness(baseModel, ""); ok {
		return chooseLocalAPIFormat(dm.APIFormats, fallback)
	}
	return fallback
}

func chooseLocalAPIFormat(formats []string, preferred string) string {
	preferred = config.NormalizeLocalAPIFormat(preferred)
	if len(formats) == 0 {
		if preferred != "" {
			return preferred
		}
		return config.LocalAPIFormatAnthropic
	}
	normalized := make([]string, 0, len(formats))
	for _, f := range formats {
		if nf := config.NormalizeLocalAPIFormat(f); nf != "" && !slices.Contains(normalized, nf) {
			normalized = append(normalized, nf)
		}
	}
	if len(normalized) == 0 {
		if preferred != "" {
			return preferred
		}
		return config.LocalAPIFormatAnthropic
	}
	if preferred != "" && slices.Contains(normalized, preferred) {
		return preferred
	}
	return normalized[0]
}

func localFormatToTranslator(apiFormat string) sdktranslator.Format {
	switch config.NormalizeLocalAPIFormat(apiFormat) {
	case config.LocalAPIFormatOpenAI:
		return sdktranslator.FormatOpenAI
	case config.LocalAPIFormatGemini:
		return sdktranslator.FormatGemini
	default:
		return sdktranslator.FormatClaude
	}
}

func localProviderNameFromAuth(auth *cliproxyauth.Auth) string {
	if auth == nil {
		return ""
	}
	if auth.Attributes != nil {
		if name := strings.TrimSpace(auth.Attributes["local_provider"]); name != "" {
			return name
		}
	}
	return strings.TrimSpace(auth.Label)
}

func localAPIFormatFromAuth(auth *cliproxyauth.Auth) string {
	if auth != nil && auth.Attributes != nil {
		return config.NormalizeLocalAPIFormat(auth.Attributes["local_api_format"])
	}
	return ""
}

func normalizeLocalAuthForFormat(auth *cliproxyauth.Auth, apiFormat string) *cliproxyauth.Auth {
	if auth == nil {
		return nil
	}
	clone := *auth
	if auth.Attributes != nil {
		clone.Attributes = maps.Clone(auth.Attributes)
	} else {
		clone.Attributes = make(map[string]string, 4)
	}
	if strings.TrimSpace(clone.Attributes["api_key"]) == "" {
		clone.Attributes["api_key"] = "local"
	}
	baseURL := strings.TrimRight(strings.TrimSpace(clone.Attributes["base_url"]), "/")
	switch apiFormat {
	case config.LocalAPIFormatOpenAI:
		if baseURL != "" && !strings.HasSuffix(strings.ToLower(baseURL), "/v1") {
			baseURL += "/v1"
		}
		clone.Attributes["base_url"] = baseURL
	case config.LocalAPIFormatGemini:
		lower := strings.ToLower(baseURL)
		if strings.HasSuffix(lower, "/v1beta") {
			baseURL = baseURL[:len(baseURL)-len("/v1beta")]
		} else if strings.HasSuffix(lower, "/v1") {
			baseURL = baseURL[:len(baseURL)-len("/v1")]
		}
		clone.Attributes["base_url"] = strings.TrimRight(baseURL, "/")
	default:
		// Anthropic (ClaudeExecutor) appends /v1/messages to base_url.
		if strings.HasSuffix(strings.ToLower(baseURL), "/v1") {
			baseURL = strings.TrimRight(baseURL[:len(baseURL)-len("/v1")], "/")
		}
		clone.Attributes["base_url"] = baseURL
		clone.Attributes["cloak_mode"] = "never"
	}
	return &clone
}
