package handlers

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/MoeForge/moego/ojson"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/constant"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/interfaces"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/thinking"
	"golang.org/x/net/context"
)

const (
	// LocalHarnessContextKey optionally overrides the harness name used for
	// local-provider model exposure checks (for example "antigravity" on /local/agy/*).
	LocalHarnessContextKey = "cliproxy.local_harness"

	// ForcedProviderContextKey optionally pins request execution to one provider
	// (for example "local" on /local/agy/*) so cloud providers can never be invoked.
	ForcedProviderContextKey = "cliproxy.forced_provider"

	defaultLocalPreFirstTokenKeepAliveInterval = 15 * time.Second
)

func forcedProviderFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if ginCtx, ok := ctx.Value("gin").(*gin.Context); ok && ginCtx != nil {
		if v := strings.ToLower(strings.TrimSpace(ginCtx.GetString(ForcedProviderContextKey))); v != "" {
			return v
		}
	}
	return ""
}

func localHarnessForRequest(ctx context.Context, entryProtocol string) string {
	if ctx != nil {
		if ginCtx, ok := ctx.Value("gin").(*gin.Context); ok && ginCtx != nil {
			if raw := strings.TrimSpace(ginCtx.GetString(LocalHarnessContextKey)); raw != "" {
				if norm, ok := config.NormalizeLocalHarness(raw); ok && norm != "" {
					return norm
				}
				return strings.ToLower(raw)
			}
		}
	}
	switch strings.ToLower(strings.TrimSpace(entryProtocol)) {
	case constant.Claude:
		return config.LocalHarnessClaudeCode
	case constant.OpenaiResponse, constant.Codex:
		return config.LocalHarnessCodex
	case constant.OpenAI:
		return config.LocalHarnessOpenAI
	case constant.Gemini, constant.Interactions:
		return config.LocalHarnessGemini
	default:
		return ""
	}
}

func filterLocalProviderForHarness(ctx context.Context, entryProtocol, normalizedModel string, providers []string) ([]string, *interfaces.ErrorMessage) {
	if len(providers) == 0 {
		return providers, nil
	}
	hasLocal := false
	for _, p := range providers {
		if strings.EqualFold(strings.TrimSpace(p), constant.Local) {
			hasLocal = true
			break
		}
	}
	if !hasLocal {
		return providers, nil
	}
	harness := localHarnessForRequest(ctx, entryProtocol)
	if harness == "" {
		return providers, nil
	}
	reg := registry.GetGlobalRegistry()
	baseModel := strings.TrimSpace(thinking.ParseSuffix(normalizedModel).ModelName)
	checkModel := baseModel
	if checkModel == "" {
		checkModel = strings.TrimSpace(normalizedModel)
	}
	if reg.ModelExposedToHarness(checkModel, constant.Local, harness) {
		return providers, nil
	}
	if baseModel != normalizedModel && reg.ModelExposedToHarness(strings.TrimSpace(normalizedModel), constant.Local, harness) {
		return providers, nil
	}
	filtered := excludeExecutionProvider(providers, constant.Local)
	if len(filtered) > 0 {
		return filtered, nil
	}
	doc := ojson.NewDocString(`{"error":{"message":"","type":"invalid_request_error","code":"model_not_found","param":"model"}}`)
	body := `{"error":{"message":"model is not exposed to requested harness","type":"invalid_request_error","code":"model_not_found","param":"model"}}`
	if errSet := doc.Set("error.message", fmt.Sprintf("model %s is not exposed to harness %s", normalizedModel, harness)); errSet == nil {
		body = doc.String()
	}
	return nil, &interfaces.ErrorMessage{
		StatusCode: http.StatusBadRequest,
		Error:      errors.New(body),
	}
}

// IsLocalStreamModel reports whether the streaming request targets a provider-independent
// local LLM (which may queue behind GPU jobs and therefore needs pre-first-token SSE keepalives).
func (h *BaseAPIHandler) IsLocalStreamModel(c *gin.Context, modelName string) bool {
	if c != nil {
		if strings.EqualFold(strings.TrimSpace(c.GetString(ForcedProviderContextKey)), constant.Local) {
			return true
		}
		if c.Request != nil && strings.EqualFold(ProviderHeaderFromHeaders(c.Request.Header), constant.Local) {
			return true
		}
	}
	resolved := modelName
	if h != nil {
		resolved = h.ResolveRequestedModelName(modelName)
	}
	baseModel := strings.TrimSpace(thinking.ParseSuffix(resolved).ModelName)
	providers := RegisteredModelProviders(resolved, baseModel)
	return len(providers) == 1 && slices.ContainsFunc(providers, func(p string) bool {
		return strings.EqualFold(strings.TrimSpace(p), constant.Local)
	})
}

// NewPreFirstTokenKeepAliveTickerForModel returns the configured pre-first-token
// SSE keepalive ticker, automatically enabling a 15-second pre-first-token ticker
// for local-provider streaming requests even when global send-keepalive-before-ft is false.
func (h *BaseAPIHandler) NewPreFirstTokenKeepAliveTickerForModel(c *gin.Context, modelName string) (<-chan time.Time, func()) {
	cfg := h.CurrentConfig()
	if StreamingSendKeepAliveBeforeFT(cfg) {
		return NewPreFirstTokenKeepAliveTicker(cfg)
	}
	if h.IsLocalStreamModel(c, modelName) {
		interval := StreamingKeepAliveInterval(cfg)
		if interval <= 0 {
			interval = defaultLocalPreFirstTokenKeepAliveInterval
		}
		return NewStreamingKeepAliveTicker(interval)
	}
	return nil, func() {}
}
