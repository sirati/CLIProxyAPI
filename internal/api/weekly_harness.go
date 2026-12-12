package api

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/antigravityrelay"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/api/handlers"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/api/handlers/openai"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
)

// Only the private listener installs this value. Public requests cannot supply
// a routing override. The CLI receives a one-run local key, never a provider key.
type weeklyPin struct{ id, model string }

func (s *Server) weeklyHandler(a *auth.Auth, model, key string, answered *atomic.Int32) http.Handler {
	engine := gin.New()
	engine.Use(gin.Recovery(), func(c *gin.Context) {
		if c.GetHeader("Authorization") != "Bearer "+key {
			c.AbortWithStatus(403)
			return
		}
		current, ok := s.handlers.AuthManager.GetByID(a.ID)
		if !ok || current.RegistrationEpoch != a.RegistrationEpoch || current.Provider != a.Provider || current.Disabled || current.Status == auth.StatusDisabled || auth.RoutingStopped(current) || current.RequiresSignIn {
			c.AbortWithStatus(409)
			return
		}
		ctx := context.WithValue(c.Request.Context(), weeklyPin{}, weeklyPin{a.ID, model})
		c.Request = c.Request.WithContext(handlers.WithPinnedAuthID(ctx, a.ID))
		c.Next()
		if c.Writer.Status() == 200 && (c.Request.URL.Path == "/v1/responses" || strings.HasSuffix(c.Request.URL.Path, ":streamGenerateContent") || strings.HasSuffix(c.Request.URL.Path, ":generateContent")) {
			answered.Add(1)
		}
	})
	if a.Provider == "codex" {
		h := openai.NewOpenAIResponsesAPIHandler(s.handlers)
		engine.POST("/v1/responses", func(c *gin.Context) {
			body, err := io.ReadAll(c.Request.Body)
			if err != nil || ojson.GetBytes(body, "model").String() != model {
				c.AbortWithStatus(400)
				return
			}
			c.Request.Body = io.NopCloser(bytes.NewReader(body))
			h.Responses(c)
		})
	} else {
		engine.POST("/agy/:instance/v1internal:method", s.handleAntigravityRelay(antigravityrelay.APICloudCode))
		engine.POST("/agy/:instance/v1alpha:method", s.handleAntigravityRelay(antigravityrelay.APIAICode))
		engine.GET("/agy/:instance/v1alpha:method", s.handleAntigravityRelay(antigravityrelay.APIAICode))
		engine.GET("/agy/:instance/oauth2/v2/userinfo", s.handleAntigravityRelay(antigravityrelay.APIUserinfo))
	}
	return engine
}

func (s *Server) runWeeklyHarness(ctx context.Context, a *auth.Auth, model string) error {
	key := uuid.NewString()
	var answered atomic.Int32
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: s.weeklyHandler(a, model, key, &answered), BaseContext: func(net.Listener) context.Context { return ctx }}
	go func() {
		if err := srv.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Warn("weekly starter: local listener stopped")
		}
	}()
	defer func() {
		if err := srv.Close(); err != nil {
			log.Warn("weekly starter: listener close failed")
		}
	}()
	return weeklyCLI(ctx, a.Provider, model, "http://"+listener.Addr().String(), key, &answered)
}

func weeklyCLI(ctx context.Context, provider, model, base, key string, answered *atomic.Int32) error {
	dir, err := os.MkdirTemp("", "weekly-cli-")
	if err != nil {
		return err
	}
	defer func() {
		if err := os.RemoveAll(dir); err != nil {
			log.Warn("weekly starter: temporary home cleanup failed")
		}
	}()
	env := []string{"HOME=" + dir, "PATH=" + os.Getenv("PATH"), "LANG=C.UTF-8", "TERM=dumb", "NO_PROXY=127.0.0.1"}
	for _, name := range []string{"SSL_CERT_FILE", "NIX_SSL_CERT_FILE"} {
		if value := os.Getenv(name); value != "" {
			env = append(env, name+"="+value)
		}
	}
	bin := "codex"
	if provider == "antigravity" {
		bin = "/run/wrappers/bin/agy-namespace"
		relay := base + "/agy/" + uuid.NewString()
		env = append(env, "CLOUD_CODE_URL="+relay, "AICODE_ENDPOINT_URL="+relay, "BAICODE_ENDPOINT_URL="+relay, "USER_INFO_OVERRIDE_URL="+relay+"/oauth2/v2/userinfo", "AGY_ACP_FORCE_FILE_STORAGE=1", "AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1")
		data := filepath.Join(dir, ".gemini", "antigravity-cli")
		if err := os.MkdirAll(data, 0700); err != nil {
			return err
		}
		placeholder, err := json.Marshal(map[string]any{"token": map[string]any{"access_token": key, "token_type": "Bearer", "expiry": "2099-01-01T00:00:00Z", "refresh_token": "placeholder-local-session"}, "id_token_email": "account@local.invalid", "auth_method": "consumer"})
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(data, "antigravity-oauth-token"), placeholder, 0600); err != nil {
			return err
		}
	} else {
		if model == "" {
			return errors.New("missing Codex model")
		}
		env = append(env, "CODEX_HOME="+dir, "WEEKLY_LOCAL_KEY="+key)
		cfg := fmt.Sprintf("model_provider = \"weekly\"\nsandbox_mode = \"read-only\"\napproval_policy = \"never\"\n[model_providers.weekly]\nname = \"weekly\"\nbase_url = %q\nenv_key = \"WEEKLY_LOCAL_KEY\"\nwire_api = \"responses\"\nsupports_websockets = false\nrequest_max_retries = 0\nstream_max_retries = 0\n", base+"/v1")
		if err := os.WriteFile(filepath.Join(dir, "config.toml"), []byte(cfg), 0600); err != nil {
			return err
		}
	}
	run := func(args ...string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.Dir = dir
		cmd.Env = env
		return cmd.Output()
	}
	if model == "" {
		out, err := run("usage", "--json")
		if err != nil {
			return err
		}
		if ojson.GetBytes(out, "status").String() != "SUCCESS" || ojson.GetBytes(out, "command.name").String() != "usage" {
			return errors.New("invalid usage response")
		}
		return nil
	}
	id := ""
	for i, prompt := range []string{"Hi", "How are you doing?"} {
		var args []string
		if provider == "codex" {
			args = []string{"exec"}
			if i > 0 {
				args = append(args, "resume")
			}
			args = append(args, "--skip-git-repo-check", "--json", "--model", model)
			if i > 0 {
				args = append(args, id)
			}
			args = append(args, prompt)
		} else {
			args = []string{"--model", model, "--output-format", "json", "--disable-slash-commands", "--sandbox"}
			if i > 0 {
				args = append(args, "--conversation", id)
			}
			args = append(args, "--print", prompt)
		}
		out, err := run(args...)
		if err != nil {
			return err
		}
		if provider == "codex" {
			completed, reply := false, false
			for line := range bytes.Lines(out) {
				event := ojson.ParseBytes(line)
				switch event.Get("type").String() {
				case "thread.started":
					id = event.Get("thread_id").String()
				case "item.completed":
					if event.Get("item.type").String() == "agent_message" && event.Get("item.text").String() != "" {
						reply = true
					}
				case "turn.completed":
					completed = true
				}
			}
			if !completed || !reply {
				return errors.New("incomplete Codex reply")
			}
		} else {
			result := ojson.ParseBytes(out)
			if result.Get("status").String() != "SUCCESS" || result.Get("response").String() == "" {
				return errors.New("incomplete AGY reply")
			}
			id = result.Get("conversation_id").String()
		}
		if answered.Load() < int32(i+1) || (i == 0 && (id == "" || strings.HasPrefix(id, "-"))) {
			return errors.New("unconfirmed local turn")
		}
	}
	return nil
}
