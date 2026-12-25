package api

import (
	"bufio"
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
	"sync"
	"sync/atomic"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/antigravityrelay"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/harness"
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
	return weeklyCLI(ctx, s.getConfig(), a.Provider, model, "http://"+listener.Addr().String(), key, &answered)
}

func weeklyCLI(ctx context.Context, cfg *config.Config, provider, model, base, key string, answered *atomic.Int32) error {
	var name string
	switch provider {
	case "codex":
		name = harness.Codex
	case "antigravity":
		name = harness.Agy
	default:
		return fmt.Errorf("weekly starter: unsupported harness provider %q", provider)
	}
	bin, err := harness.Resolve(cfg, name)
	if err != nil {
		return err
	}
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
	if provider == "antigravity" {
		relay := base + "/agy/" + uuid.NewString()
		env = append(env, "CLOUD_CODE_URL="+relay, "AICODE_ENDPOINT_URL="+relay, "BAICODE_ENDPOINT_URL="+relay, "USER_INFO_OVERRIDE_URL="+relay+"/oauth2/v2/userinfo", "AGY_ACP_FORCE_FILE_STORAGE=1", "AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1", "AGY_CLI_DISABLE_AUTO_UPDATE=1")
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
		out, errRun := cmd.Output()
		if errRun != nil {
			var exitErr *exec.ExitError
			if errors.As(errRun, &exitErr) {
				if stderr := trimWeeklyStderr(string(exitErr.Stderr)); stderr != "" {
					return out, fmt.Errorf("%w: %s", errRun, stderr)
				}
			}
			return out, errRun
		}
		return out, nil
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
	if provider == "antigravity" {
		return runWeeklyAGYACP(ctx, bin, dir, env, model, answered)
	}
	id := ""
	for i, prompt := range []string{"Hi", "How are you doing?"} {
		args := []string{"exec"}
		if i > 0 {
			args = append(args, "resume")
		}
		args = append(args, "--skip-git-repo-check", "--json", "--model", model)
		if i > 0 {
			args = append(args, id)
		}
		args = append(args, prompt)
		out, err := run(args...)
		if err != nil {
			return err
		}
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
		if answered.Load() < int32(i+1) || (i == 0 && (id == "" || strings.HasPrefix(id, "-"))) {
			return errors.New("unconfirmed local turn")
		}
	}
	return nil
}

type weeklyACPClient struct {
	stdin  io.Writer
	reader *bufio.Reader
	nextID int64
}

func newWeeklyACPClient(stdin io.Writer, stdout io.Reader) *weeklyACPClient {
	return &weeklyACPClient{
		stdin:  stdin,
		reader: bufio.NewReader(stdout),
	}
}

func (c *weeklyACPClient) writeMessage(payload any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	_, err = c.stdin.Write(raw)
	return err
}

func (c *weeklyACPClient) call(method string, params any, onNotification func(method string, params ojson.Result)) (ojson.Result, error) {
	c.nextID++
	reqID := c.nextID
	if err := c.writeMessage(map[string]any{
		"jsonrpc": "2.0",
		"id":      reqID,
		"method":  method,
		"params":  params,
	}); err != nil {
		return ojson.Result{}, fmt.Errorf("weekly agy acp write %s: %w", method, err)
	}
	for {
		line, err := c.reader.ReadBytes('\n')
		if err != nil && len(bytes.TrimSpace(line)) == 0 {
			return ojson.Result{}, fmt.Errorf("weekly agy acp read %s: %w", method, err)
		}
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 || trimmed[0] != '{' || !ojson.ValidBytes(trimmed) {
			if err != nil {
				return ojson.Result{}, fmt.Errorf("weekly agy acp read %s: %w", method, err)
			}
			continue
		}
		msg := ojson.ParseBytes(trimmed)
		idField := msg.Get("id")
		methodField := msg.Get("method")
		if methodField.Exists() && methodField.String() != "" {
			if idField.Exists() && idField.Type != ojson.Null {
				if errReply := c.replyToServerRequest(idField, methodField.String()); errReply != nil {
					return ojson.Result{}, fmt.Errorf("weekly agy acp reply %s: %w", methodField.String(), errReply)
				}
			} else if onNotification != nil {
				onNotification(methodField.String(), msg.Get("params"))
			}
			if err != nil {
				return ojson.Result{}, fmt.Errorf("weekly agy acp read %s: %w", method, err)
			}
			continue
		}
		if idField.Exists() && idField.Type == ojson.Number && idField.Int() == reqID {
			if errObj := msg.Get("error"); errObj.Exists() && errObj.Type != ojson.Null {
				return ojson.Result{}, fmt.Errorf("weekly agy acp %s failed (code %d): %s", method, errObj.Get("code").Int(), errObj.Get("message").String())
			}
			return msg.Get("result"), nil
		}
		if err != nil {
			return ojson.Result{}, fmt.Errorf("weekly agy acp read %s: %w", method, err)
		}
	}
}

func (c *weeklyACPClient) replyToServerRequest(idField ojson.Result, method string) error {
	var id any = idField.Value()
	if method == "session/request_permission" {
		return c.writeMessage(map[string]any{
			"jsonrpc": "2.0",
			"id":      id,
			"result": map[string]any{
				"outcome": map[string]any{
					"outcome": "cancelled",
				},
			},
		})
	}
	return c.writeMessage(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"error": map[string]any{
			"code":    -32601,
			"message": "method not supported",
		},
	})
}

func weeklyACPModelConfigID(sessionResult ojson.Result) string {
	configOptions := sessionResult.Get("configOptions")
	if !configOptions.IsArray() {
		return "model"
	}
	modelID := ""
	configOptions.ForEach(func(_, opt ojson.Result) bool {
		id := strings.TrimSpace(opt.Get("id").String())
		category := strings.TrimSpace(opt.Get("category").String())
		if id == "model" || category == "model" {
			if id != "" {
				modelID = id
				return false
			}
		}
		return true
	})
	if modelID == "" {
		return "model"
	}
	return modelID
}

const weeklyStderrLimit = 4096

type lockedTailBuffer struct {
	mu  sync.Mutex
	buf []byte
}

func (b *lockedTailBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(p) >= weeklyStderrLimit {
		b.buf = append(b.buf[:0], p[len(p)-weeklyStderrLimit:]...)
		return len(p), nil
	}
	if overflow := len(b.buf) + len(p) - weeklyStderrLimit; overflow > 0 {
		copy(b.buf, b.buf[overflow:])
		b.buf = b.buf[:len(b.buf)-overflow]
	}
	b.buf = append(b.buf, p...)
	return len(p), nil
}

func (b *lockedTailBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return trimWeeklyStderr(string(b.buf))
}

func trimWeeklyStderr(raw string) string {
	text := strings.Join(strings.Fields(strings.TrimSpace(raw)), " ")
	if len(text) > 512 {
		return text[len(text)-512:]
	}
	return text
}

func runWeeklyAGYACP(ctx context.Context, bin, dir string, env []string, model string, answered *atomic.Int32) (retErr error) {
	cmd := exec.CommandContext(ctx, bin, "acp", "--disable-telemetry")
	cmd.Dir = dir
	cmd.Env = env
	stderrBuf := &lockedTailBuffer{}
	cmd.Stderr = stderrBuf
	defer func() {
		if retErr != nil {
			if stderr := stderrBuf.String(); stderr != "" {
				retErr = fmt.Errorf("%w (stderr: %s)", retErr, stderr)
			}
		}
	}()

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		if errClose := stdin.Close(); errClose != nil {
			log.Debugf("weekly starter: close agy acp stdin: %v", errClose)
		}
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	waitDone := make(chan error, 1)
	go func() {
		waitDone <- cmd.Wait()
	}()
	defer func() {
		if errClose := stdin.Close(); errClose != nil && !errors.Is(errClose, os.ErrClosed) {
			log.Debugf("weekly starter: close agy acp stdin: %v", errClose)
		}
		select {
		case <-waitDone:
			return
		case <-time.After(2 * time.Second):
		}
		if cmd.Process != nil {
			if errKill := cmd.Process.Kill(); errKill != nil && !errors.Is(errKill, os.ErrProcessDone) {
				log.Debugf("weekly starter: kill agy acp process: %v", errKill)
			}
		}
		<-waitDone
	}()

	client := newWeeklyACPClient(stdin, stdout)
	if _, err := client.call("initialize", map[string]any{
		"protocolVersion": 2,
		"clientCapabilities": map[string]any{
			"fs": map[string]any{
				"readTextFile":  false,
				"writeTextFile": false,
			},
			"terminal": false,
		},
		"clientInfo": map[string]any{
			"name":    "t3-code",
			"title":   "T3 Code",
			"version": "0.1.16",
		},
	}, nil); err != nil {
		return err
	}
	if _, err := client.call("authenticate", map[string]any{
		"methodId": "oauth-personal",
	}, nil); err != nil {
		return err
	}
	sessionRes, err := client.call("session/new", map[string]any{
		"cwd":        dir,
		"mcpServers": []any{},
	}, nil)
	if err != nil {
		return err
	}
	sessionID := strings.TrimSpace(sessionRes.Get("sessionId").String())
	if sessionID == "" || strings.HasPrefix(sessionID, "-") {
		return errors.New("unconfirmed local turn")
	}
	modelConfigID := weeklyACPModelConfigID(sessionRes)
	if _, err := client.call("session/set_config_option", map[string]any{
		"sessionId": sessionID,
		"configId":  modelConfigID,
		"value":     model,
	}, nil); err != nil {
		return err
	}

	for i, prompt := range []string{"Hi", "How are you doing?"} {
		reply := false
		promptRes, err := client.call("session/prompt", map[string]any{
			"sessionId": sessionID,
			"prompt": []map[string]any{
				{"type": "text", "text": prompt},
			},
		}, func(method string, params ojson.Result) {
			if method != "session/update" {
				return
			}
			if sid := strings.TrimSpace(params.Get("sessionId").String()); sid != "" && sid != sessionID {
				return
			}
			update := params.Get("update")
			if update.Get("sessionUpdate").String() == "agent_message_chunk" &&
				update.Get("content.type").String() == "text" &&
				strings.TrimSpace(update.Get("content.text").String()) != "" {
				reply = true
			}
		})
		if err != nil {
			return err
		}
		if stopReason := strings.TrimSpace(promptRes.Get("stopReason").String()); stopReason != "end_turn" || !reply {
			return errors.New("incomplete AGY reply")
		}
		if answered.Load() < int32(i+1) {
			return errors.New("unconfirmed local turn")
		}
	}
	return nil
}
