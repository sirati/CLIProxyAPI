package management

import (
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MoeForge/moego/ojson"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/kvstore"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestBankedResetPermission(t *testing.T) {
	if err := kvstore.ConfigureLocal(true, filepath.Join(t.TempDir(), "state.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := kvstore.ShutdownLocal(); err != nil {
			t.Error(err)
		}
	})
	m := coreauth.NewManager(nil, nil, nil)
	a, err := m.Register(t.Context(), &coreauth.Auth{ID: "test.json", Provider: "claude", Metadata: map[string]any{"account_uuid": "account", "organization_uuid": "11111111-2222-3333-4444-555555555555", "access_token": "fake"}})
	if err != nil {
		t.Fatal(err)
	}
	h := &Handler{authManager: m}
	request := func(method, body string, want int) string {
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequest(method, "/v8/management/credentials/banked-reset?name=test.json&auth_index="+a.Index, strings.NewReader(body))
		h.BankedReset(c)
		if rec.Code != want {
			t.Fatalf("%s %d %s", method, rec.Code, rec.Body.String())
		}
		return rec.Body.String()
	}
	request("PUT", `{"grants":["../invalid"]}`, 409)
	request("PUT", `{"grants":["valid"],"until":"2000-01-01T00:00:00Z"}`, 409)
	request("PUT", `{"grants":["a","b"]}`, 200)
	request("PUT", `{"grants":["other"]}`, 409)
	read := request("GET", "", 200)
	if ojson.Get(read, "state").String() != "armed" || ojson.Get(read, "grants.1").String() != "b" {
		t.Fatal(read)
	}
	request("PUT", `{"grants":[],"revision":"`+ojson.Get(read, "revision").String()+`"}`, 200)
	if ojson.Get(request("GET", "", 200), "state").String() != "off" {
		t.Fatal("permission not cancelled")
	}
}
