package management

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/antigravityrelay"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func newAntigravityQuotaTestHandler(t *testing.T) (*Handler, *coreauth.Auth) {
	t.Helper()
	manager := coreauth.NewManager(nil, nil, nil)
	auth, err := manager.Register(context.Background(), &coreauth.Auth{
		ID:       "ag-quota",
		Provider: "antigravity",
		FileName: "antigravity-user@example.com.json",
		Metadata: map[string]any{"email": "user@example.com", "access_token": "token"},
	})
	if err != nil {
		t.Fatal(err)
	}
	antigravityrelay.ResetQuotaForTest()
	t.Cleanup(antigravityrelay.ResetQuotaForTest)
	return &Handler{cfg: &config.Config{}, authManager: manager}, auth
}

func TestGetAntigravityQuotaShapeBeforeAnyCapture(t *testing.T) {
	h, _ := newAntigravityQuotaTestHandler(t)
	router := gin.New()
	router.GET("/quota", h.GetAntigravityQuota)
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/quota", nil))
	want := `{"credentials":[{"auth_index":"` + authIndexOf(h, "ag-quota") + `","auth_name":"antigravity-user@example.com.json","email":"user@example.com",` +
		`"models":{"queried_at":null,"items":[]},"summary":{"queried_at":null,"groups":[]},` +
		`"credits":{"queried_at":null,"tier":null,"available_credits":null}}]}`
	if recorder.Code != http.StatusOK || recorder.Body.String() != want {
		t.Fatalf("quota = %d %s\nwant %s", recorder.Code, recorder.Body.String(), want)
	}
}

// authIndexOf returns the auth index of id, as the listing reports it.
func authIndexOf(h *Handler, id string) string {
	for _, auth := range h.authManager.List() {
		if auth.ID == id {
			return auth.EnsureIndex()
		}
	}
	return ""
}

func TestAPICallRefusesAntigravityCredentialsWhileRelayIsOn(t *testing.T) {
	h, auth := newAntigravityQuotaTestHandler(t)
	antigravityrelay.Configure(antigravityrelay.Settings{Enabled: true, BlockOtherClients: true, SupportedClientVersions: []string{"1.5.18"}})
	t.Cleanup(func() { antigravityrelay.Configure(antigravityrelay.Settings{}) })
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	defer upstream.Close()

	router := gin.New()
	router.POST("/api-call", h.APICall)
	body := `{"auth_index":"` + auth.EnsureIndex() + `","method":"POST","url":"` + upstream.URL + `/v1internal:fetchAvailableModels","header":{"Authorization":"Bearer $TOKEN$"},"data":"{}"}`
	recorder := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api-call", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(recorder, req)
	if recorder.Code != http.StatusForbidden || calls.Load() != 0 {
		t.Fatalf("api-call = %d %s, upstream calls %d; want 403 and none", recorder.Code, recorder.Body.String(), calls.Load())
	}
}
