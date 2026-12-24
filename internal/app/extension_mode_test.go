package app

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExtensionModeRequiresOnlyUserSessionCredentials(t *testing.T) {
	t.Setenv("AIOPS_WEB_ADMIN_TOKEN", "test-admin")
	t.Setenv("JUMPSERVER_WEB_COOKIE", "test-shared-cookie")
	t.Setenv("JUMPSERVER_KEY_ID", "test-shared-key")
	t.Setenv("JUMPSERVER_SECRET", "test-shared-secret")
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{"browser_extension_enabled":true,"jumpserver_base_url":"https://jump.example.test","web_addr":"127.0.0.1:18081"}`), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfigFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.userSessionRequired() || !cfg.BridgeEnabled || cfg.RemoteLoginEnabled || cfg.JumpServerKeyID != "" || cfg.JumpServerSecret != "" || cfg.JumpServerWebCookie != "" {
		t.Fatal("extension mode retained shared credentials or enabled remote browser")
	}
	if err := os.WriteFile(path, []byte(`{"browser_extension_enabled":true,"remote_login_enabled":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = LoadConfigFile(path); err == nil {
		t.Fatal("conflicting login modes accepted")
	}
}

func TestExtensionModeNeverLaunchesServerBrowserOrFallsBackToSharedAccount(t *testing.T) {
	s := &Server{cfg: Config{BrowserExtensionEnabled: true, BridgeEnabled: true, WebAdminToken: "admin", JumpServerBaseURL: "https://jump.example.test"}}
	for _, path := range []string{"/api/assets/search?ip=192.0.2.1", "/api/templates", "/api/jumpserver-login/local/start"} {
		if got := remoteTestRequest(s, http.MethodGet, path, "", ""); got.Code != http.StatusUnauthorized {
			t.Fatalf("unscoped route accepted %s: %d", path, got.Code)
		}
	}
	if got := remoteTestRequest(s, http.MethodPost, "/api/remote-login/sessions", "", `{}`); got.Code != http.StatusNotFound {
		t.Fatal("extension mode exposed server browser")
	}
	got := remoteTestRequest(s, http.MethodGet, "/api/remote-login/mode", "", "")
	if got.Code != 200 || !strings.Contains(got.Body.String(), `"mode":"browser_extension"`) || !strings.Contains(got.Body.String(), `"enabled":false`) {
		t.Fatal("incorrect login mode contract")
	}
}

func TestExtensionChallengeUploadAndRevocation(t *testing.T) {
	jump := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/users/profile/" {
			t.Errorf("unexpected path %s", r.URL.Path)
			w.WriteHeader(404)
			return
		}
		cookie, err := r.Cookie("jms_sessionid")
		if err != nil || cookie.Value != "test-session" {
			w.WriteHeader(401)
			return
		}
		writeJSON(w, 200, map[string]string{"id": "user-a", "username": "user-a"})
	}))
	defer jump.Close()
	s, err := NewServer(Config{BrowserExtensionEnabled: true, BridgeEnabled: true, WebAdminToken: "admin", JumpServerBaseURL: jump.URL, DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	got := remoteTestRequest(s, "POST", "/api/jumpserver-login/bridge/sessions", "", `{}`)
	var challenge bridgeChallengeResponse
	if got.Code != 201 || json.Unmarshal(got.Body.Bytes(), &challenge) != nil {
		t.Fatal("challenge failed")
	}
	upload := func(remote string, secret string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", challenge.UploadURL, strings.NewReader(`{"cookie":"jms_sessionid=test-session; jms_csrftoken=test-csrf"}`))
		r.RemoteAddr = remote
		r.Header.Set("Authorization", "Bridge "+secret)
		r.Header.Set("X-Forwarded-Proto", "https")
		w := httptest.NewRecorder()
		s.Routes().ServeHTTP(w, r)
		return w
	}
	if got := upload("192.0.2.1:2345", challenge.BridgeSecret); got.Code != 426 {
		t.Fatal("external HTTP trusted forwarded scheme")
	}
	if got := upload("127.0.0.1:2345", "wrong"); got.Code != 401 {
		t.Fatal("invalid challenge secret accepted")
	}
	got = upload("127.0.0.1:2345", challenge.BridgeSecret)
	var session struct {
		Token string `json:"session_token"`
	}
	if got.Code != 200 || json.Unmarshal(got.Body.Bytes(), &session) != nil || session.Token == "" {
		t.Fatalf("loopback TLS proxy upload failed: %d", got.Code)
	}
	if strings.Contains(got.Body.String(), "test-session") || strings.Contains(got.Body.String(), "test-csrf") {
		t.Fatal("raw cookies exposed")
	}
	if got := upload("127.0.0.1:2345", challenge.BridgeSecret); got.Code != 401 {
		t.Fatal("challenge replay accepted")
	}
	if got := remoteTestRequest(s, "GET", "/api/session", session.Token, ""); got.Code != 200 {
		t.Fatal("identity read failed")
	}
	if got := remoteTestRequest(s, "DELETE", "/api/session", session.Token, ""); got.Code != 204 {
		t.Fatal("logout failed")
	}
	if got := remoteTestRequest(s, "GET", "/api/session", session.Token, ""); got.Code != 401 {
		t.Fatal("logout did not revoke session")
	}
}
