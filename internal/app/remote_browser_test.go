package app

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func remoteTestRequest(s *Server, method, path, token, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.RemoteAddr = "127.0.0.1:1234"
	r.Header.Set("X-AIOPS-Token", "admin")
	r.Header.Set("X-AIOPS-Session", token)
	w := httptest.NewRecorder()
	s.Routes().ServeHTTP(w, r)
	return w
}

func TestRemoteConfigurationClearsSharedCredentials(t *testing.T) {
	t.Setenv("JUMPSERVER_KEY_ID", "shared")
	t.Setenv("JUMPSERVER_SECRET", "shared")
	t.Setenv("JUMPSERVER_WEB_COOKIE", "shared")
	t.Setenv("AIOPS_WEB_ADMIN_TOKEN", "admin")
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{"remote_login_enabled":true,"web_addr":"127.0.0.1:18081","bridge_enabled":true,"jumpserver_base_url":"https://jump.example.test"}`), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfigFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.JumpServerKeyID != "" || cfg.JumpServerSecret != "" || cfg.JumpServerWebCookie != "" || cfg.JumpServerOrgID != "" || cfg.BridgeEnabled {
		t.Fatal("remote mode retained shared credentials")
	}
	t.Setenv("AIOPS_WEB_ADMIN_TOKEN", "")
	if _, err = LoadConfigFile(path); err == nil {
		t.Fatal("remote mode behind loopback proxy must require admin token")
	}
}

func TestRemoteInputsRejectArbitraryBrowserCommands(t *testing.T) {
	for _, input := range []remoteInput{{Type: "Runtime.evaluate", Text: "1"}, {Type: "keyDown", Key: "F12"}, {Type: "mousePressed", X: -1}, {Type: "mouseReleased", Y: 800}, {Type: "text", Text: strings.Repeat("x", 4097)}} {
		if _, _, err := input.command(); err == nil {
			t.Fatalf("accepted invalid input type %s", input.Type)
		}
	}
	for _, input := range []remoteInput{{Type: "text", Text: "测试"}, {Type: "keyDown", Key: "Enter"}, {Type: "mousePressed", X: 100, Y: 100}} {
		if _, _, err := input.command(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRemoteRoutesFailClosed(t *testing.T) {
	s := &Server{cfg: Config{RemoteLoginEnabled: true, WebAdminToken: "admin"}}
	for _, path := range []string{"/api/assets/search?ip=192.0.2.1", "/api/templates", "/api/tasks/missing", "/api/jumpserver-login/local/start"} {
		if w := remoteTestRequest(s, "GET", path, "", ""); w.Code != 401 {
			t.Fatalf("%s returned %d", path, w.Code)
		}
	}
	r := httptest.NewRequest("POST", "/api/remote-login/sessions", nil)
	r.Header.Set("X-AIOPS-Token", "admin")
	r.Header.Set("X-Forwarded-Proto", "https")
	w := httptest.NewRecorder()
	s.Routes().ServeHTTP(w, r)
	if w.Code != 426 {
		t.Fatalf("untrusted forwarded proto accepted: %d", w.Code)
	}
	r = httptest.NewRequest("GET", "/api/remote-login/frame?login_token=secret", nil)
	r.RemoteAddr = "127.0.0.1:1234"
	r.Header.Set("X-AIOPS-Token", "admin")
	w = httptest.NewRecorder()
	s.Routes().ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatalf("URL token accepted: %d", w.Code)
	}
	r = httptest.NewRequest("GET", "/api/remote-login/mode", nil)
	w = httptest.NewRecorder()
	s.Routes().ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatal("mode bypassed admin authentication")
	}
}

func TestRemoteUsersAssetsTasksAndLogoutAreIsolated(t *testing.T) {
	jump := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie("sessionid")
		if err != nil || cookie.Value != "alice" && cookie.Value != "bob" {
			w.WriteHeader(401)
			return
		}
		if r.Header.Get("Authorization") != "" {
			t.Error("shared credential sent")
		}
		switch r.URL.Path {
		case "/api/v1/users/profile/":
			writeJSON(w, 200, map[string]string{"id": cookie.Value, "username": cookie.Value})
		case "/api/v1/perms/users/self/assets/":
			items := []map[string]string{}
			if cookie.Value == "alice" && r.URL.Query().Get("address") == "192.0.2.1" {
				items = append(items, map[string]string{"id": "a", "name": "host-a", "address": "192.0.2.1"})
			}
			writeJSON(w, 200, map[string]any{"count": len(items), "results": items})
		case "/api/v1/perms/users/self/assets/a/":
			if cookie.Value != "alice" {
				w.WriteHeader(403)
				return
			}
			writeJSON(w, 200, map[string]any{"permed_accounts": []map[string]string{{"id": "account-a", "alias": "root", "name": "root", "username": "root"}}})
		case "/api/v1/authentication/connection-token/":
			if r.Method != "POST" || r.Header.Get("X-CSRFToken") != "csrf" {
				t.Error("connection token did not use session CSRF")
			}
			var request ConnectionTokenRequest
			if json.NewDecoder(r.Body).Decode(&request) != nil || request.ConnectMethod != "web_cli" || request.Asset != "a" || request.Account != "root" {
				t.Error("invalid connection token request")
			}
			writeJSON(w, 200, map[string]string{"id": "test-connection", "user": cookie.Value})
		default:
			t.Errorf("unexpected upstream endpoint %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer jump.Close()
	s, err := NewServer(Config{RemoteLoginEnabled: true, WebAdminToken: "admin", DataDir: t.TempDir(), JumpServerBaseURL: jump.URL})
	if err != nil {
		t.Fatal(err)
	}
	alice, err := s.createUserSession("sessionid=alice; csrftoken=csrf")
	if err != nil {
		t.Fatal(err)
	}
	bob, err := s.createUserSession("sessionid=bob; csrftoken=csrf")
	if err != nil {
		t.Fatal(err)
	}
	a, b := alice["session_token"].(string), bob["session_token"].(string)
	if _, err := s.bridgeSession(a).server.jumpserver.CreateConnectionToken("a", "root", "web_cli"); err != nil {
		t.Fatal("user-scoped connection token failed", err)
	}
	w := remoteTestRequest(s, "GET", "/api/assets/search?ip=192.0.2.1", a, "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "host-a") {
		t.Fatalf("Alice asset query failed: %d", w.Code)
	}
	w = remoteTestRequest(s, "GET", "/api/assets/search?ip=192.0.2.1", b, "")
	if w.Code != 200 || strings.Contains(w.Body.String(), "host-a") {
		t.Fatal("Bob received Alice assets")
	}
	w = remoteTestRequest(s, "GET", "/api/assets/accounts?asset_id=a", a, "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "account-a") {
		t.Fatal("permitted account lookup failed")
	}
	w = remoteTestRequest(s, "GET", "/api/assets/accounts?asset_id=a", b, "")
	if w.Code == 200 {
		t.Fatal("Bob received Alice accounts")
	}
	for _, body := range []string{`{"action":"redis_deploy","target_ip":"192.0.2.1","account_id":"account-a"}`, `{"action":"redis_plan","execution_mode":"browser","target_ip":"192.0.2.1"}`} {
		if got := remoteTestRequest(s, "POST", "/api/tasks", a, body); got.Code != 400 {
			t.Fatalf("unsafe task request returned %d", got.Code)
		}
	}
	// A plan is read-only but still must resolve an authorized asset/account.
	w = remoteTestRequest(s, "POST", "/api/tasks", a, `{"action":"redis_plan","target_ip":"192.0.2.1","account_id":"account-a"}`)
	if w.Code != 200 && w.Code != 201 && w.Code != 202 {
		t.Fatalf("plan creation failed: %d %s", w.Code, w.Body.String())
	}
	var task Task
	if json.Unmarshal(w.Body.Bytes(), &task) != nil || task.ID == "" {
		t.Fatal("invalid task response")
	}
	// Task execution continues after the create response. Wait before TempDir
	// cleanup, including when a later assertion fails or logs Alice out.
	planStore := s.bridgeSession(a).server.store
	t.Cleanup(func() {
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			finished, err := planStore.Get(task.ID)
			if err == nil && finished.Status == "succeeded" {
				return
			}
			if err == nil && finished.Status == "failed" {
				t.Error("authorized plan failed")
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Error("authorized plan did not finish before test cleanup")
	})
	if got := remoteTestRequest(s, "GET", "/api/tasks/"+task.ID, b, ""); got.Code != 404 {
		t.Fatalf("cross-user task read status %d", got.Code)
	}
	if got := remoteTestRequest(s, "GET", "/api/tasks/"+task.ID, a, ""); got.Code != 200 {
		t.Fatalf("own task poll status %d", got.Code)
	}
	w = remoteTestRequest(s, "POST", "/api/tasks", b, `{"action":"redis_plan","target_ip":"192.0.2.1","account_id":"account-a"}`)
	if w.Code < 400 {
		t.Fatal("unauthorized target plan accepted")
	}
	if got := remoteTestRequest(s, "GET", "/api/templates", a, ""); got.Code != 200 {
		t.Fatal("template listing failed")
	}
	if got := remoteTestRequest(s, "POST", "/api/templates/redis", a, `{}`); got.Code != 403 {
		t.Fatal("remote template mutation accepted")
	}
	if got := remoteTestRequest(s, "DELETE", "/api/remote-login/session", a, ""); got.Code != 204 {
		t.Fatal("logout failed")
	}
	if got := remoteTestRequest(s, "GET", "/api/assets/search?ip=192.0.2.1", a, ""); got.Code != 401 {
		t.Fatal("revoked session accepted")
	}
	s.bridgeMu.Lock()
	s.bridgeSessions[b].expiresAt = time.Now().Add(-time.Second)
	s.bridgeMu.Unlock()
	if got := remoteTestRequest(s, "GET", "/api/templates", b, ""); got.Code != 401 {
		t.Fatal("expired session accepted")
	}
}

// Opt-in uses an actual local headless browser and a fake JumpServer, never a
// real deployment target. It exercises screenshot, input, cookies and sync.
func TestRemoteBrowserIntegration(t *testing.T) {
	if os.Getenv("AIOPS_TEST_REMOTE_BROWSER") != "1" {
		t.Skip("set AIOPS_TEST_REMOTE_BROWSER=1 to test installed Chromium")
	}
	page, err := os.ReadFile(filepath.Join("..", "..", "web", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	jump := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/console" {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write(page)
			return
		}
		if r.URL.Path == "/api/remote-login/mode" {
			if r.Header.Get("X-AIOPS-Token") != "admin" {
				w.WriteHeader(401)
				return
			}
			writeJSON(w, 200, map[string]bool{"enabled": true})
			return
		}
		if r.URL.Path == "/api/v1/users/profile/" {
			if _, err := r.Cookie("sessionid"); err != nil {
				w.WriteHeader(401)
				return
			}
			writeJSON(w, 200, map[string]string{"id": "test-user", "username": "test-user"})
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<input autofocus id="login" style="position:absolute;left:0;top:0" onkeydown="if(event.key==='Enter' && this.value==='test'){document.cookie='sessionid=test;path=/';document.body.textContent='Logged in'}">`))
	}))
	defer jump.Close()
	s, err := NewServer(Config{RemoteLoginEnabled: true, WebAdminToken: "admin", DataDir: t.TempDir(), JumpServerBaseURL: jump.URL})
	if err != nil {
		t.Fatal(err)
	}
	w := remoteTestRequest(s, "POST", "/api/remote-login/sessions", "", `{}`)
	if w.Code != 201 {
		t.Fatalf("browser start failed: %d %s", w.Code, w.Body.String())
	}
	var result struct {
		Token string `json:"login_token"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &result)
	s.remoteMu.Lock()
	browser := s.remoteBrowsers[result.Token]
	s.remoteMu.Unlock()
	defer browser.close()
	if _, err := browser.call("Page.navigate", map[string]any{"url": jump.URL + "/console"}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	pageReady := false
	for time.Now().Before(deadline) {
		result, err := browser.call("Runtime.evaluate", map[string]any{"expression": "document.readyState === 'complete' && typeof sendRemoteInput === 'function' && document.querySelector('#loginStartBtn') !== null", "returnByValue": true})
		if err == nil && strings.Contains(string(result), `"value":true`) {
			pageReady = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !pageReady {
		t.Fatal("console page did not initialize its JavaScript")
	}
	resultJSON, err := browser.call("Runtime.evaluate", map[string]any{"expression": "(async()=>{sessionStorage.setItem('aiops_api_token','admin');return (await requestJSON('/api/remote-login/mode')).enabled})()", "awaitPromise": true, "returnByValue": true})
	if err != nil || !strings.Contains(string(resultJSON), `"value":true`) {
		t.Fatal("console mode API or admin header failed")
	}
	if _, err := browser.call("Page.navigate", map[string]any{"url": jump.URL + "/core/auth/login/"}); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(5 * time.Second)
	loginReady := false
	for time.Now().Before(deadline) {
		result, err := browser.call("Runtime.evaluate", map[string]any{"expression": "document.readyState === 'complete' && document.querySelector('#login') !== null", "returnByValue": true})
		if err == nil && strings.Contains(string(result), `"value":true`) {
			loginReady = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !loginReady {
		t.Fatal("mock login did not load")
	}
	request := func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "/api/remote-login/"+path, strings.NewReader(body))
		r.RemoteAddr = "127.0.0.1:1234"
		r.Header.Set("X-AIOPS-Token", "admin")
		r.Header.Set("X-AIOPS-Login", result.Token)
		w := httptest.NewRecorder()
		s.Routes().ServeHTTP(w, r)
		return w
	}
	if got := request("GET", "frame", ""); got.Code != 200 || got.Header().Get("Content-Type") != "image/jpeg" || got.Body.Len() < 100 {
		t.Fatalf("screenshot failed: %d", got.Code)
	}
	for _, body := range []string{`{"type":"text","text":"test"}`, `{"type":"keyDown","key":"Enter"}`, `{"type":"keyUp","key":"Enter"}`} {
		if got := request("POST", "input", body); got.Code != 204 {
			t.Fatalf("input failed: %d", got.Code)
		}
	}
	if got := request("POST", "sync", `{}`); got.Code != 200 || !strings.Contains(got.Body.String(), "test-user") {
		t.Fatalf("sync failed: %d %s", got.Code, got.Body.String())
	}
	if got := request("GET", "frame", ""); got.Code != 401 {
		t.Fatal("browser remained accessible after sync")
	}
}
