package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type JumpServerLoginAssistant struct {
	cfg        Config
	webTerm    *WebTerminalExecutor
	port       int
	profileDir string
	client     *http.Client

	mu        sync.Mutex
	startedAt time.Time
	started   bool
	lastError string
}

var errDedicatedBrowserUnavailable = errors.New("dedicated login browser did not become available")

type LoginAssistantStatus struct {
	Started       bool     `json:"started"`
	Authenticated bool     `json:"authenticated"`
	Message       string   `json:"message"`
	LoginURL      string   `json:"login_url"`
	Mode          string   `json:"mode"`
	SyncAvailable bool     `json:"sync_available"`
	DebugURL      string   `json:"debug_url,omitempty"`
	ProfileDir    string   `json:"profile_dir,omitempty"`
	CookieNames   []string `json:"cookie_names,omitempty"`
	LastError     string   `json:"last_error,omitempty"`
}

func NewJumpServerLoginAssistant(cfg Config, webTerm *WebTerminalExecutor) *JumpServerLoginAssistant {
	profileDir := filepath.Join(cfg.DataDir, "jumpserver-login-browser-edge")
	if abs, err := filepath.Abs(profileDir); err == nil {
		profileDir = abs
	}
	return &JumpServerLoginAssistant{
		cfg:        cfg,
		webTerm:    webTerm,
		port:       19223,
		profileDir: profileDir,
		client:     &http.Client{Timeout: 5 * time.Second},
	}
}

func (a *JumpServerLoginAssistant) Start() (LoginAssistantStatus, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if err := os.MkdirAll(a.profileDir, 0700); err != nil {
		return LoginAssistantStatus{}, err
	}
	loginURL := strings.TrimRight(a.cfg.JumpServerBaseURL, "/") + "/core/auth/login/"
	if a.started && a.chromeDebugAvailable() {
		_ = a.openDebugURL(loginURL)
	} else {
		port, err := availableLoopbackPort()
		if err != nil {
			a.lastError = err.Error()
			return LoginAssistantStatus{}, err
		}
		a.port = port
		// A fresh port plus this flag prevents attaching to an arbitrary
		// pre-existing DevTools endpoint.
		a.started = false
		chrome, err := findLoginBrowser()
		if err != nil {
			a.lastError = err.Error()
			return LoginAssistantStatus{}, err
		}
		if err := a.launchBrowser(chrome, loginURL); err != nil {
			a.lastError = err.Error()
			return LoginAssistantStatus{}, err
		}
		a.started = true
		if !a.waitChromeDebug(12 * time.Second) {
			a.started = false
			a.lastError = errDedicatedBrowserUnavailable.Error()
			return LoginAssistantStatus{}, errDedicatedBrowserUnavailable
		}
	}
	a.startedAt = time.Now()
	a.lastError = ""
	return LoginAssistantStatus{
		Started:       true,
		LoginURL:      loginURL,
		Mode:          "local_assistant",
		SyncAvailable: true,
		DebugURL:      a.debugURL(),
		ProfileDir:    a.profileDir,
		Message:       "已打开控制台主机上的 JumpServer 专用登录窗口，请完成扫码或 MFA 后点击同步登录态",
	}, nil
}

func (a *JumpServerLoginAssistant) Sync() (LoginAssistantStatus, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	status := LoginAssistantStatus{Started: a.started, Mode: "local_assistant"}
	if !a.started || !a.chromeDebugAvailable() {
		status.Message = "请先启动本机专用登录浏览器"
		return status, errors.New("dedicated login browser was not started by this server")
	}
	cookieHeader, _, err := a.readJumpServerCookies()
	if err != nil {
		status.Message = "尚未读取到有效 JumpServer 登录态"
		return status, err
	}
	if err := a.webTerm.SetWebCookieIfIdle(cookieHeader); err != nil {
		status.Message = "JumpServer 登录态同步失败"
		return status, err
	}
	status.Authenticated = true
	status.Message = "JumpServer Web session 宸插悓姝ュ埌 Go 杩涚▼鍐呭瓨"
	a.lastError = ""
	return status, nil
}

// ReadCookieHeader returns the current cookie header without logging or persisting it.
// It is intended for the local bridge process, which uploads it immediately over HTTPS.
func (a *JumpServerLoginAssistant) ReadCookieHeader() (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.started || !a.chromeDebugAvailable() {
		return "", errors.New("dedicated login browser was not started")
	}
	cookieHeader, _, err := a.readJumpServerCookies()
	return cookieHeader, err
}

func availableLoopbackPort() (int, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer listener.Close()
	return listener.Addr().(*net.TCPAddr).Port, nil
}

func (a *JumpServerLoginAssistant) Status() LoginAssistantStatus {
	a.mu.Lock()
	defer a.mu.Unlock()

	status := LoginAssistantStatus{
		Started:       a.chromeDebugAvailable(),
		LoginURL:      strings.TrimRight(a.cfg.JumpServerBaseURL, "/") + "/core/auth/login/",
		Mode:          "local_assistant",
		SyncAvailable: true,
		DebugURL:      a.debugURL(),
		ProfileDir:    a.profileDir,
	}
	cookieHeader, names, err := a.readJumpServerCookies()
	if err != nil {
		status.Message = "尚未读取到有效 JumpServer cookie"
		status.LastError = err.Error()
		a.lastError = err.Error()
		return status
	}
	status.CookieNames = names
	if err := a.webTerm.SetWebCookie(cookieHeader); err != nil {
		status.Message = "已读取 cookie，但 JumpServer Web session 未认证"
		status.LastError = err.Error()
		a.lastError = err.Error()
		return status
	}
	status.Authenticated = true
	status.Message = "JumpServer Web session 宸插悓姝ュ埌鏈満鍐呭瓨"
	a.lastError = ""
	return status
}

func (a *JumpServerLoginAssistant) loginURL() string {
	return strings.TrimRight(a.cfg.JumpServerBaseURL, "/") + "/core/auth/login/"
}

func (a *JumpServerLoginAssistant) debugURL() string {
	return fmt.Sprintf("http://127.0.0.1:%d/json/version", a.port)
}

func (a *JumpServerLoginAssistant) launchBrowser(chrome, loginURL string) error {
	args := []string{
		fmt.Sprintf("--remote-debugging-port=%d", a.port),
		"--remote-debugging-address=127.0.0.1",
		"--user-data-dir=" + a.profileDir,
		"--profile-directory=Default",
		"--no-first-run",
		"--no-default-browser-check",
		"--disable-background-mode",
		"--new-window",
		loginURL,
	}
	return exec.Command(chrome, args...).Start()
}

func launchLoginBrowserProcess(chrome, loginURL, profileDir string, port int) (*exec.Cmd, error) {
	args := []string{
		fmt.Sprintf("--remote-debugging-port=%d", port),
		"--remote-debugging-address=127.0.0.1",
		"--user-data-dir=" + profileDir,
		"--profile-directory=Default",
		"--no-first-run",
		"--no-default-browser-check",
		"--disable-background-mode",
		"--new-window",
		loginURL,
	}
	cmd := exec.Command(chrome, args...)
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return cmd, nil
}

func (a *JumpServerLoginAssistant) chromeDebugAvailable() bool {
	resp, err := a.client.Get(fmt.Sprintf("http://127.0.0.1:%d/json/version", a.port))
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

func (a *JumpServerLoginAssistant) waitChromeDebug(timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if a.chromeDebugAvailable() {
			return true
		}
		time.Sleep(500 * time.Millisecond)
	}
	return false
}

func (a *JumpServerLoginAssistant) openDebugURL(rawURL string) error {
	endpoint := fmt.Sprintf("http://127.0.0.1:%d/json/new?%s", a.port, url.QueryEscape(rawURL))
	req, err := http.NewRequest(http.MethodPut, endpoint, nil)
	if err == nil {
		if resp, err := a.client.Do(req); err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				return nil
			}
		}
	}
	resp, err := a.client.Get(endpoint)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("chrome debug new tab returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func (a *JumpServerLoginAssistant) readJumpServerCookies() (string, []string, error) {
	wsURL, err := a.pageWebSocketURL()
	if err != nil {
		return "", nil, err
	}
	conn, err := dialSimpleWebSocketWithProtocols(wsURL, http.Header{}, nil)
	if err != nil {
		return "", nil, err
	}
	defer conn.Close()

	cookies, err := cdpCookies(conn, "Network.getAllCookies")
	if err != nil {
		cookies, err = cdpCookies(conn, "Storage.getCookies")
	}
	if err != nil {
		return "", nil, err
	}
	host, err := baseHostname(a.cfg.JumpServerBaseURL)
	if err != nil {
		return "", nil, err
	}
	parts := make([]string, 0)
	names := make([]string, 0)
	for _, cookie := range cookies {
		name := strings.TrimSpace(cookie.Name)
		value := strings.TrimSpace(cookie.Value)
		if name == "" || value == "" {
			continue
		}
		if !cookieMatchesHost(cookie.Domain, host) {
			continue
		}
		parts = append(parts, name+"="+value)
		names = append(names, name)
	}
	if len(parts) == 0 {
		return "", nil, errors.New("no jumpserver cookies found in login browser")
	}
	return strings.Join(parts, "; "), names, nil
}

func (a *JumpServerLoginAssistant) pageWebSocketURL() (string, error) {
	resp, err := a.client.Get(fmt.Sprintf("http://127.0.0.1:%d/json/list", a.port))
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("chrome debug list returned HTTP %d", resp.StatusCode)
	}
	var pages []struct {
		Type                 string `json:"type"`
		URL                  string `json:"url"`
		WebSocketDebuggerURL string `json:"webSocketDebuggerUrl"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&pages); err != nil {
		return "", err
	}
	baseHost, err := baseHostname(a.cfg.JumpServerBaseURL)
	if err != nil {
		return "", err
	}
	baseURL, err := url.Parse(a.cfg.JumpServerBaseURL)
	if err != nil || baseURL == nil {
		return "", errors.New("jumpserver base url is invalid")
	}
	for _, page := range pages {
		if page.Type != "page" || page.WebSocketDebuggerURL == "" {
			continue
		}
		pageURL, err := url.Parse(page.URL)
		if err == nil && pageURL.Scheme == baseURL.Scheme && strings.EqualFold(pageURL.Hostname(), baseHost) && effectiveURLPort(pageURL) == effectiveURLPort(baseURL) {
			return page.WebSocketDebuggerURL, nil
		}
	}
	return "", errors.New("JumpServer browser page websocket not found; keep the helper browser open on the JumpServer page")
}

func effectiveURLPort(value *url.URL) string {
	if port := value.Port(); port != "" {
		return port
	}
	if strings.EqualFold(value.Scheme, "https") {
		return "443"
	}
	if strings.EqualFold(value.Scheme, "http") {
		return "80"
	}
	return ""
}

type cdpCookie struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Domain string `json:"domain"`
}

func cdpCookies(conn *simpleWebSocket, method string) ([]cdpCookie, error) {
	req := map[string]any{"id": 1, "method": method}
	raw, _ := json.Marshal(req)
	if err := conn.WriteText(raw); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		msgType, data, err := conn.ReadMessage(deadline)
		if err != nil {
			return nil, err
		}
		if msgType != wsTextMessage {
			continue
		}
		var resp struct {
			ID     int `json:"id"`
			Result struct {
				Cookies []cdpCookie `json:"cookies"`
			} `json:"result"`
			Error *struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := json.Unmarshal(data, &resp); err != nil || resp.ID != 1 {
			continue
		}
		if resp.Error != nil {
			return nil, errors.New(resp.Error.Message)
		}
		return resp.Result.Cookies, nil
	}
	return nil, errors.New("chrome devtools cookie request timeout")
}

func findLoginBrowser() (string, error) {
	candidates := []string{
		"microsoft-edge",
		"microsoft-edge-stable",
		"google-chrome",
		"google-chrome-stable",
		"chromium",
		"chromium-browser",
	}
	for _, candidate := range candidates {
		if path, err := exec.LookPath(candidate); err == nil {
			return path, nil
		}
	}
	return "", errors.New("Edge or Chrome executable was not found")
}

func baseHostname(rawURL string) (string, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}
	host := parsed.Hostname()
	if host == "" {
		return "", errors.New("jumpserver base url host is empty")
	}
	return host, nil
}

func cookieMatchesHost(domain, host string) bool {
	domain = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(domain)), ".")
	host = strings.ToLower(strings.TrimSpace(host))
	return domain == host || strings.HasSuffix(host, "."+domain)
}
