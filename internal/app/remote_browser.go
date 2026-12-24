package app

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// Each login owns a separate Chromium process and temporary profile. The
// capability is accepted in a header only, never in a URL or on disk.
type remoteBrowser struct {
	mu        sync.Mutex
	assistant *JumpServerLoginAssistant
	cmd       *exec.Cmd
	closed    bool
}

func (b *remoteBrowser) close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.closeLocked()
}

func (b *remoteBrowser) closeLocked() {
	if b.closed {
		return
	}
	b.closed = true
	if b.cmd != nil && b.cmd.Process != nil {
		_ = b.cmd.Process.Kill()
		_ = b.cmd.Wait()
	}
	if b.assistant != nil {
		_ = os.RemoveAll(b.assistant.profileDir)
	}
}

func (s *Server) handleRemoteLogin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.Path == "/api/remote-login/mode" && r.Method == http.MethodGet {
		mode := "legacy_bridge"
		if s.cfg.RemoteLoginEnabled {
			mode = "remote_browser"
		}
		if s.cfg.BrowserExtensionEnabled {
			mode = "browser_extension"
		}
		writeJSON(w, 200, map[string]any{"enabled": s.cfg.RemoteLoginEnabled, "mode": mode, "session_required": s.cfg.userSessionRequired(), "templates_writable": s.cfg.templatesWritable(), "login_url": strings.TrimRight(s.cfg.JumpServerBaseURL, "/") + "/core/auth/login/"})
		return
	}
	if !s.cfg.RemoteLoginEnabled {
		writeError(w, 404, "remote login is disabled")
		return
	}
	// TLS may terminate at a same-host reverse proxy. Forwarded headers alone
	// never authorize cleartext requests from a remote peer.
	if r.TLS == nil && !isLoopbackRemoteAddr(r.RemoteAddr) && !s.cfg.RemoteLoginAllowInsecureHTTP {
		writeError(w, 426, "HTTPS or a loopback TLS reverse proxy is required")
		return
	}
	action := strings.TrimPrefix(r.URL.Path, "/api/remote-login/")
	if action == "session" && r.Header.Get("X-AIOPS-Session") != "" && r.Header.Get("X-AIOPS-Login") == "" {
		token := r.Header.Get("X-AIOPS-Session")
		session := s.bridgeSession(token)
		if session == nil {
			writeError(w, 401, "session expired")
			return
		}
		if r.Method == http.MethodDelete {
			s.bridgeMu.Lock()
			delete(s.bridgeSessions, token)
			s.bridgeMu.Unlock()
			w.WriteHeader(204)
			return
		}
		if r.Method == http.MethodGet {
			user, err := session.server.jumpserver.Profile()
			if err != nil {
				writeError(w, 401, "JumpServer session expired")
				return
			}
			writeJSON(w, 200, map[string]any{"user": user, "expires_at": session.expiresAt})
			return
		}
		writeError(w, 405, "method not allowed")
		return
	}
	if action == "sessions" && r.Method == http.MethodPost {
		s.startRemoteBrowser(w, r)
		return
	}
	token := r.Header.Get("X-AIOPS-Login")
	s.remoteMu.Lock()
	b := s.remoteBrowsers[token]
	s.remoteMu.Unlock()
	if b == nil {
		writeError(w, 401, "login window expired; open a new login window")
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		writeError(w, 401, "login window is closed")
		return
	}
	switch {
	case action == "session" && r.Method == http.MethodDelete:
		b.closeLocked()
		w.WriteHeader(204)
	case action == "frame" && r.Method == http.MethodGet:
		result, err := b.call("Page.captureScreenshot", map[string]any{"format": "jpeg", "quality": 75})
		var frame struct {
			Data string `json:"data"`
		}
		if err != nil || json.Unmarshal(result, &frame) != nil {
			writeError(w, 502, "unable to read login screen; keep login on the configured JumpServer site")
			return
		}
		data, err := base64.StdEncoding.DecodeString(frame.Data)
		if err != nil {
			writeError(w, 502, "invalid login screen")
			return
		}
		w.Header().Set("Content-Type", "image/jpeg")
		_, _ = w.Write(data)
	case action == "input" && r.Method == http.MethodPost:
		var input remoteInput
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
		dec.DisallowUnknownFields()
		if dec.Decode(&input) != nil {
			writeError(w, 400, "invalid input")
			return
		}
		method, params, err := input.command()
		if err != nil {
			writeError(w, 400, err.Error())
			return
		}
		if _, err = b.call(method, params); err != nil {
			writeError(w, 502, "login input failed")
			return
		}
		w.WriteHeader(204)
	case action == "sync" && r.Method == http.MethodPost:
		cookie, _, err := b.assistant.readJumpServerCookies()
		if err != nil {
			writeError(w, 401, "complete JumpServer login before synchronizing")
			return
		}
		result, err := s.createUserSession(cookie)
		if err != nil {
			writeError(w, 401, err.Error())
			return
		}
		b.closeLocked()
		writeJSON(w, 200, result)
	default:
		writeError(w, 405, "method or operation not allowed")
	}
}

func (s *Server) startRemoteBrowser(w http.ResponseWriter, r *http.Request) {
	s.remoteMu.Lock()
	defer s.remoteMu.Unlock()
	if s.remoteBrowsers == nil {
		s.remoteBrowsers = make(map[string]*remoteBrowser)
	}
	if len(s.remoteBrowsers) >= 16 {
		writeError(w, 429, "too many login windows; retry after existing windows expire")
		return
	}
	browser, err := findLoginBrowser()
	if err != nil {
		writeError(w, 503, "install Chrome or Chromium on the console server")
		return
	}
	token, err := newBrowserToken()
	if err != nil {
		writeError(w, 500, "unable to allocate login window")
		return
	}
	// Temporary profiles are exclusively created by this operation.
	dir, err := os.MkdirTemp("", "aiops-remote-login-")
	if err != nil {
		writeError(w, 500, "unable to allocate login profile")
		return
	}
	a := NewJumpServerLoginAssistant(s.cfg, nil)
	a.profileDir = dir
	b := &remoteBrowser{assistant: a}
	port, err := availableLoopbackPort()
	if err != nil {
		b.close()
		writeError(w, 500, "unable to allocate browser port")
		return
	}
	a.port = port
	b.cmd = exec.Command(browser, "--headless=new", "--disable-gpu", "--disable-dev-shm-usage", "--no-first-run", "--no-default-browser-check", "--remote-debugging-address=127.0.0.1", fmt.Sprintf("--remote-debugging-port=%d", port), "--user-data-dir="+dir, "--window-size=1100,800", a.loginURL())
	if err = b.cmd.Start(); err != nil {
		b.close()
		writeError(w, 503, "unable to start login browser")
		return
	}
	if !a.waitChromeDebug(12 * time.Second) {
		b.close()
		writeError(w, 503, "login browser failed to start; check Chromium sandbox support")
		return
	}
	a.started = true
	if _, err = b.call("Emulation.setDeviceMetricsOverride", map[string]any{"width": 1100, "height": 800, "deviceScaleFactor": 1, "mobile": false}); err != nil {
		b.close()
		writeError(w, 502, "JumpServer login page is unavailable")
		return
	}
	s.remoteBrowsers[token] = b
	time.AfterFunc(5*time.Minute, func() { b.close(); s.remoteMu.Lock(); delete(s.remoteBrowsers, token); s.remoteMu.Unlock() })
	writeJSON(w, 201, map[string]any{"login_token": token, "width": 1100, "height": 800, "expires_in": 300})
}

func (b *remoteBrowser) call(method string, params map[string]any) (json.RawMessage, error) {
	ws, err := b.assistant.pageWebSocketURL()
	if err != nil {
		return nil, err
	}
	conn, err := dialSimpleWebSocketWithProtocols(ws, http.Header{}, nil)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	raw, _ := json.Marshal(map[string]any{"id": 1, "method": method, "params": params})
	if err = conn.WriteText(raw); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		_, data, err := conn.ReadMessage(deadline)
		if err != nil {
			return nil, err
		}
		var response struct {
			ID     int             `json:"id"`
			Result json.RawMessage `json:"result"`
			Error  json.RawMessage `json:"error"`
		}
		if json.Unmarshal(data, &response) != nil || response.ID != 1 {
			continue
		}
		if len(response.Error) > 0 {
			return nil, errors.New("browser command failed")
		}
		return response.Result, nil
	}
	return nil, errors.New("browser command timed out")
}

type remoteInput struct {
	Type string `json:"type"`
	X    int    `json:"x"`
	Y    int    `json:"y"`
	Text string `json:"text"`
	Key  string `json:"key"`
}

func (i remoteInput) command() (string, map[string]any, error) {
	switch i.Type {
	case "mousePressed", "mouseReleased":
		if i.X < 0 || i.X >= 1100 || i.Y < 0 || i.Y >= 800 {
			break
		}
		return "Input.dispatchMouseEvent", map[string]any{"type": i.Type, "x": i.X, "y": i.Y, "button": "left", "clickCount": 1}, nil
	case "text":
		if len(i.Text) == 0 || len(i.Text) > 4096 {
			break
		}
		return "Input.insertText", map[string]any{"text": i.Text}, nil
	case "keyDown", "keyUp":
		keys := map[string]int{"Enter": 13, "Tab": 9, "Backspace": 8, "Delete": 46, "ArrowLeft": 37, "ArrowUp": 38, "ArrowRight": 39, "ArrowDown": 40, "Escape": 27}
		if code, ok := keys[i.Key]; ok {
			return "Input.dispatchKeyEvent", map[string]any{"type": i.Type, "key": i.Key, "windowsVirtualKeyCode": code}, nil
		}
	}
	return "", nil, errors.New("input is outside the login allowlist")
}
