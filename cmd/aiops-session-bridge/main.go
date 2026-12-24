package main

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"aiops-web-console/internal/app"
)

const listenAddr = "127.0.0.1:19224"

var allowInsecureHTTP = flag.Bool("allow-insecure-http", false, "LAN test only: also accept http:// console origins, JumpServer URLs and upload URLs; never use in production")

type bridge struct {
	mu            syncMutex
	assistant     *app.JumpServerLoginAssistant
	origin        string
	jumpURL       string
	allowInsecure bool
}

// syncMutex keeps the daemon dependency-free while making start/sync one-at-a-time.
type syncMutex struct{ ch chan struct{} }

func (m *syncMutex) lock() {
	if m.ch == nil {
		m.ch = make(chan struct{}, 1)
	}
	m.ch <- struct{}{}
}
func (m *syncMutex) unlock() { <-m.ch }

func main() {
	log.SetFlags(0)
	flag.Parse()
	b := &bridge{mu: syncMutex{ch: make(chan struct{}, 1)}, allowInsecure: *allowInsecureHTTP}
	if b.allowInsecure {
		log.Printf("WARNING: -allow-insecure-http is enabled; console origins, JumpServer URLs and upload URLs over plain HTTP are accepted. LAN test use only.")
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/start", b.start)
	mux.HandleFunc("/sync", b.sync)
	httpServer := &http.Server{
		Addr:              listenAddr,
		Handler:           b.cors(mux),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 16,
	}
	log.Printf("aiops-session-bridge listening on http://%s", listenAddr)
	if err := httpServer.ListenAndServe(); err != nil {
		log.Fatal(err)
	}
}

func (b *bridge) start(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		JumpServerURL string `json:"jump_server_url"`
		ConsoleOrigin string `json:"console_origin"`
	}
	if err := decode(r, &req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	parsed, err := url.Parse(strings.TrimSpace(req.JumpServerURL))
	if err != nil || !schemeAllowed(parsed.Scheme, b.allowInsecure) || parsed.Hostname() == "" {
		http.Error(w, "JumpServer URL must use HTTPS unless -allow-insecure-http is set", http.StatusBadRequest)
		return
	}
	origin, err := canonicalOrigin(req.ConsoleOrigin, b.allowInsecure)
	if err != nil {
		http.Error(w, "console origin is invalid", http.StatusBadRequest)
		return
	}
	b.mu.lock()
	defer b.mu.unlock()
	b.origin, b.jumpURL = origin, strings.TrimRight(req.JumpServerURL, "/")
	b.assistant = app.NewJumpServerLoginAssistant(app.Config{JumpServerBaseURL: b.jumpURL, DataDir: "bridge-data"}, nil)
	status, err := b.assistant.Start()
	if err != nil {
		http.Error(w, "unable to start login browser", http.StatusBadGateway)
		return
	}
	writeJSON(w, status)
}

func (b *bridge) sync(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		UploadURL    string `json:"upload_url"`
		BridgeSecret string `json:"bridge_secret"`
	}
	if err := decode(r, &req); err != nil || strings.TrimSpace(req.UploadURL) == "" || strings.TrimSpace(req.BridgeSecret) == "" {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	b.mu.lock()
	defer b.mu.unlock()
	if b.assistant == nil {
		http.Error(w, "login browser is not started", http.StatusConflict)
		return
	}
	endpoint, err := url.Parse(req.UploadURL)
	if err != nil || !schemeAllowed(endpoint.Scheme, b.allowInsecure) || endpoint.Hostname() == "" || endpoint.RawQuery != "" {
		http.Error(w, "upload URL must be HTTPS without query unless -allow-insecure-http is set", http.StatusBadRequest)
		return
	}
	cookie, err := b.assistant.ReadCookieHeader()
	if err != nil {
		http.Error(w, "JumpServer login is not ready", http.StatusUnprocessableEntity)
		return
	}
	body, _ := json.Marshal(map[string]string{"cookie": cookie})
	uploadReq, _ := http.NewRequest(http.MethodPost, endpoint.String(), strings.NewReader(string(body)))
	uploadReq.Header.Set("Authorization", "Bridge "+req.BridgeSecret)
	uploadReq.Header.Set("Content-Type", "application/json")
	client := &http.Client{
		Timeout:   30 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}},
	}
	resp, err := client.Do(uploadReq)
	if err != nil {
		http.Error(w, "bridge upload failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(data)
}

func (b *bridge) cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := strings.TrimSpace(r.Header.Get("Origin"))
		b.mu.lock()
		allowed := origin != "" && (b.origin == "" && r.URL.Path == "/start" || origin == b.origin)
		b.mu.unlock()
		if !allowed {
			http.Error(w, "origin is not allowed", http.StatusForbidden)
			return
		}
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Set("Vary", "Origin")
		if r.Method == http.MethodOptions {
			w.Header().Set("Access-Control-Allow-Methods", "POST, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func decode(r *http.Request, v any) error {
	return json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(v)
}
func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
func schemeAllowed(scheme string, allowInsecure bool) bool {
	return scheme == "https" || (allowInsecure && scheme == "http")
}

func canonicalOrigin(raw string, allowInsecure bool) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || !schemeAllowed(u.Scheme, allowInsecure) || u.Hostname() == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("invalid origin")
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host), nil
}
