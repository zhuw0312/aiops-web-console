package app

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const bridgeChallengeTTL = 5 * time.Minute
const bridgeSessionTTL = 8 * time.Hour
const bridgeProfileCacheTTL = 20 * time.Second
const bridgeSessionDirMaxAge = 7 * 24 * time.Hour

type bridgeChallenge struct {
	secretHash [sha256.Size]byte
	expiresAt  time.Time
}

type bridgeSession struct {
	server            *Server
	expiresAt         time.Time
	partition         string
	profileMu         sync.Mutex
	profileVerifiedAt time.Time
	profileUser       JumpServerUser
}

func (bs *bridgeSession) verifyProfile(forceLive bool) (JumpServerUser, error) {
	bs.profileMu.Lock()
	defer bs.profileMu.Unlock()
	if !forceLive && !bs.profileVerifiedAt.IsZero() && time.Since(bs.profileVerifiedAt) < bridgeProfileCacheTTL {
		return bs.profileUser, nil
	}
	user, err := bs.server.jumpserver.Profile()
	if err != nil {
		bs.profileVerifiedAt = time.Time{}
		return JumpServerUser{}, err
	}
	bs.profileUser = user
	bs.profileVerifiedAt = time.Now()
	return user, nil
}

type bridgeChallengeResponse struct {
	BridgeID     string    `json:"bridge_id"`
	BridgeSecret string    `json:"bridge_secret"`
	ExpiresAt    time.Time `json:"expires_at"`
	UploadURL    string    `json:"upload_url"`
}

func hashBridgeSecret(secret string) [sha256.Size]byte { return sha256.Sum256([]byte(secret)) }

func (s *Server) handleBridgeChallenge(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.BridgeEnabled {
		writeError(w, http.StatusNotFound, "client bridge is disabled")
		return
	}
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	id, err := newBrowserToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to create bridge challenge")
		return
	}
	secret, err := newBrowserToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to create bridge challenge")
		return
	}
	expires := time.Now().Add(bridgeChallengeTTL)
	s.bridgeMu.Lock()
	if s.bridgeChallenges == nil {
		s.bridgeChallenges = make(map[string]*bridgeChallenge)
	}
	for existingID, challenge := range s.bridgeChallenges {
		if time.Now().After(challenge.expiresAt) {
			delete(s.bridgeChallenges, existingID)
		}
	}
	if len(s.bridgeChallenges) >= 128 {
		s.bridgeMu.Unlock()
		writeError(w, http.StatusTooManyRequests, "too many pending login challenges")
		return
	}
	s.bridgeChallenges[id] = &bridgeChallenge{secretHash: hashBridgeSecret(secret), expiresAt: expires}
	s.bridgeMu.Unlock()
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, bridgeChallengeResponse{BridgeID: id, BridgeSecret: secret, ExpiresAt: expires, UploadURL: "/api/jumpserver-login/bridge/sessions/" + id + "/cookie"})
}

func (s *Server) handleBridgeUpload(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.BridgeEnabled {
		writeError(w, http.StatusNotFound, "client bridge is disabled")
		return
	}
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if r.TLS == nil && !s.cfg.BridgeAllowInsecureHTTP && !(s.cfg.BrowserExtensionEnabled && isLoopbackRemoteAddr(r.RemoteAddr)) {
		writeError(w, http.StatusUpgradeRequired, "bridge cookie upload requires HTTPS")
		return
	}
	id := ""
	pathParts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/jumpserver-login/bridge/sessions/"), "/")
	if len(pathParts) != 2 || pathParts[1] != "cookie" || pathParts[0] == "" {
		writeError(w, http.StatusNotFound, "bridge upload path is invalid")
		return
	}
	id = pathParts[0]
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if !strings.HasPrefix(auth, "Bridge ") {
		writeError(w, http.StatusUnauthorized, "bridge authorization is required")
		return
	}
	got := hashBridgeSecret(strings.TrimSpace(strings.TrimPrefix(auth, "Bridge ")))
	var challenge *bridgeChallenge
	s.bridgeMu.Lock()
	challenge = s.bridgeChallenges[id]
	if challenge != nil && subtle.ConstantTimeCompare(got[:], challenge.secretHash[:]) == 1 {
		delete(s.bridgeChallenges, id)
	}
	s.bridgeMu.Unlock()
	if challenge == nil || !time.Now().Before(challenge.expiresAt) {
		writeError(w, http.StatusUnauthorized, "bridge challenge is invalid or expired")
		return
	}
	if subtle.ConstantTimeCompare(got[:], challenge.secretHash[:]) != 1 {
		writeError(w, http.StatusUnauthorized, "bridge authorization is invalid")
		return
	}
	var payload struct {
		Cookie string `json:"cookie"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024))
	if err := decoder.Decode(&payload); err != nil || !validCookieHeader(payload.Cookie) {
		writeError(w, http.StatusBadRequest, "bridge cookie body is invalid")
		return
	}
	result, err := s.createUserSession(payload.Cookie)
	if err != nil {
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) createUserSession(cookie string) (map[string]any, error) {
	jar, err := cookieJarFromHeader(s.cfg.JumpServerBaseURL, cookie)
	if err != nil {
		return nil, errors.New("bridge cookie is invalid")
	}
	client := NewSessionJumpServerClient(s.cfg, jar, "")
	profile, err := client.Profile()
	if err != nil {
		return nil, errors.New("JumpServer session could not be verified")
	}
	client = NewSessionJumpServerClient(s.cfg, jar, profile.ID)
	sessionToken, err := newBrowserToken()
	if err != nil {
		return nil, errors.New("unable to create bridge session")
	}
	executor, err := NewWebTerminalExecutor(s.cfg, client)
	if err != nil {
		return nil, errors.New("unable to create bridge executor")
	}
	partition := hashSessionPartition(sessionToken)
	taskStore, err := NewTaskStore(s.cfg.DataDir + "/bridge-sessions/" + partition)
	if err != nil {
		return nil, errors.New("unable to create bridge task store")
	}
	history, err := newDeploymentHistory(s.cfg.DataDir, s.cfg.JumpServerBaseURL, profile.ID)
	if err != nil {
		return nil, fmt.Errorf("unable to create deployment history: %w", err)
	}
	taskStore.history = history
	lease := &remoteSession{}
	facade := &Server{
		cfg: s.cfg, store: taskStore, webTerm: executor, jumpserver: client,
		templates: s.templates, audit: s.audit, actor: profile.Username,
		staticDir: s.staticDir, taskLease: lease,
		browserRuns: make(map[string]*browserExecution), browserPrepared: make(map[string]Task),
		activeConsulRegistrations: make(map[string]string),
	}
	now := time.Now()
	s.bridgeMu.Lock()
	if s.bridgeSessions == nil {
		s.bridgeSessions = make(map[string]*bridgeSession)
	}
	s.bridgeSessions[sessionToken] = &bridgeSession{
		server:            facade,
		expiresAt:         now.Add(bridgeSessionTTL),
		partition:         partition,
		profileVerifiedAt: now,
		profileUser:       profile,
	}
	s.bridgeMu.Unlock()
	time.AfterFunc(bridgeSessionTTL, func() { s.bridgeMu.Lock(); delete(s.bridgeSessions, sessionToken); s.bridgeMu.Unlock() })
	return map[string]any{"session_token": sessionToken, "user": map[string]string{"id": profile.ID, "username": profile.Username}, "expires_at": now.Add(bridgeSessionTTL)}, nil
}

func (s *Server) handleUserSession(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	token := r.Header.Get("X-AIOPS-Session")
	session := s.bridgeSession(token)
	if session == nil {
		writeError(w, http.StatusUnauthorized, "session expired; log in again")
		return
	}
	switch r.Method {
	case http.MethodDelete:
		s.bridgeMu.Lock()
		delete(s.bridgeSessions, token)
		s.bridgeMu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	case http.MethodGet:
		user, err := session.verifyProfile(true)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "JumpServer session expired; log in again")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"user": user, "expires_at": session.expiresAt})
	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func cookieJarFromHeader(baseURL, header string) (http.CookieJar, error) {
	parts := strings.Split(header, ";")
	cookies := make([]*http.Cookie, 0, len(parts))
	for _, part := range parts {
		pair := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(pair) != 2 || strings.TrimSpace(pair[0]) == "" || strings.TrimSpace(pair[1]) == "" {
			return nil, errors.New("invalid cookie")
		}
		cookies = append(cookies, &http.Cookie{Name: strings.TrimSpace(pair[0]), Value: strings.TrimSpace(pair[1]), Path: "/"})
	}
	return NewSessionCookieJar(baseURL, cookies)
}

func (s *Server) bridgeSession(token string) *bridgeSession {
	s.bridgeMu.Lock()
	defer s.bridgeMu.Unlock()
	session := s.bridgeSessions[token]
	if session == nil || !time.Now().Before(session.expiresAt) {
		if session != nil {
			delete(s.bridgeSessions, token)
		}
		return nil
	}
	return session
}

func hashSessionPartition(token string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(token)))
}

func (s *Server) bridgeSessionCleaner() {
	s.cleanupExpiredBridgeSessions(bridgeSessionDirMaxAge)
	ticker := time.NewTicker(12 * time.Hour)
	defer ticker.Stop()
	for range ticker.C {
		s.cleanupExpiredBridgeSessions(bridgeSessionDirMaxAge)
	}
}

func (s *Server) cleanupExpiredBridgeSessions(maxAge time.Duration) int {
	if strings.TrimSpace(s.cfg.DataDir) == "" || maxAge <= 0 {
		return 0
	}
	root := filepath.Join(s.cfg.DataDir, "bridge-sessions")
	entries, err := os.ReadDir(root)
	if err != nil {
		return 0
	}
	active := make(map[string]bool)
	s.bridgeMu.Lock()
	for _, session := range s.bridgeSessions {
		if session != nil && session.partition != "" && time.Now().Before(session.expiresAt) {
			active[session.partition] = true
		}
	}
	s.bridgeMu.Unlock()

	cutoff := time.Now().Add(-maxAge)
	removed := 0
	for _, entry := range entries {
		if !entry.IsDir() || active[entry.Name()] {
			continue
		}
		dirPath := filepath.Join(root, entry.Name())
		latest := latestDirModTime(dirPath)
		if !latest.IsZero() && latest.Before(cutoff) {
			if err := os.RemoveAll(dirPath); err == nil {
				removed++
			}
		}
	}
	return removed
}

func latestDirModTime(dir string) time.Time {
	var latest time.Time
	_ = filepath.WalkDir(dir, func(_ string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		info, statErr := d.Info()
		if statErr == nil && info.ModTime().After(latest) {
			latest = info.ModTime()
		}
		return nil
	})
	return latest
}
