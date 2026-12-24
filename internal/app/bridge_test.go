package app

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestBridgeChallengeRequiresEnabledAdminAndDoesNotExposeSecretInURL(t *testing.T) {
	server := &Server{cfg: Config{WebAdminToken: "admin", BridgeEnabled: true, JumpServerBaseURL: "https://jump.example.test"}}
	req := httptest.NewRequest(http.MethodPost, "/api/jumpserver-login/bridge/sessions", strings.NewReader(`{}`))
	req.Header.Set("X-AIOPS-Token", "admin")
	req.Header.Set("Origin", "https://console.example.test")
	rr := httptest.NewRecorder()
	server.Routes().ServeHTTP(rr, req)
	if rr.Code != http.StatusCreated {
		t.Fatalf("challenge status = %d: %s", rr.Code, rr.Body.String())
	}
	var got struct {
		BridgeID     string    `json:"bridge_id"`
		BridgeSecret string    `json:"bridge_secret"`
		ExpiresAt    time.Time `json:"expires_at"`
		UploadURL    string    `json:"upload_url"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.BridgeID == "" || got.BridgeSecret == "" || got.UploadURL != "/api/jumpserver-login/bridge/sessions/"+got.BridgeID+"/cookie" {
		t.Fatalf("invalid challenge response: %#v", got)
	}
	if strings.Contains(got.UploadURL, got.BridgeSecret) || !got.ExpiresAt.After(time.Now()) {
		t.Fatalf("challenge leaked secret or expiry is invalid: %#v", got)
	}
}

func TestBridgeUploadRejectsInsecureHTTPUnlessExplicitlyAllowed(t *testing.T) {
	server := &Server{cfg: Config{BridgeEnabled: true}}
	server.bridgeChallenges = map[string]*bridgeChallenge{"id": {secretHash: hashBridgeSecret("secret"), expiresAt: time.Now().Add(time.Minute)}}
	req := httptest.NewRequest(http.MethodPost, "/api/jumpserver-login/bridge/sessions/id/cookie", strings.NewReader(`{"cookie":"session=x"}`))
	req.Header.Set("Authorization", "Bridge secret")
	rr := httptest.NewRecorder()
	server.Routes().ServeHTTP(rr, req)
	if rr.Code != http.StatusUpgradeRequired {
		t.Fatalf("insecure upload status = %d: %s", rr.Code, rr.Body.String())
	}
}

func TestBridgeUploadPassesTLSGateWhenInsecureHTTPAllowed(t *testing.T) {
	server := &Server{cfg: Config{BridgeEnabled: true, BridgeAllowInsecureHTTP: true, JumpServerBaseURL: "https://jump.example.test"}}
	server.bridgeChallenges = map[string]*bridgeChallenge{"id": {secretHash: hashBridgeSecret("secret"), expiresAt: time.Now().Add(time.Minute)}}
	req := httptest.NewRequest(http.MethodPost, "/api/jumpserver-login/bridge/sessions/id/cookie", strings.NewReader(`{"cookie":"session=x"}`))
	req.Header.Set("Authorization", "Bridge secret")
	rr := httptest.NewRecorder()
	server.Routes().ServeHTTP(rr, req)
	// The TLS gate must pass; session creation then fails because the
	// JumpServer host is unreachable in tests, yielding 401.
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("allowed insecure upload status = %d: %s", rr.Code, rr.Body.String())
	}
}
