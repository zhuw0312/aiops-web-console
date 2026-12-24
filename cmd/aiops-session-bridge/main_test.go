package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"aiops-web-console/internal/app"
)

func TestSchemeAllowed(t *testing.T) {
	cases := []struct {
		scheme    string
		insecure  bool
		wantAllow bool
	}{
		{"https", false, true},
		{"https", true, true},
		{"http", false, false},
		{"http", true, true},
		{"", false, false},
		{"", true, false},
		{"ftp", true, false},
	}
	for _, tc := range cases {
		if got := schemeAllowed(tc.scheme, tc.insecure); got != tc.wantAllow {
			t.Errorf("schemeAllowed(%q, %v) = %v, want %v", tc.scheme, tc.insecure, got, tc.wantAllow)
		}
	}
}

func TestCanonicalOriginRequiresHTTPSUnlessInsecureAllowed(t *testing.T) {
	if _, err := canonicalOrigin("http://192.0.2.216:18081", false); err == nil {
		t.Fatal("http console origin must be rejected by default")
	}
	origin, err := canonicalOrigin("http://192.0.2.216:18081", true)
	if err != nil || origin != "http://192.0.2.216:18081" {
		t.Fatalf("http console origin in insecure mode = %q, %v", origin, err)
	}
	origin, err = canonicalOrigin("https://Console.Example.Test", false)
	if err != nil || origin != "https://console.example.test" {
		t.Fatalf("https origin = %q, %v", origin, err)
	}
	for _, raw := range []string{"", "not-a-url", "https://example.test/path", "https://example.test/?x=1", "example.test"} {
		if _, err := canonicalOrigin(raw, true); err == nil {
			t.Fatalf("origin %q must be rejected even in insecure mode", raw)
		}
	}
}

func TestStartRejectsHTTPConsoleOriginByDefault(t *testing.T) {
	b := &bridge{}
	body := `{"jump_server_url":"https://js.example.test","console_origin":"http://192.0.2.216:18081"}`
	req := httptest.NewRequest(http.MethodPost, "/start", strings.NewReader(body))
	rr := httptest.NewRecorder()
	b.start(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("start with http console origin status = %d: %s", rr.Code, rr.Body.String())
	}
}

func TestStartRejectsHTTPJumpServerURLByDefault(t *testing.T) {
	b := &bridge{}
	body := `{"jump_server_url":"http://192.0.2.216:8080","console_origin":"https://console.example.test"}`
	req := httptest.NewRequest(http.MethodPost, "/start", strings.NewReader(body))
	rr := httptest.NewRecorder()
	b.start(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("start with http JumpServer URL status = %d: %s", rr.Code, rr.Body.String())
	}
}

func TestSyncRejectsHTTPUploadURLByDefault(t *testing.T) {
	b := &bridge{assistant: &app.JumpServerLoginAssistant{}}
	body := `{"upload_url":"http://192.0.2.216:18081/api/jumpserver-login/bridge/sessions/id/cookie","bridge_secret":"s"}`
	req := httptest.NewRequest(http.MethodPost, "/sync", strings.NewReader(body))
	rr := httptest.NewRecorder()
	b.sync(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("sync with http upload URL status = %d: %s", rr.Code, rr.Body.String())
	}
}

func TestSyncAllowsHTTPUploadURLInInsecureMode(t *testing.T) {
	b := &bridge{assistant: &app.JumpServerLoginAssistant{}, allowInsecure: true}
	body := `{"upload_url":"http://192.0.2.216:18081/api/jumpserver-login/bridge/sessions/id/cookie","bridge_secret":"s"}`
	req := httptest.NewRequest(http.MethodPost, "/sync", strings.NewReader(body))
	rr := httptest.NewRecorder()
	b.sync(rr, req)
	// The scheme check must pass; the zero-value assistant has no started login
	// browser, so the request fails later with 422 instead of 400.
	if rr.Code != http.StatusUnprocessableEntity {
		t.Fatalf("sync in insecure mode status = %d: %s", rr.Code, rr.Body.String())
	}
}

func TestSyncRequiresStartedAssistantBeforeURLValidation(t *testing.T) {
	b := &bridge{allowInsecure: true}
	body := `{"upload_url":"http://192.0.2.216:18081/api/jumpserver-login/bridge/sessions/id/cookie","bridge_secret":"s"}`
	req := httptest.NewRequest(http.MethodPost, "/sync", strings.NewReader(body))
	rr := httptest.NewRecorder()
	b.sync(rr, req)
	if rr.Code != http.StatusConflict {
		t.Fatalf("sync without started assistant status = %d: %s", rr.Code, rr.Body.String())
	}
}

func TestCORSRejectsMismatchedOrigin(t *testing.T) {
	b := &bridge{origin: "https://console.example.test"}
	handler := b.cors(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	req := httptest.NewRequest(http.MethodPost, "/sync", nil)
	req.Header.Set("Origin", "https://evil.example.test")
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("mismatched origin status = %d", rr.Code)
	}
	if allow := rr.Header().Get("Access-Control-Allow-Origin"); allow != "" {
		t.Fatalf("rejected origin was echoed in ACAO: %q", allow)
	}
}

func TestCORSAllowsBoundOriginAndHandlesPreflight(t *testing.T) {
	b := &bridge{origin: "http://192.0.2.216:18081", allowInsecure: true}
	handler := b.cors(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	req := httptest.NewRequest(http.MethodOptions, "/start", nil)
	req.Header.Set("Origin", "http://192.0.2.216:18081")
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("preflight status = %d", rr.Code)
	}
	if allow := rr.Header().Get("Access-Control-Allow-Origin"); allow != "http://192.0.2.216:18081" {
		t.Fatalf("ACAO = %q", allow)
	}
}
