package app

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSecurityHeadersHardened(t *testing.T) {
	server := &Server{cfg: Config{WebAdminToken: "secret"}}
	req := httptest.NewRequest(http.MethodGet, "/api/actions", nil)
	req.TLS = &tls.ConnectionState{}
	rr := httptest.NewRecorder()
	server.Routes().ServeHTTP(rr, req)

	wantHeaders := map[string]string{
		"X-Content-Type-Options":            "nosniff",
		"X-Frame-Options":                   "DENY",
		"Referrer-Policy":                   "no-referrer",
		"Cross-Origin-Opener-Policy":        "same-origin",
		"Cross-Origin-Resource-Policy":      "same-origin",
		"X-Permitted-Cross-Domain-Policies": "none",
		"X-Robots-Tag":                      "noindex, nofollow, noarchive",
		"Strict-Transport-Security":         "max-age=31536000; includeSubDomains",
		"Cache-Control":                     "no-store",
		"Pragma":                            "no-cache",
	}
	for key, want := range wantHeaders {
		if got := rr.Header().Get(key); got != want {
			t.Fatalf("header %s = %q, want %q", key, got, want)
		}
	}
	if !strings.Contains(rr.Header().Get("Permissions-Policy"), "camera=()") {
		t.Fatalf("missing Permissions-Policy header: %q", rr.Header().Get("Permissions-Policy"))
	}
	csp := rr.Header().Get("Content-Security-Policy")
	for _, token := range []string{"object-src 'none'", "form-action 'self'", "frame-ancestors 'none'"} {
		if !strings.Contains(csp, token) {
			t.Fatalf("CSP missing %q: %q", token, csp)
		}
	}
}

func TestConsolePathHidesRootLoginEntry(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("<html>console</html>"), 0600); err != nil {
		t.Fatal(err)
	}
	server := &Server{
		cfg:       Config{WebAdminToken: "secret", ConsolePath: "/ops-portal-x9k2"},
		staticDir: dir,
	}
	handler := server.Routes()

	for _, hiddenPath := range []string{"/", "/login", "/admin"} {
		req := httptest.NewRequest(http.MethodGet, hiddenPath, nil)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusNotFound {
			t.Fatalf("GET %s = %d, want 404 when console_path is set", hiddenPath, rr.Code)
		}
	}

	for _, allowedPath := range []string{"/ops-portal-x9k2", "/ops-portal-x9k2/"} {
		req := httptest.NewRequest(http.MethodGet, allowedPath, nil)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", allowedPath, rr.Code)
		}
		if !strings.Contains(rr.Body.String(), "console") {
			t.Fatalf("GET %s unexpected body: %q", allowedPath, rr.Body.String())
		}
	}
}

func TestNormalizeConsolePathValidation(t *testing.T) {
	valid := map[string]string{
		"":                  "",
		"/":                 "",
		"/ops-secret":       "/ops-secret",
		"/ops-secret/":      "/ops-secret",
		"/team/ops-console": "/team/ops-console",
	}
	for input, want := range valid {
		got, err := normalizeConsolePath(input)
		if err != nil || got != want {
			t.Fatalf("normalizeConsolePath(%q) = (%q, %v), want (%q, nil)", input, got, err, want)
		}
	}
	for _, invalid := range []string{"ops-secret", "/api", "/api/v1", "/robots.txt", "/../etc", "/a//b", "/a?b=1"} {
		if _, err := normalizeConsolePath(invalid); err == nil {
			t.Fatalf("expected error for invalid console_path %q", invalid)
		}
	}
}

func TestAllowedCIDRsRestrictsAccess(t *testing.T) {
	nets, err := parseAllowedCIDRs([]string{"192.0.2.0/24", "127.0.0.1"})
	if err != nil {
		t.Fatalf("parseAllowedCIDRs failed: %v", err)
	}
	server := &Server{
		cfg:         Config{WebAdminToken: "secret"},
		allowedNets: nets,
	}
	handler := server.Routes()

	blocked := httptest.NewRequest(http.MethodGet, "/robots.txt", nil)
	blocked.RemoteAddr = "198.51.100.7:54321"
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, blocked)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("unlisted IP got %d, want 403", rr.Code)
	}

	allowed := httptest.NewRequest(http.MethodGet, "/robots.txt", nil)
	allowed.RemoteAddr = "192.0.2.55:54321"
	rr = httptest.NewRecorder()
	handler.ServeHTTP(rr, allowed)
	if rr.Code != http.StatusOK {
		t.Fatalf("allowed IP got %d, want 200", rr.Code)
	}
}

func TestDisallowedMethodsRejected(t *testing.T) {
	server := &Server{cfg: Config{WebAdminToken: "secret"}}
	handler := server.Routes()
	for _, method := range []string{http.MethodTrace, http.MethodOptions, http.MethodPatch} {
		req := httptest.NewRequest(method, "/", nil)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s / got %d, want 405", method, rr.Code)
		}
	}
}

func TestRobotsTxtDisallowsIndexing(t *testing.T) {
	server := &Server{cfg: Config{WebAdminToken: "secret"}}
	req := httptest.NewRequest(http.MethodGet, "/robots.txt", nil)
	rr := httptest.NewRecorder()
	server.Routes().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /robots.txt got %d, want 200", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), "Disallow: /") {
		t.Fatalf("unexpected robots.txt body: %q", rr.Body.String())
	}
}

func TestAuthRateLimiterBlocksBruteForce(t *testing.T) {
	server := &Server{
		cfg:         Config{WebAdminToken: "secret"},
		authLimiter: newAuthRateLimiter(),
	}
	handler := server.Routes()

	for i := 0; i < authRateLimitMaxFailures; i++ {
		req := httptest.NewRequest(http.MethodGet, "/api/actions", nil)
		req.RemoteAddr = "192.0.2.88:12345"
		req.Header.Set("X-AIOPS-Token", "wrong")
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d got %d, want 401", i+1, rr.Code)
		}
	}

	// Next request from same IP must be rate-limited even with a valid token.
	req := httptest.NewRequest(http.MethodGet, "/api/actions", nil)
	req.RemoteAddr = "192.0.2.88:12346"
	req.Header.Set("X-AIOPS-Token", "secret")
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusTooManyRequests {
		t.Fatalf("rate-limited IP got %d, want 429", rr.Code)
	}
	if rr.Header().Get("Retry-After") == "" {
		t.Fatalf("expected Retry-After header on 429 response")
	}

	// A different IP is still allowed.
	other := httptest.NewRequest(http.MethodGet, "/api/actions", nil)
	other.RemoteAddr = "192.0.2.99:12345"
	other.Header.Set("X-AIOPS-Token", "secret")
	rr = httptest.NewRecorder()
	handler.ServeHTTP(rr, other)
	if rr.Code != http.StatusOK {
		t.Fatalf("other IP got %d, want 200", rr.Code)
	}
}
