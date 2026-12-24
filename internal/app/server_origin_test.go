package app

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestBrowserConfigIsAuthenticatedMinimalAndNotCached(t *testing.T) {
	t.Skip("remote browser config route removed")
	server := &Server{cfg: Config{
		WebAdminToken:       "secret",
		JumpServerBaseURL:   "https://Jump.Example.Test:443/",
		JumpServerKeyID:     "must-not-leak",
		JumpServerSecret:    "must-not-leak",
		JumpServerWebCookie: "must-not-leak",
	}}

	unauthorized := httptest.NewRecorder()
	server.Routes().ServeHTTP(unauthorized, httptest.NewRequest(http.MethodGet, "/api/browser-config", nil))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("missing admin token got %d", unauthorized.Code)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/browser-config", nil)
	req.Header.Set("X-AIOPS-Token", "secret")
	rr := httptest.NewRecorder()
	server.Routes().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("browser config got %d: %s", rr.Code, rr.Body.String())
	}
	if rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("browser config cache policy = %q", rr.Header().Get("Cache-Control"))
	}
	var got map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got["jumpserver_origin"] != "https://jump.example.test" || got["console_path"] != "/aiops/" {
		t.Fatalf("unexpected browser config allowlist: %#v", got)
	}
	if strings.Contains(rr.Body.String(), "must-not-leak") {
		t.Fatalf("browser config leaked credentials: %s", rr.Body.String())
	}
}

func TestBrowserConfigFailsClosedForInvalidJumpServerURL(t *testing.T) {
	t.Skip("remote browser config route removed")
	for _, raw := range []string{"", "://bad", "https://jump.example.test/path", "https://jump.example.test/?token=bad"} {
		t.Run(raw, func(t *testing.T) {
			server := &Server{cfg: Config{WebAdminToken: "secret", JumpServerBaseURL: raw}}
			req := httptest.NewRequest(http.MethodGet, "/api/browser-config", nil)
			req.Header.Set("X-AIOPS-Token", "secret")
			rr := httptest.NewRecorder()
			server.Routes().ServeHTTP(rr, req)
			if rr.Code != http.StatusServiceUnavailable {
				t.Fatalf("invalid config %q got %d: %s", raw, rr.Code, rr.Body.String())
			}
		})
	}
}

func TestBrowserTaskCreationRequiresExactJumpServerOriginBeforeRemoteRequests(t *testing.T) {
	remoteRequests := 0
	jump := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		remoteRequests++
		http.Error(w, "unexpected", http.StatusInternalServerError)
	}))
	defer jump.Close()
	store, err := NewTaskStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{WebAdminToken: "secret", JumpServerBaseURL: jump.URL}
	server := &Server{cfg: cfg, store: store, jumpserver: NewJumpServerClient(cfg), browserRuns: map[string]*browserExecution{}}
	bodies := []string{`{"action":"nginx_status","target_ip":"192.0.2.10","execution_mode":"browser","params":{}}`}
	origins := []string{"", "null", "https://wrong.example.test", jump.URL + ":444"}
	for _, body := range bodies {
		for _, origin := range origins {
			req := httptest.NewRequest(http.MethodPost, "/api/tasks", strings.NewReader(body))
			req.Header.Set("X-AIOPS-Token", "secret")
			if origin != "" {
				req.Header.Set("Origin", origin)
			}
			rr := httptest.NewRecorder()
			server.Routes().ServeHTTP(rr, req)
			if rr.Code != http.StatusForbidden {
				t.Fatalf("origin %q got %d: %s", origin, rr.Code, rr.Body.String())
			}
		}
	}
	if remoteRequests != 0 {
		t.Fatalf("wrong-origin task creation made %d JumpServer requests", remoteRequests)
	}
	tasks, err := store.List()
	if err != nil || len(tasks) != 0 {
		t.Fatalf("wrong-origin task creation persisted tasks: %#v, %v", tasks, err)
	}
}

func TestBrowserClaimAndProbeRequireOriginBeforeTokenRequests(t *testing.T) {
	remoteRequests := 0
	jump := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		remoteRequests++
		http.Error(w, "unexpected", http.StatusInternalServerError)
	}))
	defer jump.Close()
	store, err := NewTaskStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Minute)
	task := Task{ID: "origin-task", Action: "nginx_status", ExecutionMode: "browser", Status: "queued", BrowserDeadline: &deadline, Targets: []Target{{TargetIP: "192.0.2.10", AssetID: "asset", Account: "root"}}}
	if err := store.Save(task); err != nil {
		t.Fatal(err)
	}
	cfg := Config{WebAdminToken: "secret", JumpServerBaseURL: jump.URL}
	server := &Server{cfg: cfg, store: store, jumpserver: NewJumpServerClient(cfg), browserRuns: map[string]*browserExecution{}, browserPrepared: map[string]Task{}}
	for _, endpoint := range []string{"/api/tasks/origin-task/browser/claim", "/api/tasks/origin-task/browser/probe"} {
		req := httptest.NewRequest(http.MethodPost, endpoint, strings.NewReader(`{}`))
		req.Header.Set("X-AIOPS-Token", "secret")
		req.Header.Set("Origin", "https://wrong.example.test")
		rr := httptest.NewRecorder()
		server.Routes().ServeHTTP(rr, req)
		if rr.Code != http.StatusForbidden {
			t.Fatalf("%s got %d: %s", endpoint, rr.Code, rr.Body.String())
		}
	}
	if remoteRequests != 0 {
		t.Fatalf("wrong-origin claim/probe made %d JumpServer requests", remoteRequests)
	}
}

func TestBrowserOriginRequiresSchemeHostAndExactPort(t *testing.T) {
	server := &Server{cfg: Config{JumpServerBaseURL: "https://Jump.Example.Test:8443/"}}
	for _, test := range []struct {
		origin string
		want   bool
	}{
		{origin: "https://jump.example.test:8443", want: true},
		{origin: "HTTPS://JUMP.EXAMPLE.TEST:8443", want: true},
		{origin: "http://jump.example.test:8443"},
		{origin: "https://jump.example.test"},
		{origin: "https://jump.example.test:443"},
		{origin: "null"},
		{origin: ""},
	} {
		req := httptest.NewRequest(http.MethodPost, "/api/tasks/id/browser/claim", nil)
		if test.origin != "" {
			req.Header.Set("Origin", test.origin)
		}
		if got := server.browserOriginAllowed(req); got != test.want {
			t.Fatalf("browserOriginAllowed(%q) = %t, want %t", test.origin, got, test.want)
		}
	}
}
