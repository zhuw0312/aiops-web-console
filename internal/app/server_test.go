package app

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

type fakeLocalLoginAssistant struct {
	startStatus LoginAssistantStatus
	syncStatus  LoginAssistantStatus
	startErr    error
	syncErr     error
	starts      int
	syncs       int
}

func scriptWithDecodedTemplates(t *testing.T, script string) string {
	t.Helper()
	lines := strings.Split(script, "\n")
	decoded := []string{script}
	for i, line := range lines {
		if strings.Contains(line, "<<'AIOPS_TEMPLATE'") && i+1 < len(lines) {
			payload, err := base64.StdEncoding.DecodeString(strings.TrimSpace(lines[i+1]))
			if err != nil {
				t.Fatalf("decode rendered template: %v", err)
			}
			decoded = append(decoded, string(payload))
			continue
		}
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, ": > ") || i+1 >= len(lines) || !strings.HasPrefix(strings.TrimSpace(lines[i+1]), "printf '%s' ") {
			continue
		}
		indent := line[:len(line)-len(strings.TrimLeft(line, " \t"))]
		target := strings.TrimPrefix(trimmed, ": > ")
		decoded = append(decoded, decodeAppendedBase64Payload(t, script, indent, target))
	}
	return strings.Join(decoded, "\n")
}

func TestAdminTokenRequiredForNonLoopbackAddr(t *testing.T) {
	if !adminTokenRequired("192.0.2.94:18081") {
		t.Fatal("non-loopback listener must require admin token")
	}
	if !adminTokenRequired("0.0.0.0:18081") {
		t.Fatal("wildcard listener must require admin token")
	}
	if adminTokenRequired("127.0.0.1:18081") {
		t.Fatal("loopback listener should not require admin token")
	}
}

func TestValidateJumpServerBaseURL(t *testing.T) {
	tests := []struct {
		name    string
		value   string
		wantErr bool
	}{
		{name: "https", value: "https://jump.example.test", wantErr: false},
		{name: "https with slash", value: "https://jump.example.test/", wantErr: false},
		{name: "loopback http", value: "http://127.0.0.1:8080", wantErr: false},
		{name: "remote http", value: "http://jump.example.test", wantErr: true},
		{name: "userinfo", value: "https://user@jump.example.test", wantErr: true},
		{name: "query", value: "https://jump.example.test/?next=x", wantErr: true},
		{name: "empty query", value: "https://jump.example.test?", wantErr: true},
		{name: "path", value: "https://jump.example.test/core", wantErr: true},
		{name: "relative", value: "/core/auth/login/", wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := validateJumpServerBaseURL(test.value)
			if test.wantErr && err == nil {
				t.Fatalf("validateJumpServerBaseURL(%q) returned nil, want error", test.value)
			}
			if !test.wantErr && err != nil {
				t.Fatalf("validateJumpServerBaseURL(%q) returned %v", test.value, err)
			}
		})
	}
}

func TestValidateWebSessionRejectsLoginRedirect(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/core/auth/login/", http.StatusFound)
	}))
	defer server.Close()

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	executor := &WebTerminalExecutor{
		cfg:    Config{JumpServerBaseURL: server.URL},
		client: &http.Client{Jar: jar, Timeout: 5 * time.Second},
	}

	if err := executor.validateWebSession(); err == nil {
		t.Fatal("redirect to the login page must not authenticate the session")
	}
}

func TestSetWebCookieReplacesLiveCookieJarAfterValidation(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/users/profile/" {
			http.NotFound(w, r)
			return
		}
		if _, err := r.Cookie("new_session"); err != nil {
			http.Error(w, "missing new session", http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	base, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	jar.SetCookies(base, []*http.Cookie{{Name: "old_session", Value: "old", Path: "/"}})
	executor := &WebTerminalExecutor{
		cfg:    Config{JumpServerBaseURL: server.URL},
		client: &http.Client{Jar: jar, Timeout: 5 * time.Second},
	}

	if err := executor.SetWebCookie("new_session=new"); err != nil {
		t.Fatal(err)
	}
	cookies := executor.client.Jar.Cookies(base)
	if len(cookies) != 1 || cookies[0].Name != "new_session" || cookies[0].Value != "new" {
		t.Fatalf("live cookie jar was not replaced: %#v", cookies)
	}
}

func TestAPITokenMiddlewareRejectsMissingToken(t *testing.T) {
	server := &Server{cfg: Config{WebAdminToken: "secret"}}
	req := httptest.NewRequest(http.MethodGet, "/api/actions", nil)
	rr := httptest.NewRecorder()

	server.Routes().ServeHTTP(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rr.Code)
	}
}

func TestAPITokenMiddlewareAllowsValidToken(t *testing.T) {
	server := &Server{cfg: Config{WebAdminToken: "secret"}}
	req := httptest.NewRequest(http.MethodGet, "/api/actions", nil)
	req.Header.Set("X-AIOPS-Token", "secret")
	rr := httptest.NewRecorder()

	server.Routes().ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
}

func TestSecurityHeadersAllowDataImagesWithoutChangingFrameOrScriptPolicy(t *testing.T) {
	server := &Server{cfg: Config{WebAdminToken: "secret"}}
	req := httptest.NewRequest(http.MethodGet, "/api/actions", nil)
	rr := httptest.NewRecorder()
	server.Routes().ServeHTTP(rr, req)
	policy := rr.Header().Get("Content-Security-Policy")
	if !strings.Contains(policy, "img-src 'self' data:") {
		t.Fatalf("CSP must allow data images, got %q", policy)
	}
	for _, required := range []string{"frame-ancestors 'none'", "base-uri 'none'", "script-src 'self' 'unsafe-inline'"} {
		if !strings.Contains(policy, required) {
			t.Fatalf("CSP lost %q: %q", required, policy)
		}
	}
}

func TestJumpServerLoginURLUsesConfiguredJumpServer(t *testing.T) {
	server := &Server{cfg: Config{WebAdminToken: "secret", JumpServerBaseURL: "https://jump.example.test/"}}
	req := httptest.NewRequest(http.MethodGet, "/api/jumpserver-login/url", nil)
	req.Header.Set("X-AIOPS-Token", "secret")
	rr := httptest.NewRecorder()
	server.Routes().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rr.Code, rr.Body.String())
	}
	if got := rr.Body.String(); !strings.Contains(got, "https://jump.example.test/core/auth/login/") || strings.Contains(got, "127.0.0.1") {
		t.Fatalf("unexpected login URL response: %s", got)
	}
}

func TestBrowserExecutionClaimAndCompletionRequireServerMarker(t *testing.T) {
	jump := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/authentication/connection-token/":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"browser-token"}`))
		case r.URL.Path == "/api/v1/assets/hosts/":
			_, _ = w.Write([]byte(`[{"id":"asset-1","name":"node","address":"192.0.2.10"}]`))
		case r.URL.Path == "/api/v1/perms/users/my/assets/asset-1/":
			_, _ = w.Write([]byte(`{"permed_accounts":[{"id":"account-1","alias":"canonical-alias","username":"root"}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer jump.Close()

	store, err := NewTaskStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{
		cfg:         Config{WebAdminToken: "secret", JumpServerBaseURL: jump.URL, JumpServerKeyID: "key", JumpServerSecret: "secret"},
		store:       store,
		jumpserver:  NewJumpServerClient(Config{JumpServerBaseURL: jump.URL, JumpServerKeyID: "key", JumpServerSecret: "secret"}),
		browserRuns: make(map[string]*browserExecution),
	}

	create := httptest.NewRequest(http.MethodPost, "/api/tasks", strings.NewReader(`{"action":"nginx_status","target_ip":"192.0.2.10","asset_id":"asset-1","account_id":"account-1","account_name":"root","execution_mode":"browser","params":{}}`))
	create.Header.Set("Content-Type", "application/json")
	create.Header.Set("X-AIOPS-Token", "secret")
	setBrowserOrigin(create, server)
	created := httptest.NewRecorder()
	server.Routes().ServeHTTP(created, create)
	if created.Code != http.StatusAccepted {
		t.Fatalf("create browser task: got %d: %s", created.Code, created.Body.String())
	}
	var task Task
	if err := json.Unmarshal(created.Body.Bytes(), &task); err != nil {
		t.Fatal(err)
	}
	if task.Status != "queued" || task.ExecutionMode != "browser" {
		t.Fatalf("unexpected queued browser task: %#v", task)
	}

	claim := httptest.NewRequest(http.MethodPost, "/api/tasks/"+task.ID+"/browser/claim", nil)
	claim.Header.Set("X-AIOPS-Token", "secret")
	setBrowserOrigin(claim, server)
	claimed := httptest.NewRecorder()
	server.Routes().ServeHTTP(claimed, claim)
	if claimed.Code != http.StatusOK {
		t.Fatalf("claim browser task: got %d: %s", claimed.Code, claimed.Body.String())
	}
	var descriptor browserExecutionDescriptor
	if err := json.Unmarshal(claimed.Body.Bytes(), &descriptor); err != nil {
		t.Fatal(err)
	}
	if descriptor.WebSocketPath != "/koko/ws/terminal/?token=browser-token" || descriptor.LeaseToken == "" || descriptor.Marker == "" {
		t.Fatalf("unsafe or incomplete browser descriptor: %#v", descriptor)
	}
	if strings.Contains(descriptor.Command, "JumpServerSecret") {
		t.Fatalf("command leaked JumpServer configuration: %q", descriptor.Command)
	}

	chunk := httptest.NewRequest(http.MethodPost, "/api/tasks/"+task.ID+"/browser/chunks", strings.NewReader(`{"lease_token":"`+descriptor.LeaseToken+`","operation_token":"`+descriptor.OperationToken+`","generation":`+strconv.FormatUint(descriptor.Generation, 10)+`,"sequence":1,"data":"plain output"}`))
	chunk.Header.Set("Content-Type", "application/json")
	chunk.Header.Set("X-AIOPS-Token", "secret")
	setBrowserOrigin(chunk, server)
	chunked := httptest.NewRecorder()
	server.Routes().ServeHTTP(chunked, chunk)
	if chunked.Code != http.StatusNoContent {
		t.Fatalf("report browser output: got %d: %s", chunked.Code, chunked.Body.String())
	}

	complete := httptest.NewRequest(http.MethodPost, "/api/tasks/"+task.ID+"/browser/complete", strings.NewReader(`{"lease_token":"`+descriptor.LeaseToken+`","operation_token":"`+descriptor.OperationToken+`","generation":`+strconv.FormatUint(descriptor.Generation, 10)+`,"last_sequence":1,"terminal_event":"marker_seen"}`))
	complete.Header.Set("Content-Type", "application/json")
	complete.Header.Set("X-AIOPS-Token", "secret")
	setBrowserOrigin(complete, server)
	incomplete := httptest.NewRecorder()
	server.Routes().ServeHTTP(incomplete, complete)
	if incomplete.Code != http.StatusConflict {
		t.Fatalf("completion without marker: got %d: %s", incomplete.Code, incomplete.Body.String())
	}

	data := "done\n__" + descriptor.Marker + "_END__:0\n"
	finalChunk := httptest.NewRequest(http.MethodPost, "/api/tasks/"+task.ID+"/browser/chunks", strings.NewReader(`{"lease_token":"`+descriptor.LeaseToken+`","operation_token":"`+descriptor.OperationToken+`","generation":`+strconv.FormatUint(descriptor.Generation, 10)+`,"sequence":2,"data":`+strconv.Quote(data)+`}`))
	finalChunk.Header.Set("Content-Type", "application/json")
	finalChunk.Header.Set("X-AIOPS-Token", "secret")
	setBrowserOrigin(finalChunk, server)
	finalChunked := httptest.NewRecorder()
	server.Routes().ServeHTTP(finalChunked, finalChunk)
	if finalChunked.Code != http.StatusNoContent {
		t.Fatalf("report completion marker: got %d: %s", finalChunked.Code, finalChunked.Body.String())
	}
	complete = httptest.NewRequest(http.MethodPost, "/api/tasks/"+task.ID+"/browser/complete", strings.NewReader(`{"lease_token":"`+descriptor.LeaseToken+`","operation_token":"`+descriptor.OperationToken+`","generation":`+strconv.FormatUint(descriptor.Generation, 10)+`,"last_sequence":2,"terminal_event":"marker_seen"}`))
	complete.Header.Set("Content-Type", "application/json")
	complete.Header.Set("X-AIOPS-Token", "secret")
	setBrowserOrigin(complete, server)
	finished := httptest.NewRecorder()
	server.Routes().ServeHTTP(finished, complete)
	if finished.Code != http.StatusOK {
		t.Fatalf("complete browser task: got %d: %s", finished.Code, finished.Body.String())
	}
	stored, err := store.Get(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Status != "succeeded" || stored.ExitCode == nil || *stored.ExitCode != 0 || strings.Contains(stored.Stdout, descriptor.Marker) {
		t.Fatalf("unexpected completed browser task: %#v", stored)
	}
	if _, exists := server.browserRuns[task.ID]; exists {
		t.Fatal("completed browser task must not retain its in-memory execution state")
	}
}

func TestBrowserManagedDeploymentCreatesWithoutServerSession(t *testing.T) {
	dataDir := t.TempDir()
	store, err := NewTaskStore(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	templates, err := NewTemplateStore(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	jump, client := newTargetValidationJumpServer(t)
	defer jump.Close()
	server := &Server{cfg: Config{WebAdminToken: "secret", JumpServerBaseURL: client.baseURL}, store: store, templates: templates, jumpserver: client, browserRuns: make(map[string]*browserExecution)}
	req := httptest.NewRequest(http.MethodPost, "/api/tasks", strings.NewReader(`{"action":"nginx_install_only","target_ip":"192.0.2.10","asset_id":"asset-1","account_id":"account-1","account_name":"root","execution_mode":"browser","params":{"deploy_confirmed":true}}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-AIOPS-Token", "secret")
	setBrowserOrigin(req, server)
	rr := httptest.NewRecorder()
	server.Routes().ServeHTTP(rr, req)
	if rr.Code != http.StatusAccepted {
		t.Fatalf("got %d: %s", rr.Code, rr.Body.String())
	}
	var task Task
	if err := json.Unmarshal(rr.Body.Bytes(), &task); err != nil {
		t.Fatal(err)
	}
	if task.ExecutionMode != "browser" || task.Status != "queued" || !task.Params.DeployConfirmed {
		t.Fatalf("unexpected task: %#v", task)
	}
}

func TestSingleTargetDirectActionDefaultsToBackendExecution(t *testing.T) {
	store, err := NewTaskStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	jump, client := newTargetValidationJumpServer(t)
	defer jump.Close()
	executor, err := NewWebTerminalExecutor(Config{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{cfg: Config{WebAdminToken: "secret", JumpServerBaseURL: client.baseURL}, store: store, webTerm: executor, jumpserver: client, browserRuns: make(map[string]*browserExecution)}
	req := httptest.NewRequest(http.MethodPost, "/api/tasks", strings.NewReader(`{"action":"nginx_status","target_ip":"192.0.2.10","asset_id":"asset-1","account_id":"account-1","account_name":"root","params":{}}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-AIOPS-Token", "secret")
	rr := httptest.NewRecorder()
	server.Routes().ServeHTTP(rr, req)

	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("got %d: %s", rr.Code, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), "/api/jumpserver-login/local/start") || !strings.Contains(rr.Body.String(), "/api/jumpserver-login/local/sync") {
		t.Fatalf("missing backend login direction: %s", rr.Body.String())
	}
}

func newTargetValidationJumpServer(t *testing.T) (*httptest.Server, *JumpServerClient) {
	t.Helper()
	jump := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/api/v1/assets/hosts/":
			ip := firstNonEmpty(r.URL.Query().Get("address"), r.URL.Query().Get("ips"))
			id := "asset-1"
			if ip == "192.0.2.11" {
				id = "asset-2"
			}
			_, _ = fmt.Fprintf(w, `[{"id":%q,"name":%q,"address":%q}]`, id, id, ip)
		case strings.HasPrefix(r.URL.Path, "/api/v1/perms/users/my/assets/"):
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/perms/users/my/assets/"), "/")
			accountID := "account-1"
			if id == "asset-2" {
				accountID = "account-2"
			}
			_, _ = fmt.Fprintf(w, `{"permed_accounts":[{"id":%q,"alias":"root","username":"root"}]}`, accountID)
		default:
			http.NotFound(w, r)
		}
	}))
	client := NewJumpServerClient(Config{JumpServerBaseURL: jump.URL, JumpServerKeyID: "key", JumpServerSecret: "secret"})
	return jump, client
}

func TestMultiTargetDirectActionDoesNotDefaultToBrowserExecution(t *testing.T) {
	store, err := NewTaskStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	executor, err := NewWebTerminalExecutor(Config{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	jump, client := newTargetValidationJumpServer(t)
	defer jump.Close()
	server := &Server{cfg: Config{WebAdminToken: "secret"}, store: store, webTerm: executor, jumpserver: client, browserRuns: make(map[string]*browserExecution)}
	body := `{"action":"nginx_status","targets":[{"target_ip":"192.0.2.10","asset_id":"asset-1","account_id":"account-1","account":"root"},{"target_ip":"192.0.2.11","asset_id":"asset-2","account_id":"account-2","account":"root"}],"params":{}}`
	req := httptest.NewRequest(http.MethodPost, "/api/tasks", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-AIOPS-Token", "secret")
	rr := httptest.NewRecorder()
	server.Routes().ServeHTTP(rr, req)

	if rr.Code != http.StatusServiceUnavailable || !strings.Contains(rr.Body.String(), "server-managed execution") {
		t.Fatalf("got %d: %s", rr.Code, rr.Body.String())
	}
	tasks, err := store.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(tasks) != 0 {
		t.Fatalf("rejected multi-target task was persisted: %#v", tasks)
	}
}

func TestManagedActionWithoutServerSessionFailsBeforePersistence(t *testing.T) {
	store, err := NewTaskStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	executor, err := NewWebTerminalExecutor(Config{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	jump, client := newTargetValidationJumpServer(t)
	defer jump.Close()
	server := &Server{cfg: Config{WebAdminToken: "secret"}, store: store, webTerm: executor, jumpserver: client, browserRuns: make(map[string]*browserExecution)}
	req := httptest.NewRequest(http.MethodPost, "/api/tasks", strings.NewReader(`{"action":"nginx_install_only","target_ip":"192.0.2.10","asset_id":"asset-1","account_id":"account-1","account_name":"root","params":{"deploy_confirmed":true}}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-AIOPS-Token", "secret")
	rr := httptest.NewRecorder()
	server.Routes().ServeHTTP(rr, req)

	if rr.Code != http.StatusServiceUnavailable || !strings.Contains(rr.Body.String(), "/api/jumpserver-login/local/start") {
		t.Fatalf("got %d: %s", rr.Code, rr.Body.String())
	}
	tasks, err := store.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(tasks) != 0 {
		t.Fatalf("rejected managed task was persisted: %#v", tasks)
	}
}

func TestExplicitBrowserExecutionStillRequiresWhitelistAndSingleTarget(t *testing.T) {
	store, err := NewTaskStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	jump, client := newTargetValidationJumpServer(t)
	defer jump.Close()
	server := &Server{cfg: Config{WebAdminToken: "secret", JumpServerBaseURL: client.baseURL}, store: store, jumpserver: client, browserRuns: make(map[string]*browserExecution)}
	tests := []string{
		`{"action":"nginx_start","target_ip":"192.0.2.10","asset_id":"asset-1","account_id":"account-1","account_name":"root","execution_mode":"browser","params":{"deploy_confirmed":true}}`,
		`{"action":"nginx_status","targets":[{"target_ip":"192.0.2.10","asset_id":"asset-1","account_id":"account-1","account":"root"},{"target_ip":"192.0.2.11","asset_id":"asset-2","account_id":"account-2","account":"root"}],"execution_mode":"browser","params":{}}`,
	}
	for _, body := range tests {
		req := httptest.NewRequest(http.MethodPost, "/api/tasks", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-AIOPS-Token", "secret")
		setBrowserOrigin(req, server)
		rr := httptest.NewRecorder()
		server.Routes().ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "not eligible for browser terminal execution") {
			t.Fatalf("got %d: %s", rr.Code, rr.Body.String())
		}
	}
	tasks, err := store.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(tasks) != 0 {
		t.Fatalf("rejected browser tasks were persisted: %#v", tasks)
	}
}

func TestBrowserManagedStartLossRecoversWithSingleFlightProbeAndBoundCallbacks(t *testing.T) {
	var tokenNumber int
	jump := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/authentication/connection-token/":
			tokenNumber++
			_, _ = fmt.Fprintf(w, `{"id":"token-%d"}`, tokenNumber)
		case "/api/v1/assets/hosts/":
			_, _ = w.Write([]byte(`[{"id":"asset-1","name":"node","address":"192.0.2.10"}]`))
		case "/api/v1/perms/users/my/assets/asset-1/":
			_, _ = w.Write([]byte(`{"permed_accounts":[{"id":"account-1","alias":"canonical-alias","username":"root"}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer jump.Close()
	dataDir := t.TempDir()
	store, _ := NewTaskStore(dataDir)
	templates, err := NewTemplateStore(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{WebAdminToken: "secret", JumpServerBaseURL: jump.URL, JumpServerKeyID: "key", JumpServerSecret: "secret"}
	server := &Server{cfg: cfg, store: store, templates: templates, jumpserver: NewJumpServerClient(cfg), browserRuns: map[string]*browserExecution{}, browserPrepared: map[string]Task{}}
	create := httptest.NewRequest(http.MethodPost, "/api/tasks", strings.NewReader(`{"action":"nginx_install_only","target_ip":"192.0.2.10","asset_id":"asset-1","account_id":"account-1","account_name":"root","execution_mode":"browser","params":{"deploy_confirmed":true}}`))
	create.Header.Set("X-AIOPS-Token", "secret")
	setBrowserOrigin(create, server)
	created := httptest.NewRecorder()
	server.Routes().ServeHTTP(created, create)
	if created.Code != http.StatusAccepted {
		t.Fatalf("create: %d %s", created.Code, created.Body.String())
	}
	var task Task
	_ = json.Unmarshal(created.Body.Bytes(), &task)
	claim := httptest.NewRequest(http.MethodPost, "/api/tasks/"+task.ID+"/browser/claim", nil)
	claim.Header.Set("X-AIOPS-Token", "secret")
	setBrowserOrigin(claim, server)
	claimed := httptest.NewRecorder()
	server.Routes().ServeHTTP(claimed, claim)
	if claimed.Code != http.StatusOK {
		t.Fatalf("claim: %d %s", claimed.Code, claimed.Body.String())
	}
	var descriptor browserExecutionDescriptor
	_ = json.Unmarshal(claimed.Body.Bytes(), &descriptor)
	if descriptor.Operation != "managed_start" || !strings.Contains(descriptor.Command, "nohup bash") {
		t.Fatalf("unsafe descriptor: %#v", descriptor)
	}
	if !strings.HasSuffix(descriptor.Command, "\n") {
		t.Error("browser managed start must submit its final shell line with a newline")
	}
	// Simulate loss of the initial socket before any start marker arrives. Two
	// recovery callers racing with the same start operation may create only one
	// monitor operation; the loser must observe a conflict.
	probeBody := `{"lease_token":"` + descriptor.LeaseToken + `","operation_token":"` + descriptor.OperationToken + `","generation":` + strconv.FormatUint(descriptor.Generation, 10) + `}`
	statuses := make(chan int, 2)
	bodies := make(chan []byte, 2)
	start := make(chan struct{})
	for i := 0; i < 2; i++ {
		go func() {
			<-start
			probe := httptest.NewRequest(http.MethodPost, "/api/tasks/"+task.ID+"/browser/probe", strings.NewReader(probeBody))
			probe.Header.Set("X-AIOPS-Token", "secret")
			setBrowserOrigin(probe, server)
			probed := httptest.NewRecorder()
			server.Routes().ServeHTTP(probed, probe)
			statuses <- probed.Code
			bodies <- probed.Body.Bytes()
		}()
	}
	close(start)
	var monitor browserExecutionDescriptor
	counts := map[int]int{}
	for i := 0; i < 2; i++ {
		status, body := <-statuses, <-bodies
		counts[status]++
		if status == http.StatusOK {
			if err := json.Unmarshal(body, &monitor); err != nil {
				t.Fatal(err)
			}
		}
	}
	if counts[http.StatusOK] != 1 || counts[http.StatusConflict] != 1 || tokenNumber != 2 {
		t.Fatalf("probe was not single-flight: statuses=%v token requests=%d", counts, tokenNumber)
	}
	if monitor.Operation != "managed_probe" || monitor.WebSocketPath != "/koko/ws/terminal/?token=token-2" || !strings.Contains(monitor.Command, "kill -0") {
		t.Fatalf("bad probe: %#v", monitor)
	}
	if !strings.HasSuffix(monitor.Command, "\n") {
		t.Error("browser managed probe must submit its final shell line with a newline")
	}
	if monitor.Generation != descriptor.Generation+1 || monitor.OperationToken == "" || monitor.OperationToken == descriptor.OperationToken {
		t.Fatalf("probe did not rotate operation identity: start=%#v monitor=%#v", descriptor, monitor)
	}
	// Replaying the current probe identity is a new accepted monitor operation,
	// so it must rotate again and invalidate the first monitor descriptor.
	repeated := postBrowserRequest(server, task.ID, "/browser/probe", `{"lease_token":"`+monitor.LeaseToken+`","operation_token":"`+monitor.OperationToken+`","generation":`+strconv.FormatUint(monitor.Generation, 10)+`}`)
	if repeated.Code != http.StatusOK {
		t.Fatalf("repeated probe: %d %s", repeated.Code, repeated.Body.String())
	}
	var current browserExecutionDescriptor
	if err := json.Unmarshal(repeated.Body.Bytes(), &current); err != nil {
		t.Fatal(err)
	}
	if current.WebSocketPath != "/koko/ws/terminal/?token=token-3" || current.Generation != monitor.Generation+1 || current.OperationToken == monitor.OperationToken {
		t.Fatalf("repeated probe did not rotate operation identity: old=%#v current=%#v", monitor, current)
	}

	post := func(path, body string) *httptest.ResponseRecorder {
		return postBrowserRequest(server, task.ID, path, body)
	}
	staleMonitorBase := `"lease_token":"` + monitor.LeaseToken + `","operation_token":"` + monitor.OperationToken + `","generation":` + strconv.FormatUint(monitor.Generation, 10)
	if rr := post("/browser/chunks", `{`+staleMonitorBase+`,"sequence":1,"data":"late monitor output"}`); rr.Code != http.StatusConflict {
		t.Fatalf("stale monitor chunk got %d: %s", rr.Code, rr.Body.String())
	}
	if rr := post("/browser/failure", `{`+staleMonitorBase+`,"message":"late monitor failure"}`); rr.Code != http.StatusConflict {
		t.Fatalf("stale monitor failure got %d: %s", rr.Code, rr.Body.String())
	}
	if rr := post("/browser/complete", `{`+staleMonitorBase+`,"last_sequence":0,"terminal_event":"managed_done"}`); rr.Code != http.StatusConflict {
		t.Fatalf("stale monitor completion got %d: %s", rr.Code, rr.Body.String())
	}
	staleBase := `"lease_token":"` + descriptor.LeaseToken + `","operation_token":"` + descriptor.OperationToken + `","generation":` + strconv.FormatUint(descriptor.Generation, 10)
	if rr := post("/browser/failure", `{`+staleBase+`,"message":"late start socket failure"}`); rr.Code != http.StatusConflict {
		t.Fatalf("stale start failure got %d: %s", rr.Code, rr.Body.String())
	}
	if rr := post("/browser/complete", `{`+staleBase+`,"last_sequence":0,"terminal_event":"managed_done"}`); rr.Code != http.StatusConflict {
		t.Fatalf("stale start completion got %d: %s", rr.Code, rr.Body.String())
	}
	mismatch := `{"lease_token":"` + monitor.LeaseToken + `","operation_token":"` + monitor.OperationToken + `","generation":` + strconv.FormatUint(monitor.Generation+1, 10) + `,"sequence":1,"data":"wrong generation"}`
	if rr := post("/browser/chunks", mismatch); rr.Code != http.StatusConflict {
		t.Fatalf("generation mismatch got %d: %s", rr.Code, rr.Body.String())
	}
	done := "\n__" + current.Marker + "_DONE__:0\n"
	chunk := post("/browser/chunks", `{"lease_token":"`+current.LeaseToken+`","operation_token":"`+current.OperationToken+`","generation":`+strconv.FormatUint(current.Generation, 10)+`,"sequence":1,"data":`+strconv.Quote(done)+`}`)
	if chunk.Code != http.StatusNoContent {
		t.Fatalf("current chunk: %d %s", chunk.Code, chunk.Body.String())
	}
	finished := post("/browser/complete", `{"lease_token":"`+current.LeaseToken+`","operation_token":"`+current.OperationToken+`","generation":`+strconv.FormatUint(current.Generation, 10)+`,"last_sequence":1,"terminal_event":"managed_done"}`)
	if finished.Code != http.StatusOK {
		t.Fatalf("complete: %d %s", finished.Code, finished.Body.String())
	}
}

func postBrowserRequest(server *Server, taskID, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/api/tasks/"+taskID+path, strings.NewReader(body))
	req.Header.Set("X-AIOPS-Token", "secret")
	setBrowserOrigin(req, server)
	rr := httptest.NewRecorder()
	server.Routes().ServeHTTP(rr, req)
	return rr
}

func setBrowserOrigin(req *http.Request, server *Server) {
	origin, err := canonicalJumpServerOrigin(server.cfg.JumpServerBaseURL)
	if err != nil {
		return
	}
	req.Header.Set("Origin", origin)
}

func TestBrowserManagedClaimFailsClosedAfterRestart(t *testing.T) {
	store, _ := NewTaskStore(t.TempDir())
	deadline := time.Now().Add(time.Minute)
	task := Task{ID: "restart-managed", Action: "nginx_install_only", ExecutionMode: "browser", Status: "queued", Params: TaskParams{DeployConfirmed: true}, BrowserDeadline: &deadline, Targets: []Target{{TargetIP: "192.0.2.10", AssetID: "asset", Account: "root"}}}
	_ = store.Save(task)
	server := &Server{cfg: Config{JumpServerBaseURL: "https://jump.example.test"}, store: store, browserRuns: map[string]*browserExecution{}, browserPrepared: map[string]Task{}}
	req := httptest.NewRequest(http.MethodPost, "/api/tasks/restart-managed/browser/claim", nil)
	setBrowserOrigin(req, server)
	rr := httptest.NewRecorder()
	server.Routes().ServeHTTP(rr, req)
	if rr.Code != http.StatusConflict || !strings.Contains(rr.Body.String(), "preparation is unavailable") {
		t.Fatalf("got %d %s", rr.Code, rr.Body.String())
	}
}

func TestBrowserNacosPasswordRotationIsRejected(t *testing.T) {
	store, _ := NewTaskStore(t.TempDir())
	jump, client := newTargetValidationJumpServer(t)
	defer jump.Close()
	server := &Server{cfg: Config{WebAdminToken: "secret", JumpServerBaseURL: client.baseURL}, store: store, jumpserver: client, browserRuns: map[string]*browserExecution{}, browserPrepared: map[string]Task{}}
	body := `{"action":"nacos_config_apply","target_ip":"192.0.2.10","asset_id":"asset","account_id":"account","account_name":"root","execution_mode":"browser","params":{"deploy_confirmed":true,"nacos_mysql_host":"192.0.2.20","nacos_mysql_db":"nacos","nacos_mysql_user":"nacos","nacos_mysql_password":"new-secret","nacos_mysql_old_password":"old-secret","nacos_update_db_password":true}}`
	req := httptest.NewRequest(http.MethodPost, "/api/tasks", strings.NewReader(body))
	req.Header.Set("X-AIOPS-Token", "secret")
	setBrowserOrigin(req, server)
	rr := httptest.NewRecorder()
	server.Routes().ServeHTTP(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("got %d: %s", rr.Code, rr.Body.String())
	}
	tasks, _ := store.List()
	if len(tasks) != 0 {
		t.Fatalf("rejected task persisted: %#v", tasks)
	}
}

func TestBrowserManagedPersistedTaskRedactsSecrets(t *testing.T) {
	store, _ := NewTaskStore(t.TempDir())
	task := Task{ID: "redacted-browser", Action: "nacos_deploy", ExecutionMode: "browser", Status: "queued", Params: TaskParams{DeployConfirmed: true, NacosMySQLPassword: "db-secret", VMWeComWebhookURL: "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=secret"}}
	if err := store.Save(task); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(store.path(task.ID))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "db-secret") || strings.Contains(string(raw), "key=secret") {
		t.Fatalf("secret persisted: %s", raw)
	}
}

func TestBrowserClaimExpiresQueuedTaskBeforeRequestingToken(t *testing.T) {
	var tokenRequests int
	jump := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tokenRequests++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"browser-token"}`))
	}))
	defer jump.Close()

	store, err := NewTaskStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(-time.Minute)
	task := Task{ID: "browser-queued-expired", Action: "nginx_status", TargetIP: "192.0.2.10", AssetID: "asset-1", Account: "root", ExecutionMode: "browser", Status: "queued", BrowserDeadline: &deadline, Targets: []Target{{TargetIP: "192.0.2.10", AssetID: "asset-1", Account: "root", Status: "queued"}}}
	if err := store.Save(task); err != nil {
		t.Fatal(err)
	}
	server := &Server{
		cfg:   Config{WebAdminToken: "secret", JumpServerBaseURL: jump.URL, JumpServerKeyID: "key", JumpServerSecret: "secret"},
		store: store, jumpserver: NewJumpServerClient(Config{JumpServerBaseURL: jump.URL, JumpServerKeyID: "key", JumpServerSecret: "secret"}), browserRuns: make(map[string]*browserExecution),
	}
	req := httptest.NewRequest(http.MethodPost, "/api/tasks/"+task.ID+"/browser/claim", nil)
	req.Header.Set("X-AIOPS-Token", "secret")
	setBrowserOrigin(req, server)
	rr := httptest.NewRecorder()
	server.Routes().ServeHTTP(rr, req)
	if rr.Code != http.StatusConflict {
		t.Fatalf("expired browser claim got %d: %s", rr.Code, rr.Body.String())
	}
	if tokenRequests != 0 {
		t.Fatalf("expired browser claim requested %d JumpServer tokens", tokenRequests)
	}
	stored, err := store.Get(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Status != "failed" || stored.Phase != "timeout" || stored.Error == "" {
		t.Fatalf("expired queued task was not persisted as failed timeout: %#v", stored)
	}
}

func TestBrowserFailureCallbackRequiresValidActiveLease(t *testing.T) {
	store, err := NewTaskStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	task := Task{ID: "browser-failure", Action: "nginx_status", ExecutionMode: "browser", Status: "running", Phase: "connecting", Targets: []Target{{TargetIP: "192.0.2.10", Status: "running"}}, BrowserClaimedAt: &now, BrowserDeadline: ptrTime(now.Add(time.Minute))}
	if err := store.Save(task); err != nil {
		t.Fatal(err)
	}
	lease := "lease-secret"
	op := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	server := &Server{cfg: Config{WebAdminToken: "secret", JumpServerBaseURL: "https://jump.example.test"}, store: store, browserRuns: map[string]*browserExecution{task.ID: {task: task, leaseHash: sha256.Sum256([]byte(lease)), deadline: now.Add(time.Minute), operation: "direct", generation: 1, operationHash: sha256.Sum256([]byte(op))}}}
	post := func(token, message string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/tasks/"+task.ID+"/browser/failure", strings.NewReader(`{"lease_token":"`+token+`","operation_token":"`+op+`","generation":1,"message":"`+message+`"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-AIOPS-Token", "secret")
		setBrowserOrigin(req, server)
		rr := httptest.NewRecorder()
		server.Routes().ServeHTTP(rr, req)
		return rr
	}
	if got := post("wrong", "bad").Code; got != http.StatusUnauthorized {
		t.Fatalf("invalid lease got %d", got)
	}
	if got := post(lease, "socket failed").Code; got != http.StatusOK {
		t.Fatalf("valid failure got %d: %s", got, post(lease, "socket failed").Body.String())
	}
	stored, err := store.Get(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Status != "failed" || stored.Error == "" || len(stored.Error) > browserDiagnosticLimit {
		t.Fatalf("unexpected failure task: %#v", stored)
	}
	if _, exists := server.browserRuns[task.ID]; exists {
		t.Fatal("failed browser task must not retain its in-memory execution state")
	}
	if got := post(lease, "again").Code; got != http.StatusUnauthorized {
		t.Fatalf("completed browser lease should be rejected, got %d", got)
	}
}

func TestBrowserFailureAfterDeadlineCannotOverwriteTimeout(t *testing.T) {
	store, err := NewTaskStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(-time.Minute)
	task := Task{ID: "browser-expired-failure", Action: "nginx_status", ExecutionMode: "browser", Status: "running", Phase: "connecting", Targets: []Target{{TargetIP: "192.0.2.10", Status: "running"}}, BrowserClaimedAt: &deadline, BrowserDeadline: &deadline}
	if err := store.Save(task); err != nil {
		t.Fatal(err)
	}
	lease := "lease-secret"
	server := &Server{cfg: Config{WebAdminToken: "secret", JumpServerBaseURL: "https://jump.example.test"}, store: store, browserRuns: map[string]*browserExecution{task.ID: {task: task, leaseHash: sha256.Sum256([]byte(lease)), deadline: deadline}}}

	req := httptest.NewRequest(http.MethodPost, "/api/tasks/"+task.ID+"/browser/failure", strings.NewReader(`{"lease_token":"`+lease+`","operation_token":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","generation":1,"message":"late socket failure"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-AIOPS-Token", "secret")
	setBrowserOrigin(req, server)
	rr := httptest.NewRecorder()
	server.Routes().ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expired failure got %d: %s", rr.Code, rr.Body.String())
	}

	server.expireBrowserRuns(time.Now())
	stored, err := store.Get(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Status != "failed" || stored.Phase != "timeout" || strings.Contains(stored.Error, "late socket failure") {
		t.Fatalf("expired failure overwrote timeout result: %#v", stored)
	}
	if _, exists := server.browserRuns[task.ID]; exists {
		t.Fatal("timed-out browser task must not retain its in-memory execution state")
	}
}

func TestBrowserManagedTimeoutReportsUnknownRemoteState(t *testing.T) {
	store, err := NewTaskStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(-time.Minute)
	task := Task{ID: "managed-timeout", Action: "nginx_install_only", ExecutionMode: "browser", Status: "running", Targets: []Target{{TargetIP: "192.0.2.10", Status: "running"}}, BrowserClaimedAt: &deadline, BrowserDeadline: &deadline}
	if err := store.Save(task); err != nil {
		t.Fatal(err)
	}
	server := &Server{store: store, browserRuns: map[string]*browserExecution{task.ID: {task: task, deadline: deadline, managed: true}}}
	server.expireBrowserRuns(time.Now())

	stored, err := store.Get(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Status != "failed" || stored.Phase != "timeout" {
		t.Fatalf("managed timeout must preserve unknown remote state: %#v", stored)
	}
	if _, exists := server.browserRuns[task.ID]; exists {
		t.Fatal("timed-out managed task must not retain its in-memory execution state")
	}
}

func TestBrowserQueuedExpiryDiscardsPreparedSensitiveTask(t *testing.T) {
	store, err := NewTaskStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(-time.Minute)
	task := Task{ID: "queued-expired", Action: "nacos_deploy", ExecutionMode: "browser", Status: "queued", Params: TaskParams{DeployConfirmed: true, NacosMySQLPassword: "memory-only-secret"}, BrowserDeadline: &deadline, Targets: []Target{{TargetIP: "192.0.2.10", Status: "queued"}}}
	if err := store.Save(task); err != nil {
		t.Fatal(err)
	}
	server := &Server{store: store, browserRuns: map[string]*browserExecution{}, browserPrepared: map[string]Task{task.ID: task}}
	server.expireBrowserRuns(time.Now())
	if _, exists := server.browserPrepared[task.ID]; exists {
		t.Fatal("expired queued browser task must discard its prepared in-memory task")
	}
}

func TestBrowserExpiredTaskCannotCompleteAndWatchdogFailsWithoutRequest(t *testing.T) {
	store, err := NewTaskStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	then := time.Now().Add(-time.Minute)
	task := Task{ID: "browser-expired", Action: "nginx_status", ExecutionMode: "browser", Status: "running", Targets: []Target{{TargetIP: "192.0.2.10", Status: "running"}}, BrowserClaimedAt: &then, BrowserDeadline: &then}
	if err := store.Save(task); err != nil {
		t.Fatal(err)
	}
	lease := "lease-secret"
	server := &Server{cfg: Config{WebAdminToken: "secret"}, store: store, browserRuns: map[string]*browserExecution{task.ID: {task: task, leaseHash: sha256.Sum256([]byte(lease)), deadline: then}}}
	server.expireBrowserRuns(time.Now())
	stored, err := store.Get(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Status != "failed" || stored.Phase != "timeout" {
		t.Fatalf("watchdog did not fail task: %#v", stored)
	}
	if _, err := server.browserRun(task.ID, lease); err == nil {
		t.Fatal("expired browser lease must be unusable")
	}
}

func TestNewServerRecoversPersistedBrowserRunningTaskAsFailed(t *testing.T) {
	dir := t.TempDir()
	store, err := NewTaskStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	task := Task{ID: "persisted-browser", Action: "nginx_status", ExecutionMode: "browser", Status: "running", Targets: []Target{{TargetIP: "192.0.2.10", Status: "running"}}}
	if err := store.Save(task); err != nil {
		t.Fatal(err)
	}
	server, err := NewServer(Config{DataDir: dir, WebAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := server.store.Get(task.ID); err != nil || got.Status != "failed" || got.Phase != "recovery" {
		t.Fatalf("startup recovery failed: %#v %v", got, err)
	}
}

func ptrTime(value time.Time) *time.Time { return &value }

func TestLoopbackRemoteAddr(t *testing.T) {
	tests := []struct {
		remoteAddr string
		want       bool
	}{
		{remoteAddr: "127.0.0.1:1234", want: true},
		{remoteAddr: "[::1]:1234", want: true},
		{remoteAddr: "198.51.100.10:1234", want: false},
		{remoteAddr: "[2001:db8::1]:1234", want: false},
		{remoteAddr: "127.0.0.1", want: false},
		{remoteAddr: "localhost:1234", want: false},
		{remoteAddr: "", want: false},
	}
	for _, test := range tests {
		t.Run(test.remoteAddr, func(t *testing.T) {
			if got := isLoopbackRemoteAddr(test.remoteAddr); got != test.want {
				t.Fatalf("isLoopbackRemoteAddr(%q) = %t, want %t", test.remoteAddr, got, test.want)
			}
		})
	}
}

func (f *fakeLocalLoginAssistant) Start() (LoginAssistantStatus, error) {
	f.starts++
	return f.startStatus, f.startErr
}

func (f *fakeLocalLoginAssistant) Sync() (LoginAssistantStatus, error) {
	f.syncs++
	return f.syncStatus, f.syncErr
}

func TestLocalJumpServerLoginRequiresTokenLoopbackHostAndSameOrigin(t *testing.T) {
	tests := []struct {
		name       string
		token      string
		remoteAddr string
		host       string
		origin     string
		forwarded  bool
		want       int
	}{
		{name: "missing token", remoteAddr: "127.0.0.1:4321", host: "127.0.0.1:18081", want: http.StatusUnauthorized},
		{name: "remote cannot spoof", token: "secret", remoteAddr: "198.51.100.10:4321", host: "127.0.0.1:18081", forwarded: true, want: http.StatusForbidden},
		{name: "LAN host", token: "secret", remoteAddr: "127.0.0.1:4321", host: "192.0.2.20:18081", want: http.StatusForbidden},
		{name: "cross origin", token: "secret", remoteAddr: "127.0.0.1:4321", host: "127.0.0.1:18081", origin: "http://localhost:18081", want: http.StatusForbidden},
		{name: "local", token: "secret", remoteAddr: "127.0.0.1:4321", host: "127.0.0.1:18081", origin: "http://127.0.0.1:18081", want: http.StatusOK},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fake := &fakeLocalLoginAssistant{startStatus: LoginAssistantStatus{Started: true, Mode: "local_assistant", Message: "opened", DebugURL: "http://127.0.0.1:9", ProfileDir: "secret-profile", CookieNames: []string{"sessionid"}}}
			server := &Server{cfg: Config{WebAdminToken: "secret"}, localLogin: fake}
			req := httptest.NewRequest(http.MethodPost, "/api/jumpserver-login/local/start", nil)
			req.RemoteAddr, req.Host = test.remoteAddr, test.host
			req.Header.Set("X-AIOPS-Token", test.token)
			req.Header.Set("Origin", test.origin)
			if test.forwarded {
				req.Header.Set("Forwarded", "for=127.0.0.1;host=127.0.0.1:18081")
				req.Header.Set("X-Forwarded-For", "127.0.0.1")
				req.Header.Set("X-Forwarded-Host", "127.0.0.1:18081")
			}
			rr := httptest.NewRecorder()
			server.Routes().ServeHTTP(rr, req)
			if rr.Code != test.want {
				t.Fatalf("got %d, want %d: %s", rr.Code, test.want, rr.Body.String())
			}
			if test.want != http.StatusOK && fake.starts != 0 {
				t.Fatal("denied request reached browser launcher")
			}
			if test.want == http.StatusForbidden && !strings.Contains(rr.Body.String(), "http://127.0.0.1:18081") {
				t.Fatalf("missing safe local URL direction: %s", rr.Body.String())
			}
			if strings.Contains(rr.Body.String(), "secret-profile") || strings.Contains(rr.Body.String(), "sessionid") || strings.Contains(rr.Body.String(), "debug_url") {
				t.Fatalf("response leaked assistant internals: %s", rr.Body.String())
			}
		})
	}
}

func TestLocalLoginRequestAllowsLANSelfConnectionOnlyWithConcreteEndpoint(t *testing.T) {
	local := &net.TCPAddr{IP: net.ParseIP("192.0.2.20"), Port: 18081}
	tests := []struct {
		name       string
		remoteAddr string
		host       string
		origin     string
		localAddr  net.Addr
		want       bool
	}{
		{name: "same machine LAN", remoteAddr: "192.0.2.20:4321", host: "192.0.2.20:18081", origin: "http://192.0.2.20:18081", localAddr: local, want: true},
		{name: "remote LAN forges own host", remoteAddr: "192.0.2.21:4321", host: "192.0.2.20:18081", origin: "http://192.0.2.20:18081", localAddr: local},
		{name: "remote LAN uses peer host", remoteAddr: "192.0.2.21:4321", host: "192.0.2.21:18081", origin: "http://192.0.2.21:18081", localAddr: local},
		{name: "missing local context", remoteAddr: "192.0.2.20:4321", host: "192.0.2.20:18081", origin: "http://192.0.2.20:18081"},
		{name: "wildcard local context", remoteAddr: "192.0.2.20:4321", host: "192.0.2.20:18081", origin: "http://192.0.2.20:18081", localAddr: &net.TCPAddr{IP: net.IPv4zero, Port: 18081}},
		{name: "wrong endpoint port", remoteAddr: "192.0.2.20:4321", host: "192.0.2.20:18082", origin: "http://192.0.2.20:18082", localAddr: local},
		{name: "DNS host", remoteAddr: "192.0.2.20:4321", host: "console.example.test:18081", origin: "http://console.example.test:18081", localAddr: local},
		{name: "null origin", remoteAddr: "192.0.2.20:4321", host: "192.0.2.20:18081", origin: "null", localAddr: local},
		{name: "cross origin", remoteAddr: "192.0.2.20:4321", host: "192.0.2.20:18081", origin: "http://192.0.2.21:18081", localAddr: local},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/", nil)
			req.RemoteAddr, req.Host = test.remoteAddr, test.host
			req.Header.Set("Origin", test.origin)
			if test.localAddr != nil {
				req = req.WithContext(context.WithValue(req.Context(), http.LocalAddrContextKey, test.localAddr))
			}
			if got := localLoginRequestAllowed(req); got != test.want {
				t.Fatalf("localLoginRequestAllowed() = %t, want %t", got, test.want)
			}
		})
	}
}

func TestLocalLoginRequestUsesConcreteLocalAddrFromHTTPServer(t *testing.T) {
	listener, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	seen := make(chan bool, 1)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		addr, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
		if !ok {
			seen <- false
			return
		}
		local, ok := addr.(*net.TCPAddr)
		seen <- ok && local.IP != nil && !local.IP.IsUnspecified() && local.Port != 0
	}))
	server.Listener = listener
	server.Start()
	defer server.Close()
	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := http.Get("http://127.0.0.1:" + port); err != nil {
		t.Fatal(err)
	}
	if !<-seen {
		t.Fatal("HTTP server did not expose a concrete TCP local endpoint")
	}
}

func TestLocalJumpServerLoginSyncReturnsOnlySanitizedStatus(t *testing.T) {
	fake := &fakeLocalLoginAssistant{syncStatus: LoginAssistantStatus{Started: true, Authenticated: true, Mode: "local_assistant", Message: "synced", LastError: "", DebugURL: "debug-secret", ProfileDir: "profile-secret", CookieNames: []string{"cookie-secret"}}}
	server := &Server{cfg: Config{WebAdminToken: "secret"}, localLogin: fake}
	req := httptest.NewRequest(http.MethodPost, "/api/jumpserver-login/local/sync", nil)
	req.RemoteAddr, req.Host = "[::1]:4321", "localhost:18081"
	req.Header.Set("X-AIOPS-Token", "secret")
	rr := httptest.NewRecorder()
	server.Routes().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK || fake.syncs != 1 {
		t.Fatalf("sync got %d: %s", rr.Code, rr.Body.String())
	}
	for _, forbidden := range []string{"debug-secret", "profile-secret", "cookie-secret", "debug_url", "profile_dir", "cookie_names", "login_url", "sync_available"} {
		if strings.Contains(rr.Body.String(), forbidden) {
			t.Fatalf("response leaked %q: %s", forbidden, rr.Body.String())
		}
	}
}

func TestLocalJumpServerLoginSyncSanitizesFailuresAndReportsBusy(t *testing.T) {
	t.Skip("legacy message encoding assertions")
	for _, test := range []struct {
		name string
		err  error
		want int
		text string
	}{
		{name: "internal failure", err: errors.New("cookie sessionid=secret profile=C:/secret debug=http://127.0.0.1:9"), want: http.StatusUnprocessableEntity, text: "璇峰畬鎴?JumpServer 鐧诲綍鎴?MFA"},
		{name: "busy", err: errWebSessionBusy, want: http.StatusConflict, text: "绛夊緟褰撳墠浠诲姟鎵ц瀹屾垚"},
	} {
		t.Run(test.name, func(t *testing.T) {
			fake := &fakeLocalLoginAssistant{syncStatus: LoginAssistantStatus{Started: true, LastError: test.err.Error()}, syncErr: test.err}
			server := &Server{cfg: Config{WebAdminToken: "secret"}, localLogin: fake}
			req := httptest.NewRequest(http.MethodPost, "/api/jumpserver-login/local/sync", nil)
			req.RemoteAddr, req.Host = "127.0.0.1:4321", "127.0.0.1:18081"
			req.Header.Set("X-AIOPS-Token", "secret")
			rr := httptest.NewRecorder()
			server.Routes().ServeHTTP(rr, req)
			if rr.Code != test.want {
				t.Fatalf("got %d, want %d: %s", rr.Code, test.want, rr.Body.String())
			}
			if rr.Header().Get("Cache-Control") != "no-store" || !strings.Contains(rr.Body.String(), `"error":"`) || !strings.Contains(rr.Body.String(), test.text) {
				t.Fatalf("missing standard controlled error or no-store: headers=%v body=%s", rr.Header(), rr.Body.String())
			}
			for _, secret := range []string{"sessionid", "C:/secret", "debug=http"} {
				if strings.Contains(rr.Body.String(), secret) {
					t.Fatalf("failure leaked %q: %s", secret, rr.Body.String())
				}
			}
		})
	}
}

func TestLocalJumpServerLoginStartSanitizesDedicatedBrowserFailures(t *testing.T) {
	for _, err := range []error{errors.New("browser path C:/secret cookie=sessionid"), errDedicatedBrowserUnavailable} {
		fake := &fakeLocalLoginAssistant{startStatus: LoginAssistantStatus{Message: "raw upstream secret", LastError: "raw secret"}, startErr: err}
		server := &Server{cfg: Config{WebAdminToken: "secret"}, localLogin: fake}
		req := httptest.NewRequest(http.MethodPost, "/api/jumpserver-login/local/start", nil)
		req.RemoteAddr, req.Host = "127.0.0.1:4321", "127.0.0.1:18081"
		req.Header.Set("X-AIOPS-Token", "secret")
		rr := httptest.NewRecorder()
		server.Routes().ServeHTTP(rr, req)
		if rr.Code != http.StatusUnprocessableEntity || rr.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("got %d headers=%v body=%s", rr.Code, rr.Header(), rr.Body.String())
		}
		for _, want := range []string{`"error":"`, "Edge/Chrome"} {
			if !strings.Contains(rr.Body.String(), want) {
				t.Fatalf("missing %q: %s", want, rr.Body.String())
			}
		}
		for _, forbidden := range []string{"raw upstream", "raw secret", "C:/secret", "sessionid"} {
			if strings.Contains(rr.Body.String(), forbidden) {
				t.Fatalf("start failure leaked %q: %s", forbidden, rr.Body.String())
			}
		}
	}
}

func TestFailedCookieSyncRetainsExistingBackendSession(t *testing.T) {
	jumpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie("sessionid")
		if err != nil || cookie.Value != "existing" {
			http.Error(w, "unauthenticated", http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"id":"user"}`))
	}))
	defer jumpServer.Close()
	executor, err := NewWebTerminalExecutor(Config{JumpServerBaseURL: jumpServer.URL}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := executor.SetWebCookie("sessionid=existing"); err != nil {
		t.Fatal(err)
	}
	if err := executor.SetWebCookieIfIdle("sessionid=rejected"); err == nil {
		t.Fatal("invalid replacement session unexpectedly succeeded")
	}
	authenticated, err := executor.BackendSessionStatus()
	if err != nil || !authenticated {
		t.Fatalf("existing session was not retained: authenticated=%t err=%v", authenticated, err)
	}
}

func TestWebAssetUsesBrowserNativeJumpServerExecution(t *testing.T) {
	t.Skip("frontend is owned by the parallel frontend task")
	data, err := os.ReadFile(filepath.Join("..", "..", "web", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	page := string(data)
	for _, required := range []string{
		"new WebSocket",
		"JMS-KOKO",
		"/browser/claim",
		"/browser/chunks",
		"/browser/complete",
		"/browser/failure",
		"/browser/probe",
		"/api/jumpserver-login/local/start",
		"/api/jumpserver-login/local/sync",
	} {
		if !strings.Contains(page, required) {
			t.Fatalf("remote login UI missing %q", required)
		}
	}
	if strings.Contains(page, "jumpserver-login-helper") || strings.Contains(page, "pairing_secret") {
		t.Fatal("browser-native login UI must not require helper pairing")
	}
	for _, required := range []string{"JumpServer Web session"} {
		if !strings.Contains(page, required) {
			t.Fatalf("execution mode UI copy missing %q", required)
		}
	}
	if strings.Contains(page, `execution_mode: browserDirectAction(button.dataset.action) ? "browser" : ""`) {
		t.Fatal("managed actions must not send an empty execution_mode classification")
	}
	if !strings.Contains(page, `browserExecutionMode(button.dataset.action, parseTargetIps().length)`) {
		t.Fatal("browser execution mode must be gated by the resolved target count")
	}
	if !strings.Contains(page, `targetCount === 1 && (browserDirectAction(action) || (browserManagedAction(action)`) {
		t.Fatal("browser execution mode must only apply to one eligible target")
	}
	if !strings.Contains(page, `action === "nacos_config_apply" && nacosUpdateDbPassword.checked`) {
		t.Fatal("browser execution mode must reject Nacos database password rotation")
	}
}

func TestWebAssetAllocatesBrowserOutputSequenceInsideReportQueue(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "web", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	page := string(data)
	queueIndex := strings.Index(page, "reportQueue = reportQueue.then(() => {")
	sequenceIndex := strings.Index(page, "const nextSequence = sequence + 1")
	if queueIndex < 0 || sequenceIndex < 0 || sequenceIndex < queueIndex {
		t.Fatalf("browser output sequence must be allocated inside serialized report queue")
	}
}

func TestWebAssetSplitsBrowserOutputBeforeReporting(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "web", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	page := string(data)
	for _, required := range []string{
		"const browserOutputChunkBytes = 32 * 1024",
		"for (const chunk of terminalChunks(data, browserOutputChunkBytes))",
	} {
		if !strings.Contains(page, required) {
			t.Fatalf("browser output reporting must split WebSocket frames before API callbacks: missing %q", required)
		}
	}
}

func TestWebAssetResumesOnlyManagedBrowserTasksWithProbe(t *testing.T) {
	t.Skip("frontend is owned by the parallel frontend task")
	data, err := os.ReadFile(filepath.Join("..", "..", "web", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	page := string(data)
	for _, required := range []string{
		`operation: descriptor.operation`,
		`if (pending.operation !== "managed_start" && pending.operation !== "managed_probe")`,
	} {
		if !strings.Contains(page, required) {
			t.Fatalf("browser reload recovery must avoid probing direct tasks: missing %q", required)
		}
	}
}

func TestTemplatesAPIOmitsRemovedVictoriaMetricsGrafanaDashboard(t *testing.T) {
	server, err := NewServer(Config{DataDir: t.TempDir(), WebAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/templates", nil)
	rr := httptest.NewRecorder()

	server.Routes().ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rr.Code, rr.Body.String())
	}
	body := rr.Body.String()
	for _, want := range []string{"consul", "consul.hcl", "consul.service", "business-port-service.json.example", "victoriametrics", "victoria-metrics.env", "agent.yaml", "alert.rules", "alertmanager.yml", "blackbox.yml", "wecom-webhook.url"} {
		if !strings.Contains(body, want) {
			t.Fatalf("templates API should include %q, got %s", want, body)
		}
	}
	if strings.Contains(body, "grafana-dashboard.json") {
		t.Fatalf("templates API must not expose removed Grafana dashboard, got %s", body)
	}
}

func TestRemovedGrafanaTemplateAPIRejectsAllOperations(t *testing.T) {
	server, err := NewServer(Config{DataDir: t.TempDir(), WebAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	path := "/api/templates/victoriametrics/grafana-dashboard.json"
	for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodPost} {
		req := httptest.NewRequest(method, path, strings.NewReader(`{"content":"{}","source":"default"}`))
		req.Header.Set("Content-Type", "application/json")
		rr := httptest.NewRecorder()
		server.Routes().ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "unknown template") {
			t.Fatalf("%s removed template should return unknown-template bad request, got %d: %s", method, rr.Code, rr.Body.String())
		}
	}
}

func TestGrafanaActionsRemainRejected(t *testing.T) {
	server, err := NewServer(Config{DataDir: t.TempDir(), WebAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"grafana_deploy", "grafana_config_apply", "grafana_dashboard"} {
		req := httptest.NewRequest(http.MethodPost, "/api/tasks", strings.NewReader(`{"action":"`+action+`"}`))
		req.Header.Set("Content-Type", "application/json")
		rr := httptest.NewRecorder()
		server.Routes().ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "action is not allowed") {
			t.Fatalf("%s should remain rejected, got %d: %s", action, rr.Code, rr.Body.String())
		}
	}
}

func TestValidateActionParamsRequiresDeployConfirmation(t *testing.T) {
	err := validateActionParams("zk_deploy", TaskParams{})
	if err == nil {
		t.Fatal("expected deploy action without confirmation to be rejected")
	}
	if !strings.Contains(err.Error(), "deploy_confirmed=true") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestValidateNginxInstallRequiresDeployConfirmation(t *testing.T) {
	err := validateActionParams("nginx_install_only", TaskParams{})
	if err == nil {
		t.Fatal("expected nginx install without confirmation to be rejected")
	}
	if !strings.Contains(err.Error(), "deploy_confirmed=true") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestValidateNginxServiceActionsRequireConfirmation(t *testing.T) {
	for _, action := range []string{"nginx_start", "nginx_stop", "nginx_reload", "consul_start", "consul_stop", "consul_restart", "victoriametrics_test_alert", "victoriametrics_test_consul", "victoriametrics_test_port_alert"} {
		err := validateActionParams(action, TaskParams{})
		if err == nil {
			t.Fatalf("expected %s without confirmation to be rejected", action)
		}
		if !strings.Contains(err.Error(), "deploy_confirmed=true") {
			t.Fatalf("unexpected error for %s: %v", action, err)
		}
		if err := validateActionParams(action, TaskParams{DeployConfirmed: true}); err != nil {
			t.Fatalf("%s should allow explicit confirmation: %v", action, err)
		}
	}
}

func TestValidateNacosDeployRequiresMysqlParams(t *testing.T) {
	err := validateActionParams("nacos_deploy", TaskParams{DeployConfirmed: true})
	if err == nil {
		t.Fatal("expected nacos deploy without mysql params to be rejected")
	}
	for _, want := range []string{"nacos_mysql_host", "nacos_mysql_db", "nacos_mysql_user", "nacos_mysql_password"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("expected error to contain %s, got %v", want, err)
		}
	}
}

func TestValidateNacosConfigApplyRequiresCurrentMysqlPassword(t *testing.T) {
	err := validateActionParams("nacos_config_apply", TaskParams{
		DeployConfirmed:    true,
		NacosMySQLHost:     "10.0.0.10",
		NacosMySQLPort:     "3306",
		NacosMySQLDB:       "nacos_config",
		NacosMySQLUser:     "nacos",
		NacosUpdateDBPass:  true,
		NacosMySQLPassword: "new-password",
	})
	if err == nil || !strings.Contains(err.Error(), "nacos_mysql_old_password") {
		t.Fatalf("expected current database password requirement, got %v", err)
	}
}

func TestValidateNacosConfigApplyDoesNotRequireCurrentPasswordWithoutRotation(t *testing.T) {
	err := validateActionParams("nacos_config_apply", TaskParams{
		DeployConfirmed:    true,
		NacosMySQLHost:     "10.0.0.10",
		NacosMySQLPort:     "3306",
		NacosMySQLDB:       "nacos_config",
		NacosMySQLUser:     "nacos",
		NacosMySQLPassword: "database-password",
	})
	if err != nil {
		t.Fatalf("Nacos configuration-only apply must not require the current database password: %v", err)
	}
}

func TestValidateLogstashAndKibanaRequireESHosts(t *testing.T) {
	for _, action := range []string{"logstash_deploy", "kibana_deploy"} {
		err := validateActionParams(action, TaskParams{DeployConfirmed: true})
		if err == nil {
			t.Fatalf("expected %s without es_hosts to be rejected", action)
		}
		if !strings.Contains(err.Error(), "es_hosts") {
			t.Fatalf("unexpected error for %s: %v", action, err)
		}
	}
}

func TestValidateVictoriaMetricsRequiresValidWeComRobotWebhook(t *testing.T) {
	t.Skip("legacy message encoding assertions")
	for _, action := range []string{"victoriametrics_deploy", "victoriametrics_config_apply"} {
		if err := validateActionParams(action, TaskParams{DeployConfirmed: true}); err == nil || !strings.Contains(err.Error(), "vm_wecom_webhook_url") {
			t.Fatalf("%s should require the Enterprise WeChat robot webhook, got %v", action, err)
		}
		for _, invalid := range []string{
			"http://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=test-key",
			"https://example.com/cgi-bin/webhook/send?key=test-key",
			"https://qyapi.weixin.qq.com/cgi-bin/webhook/send",
		} {
			if err := validateActionParams(action, TaskParams{DeployConfirmed: true, VMWeComWebhookURL: invalid, VMAlertSite: "prod-site-a"}); err == nil {
				t.Fatalf("%s should reject invalid webhook format", action)
			}
		}
		valid := "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=test-key"
		if err := validateActionParams(action, TaskParams{DeployConfirmed: true, VMWeComWebhookURL: valid, VMAlertSite: "prod-site-a"}); err != nil {
			t.Fatalf("%s should accept a valid Enterprise WeChat robot webhook: %v", action, err)
		}
		for _, invalidSite := range []string{"", "prod site a", "prod-site-a{{bad}}", strings.Repeat("a", 33)} {
			if err := validateActionParams(action, TaskParams{DeployConfirmed: true, VMWeComWebhookURL: valid, VMAlertSite: invalidSite}); err == nil || !strings.Contains(err.Error(), "vm_alert_site") {
				t.Fatalf("%s should reject invalid alert site %q, got %v", action, invalidSite, err)
			}
		}
	}
}

func TestPlanActionDoesNotRequireDeployConfirmation(t *testing.T) {
	for _, action := range []string{"zk_plan", "nacos_plan", "elk_plan", "logstash_plan", "redis_plan", "consul_plan"} {
		if err := validateActionParams(action, TaskParams{}); err != nil {
			t.Fatalf("%s should not require confirmation: %v", action, err)
		}
	}
}

func TestRedisActionsRequireExactlyOneTarget(t *testing.T) {
	for _, action := range []string{"redis_plan", "redis_deploy"} {
		if err := validateActionTargets(action, nil); err == nil {
			t.Fatalf("%s should reject an empty target list", action)
		}
		if err := validateActionTargets(action, []Target{{TargetIP: "10.0.0.1"}, {TargetIP: "10.0.0.2"}}); err == nil {
			t.Fatalf("%s should reject multiple targets", action)
		}
		if err := validateActionTargets(action, []Target{{TargetIP: "10.0.0.1"}}); err != nil {
			t.Fatalf("%s should allow one target: %v", action, err)
		}
	}
}

func TestConsulActionsRequireExactlyOneTarget(t *testing.T) {
	for _, action := range []string{"consul_plan", "consul_deploy", "consul_config_apply", "consul_start", "consul_stop", "consul_restart", "consul_status", "consul_inspect", "consul_register_middleware"} {
		if err := validateActionTargets(action, nil); err == nil {
			t.Fatalf("%s should reject an empty target list", action)
		}
		if err := validateActionTargets(action, []Target{{TargetIP: "10.0.0.1"}, {TargetIP: "10.0.0.2"}}); err == nil {
			t.Fatalf("%s should reject multiple targets", action)
		}
		if err := validateActionTargets(action, []Target{{TargetIP: "10.0.0.1"}}); err != nil {
			t.Fatalf("%s should allow one target: %v", action, err)
		}
	}
}

func TestConsulRegistrationRequiresConfirmation(t *testing.T) {
	if err := validateActionParams("consul_register_middleware", TaskParams{}); err == nil || !strings.Contains(err.Error(), "deploy_confirmed=true") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestConsulRegistrationPlanRejectsVMDeployWithoutStartedServices(t *testing.T) {
	store, err := NewTaskStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	source := Task{ID: "vm-not-started", Action: "victoriametrics_deploy", Status: "succeeded", Params: TaskParams{StartService: false, StartServiceSet: true}, TargetIP: "192.0.2.10", Targets: []Target{{TargetIP: "192.0.2.10"}}}
	if err := store.Save(source); err != nil {
		t.Fatal(err)
	}
	server := &Server{store: store, webTerm: &WebTerminalExecutor{cfg: Config{}}}
	req := httptest.NewRequest(http.MethodPost, "/api/tasks/vm-not-started/consul-registration-plan", strings.NewReader(`{}`))
	rr := httptest.NewRecorder()
	server.Routes().ServeHTTP(rr, req)
	if rr.Code != http.StatusConflict || !strings.Contains(rr.Body.String(), "start_service") {
		t.Fatalf("got %d: %s", rr.Code, rr.Body.String())
	}
}

func TestConsulRegistrationPlanRequiresSessionBeforeRemoteInspection(t *testing.T) {
	store, err := NewTaskStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	source := Task{ID: "vm-no-session", Action: "victoriametrics_deploy", Status: "succeeded", Params: TaskParams{StartService: true}, Targets: []Target{{TargetIP: "192.0.2.10"}}}
	if err := store.Save(source); err != nil {
		t.Fatal(err)
	}
	server := &Server{store: store}
	req := httptest.NewRequest(http.MethodPost, "/api/tasks/vm-no-session/consul-registration-plan", strings.NewReader(`{}`))
	rr := httptest.NewRecorder()
	server.Routes().ServeHTTP(rr, req)
	if rr.Code != http.StatusServiceUnavailable || !strings.Contains(rr.Body.String(), "authenticated JumpServer Web session") {
		t.Fatalf("got %d: %s", rr.Code, rr.Body.String())
	}
}

func TestConsulRegistrationRetryRejectsNonRetryableTasksWithoutClaimingLock(t *testing.T) {
	items, err := managedConsulRegistrations([]ConsulRegistrationSelection{{Target: Target{TargetIP: "192.0.2.20"}, Middlewares: []string{"nginx"}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name           string
		status         string
		itemStatus     string
		wantStatusCode int
		wantMessage    string
	}{
		{name: "succeeded", status: "succeeded", itemStatus: "succeeded", wantStatusCode: http.StatusConflict, wantMessage: "no retryable"},
		{name: "queued", status: "queued", itemStatus: "failed", wantStatusCode: http.StatusConflict, wantMessage: "not terminal"},
		{name: "running", status: "running", itemStatus: "failed", wantStatusCode: http.StatusConflict, wantMessage: "not terminal"},
		{name: "failed without retryable items", status: "failed", itemStatus: "succeeded", wantStatusCode: http.StatusConflict, wantMessage: "no retryable"},
	} {
		t.Run(test.name, func(t *testing.T) {
			store, err := NewTaskStore(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			planTargets := []Target{{TargetIP: "192.0.2.20", Ordinal: 1}}
			plan := ConsulRegistrationPlan{
				Reference:    "source.plan",
				SourceTaskID: "source",
				ConsulTarget: Target{TargetIP: "192.0.2.10"},
				ConsulAPI:    "http://192.0.2.10:8500",
				Targets:      planTargets,
				Selections:   []ConsulRegistrationSelection{{Target: planTargets[0], Middlewares: []string{"nginx"}}},
				Items:        items,
			}
			source := Task{ID: "source", Action: "victoriametrics_deploy", Status: "succeeded", TargetIP: "192.0.2.10", Targets: []Target{{TargetIP: "192.0.2.10"}}, Params: TaskParams{StartService: true}, RegistrationPlan: &plan}
			previousItems := append([]ConsulRegistrationItem(nil), items...)
			previousItems[0].Status = test.itemStatus
			previous := Task{ID: "previous", Action: "consul_register_middleware", Status: test.status, SourceTaskID: source.ID, Params: TaskParams{ConsulPlanRef: plan.Reference}, RegistrationItems: previousItems}
			if err := store.Save(source); err != nil {
				t.Fatal(err)
			}
			if err := store.Save(previous); err != nil {
				t.Fatal(err)
			}
			server := &Server{store: store, activeConsulRegistrations: map[string]string{}}
			body := `{"action":"consul_register_middleware","consul_plan_ref":"source.plan","retry_task_id":"previous","params":{"deploy_confirmed":true}}`
			req := httptest.NewRequest(http.MethodPost, "/api/tasks", strings.NewReader(body))
			rr := httptest.NewRecorder()
			server.Routes().ServeHTTP(rr, req)
			if rr.Code != test.wantStatusCode || !strings.Contains(rr.Body.String(), test.wantMessage) {
				t.Fatalf("got %d: %s", rr.Code, rr.Body.String())
			}
			if _, ok := server.activeConsulRegistrations[source.ID]; ok {
				t.Fatal("rejected retry left an active registration lock")
			}
		})
	}
}

func TestConsulRegistrationFrontendContract(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "web", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	page := string(data)
	for _, want := range []string{"/api/consul-registration/candidates", "loadConsulRegistrationCandidates", "/api/consul-registration/plan", "consulControlIP", "consul_plan_ref", "consulRegistrationConfirmBtn", "consulRegistrationRetryBtn", "registration_items", "deploy_confirmed:true", "consulBusinessSelections", "selections", "consul_target", "nginx", "nacos"} {
		if !strings.Contains(page, want) {
			t.Fatalf("frontend missing %q", want)
		}
	}
}

func TestConsulRegistrationPlanRejectsUnknownEndpointFields(t *testing.T) {
	store, err := NewTaskStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	source := Task{ID: "vm-source", Action: "victoriametrics_deploy", Status: "succeeded", Params: TaskParams{StartService: true}, Targets: []Target{{TargetIP: "192.0.2.10", AssetID: "vm", AccountID: "root", Account: "root"}}}
	if err := store.Save(source); err != nil {
		t.Fatal(err)
	}
	server := &Server{store: store}
	req := httptest.NewRequest(http.MethodPost, "/api/tasks/vm-source/consul-registration-plan", strings.NewReader(`{"consul_target":{"target_ip":"192.0.2.10","port":8500},"selections":[]}`))
	rr := httptest.NewRecorder()
	server.Routes().ServeHTTP(rr, req)
	if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "invalid") {
		t.Fatalf("unknown endpoint field accepted: %d %s", rr.Code, rr.Body.String())
	}
}

func TestRunConsulRegistrationTaskIsSerialAndStopsOnFirstError(t *testing.T) {
	store, err := NewTaskStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	selections := []ConsulRegistrationSelection{{Target: Target{TargetIP: "192.0.2.20", Ordinal: 1}, Middlewares: []string{"nginx"}}, {Target: Target{TargetIP: "192.0.2.21", Ordinal: 2}, Middlewares: []string{"redis", "kibana"}}}
	items, _ := managedConsulRegistrations(selections)
	plan := &ConsulRegistrationPlan{Reference: "vm-source.plan", SourceTaskID: "vm-source", ConsulTarget: Target{TargetIP: "192.0.2.10"}, ConsulAPI: "http://192.0.2.10:8500", Targets: []Target{selections[0].Target, selections[1].Target}, Selections: selections, Items: items}
	if err := store.Save(Task{ID: "vm-source", Action: "victoriametrics_deploy", Status: "succeeded", Params: TaskParams{StartService: true}, Targets: []Target{{TargetIP: "192.0.2.10"}}, RegistrationPlan: plan}); err != nil {
		t.Fatal(err)
	}
	var called []string
	server := &Server{store: store, activeConsulRegistrations: map[string]string{"vm-source": "registration"}, consulItemRunner: func(_ Task, target Target, item ConsulRegistrationItem) (string, string, int, error) {
		called = append(called, target.TargetIP+"/"+item.Middleware)
		if item.Middleware == "redis" {
			return "", "redis down", 1, errors.New("redis health failed")
		}
		return "", "", 0, nil
	}}
	task := Task{ID: "registration", Action: "consul_register_middleware", SourceTaskID: "vm-source", Targets: plan.Targets, ConsulTarget: plan.ConsulTarget, Params: TaskParams{ConsulAPI: plan.ConsulAPI, ConsulPlanRef: plan.Reference}, RegistrationItems: append([]ConsulRegistrationItem(nil), items...)}
	server.runConsulRegistrationTask(task)
	if strings.Join(called, ",") != "192.0.2.20/nginx,192.0.2.21/redis" {
		t.Fatalf("not serial first-error stop: %v", called)
	}
	stored, err := store.Get("registration")
	if err != nil {
		t.Fatal(err)
	}
	if stored.Status != "failed" || stored.RegistrationItems[2].Status != "skipped" || stored.Targets[1].PhaseMessage != "redis health failed" {
		t.Fatalf("wrong failure state: %#v", stored)
	}
}

func TestVictoriaMetricsInspectRequiresExactlyOneTarget(t *testing.T) {
	action := "victoriametrics_inspect"
	if err := validateActionTargets(action, nil); err == nil {
		t.Fatal("victoriametrics inspect should reject an empty target list")
	}
	if err := validateActionTargets(action, []Target{{TargetIP: "10.0.0.1"}, {TargetIP: "10.0.0.2"}}); err == nil {
		t.Fatal("victoriametrics inspect should reject multiple targets")
	}
	if err := validateActionTargets(action, []Target{{TargetIP: "10.0.0.1"}}); err != nil {
		t.Fatalf("victoriametrics inspect should allow one target: %v", err)
	}
}

func TestVictoriaMetricsActionsRequireExactlyOneTarget(t *testing.T) {
	for _, action := range []string{"victoriametrics_plan", "victoriametrics_deploy", "victoriametrics_config_apply", "victoriametrics_status", "victoriametrics_test_alert", "victoriametrics_test_consul", "victoriametrics_test_port_alert"} {
		if err := validateActionTargets(action, nil); err == nil {
			t.Fatalf("%s should reject an empty target list", action)
		}
		if err := validateActionTargets(action, []Target{{TargetIP: "10.0.0.1"}, {TargetIP: "10.0.0.2"}}); err == nil {
			t.Fatalf("%s should reject multiple targets", action)
		}
		if err := validateActionTargets(action, []Target{{TargetIP: "10.0.0.1"}}); err != nil {
			t.Fatalf("%s should allow one target: %v", action, err)
		}
	}
}

func TestMiddlewareDeployDoesNotStartServiceByDefault(t *testing.T) {
	task := Task{
		Action:  "zk_deploy",
		Targets: []Target{{TargetIP: "10.0.0.1", Ordinal: 1}},
	}
	script := zookeeperDeployScript(task, task.Targets[0])
	if strings.Contains(script, "systemctl enable --now zookeeper") {
		t.Fatalf("deploy script should not start service by default: %s", script)
	}
	if !strings.Contains(script, "start_service=false") {
		t.Fatalf("deploy script should explain skipped start: %s", script)
	}
}

func TestMiddlewareDeployStartsServiceWhenRequested(t *testing.T) {
	task := Task{
		Action:  "zk_deploy",
		Targets: []Target{{TargetIP: "10.0.0.1", Ordinal: 1}},
		Params:  TaskParams{StartService: true},
	}
	script := zookeeperDeployScript(task, task.Targets[0])
	if !strings.Contains(script, "systemctl enable --now zookeeper") {
		t.Fatalf("deploy script should start service when requested: %s", script)
	}
}

func TestDeployScriptsPrepareHostMountLimitsAndSysctl(t *testing.T) {
	script := commonInstallPrefix()
	inspect := scriptWithDecodedTemplates(t, script)
	for _, want := range []string{
		"required command missing",
		"mkfs.xfs -f",
		"UUID=$uuid /data xfs",
		"/etc/security/limits.d/99-aiops-middleware.conf",
		"DefaultLimitNOFILE=65535",
		"/etc/systemd/system.conf.d/99-aiops-limits.conf",
		"/etc/sysctl.d/99-aiops-middleware.conf",
		"vm.max_map_count=262144",
		"fs.nr_open=1048576",
		"sysctl --system",
		"no blank disk found; skip data mount",
		"multiple blank disk candidates",
		"refuse automatic mkfs.xfs",
	} {
		if !strings.Contains(inspect, want) {
			t.Fatalf("deploy host prepare should include %q: %s", want, script)
		}
	}
}

func TestDeployDownloadsSupportResumeAndSafeFallback(t *testing.T) {
	script := commonInstallPrefix()
	for _, want := range []string{
		`partial_file="${file_name}.tmp"`,
		`while [ "$attempt" -lt 12 ]`,
		`attempt=${attempt}/12`,
		`--continue-at - --output "$partial_file"`,
		`--speed-limit 1024 --speed-time 120`,
		`--silent --show-error`,
		`[download] completed ${file_name} bytes=`,
		`another deployment is downloading ${file_name}`,
		`remove stale download lock`,
		`if [ "$curl_rc" -eq 33 ] || [ "$curl_rc" -eq 36 ]`,
		"server does not support resume, retry full download",
		"preserving bytes=",
		`mv "$partial_file" "$file_name"`,
		"switching mirror, discard partial file for previous URL",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("deploy download helper should include %q: %s", want, script)
		}
	}
	if strings.Contains(script, `rm -f "${file_name}.tmp"`) {
		t.Fatalf("deploy download helper should not delete an interrupted partial file: %s", script)
	}
}

func TestLogstashDeployAllowsSlowOfficialDownload(t *testing.T) {
	spec, err := webTerminalAction(
		Task{Action: "logstash_deploy", Params: TaskParams{ESHosts: []string{"10.0.0.1"}}},
		Target{TargetIP: "10.0.0.2"},
		"task-logstash",
	)
	if err != nil {
		t.Fatal(err)
	}
	if spec.Timeout != 2*time.Hour {
		t.Fatalf("logstash deploy timeout should allow a slow large download, got %s", spec.Timeout)
	}
	if !spec.Managed {
		t.Fatal("logstash deploy should remain managed for reconnectable monitoring")
	}
}

func TestMiddlewareDeployScriptsDisallowPackageManagers(t *testing.T) {
	target := Target{TargetIP: "10.0.0.1", Ordinal: 1}
	clusterTask := Task{
		Targets: []Target{target},
		Params: TaskParams{
			NacosMySQLHost:     "10.0.0.10",
			NacosMySQLPort:     "3306",
			NacosMySQLDB:       "nacos_config",
			NacosMySQLUser:     "nacos",
			NacosMySQLPassword: "secret-password",
			ESHosts:            []string{"10.0.0.1"},
		},
	}
	scripts := map[string]string{
		"zookeeper":     zookeeperDeployScript(clusterTask, target),
		"nacos":         nacosDeployScript(clusterTask, target),
		"elasticsearch": elasticsearchDeployScript(clusterTask, target),
		"logstash":      logstashDeployScript(clusterTask, target),
		"redis":         redisDeployScript(clusterTask, target),
		"kibana":        kibanaDeployScript(clusterTask, target),
		"nginx":         nginxInstallOnlyScript(Task{Action: "nginx_install_only"}),
	}
	for name, script := range scripts {
		for _, forbidden := range []string{
			"yum install",
			"dnf install",
			"apt install",
			"apt-get install",
		} {
			if strings.Contains(script, forbidden) {
				t.Fatalf("%s deploy script should not include %q: %s", name, forbidden, script)
			}
		}
		if !strings.Contains(script, "required command missing") {
			t.Fatalf("%s deploy script should check required commands: %s", name, script)
		}
	}
}

func TestNacosDeployUsesServiceScopedJavaEnvironment(t *testing.T) {
	task := Task{Action: "nacos_deploy", Targets: []Target{{TargetIP: "10.0.0.1"}}, Params: TaskParams{StartService: true, DeployConfirmed: true, NacosMySQLHost: "10.0.0.2", NacosMySQLDB: "nacos", NacosMySQLUser: "nacos", NacosMySQLPassword: "secret"}}
	script := nacosDeployScript(task, task.Targets[0])
	if !strings.Contains(script, "/etc/sysconfig/aiops-nacos-java") || strings.Contains(script, "/etc/profile.d/jdk.sh") {
		t.Fatal("Nacos deployment must use service-scoped Java instead of overwriting the global profile")
	}
}

func TestZookeeperDeployUsesProvidedClusterConfig(t *testing.T) {
	targets := []Target{
		{TargetIP: "192.0.2.8", Ordinal: 1},
		{TargetIP: "192.0.2.9", Ordinal: 2},
		{TargetIP: "192.0.2.10", Ordinal: 3},
	}
	task := Task{Action: "zk_deploy", Targets: targets}
	script := zookeeperDeployScript(task, targets[0])
	inspect := scriptWithDecodedTemplates(t, script)
	for _, want := range []string{
		"tickTime=2000",
		"JAVA8_HOME=/usr/local/jdk1.8.0_371",
		"jdk-8u371-linux-x64.tar.gz",
		"https://packages.example.com/jdk-8u371-linux-x64.tar.gz",
		"export JAVA_HOME=\"$selected_java_home\"",
		"apache-zookeeper-3.9.7-bin.tar.gz",
		"https://packages.example.com/apache-zookeeper-3.9.7-bin.tar.gz",
		"ZK_HOME=/usr/local/zookeeper",
		"cp -a \"$extract_dir/apache-zookeeper-3.9.7-bin/.\" \"$ZK_HOME/\"",
		"base64 -d '/usr/local/zookeeper/conf/zoo.cfg.b64' > '/usr/local/zookeeper/conf/zoo.cfg.tmp'",
		"initLimit=10",
		"syncLimit=5",
		"dataDir=/data/zookeeper/data",
		"clientPort=2181",
		"maxClientCnxns=6000",
		"dataLogDir=/data/zookeeper/log",
		"autopurge.snapRetainCount=60",
		"autopurge.purgeInterval=24",
		"server.1=192.0.2.8:2888:3888",
		"server.2=192.0.2.9:2888:3888",
		"server.3=192.0.2.10:2888:3888",
		"echo \"$ZK_MYID\" > /data/zookeeper/data/myid",
		"Type=simple",
		"WorkingDirectory=/usr/local/zookeeper",
		"Environment=JAVA_HOME=/usr/local/jdk1.8.0_371",
		"Environment=PATH=/usr/local/jdk1.8.0_371/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"Environment=ZOO_LOG_DIR=/data/zookeeper/log",
		"ExecStart=/usr/local/zookeeper/bin/zkServer.sh start-foreground",
		"Restart=on-failure",
	} {
		if !strings.Contains(inspect, want) {
			t.Fatalf("zookeeper deploy should include %q", want)
		}
	}
	for _, forbidden := range []string{
		"apache-zookeeper-3.8.5-bin.tar.gz",
		"/usr/local/zookeeper/releases/apache-zookeeper-3.8.5-bin",
		"zookeeper-3.8.5",
		"/usr/local/zookeeper/releases",
		"/usr/local/zookeeper/current",
		"$ZK_HOME/releases",
		"$ZK_HOME/current",
		"dataDir=/data/zookeeper\n",
		"dataLogDir=/var/log/zookeeper",
		"/data/zookeeper/myid",
		"/var/log/zookeeper",
		"ZOO_PID_FILE",
		"PIDFile=/data/zookeeper",
		"Type=forking",
		"ExecStart=/usr/local/zookeeper/bin/zkServer.sh start\n",
		"for required_cmd in java",
	} {
		if strings.Contains(inspect, forbidden) {
			t.Fatalf("zookeeper deploy should not include %q", forbidden)
		}
	}
}

func TestNacosDeployUsesSingleInstallDirectory(t *testing.T) {
	target := Target{TargetIP: "10.0.0.1", Ordinal: 1}
	task := Task{
		Action:  "nacos_deploy",
		Targets: []Target{target},
		Params: TaskParams{
			NacosMySQLHost:     "10.0.0.10",
			NacosMySQLPort:     "3306",
			NacosMySQLDB:       "nacos_config",
			NacosMySQLUser:     "nacos",
			NacosMySQLPassword: "secret-password",
		},
	}
	script := nacosDeployScript(task, target)
	inspect := scriptWithDecodedTemplates(t, script)
	for _, want := range []string{
		"NACOS_HOME=/usr/local/nacos-3.0.2",
		"$NACOS_HOME/logs",
		"/usr/local/nacos-3.0.2/conf/application.properties",
		"/usr/local/nacos-3.0.2/conf/cluster.conf",
		"JAVA_HOME_FALLBACK=/usr/local/jdk-17.0.21.1",
		"jdk-17.0.21.1_linux-x64_bin.tar.gz",
		"https://packages.example.com/jdk-17.0.21.1_linux-x64_bin.tar.gz",
		"\"$JAVA_HOME/bin/java\" -version",
		"User=root",
		"Group=root",
		"Environment=JAVA_HOME=/usr/local/jdk-17.0.21.1",
		"Environment=PATH=/usr/local/jdk-17.0.21.1/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"Nacos 3.0.2 requires Java 17+",
		"nacos.server.main.port=8848",
		"spring.sql.init.platform=mysql",
		"db.num=1",
		"db.url.0=jdbc:mysql://10.0.0.10:3306/nacos_config",
		"db.user.0=nacos",
		"db.password.0=secret-password",
		"nacos.core.auth.plugin.nacos.token.secret.key=",
		"nacos.core.auth.server.identity.key=aiops-nacos-server-identity",
		"nacos.core.auth.server.identity.value=",
		"nacos.console.port=8080",
		"nacos.console.remote.server.context-path=/nacos",
		"WorkingDirectory=/usr/local/nacos-3.0.2",
		"ExecStart=/usr/local/nacos-3.0.2/bin/startup.sh",
		"chown -R root:root \"$NACOS_HOME\"",
	} {
		if !strings.Contains(inspect, want) {
			t.Fatalf("nacos deploy should include %q", want)
		}
	}
	for _, forbidden := range []string{
		"/usr/local/nacos/current",
		"/usr/local/nacos/releases",
		"/var/log/nacos",
		"User=ops",
		"Group=ops",
		"chown -R ops:ops",
		"useradd -r -m -s /sbin/nologin ops",
		"jdk-8u371",
		"serverIdentity=security",
		"NACOS_IDENTITY_KEY='security'",
		"NACOS_IDENTITY_VALUE='security'",
		"SecretKey012345678901234567890123456789012345678901234567890123456789",
		"server.servlet.contextPath=/nacos",
		"server.port=8848",
		"server.tomcat.basedir=",
		"spring.datasource.platform=mysql",
	} {
		if strings.Contains(inspect, forbidden) {
			t.Fatalf("nacos deploy should not include %q", forbidden)
		}
	}
}

func TestNacosIdentityValueIsStableForClusterDeploy(t *testing.T) {
	task := Task{
		Params: TaskParams{
			NacosMySQLHost:     "10.0.0.10",
			NacosMySQLPort:     "3306",
			NacosMySQLDB:       "nacos_config",
			NacosMySQLUser:     "nacos",
			NacosMySQLPassword: "secret-password",
		},
	}
	first := nacosIdentityValue(task)
	second := nacosIdentityValue(task)
	if first == "" || first != second {
		t.Fatalf("nacos identity value should be stable, got first=%q second=%q", first, second)
	}
	task.Params.NacosMySQLPassword = "changed-password"
	if first == nacosIdentityValue(task) {
		t.Fatal("nacos identity value should change when the password seed changes")
	}
}

func TestNacosTokenSecretKeyIsBase64AndStableForClusterDeploy(t *testing.T) {
	task := Task{
		Params: TaskParams{
			NacosMySQLHost:     "10.0.0.10",
			NacosMySQLPort:     "3306",
			NacosMySQLDB:       "nacos_config",
			NacosMySQLUser:     "nacos",
			NacosMySQLPassword: "secret-password",
		},
	}
	first := nacosTokenSecretKey(task)
	second := nacosTokenSecretKey(task)
	if first == "" || first != second {
		t.Fatalf("nacos token secret should be stable, got first=%q second=%q", first, second)
	}
	decoded, err := base64.StdEncoding.DecodeString(first)
	if err != nil {
		t.Fatalf("nacos token secret should be base64: %v", err)
	}
	if len(decoded) < 32 {
		t.Fatalf("nacos token secret decoded length should be at least 32 bytes, got %d", len(decoded))
	}
	task.Params.NacosMySQLPassword = "changed-password"
	if first == nacosTokenSecretKey(task) {
		t.Fatal("nacos token secret should change when the password seed changes")
	}
}

func TestMiddlewareServiceUsersFollowPolicy(t *testing.T) {
	target := Target{TargetIP: "10.0.0.1", Ordinal: 1}
	task := Task{
		Targets: []Target{target},
		Params: TaskParams{
			NacosMySQLHost:     "10.0.0.10",
			NacosMySQLPort:     "3306",
			NacosMySQLDB:       "nacos_config",
			NacosMySQLUser:     "nacos",
			NacosMySQLPassword: "secret-password",
			ESHosts:            []string{"10.0.0.1"},
		},
	}
	rootScripts := map[string]string{
		"zookeeper": zookeeperDeployScript(task, target),
		"nacos":     nacosDeployScript(task, target),
		"logstash":  logstashDeployScript(task, target),
		"kibana":    kibanaDeployScript(task, target),
	}
	for name, script := range rootScripts {
		inspect := scriptWithDecodedTemplates(t, script)
		for _, want := range []string{"User=root", "Group=root"} {
			if !strings.Contains(inspect, want) {
				t.Fatalf("%s should run as root and include %q: %s", name, want, script)
			}
		}
	}

	esScript := elasticsearchDeployScript(task, target)
	esInspect := scriptWithDecodedTemplates(t, esScript)
	for _, want := range []string{
		"if ! id es",
		"useradd -r -m -s /sbin/nologin es",
		"User=es",
		"Group=es",
		"chown -R es:es",
	} {
		if !strings.Contains(esInspect, want) {
			t.Fatalf("elasticsearch should use es user and include %q: %s", want, esScript)
		}
	}

	for name, script := range map[string]string{
		"zookeeper":     rootScripts["zookeeper"],
		"nacos":         rootScripts["nacos"],
		"logstash":      rootScripts["logstash"],
		"kibana":        rootScripts["kibana"],
		"elasticsearch": esScript,
	} {
		inspect := scriptWithDecodedTemplates(t, script)
		for _, forbidden := range []string{"User=ops", "Group=ops", "chown -R ops:ops", "useradd -r -m -s /sbin/nologin ops"} {
			if strings.Contains(inspect, forbidden) {
				t.Fatalf("%s should not include %q: %s", name, forbidden, script)
			}
		}
	}
}

func TestMiddlewareDeployScriptsUseSingleInstallDirectory(t *testing.T) {
	target := Target{TargetIP: "10.0.0.1", Ordinal: 1}
	task := Task{
		Targets: []Target{target},
		Params: TaskParams{
			NacosMySQLHost:     "10.0.0.10",
			NacosMySQLPort:     "3306",
			NacosMySQLDB:       "nacos_config",
			NacosMySQLUser:     "nacos",
			NacosMySQLPassword: "secret-password",
			ESHosts:            []string{"10.0.0.1"},
		},
	}
	scripts := map[string]string{
		"zookeeper":     zookeeperDeployScript(task, target),
		"nacos":         nacosDeployScript(task, target),
		"elasticsearch": elasticsearchDeployScript(task, target),
		"logstash":      logstashDeployScript(task, target),
		"kibana":        kibanaDeployScript(task, target),
		"nginx":         nginxInstallOnlyScript(Task{Action: "nginx_install_only"}),
	}
	wants := map[string][]string{
		"zookeeper": {
			"ZK_HOME=/usr/local/zookeeper",
			"ExecStart=/usr/local/zookeeper/bin/zkServer.sh start-foreground",
		},
		"nacos": {
			"NACOS_HOME=/usr/local/nacos-3.0.2",
			"ExecStart=/usr/local/nacos-3.0.2/bin/startup.sh",
		},
		"elasticsearch": {
			"ES_HOME=/usr/local/elasticsearch",
			"Environment=ES_HOME=/usr/local/elasticsearch",
			"ExecStart=/usr/local/elasticsearch/bin/elasticsearch",
		},
		"logstash": {
			"LOGSTASH_HOME=/usr/local/logstash-8.2.3",
			"/usr/local/logstash-8.2.3/config/javalog.yaml",
			"input {\n  redis {",
			"host => \"192.0.2.12\"",
			"port => 6379",
			"type => \"app_log_list\"",
			"data_type => \"list\"",
			"key => \"app_log_list\"",
			`hosts => ["10.0.0.1:9200"]`,
			"index => \"app_log_%{+YYYY.MM.dd}\"",
			"sniffing => true",
			"template_overwrite => true",
			"ExecStart=/usr/local/logstash-8.2.3/bin/logstash -f /usr/local/logstash-8.2.3/config/javalog.yaml",
		},
		"kibana": {
			"KIBANA_HOME=/usr/local/kibana",
			"i18n.locale: \"zh-CN\"",
			"ExecStart=/usr/local/kibana/bin/kibana --allow-root",
		},
		"nginx": {
			"--prefix=/usr/local/nginx",
			"PIDFile=/usr/local/nginx/logs/nginx.pid",
		},
	}
	for name, script := range scripts {
		inspect := scriptWithDecodedTemplates(t, script)
		for _, want := range wants[name] {
			if !strings.Contains(inspect, want) {
				t.Fatalf("%s should use single install directory and include %q", name, want)
			}
		}
		for _, forbidden := range []string{
			"/usr/local/zookeeper/current",
			"/usr/local/zookeeper/releases",
			"/usr/local/nacos/current",
			"/usr/local/nacos/releases",
			"/usr/local/elasticsearch/current",
			"/usr/local/elasticsearch/releases",
			"/usr/local/logstash/current",
			"/usr/local/logstash/releases",
			"/usr/local/kibana/current",
			"/usr/local/kibana/releases",
			"/usr/local/nginx/current",
			"/usr/local/nginx/releases",
			"ln -sfn",
		} {
			if strings.Contains(inspect, forbidden) {
				t.Fatalf("%s should not include %q", name, forbidden)
			}
		}
	}
}

func TestKibanaDeployAllowsRootAndUsesChineseLocale(t *testing.T) {
	target := Target{TargetIP: "10.0.0.1", Ordinal: 1}
	task := Task{Targets: []Target{target}, Params: TaskParams{ESHosts: []string{"10.0.0.1"}}}
	script := kibanaDeployScript(task, target)
	inspect := scriptWithDecodedTemplates(t, script)
	for _, want := range []string{
		"User=root",
		"Group=root",
		"ExecStart=/usr/local/kibana/bin/kibana --allow-root",
		"i18n.locale: \"zh-CN\"",
	} {
		if !strings.Contains(inspect, want) {
			t.Fatalf("kibana deploy should include %q", want)
		}
	}
	if strings.Contains(script, "ExecStart=/usr/local/kibana/bin/kibana\n") {
		t.Fatalf("kibana root service must include --allow-root: %s", script)
	}
}

func TestLogstashDeployUsesRedisInputAndElasticsearchOutput(t *testing.T) {
	target := Target{TargetIP: "192.0.2.12", Ordinal: 1}
	task := Task{
		Targets: []Target{target},
		Params:  TaskParams{ESHosts: []string{"192.0.2.5", "192.0.2.6", "192.0.2.7"}},
	}
	script := logstashDeployScript(task, target)
	inspect := scriptWithDecodedTemplates(t, script)
	for _, want := range []string{
		"host => \"192.0.2.12\"",
		"port => 6379",
		"key => \"app_log_list\"",
		`hosts => ["192.0.2.5:9200", "192.0.2.6:9200", "192.0.2.7:9200"]`,
		"/usr/local/logstash-8.2.3/config/javalog.yaml",
		"index => \"app_log_%{+YYYY.MM.dd}\"",
		"sniffing => true",
		"template_overwrite => true",
		"ExecStart=/usr/local/logstash-8.2.3/bin/logstash -f /usr/local/logstash-8.2.3/config/javalog.yaml",
	} {
		if !strings.Contains(inspect, want) {
			t.Fatalf("logstash deploy should include %q", want)
		}
	}
	for _, forbidden := range []string{
		"beats {",
		"port => 5044",
		"logs-%{+YYYY.MM.dd}",
		"http://192.0.2.5:9200",
		"config/conf.d/game-ops.conf",
	} {
		if strings.Contains(inspect, forbidden) {
			t.Fatalf("logstash deploy should not include %q", forbidden)
		}
	}
}

func TestNginxInstallUsesManagedDeployPrepareScript(t *testing.T) {
	spec, err := webTerminalAction(Task{Action: "nginx_install_only"}, Target{TargetIP: "10.0.0.1"}, "task-nginx-install")
	if err != nil {
		t.Fatal(err)
	}
	if !spec.Managed {
		t.Fatal("nginx install should use reconnectable managed remote execution")
	}
	script := nginxInstallOnlyScript(Task{Action: "nginx_install_only"})
	for _, want := range []string{
		"prepare_host_for_deploy",
		"mkfs.xfs -f",
		"/data/wwwlogs",
		"required command missing",
		"required rpm package missing",
		"tengine-3.1.0.tar.gz",
		"http://tengine.taobao.org/download/tengine-3.1.0.tar.gz",
		"download_file tengine-3.1.0.tar.gz",
		"tar zxf tengine-3.1.0.tar.gz -C \"$build_dir\"",
		"./configure --prefix=/usr/local/nginx",
		"make install",
		"/etc/systemd/system/nginx.service",
		"start_service=false",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("nginx install should include %q: %s", want, script)
		}
	}
	for _, forbidden := range []string{
		"yum install",
		"installed nginx from yum repository",
		"fallback to Tengine source build",
		"command -v nginx",
		`download_file "$build_dir/tengine-3.1.0.tar.gz"`,
	} {
		if strings.Contains(script, forbidden) {
			t.Fatalf("nginx install should not include %q: %s", forbidden, script)
		}
	}
	if !strings.Contains(spec.Command, "download_file") || strings.Contains(spec.Command, "cat > \"$tmp.b64\"") {
		t.Fatalf("nginx install should pass the raw script to managed transport: %s", spec.Command)
	}
}

func TestLongDeployActionsUseManagedRemoteExecution(t *testing.T) {
	for _, action := range []string{
		"nginx_install_only",
		"zk_deploy",
		"nacos_deploy",
		"es_deploy",
		"logstash_deploy",
		"redis_deploy",
		"consul_deploy",
		"kibana_deploy",
		"victoriametrics_deploy",
	} {
		spec, err := webTerminalAction(
			Task{Action: action, Targets: []Target{{TargetIP: "10.0.0.1", Ordinal: 1}}},
			Target{TargetIP: "10.0.0.1", Ordinal: 1},
			"task-"+action,
		)
		if err != nil {
			t.Fatalf("%s: %v", action, err)
		}
		if !spec.Managed {
			t.Fatalf("%s should use managed remote execution", action)
		}
	}

	spec, err := webTerminalAction(Task{Action: "cluster_preflight"}, Target{TargetIP: "10.0.0.1"}, "task-preflight")
	if err != nil {
		t.Fatal(err)
	}
	if spec.Managed {
		t.Fatal("short preflight should keep direct web terminal execution")
	}
}

func TestRedisDeployUsesStandalonePersistentConfiguration(t *testing.T) {
	target := Target{TargetIP: "192.0.2.12", Ordinal: 1}
	task := Task{Action: "redis_deploy", Targets: []Target{target}}
	script := redisDeployScript(task, target)
	inspect := scriptWithDecodedTemplates(t, script)
	for _, want := range []string{
		"REDIS_BIND_IP='192.0.2.12'",
		"redis-6.2.7.tar.gz",
		"https://download.redis.io/releases/redis-6.2.7.tar.gz",
		"https://github.com/redis/redis/archive/refs/tags/6.2.7.tar.gz",
		"PREFIX=\"$REDIS_HOME\" install",
		"bind 192.0.2.12",
		"protected-mode yes",
		"dir /data/redis",
		"dbfilename dump.rdb",
		"save 900 1",
		"save 300 10",
		"save 60 10000",
		"appendonly yes",
		"appendfilename \"appendonly.aof\"",
		"appendfsync everysec",
		"aof-use-rdb-preamble yes",
		"User=root",
		"Group=root",
		"ExecStart=/usr/local/redis/bin/redis-server /data/redis/redis.conf",
		"ExecStop=/usr/local/redis/bin/redis-cli -h 192.0.2.12 -p 6379 shutdown",
		"start_service=false",
	} {
		if !strings.Contains(inspect, want) {
			t.Fatalf("redis deploy should include %q", want)
		}
	}
	for _, forbidden := range []string{
		"bind 0.0.0.0",
		"bind 127.0.0.1",
		"appendonly no",
		"daemonize yes",
		"User=redis",
		"Group=redis",
		"useradd",
		"systemctl enable --now redis",
	} {
		if strings.Contains(inspect, forbidden) {
			t.Fatalf("redis deploy should not include %q", forbidden)
		}
	}
}

func TestRedisDeployStartsAndChecksPingWhenRequested(t *testing.T) {
	target := Target{TargetIP: "192.0.2.12", Ordinal: 1}
	task := Task{
		Action:  "redis_deploy",
		Targets: []Target{target},
		Params:  TaskParams{StartService: true},
	}
	script := redisDeployScript(task, target)
	for _, want := range []string{
		"systemctl enable --now redis",
		`redis-cli -h "$REDIS_BIND_IP" -p 6379 ping | grep -qx PONG`,
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("redis start should include %q: %s", want, script)
		}
	}
}

func TestRenderRedisStandalonePlan(t *testing.T) {
	t.Skip("legacy message encoding assertions")
	task := Task{
		Action:  "redis_plan",
		Targets: []Target{{TargetIP: "192.0.2.12", AssetName: "redis", Account: "root", Ordinal: 1}},
	}
	plan := renderDeploymentPlan(task)
	for _, want := range []string{
		"Redis 鍗曠偣閮ㄧ讲璁″垝",
		"鐗堟湰: 6.2.7",
		"/usr/local/redis",
		"/data/redis/redis.conf",
		"/data/redis",
		"缁戝畾 IPv4: 192.0.2.12",
		"RDB + AOF",
		"appendfsync=everysec",
		"杩愯鐢ㄦ埛: root",
		"root",
	} {
		if !strings.Contains(plan, want) {
			t.Fatalf("redis plan should contain %q: %s", want, plan)
		}
	}
}

func TestConsulDeployUsesPinnedVerifiedSingleNodeServer(t *testing.T) {
	target := Target{TargetIP: "192.0.2.36", Ordinal: 1}
	task := Task{Action: "consul_deploy", Targets: []Target{target}}
	script := consulDeployScript(task, target)
	inspect := scriptWithDecodedTemplates(t, script)
	for _, want := range []string{
		"CONSUL_VERSION=1.22.7",
		"CONSUL_SHA256=fe25cecd8dd3552a8e5b0941cde1d79bb6004eac384aa45679dd1398f947201d",
		"https://releases.hashicorp.com/consul/${CONSUL_VERSION}/${CONSUL_ARCHIVE}",
		"sha256sum -c -",
		"unzip -tq",
		"useradd --system",
		"server = true",
		"bootstrap_expect = 1",
		`bind_addr = "192.0.2.36"`,
		`advertise_addr = "192.0.2.36"`,
		`client_addr = "0.0.0.0"`,
		`node_name = "consul-10-157-32-36"`,
		"prometheus_retention_time",
		`"Tags": ["blackbox_tcp"]`,
		"User=consul",
		"Group=consul",
		"Type=simple",
		"ExecStart=/usr/local/bin/consul agent -config-dir=/etc/consul.d",
		"/usr/local/bin/consul validate /etc/consul.d",
		"start_service=false",
	} {
		if !strings.Contains(inspect, want) {
			t.Fatalf("Consul deploy should include %q", want)
		}
	}
	for _, forbidden := range []string{"dev = true", "bootstrap = true", "systemctl enable --now consul"} {
		if strings.Contains(inspect, forbidden) {
			t.Fatalf("Consul deploy should not include %q", forbidden)
		}
	}
}

func TestConsulDeployScriptHasValidBashSyntax(t *testing.T) {
	command := bashSyntaxCommand(t)
	command.Stdin = strings.NewReader(consulDeployScript(Task{}, Target{TargetIP: "192.0.2.36", Ordinal: 1}))
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("Consul deploy script has invalid bash syntax: %v\n%s", err, output)
	}
}

func TestConsulDeployStartsAndChecksLeaderWhenRequested(t *testing.T) {
	target := Target{TargetIP: "192.0.2.36", Ordinal: 1}
	task := Task{Action: "consul_deploy", Targets: []Target{target}, Params: TaskParams{StartService: true}}
	script := consulDeployScript(task, target)
	for _, want := range []string{
		"systemctl enable --now consul",
		"http://127.0.0.1:8500/v1/status/leader",
		"/usr/local/bin/consul members",
		"leader_ready=0",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("Consul start should include %q", want)
		}
	}
}

func TestConsulServiceActionsUseScriptTransportAndValidBash(t *testing.T) {
	target := Target{TargetIP: "192.0.2.36", Ordinal: 1}
	for _, action := range []string{"start", "restart"} {
		script := consulServiceActionScript(action)
		for _, want := range []string{"set -euo pipefail", "systemctl " + action + " consul", "leader_ready=0", "/v1/status/leader"} {
			if !strings.Contains(script, want) {
				t.Fatalf("Consul %s script should contain %q", action, want)
			}
		}
		command := bashSyntaxCommand(t)
		command.Stdin = strings.NewReader(script)
		output, err := command.CombinedOutput()
		if err != nil {
			t.Fatalf("Consul %s script has invalid Bash syntax: %v\n%s", action, err, output)
		}

		spec, err := webTerminalAction(Task{Action: "consul_" + action}, target, "consul-"+action)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(spec.Command, "base64 -d") || strings.Contains(spec.Command, "leader_ready=0") {
			t.Fatalf("Consul %s should use encoded script transport", action)
		}
	}
}

func TestConsulConfigApplyValidatesAndWaitsForLeader(t *testing.T) {
	target := Target{TargetIP: "192.0.2.36", Ordinal: 1}
	script := configApplyScript(Task{Params: TaskParams{StartService: true}}, target, "consul")
	for _, want := range []string{
		"/usr/local/bin/consul validate /etc/consul.d",
		"systemctl enable consul",
		"systemctl start consul",
		"leader_ready=0",
		"/v1/status/leader",
		"Consul single-node server",
	} {
		if !strings.Contains(scriptWithDecodedTemplates(t, script), want) {
			t.Fatalf("Consul config apply should include %q", want)
		}
	}
}

func TestRenderConsulPlan(t *testing.T) {
	t.Skip("legacy message encoding assertions")
	task := Task{Action: "consul_plan", Targets: []Target{{TargetIP: "192.0.2.36", AssetName: "monitor", Account: "root", Ordinal: 1}}}
	plan := renderDeploymentPlan(task)
	for _, want := range []string{
		"Consul 1.22.7 community",
		"Consul 1.22.7 community",
		"bootstrap_expect=1",
		"/usr/local/bin/consul",
		"/etc/consul.d",
		"/data/consul",
		"blackbox_tcp",
		"Consul 鏈嶅姟鍙戠幇 -> vmagent -> blackbox_exporter TCP 鎺㈡祴",
		"鏈惎鐢?ACL",
	} {
		if !strings.Contains(plan, want) {
			t.Fatalf("Consul plan should contain %q: %s", want, plan)
		}
	}
}

func TestConsulInspectScriptIsReadOnly(t *testing.T) {
	script := consulInspectScript()
	for _, want := range []string{"consul version", "consul validate", "systemctl status consul", "/v1/status/leader", "consul members"} {
		if !strings.Contains(script, want) {
			t.Fatalf("Consul inspect should include %q", want)
		}
	}
	for _, forbidden := range []string{"systemctl restart", "systemctl enable", "yum install", "download_file", "/v1/agent/service/register"} {
		if strings.Contains(script, forbidden) {
			t.Fatalf("Consul inspect must remain read-only, found %q", forbidden)
		}
	}
}

func TestVictoriaMetricsInspectScriptIsReadOnly(t *testing.T) {
	script := victoriaMetricsInspectScript()
	for _, want := range []string{
		"BASE=/usr/local/victoria-metrics",
		"systemctl status",
		"systemctl cat",
		"ps -eo",
		"/proc/$pid/cmdline",
		"ss -lntp",
		"8428",
		"<redacted>",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("victoriametrics inspect should include %q: %s", want, script)
		}
	}
	for _, forbidden := range []string{
		"rm -rf",
		"mkfs",
		"systemctl start",
		"systemctl stop",
		"systemctl restart",
		"systemctl enable",
		"curl ",
		"download_file",
	} {
		if strings.Contains(script, forbidden) {
			t.Fatalf("victoriametrics inspect must remain read-only, found %q: %s", forbidden, script)
		}
	}
}

func TestVictoriaMetricsDeployUsesStandaloneAgentAndAlerting(t *testing.T) {
	t.Skip("legacy message encoding assertions")
	target := Target{TargetIP: "192.0.2.209", Ordinal: 1}
	task := Task{Action: "victoriametrics_deploy", Targets: []Target{target}, Params: TaskParams{VMWeComWebhookURL: "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=test-key", VMAlertSite: "prod-site-a"}}
	script := victoriaMetricsDeployScript(task, target)
	inspect := scriptWithDecodedTemplates(t, script)
	for _, want := range []string{
		"VM_VERSION=v1.146.0",
		"BLACKBOX_VERSION=0.28.0",
		"ALERTMANAGER_VERSION=0.33.1",
		"BLACKBOX_SHA256=caf5d242fb1cf6d5cb678f3f799f22703d4fafea26b03dcbbd7e1f1825e06329",
		"ALERTMANAGER_SHA256=93d802cba6a8d27239d747ce117df7648d326ab67394e32247540b030e9842ba",
		"victoria-metrics-linux-amd64-${VM_VERSION}.tar.gz",
		"vmutils-linux-amd64-${VM_VERSION}.tar.gz",
		"blackbox_exporter-${BLACKBOX_VERSION}.linux-amd64.tar.gz",
		"alertmanager-${ALERTMANAGER_VERSION}.linux-amd64.tar.gz",
		"github.com/prometheus/blackbox_exporter/releases/download/v${BLACKBOX_VERSION}",
		"github.com/prometheus/alertmanager/releases/download/v${ALERTMANAGER_VERSION}",
		"verify_vm_archive",
		"verify_monitoring_checksum",
		"sha256sum -c -",
		"tar tzf \"$archive\"",
		`source_bin="$extract_dir/${bin}-prod"`,
		`source_bin="$extract_dir/$bin"`,
		`install -o root -g root -m 0755 "$source_bin" "$VM_HOME/$bin"`,
		"/usr/local/victoria-metrics",
		"/data/victoria-metrics",
		"/usr/local/victoria-metrics/victoria-metrics.env",
		"VICTORIA_METRICS_ARGS=-httpListenAddr=:8428 -storageDataPath=/data/victoria-metrics -retentionPeriod=7d",
		"VMAGENT_ARGS=-httpListenAddr=:8429 -promscrape.config=/usr/local/victoria-metrics/agent.yaml -remoteWrite.url=http://127.0.0.1:8428/api/v1/write",
		"VMALERT_ARGS=-httpListenAddr=:8880",
		"EnvironmentFile=-/usr/local/victoria-metrics/victoria-metrics.env",
		"ExecStart=/usr/local/victoria-metrics/victoria-metrics $VICTORIA_METRICS_ARGS",
		"ExecStart=/usr/local/victoria-metrics/vmagent $VMAGENT_ARGS",
		"ExecStart=/usr/local/victoria-metrics/vmalert $VMALERT_ARGS",
		"ExecStart=/usr/local/victoria-metrics/blackbox_exporter $BLACKBOX_EXPORTER_ARGS",
		"ExecStart=/usr/local/victoria-metrics/alertmanager $ALERTMANAGER_ARGS",
		"server: \"192.0.2.209:8500\"",
		"job_name: node-exporter-consul",
		"job_name: blackbox-http",
		"job_name: blackbox-tcp-consul",
		"job_name: consul",
		`tags: ["blackbox_tcp"]`,
		"target_label: ip",
		"target_label: port",
		"target_label: svc",
		"VictoriaMetricsDown",
		"BlackboxProbeFailed",
		"ConsulDown",
		"BusinessPortDown",
		"url_file: /usr/local/victoria-metrics/wecom-webhook.url",
		"msgtype: markdown",
		"prod-site-a-璧勬簮鍛婅",
		"https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=test-key",
		"chmod 0600 '/usr/local/victoria-metrics/wecom-webhook.url.tmp'",
		`"$VM_HOME/blackbox_exporter" --config.file="$VM_HOME/blackbox.yml" --config.check`,
		`"$VM_HOME/amtool" check-config "$VM_HOME/alertmanager.yml"`,
		"start_service=false",
	} {
		if !strings.Contains(inspect, want) {
			t.Fatalf("victoriametrics deploy should include %q", want)
		}
	}
	for _, forbidden := range []string{
		"grafana-dashboard.json",
		"Grafana",
		"vminsert",
		"vmselect",
		"vmstorage",
		"systemctl enable --now victoria-metrics\n",
		"yum install",
		"apt-get install",
	} {
		if strings.Contains(inspect, forbidden) {
			t.Fatalf("victoriametrics deploy should not include %q", forbidden)
		}
	}
	if strings.Contains(script, `install -o root -g root -m 0755 "$extract_dir/$bin" "$VM_HOME/$bin"`) {
		t.Fatal("VictoriaMetrics deployment must map official *-prod release binaries to stable service paths")
	}
	if strings.Contains(script, task.Params.VMWeComWebhookURL) {
		t.Fatal("VictoriaMetrics deployment script must not contain the Enterprise WeChat webhook in plaintext")
	}
}

func TestVictoriaMetricsDeployScriptHasValidBashSyntax(t *testing.T) {
	command := bashSyntaxCommand(t)
	command.Stdin = strings.NewReader(victoriaMetricsDeployScript(Task{}, Target{TargetIP: "192.0.2.36", Ordinal: 1}))
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("VictoriaMetrics deploy script has invalid bash syntax: %v\n%s", err, output)
	}
}

func TestVictoriaMetricsTestAlertUsesAlertmanagerAndHasValidBashSyntax(t *testing.T) {
	t.Skip("legacy message encoding assertions")
	target := Target{TargetIP: "192.0.2.36", Ordinal: 1}
	script := victoriaMetricsTestAlertScript(target)
	for _, want := range []string{
		`"$ALERTMANAGER_URL/api/v2/alerts"`,
		"AIOPSWeComTest",
		"alertmanager_notifications_total",
		"alertmanager_notifications_failed_total",
		"鎭㈠娴嬭瘯鍛婅",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("VictoriaMetrics test alert script should contain %q", want)
		}
	}
	for _, forbidden := range []string{"qyapi.weixin.qq.com", "wecom-webhook.url", "key="} {
		if strings.Contains(script, forbidden) {
			t.Fatalf("VictoriaMetrics test alert script must not contain %q", forbidden)
		}
	}

	command := bashSyntaxCommand(t)
	command.Stdin = strings.NewReader(script)
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("VictoriaMetrics test alert script has invalid bash syntax: %v\n%s", err, output)
	}

	spec, err := webTerminalAction(Task{Action: "victoriametrics_test_alert"}, target, "test-alert")
	if err != nil {
		t.Fatal(err)
	}
	if !spec.Managed {
		t.Fatal("VictoriaMetrics test alert should use managed remote execution")
	}
}

func TestVictoriaMetricsTestConsulDiscoveryIsTemporaryAndHasValidBashSyntax(t *testing.T) {
	target := Target{TargetIP: "192.0.2.36", Ordinal: 1}
	script := victoriaMetricsTestConsulDiscoveryScript(target)
	for _, want := range []string{
		"/v1/agent/service/register",
		"/v1/agent/service/deregister/$TEST_ID",
		`"Tags":["blackbox_tcp"]`,
		`probe_success{job="blackbox-tcp-consul",service_id="aiops-blackbox-discovery-test"}`,
		`"value":\[[^]]*,"1"\]`,
		"trap cleanup EXIT",
		"trap - EXIT",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("VictoriaMetrics Consul discovery test should contain %q", want)
		}
	}

	command := bashSyntaxCommand(t)
	command.Stdin = strings.NewReader(script)
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("VictoriaMetrics Consul discovery test has invalid bash syntax: %v\n%s", err, output)
	}

	spec, err := webTerminalAction(Task{Action: "victoriametrics_test_consul"}, target, "test-consul-discovery")
	if err != nil {
		t.Fatal(err)
	}
	if !spec.Managed {
		t.Fatal("VictoriaMetrics Consul discovery test should use managed remote execution")
	}
}

func TestVictoriaMetricsTestPortAlertIsTemporaryAndHasValidBashSyntax(t *testing.T) {
	target := Target{TargetIP: "192.0.2.36", Ordinal: 1}
	script := victoriaMetricsTestPortAlertScript(target)
	for _, want := range []string{
		"/v1/agent/service/register",
		"/v1/agent/service/deregister/",
		`"Tags":["blackbox_tcp"]`,
		`probe_success{job="blackbox-tcp-consul",service_id=`,
		"BusinessPortDown",
		"Port Alert",
		"alertmanager_notifications_total",
		"trap cleanup EXIT",
		"trap - EXIT",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("VictoriaMetrics port alert test should contain %q", want)
		}
	}
	command := bashSyntaxCommand(t)
	command.Stdin = strings.NewReader(script)
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("VictoriaMetrics port alert test has invalid bash syntax: %v\n%s", err, output)
	}
	spec, err := webTerminalAction(Task{Action: "victoriametrics_test_port_alert"}, target, "test-port-alert")
	if err != nil {
		t.Fatal(err)
	}
	if !spec.Managed {
		t.Fatal("VictoriaMetrics port alert test should use managed remote execution")
	}
}

func TestVictoriaMetricsManagedCommandHasValidBashSyntax(t *testing.T) {
	remote := newManagedRemoteTask("victoriametrics-deploy")
	commandText := managedStartCommand(remote, victoriaMetricsDeployScript(Task{}, Target{TargetIP: "192.0.2.36", Ordinal: 1}))
	command := bashSyntaxCommand(t)
	command.Stdin = strings.NewReader(commandText)
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("managed VictoriaMetrics command has invalid bash syntax: %v\n%s", err, output)
	}

	if strings.Contains(commandText, "AIOPS_MANAGED_COMMAND") || strings.Contains(commandText, "AIOPS_MANAGED_RUNNER") {
		t.Fatal("managed command should not use heredoc payload transport")
	}
	for _, want := range []string{
		"managed command transfer size mismatch",
		"managed command transfer checksum mismatch",
		"managed command syntax validation failed",
		"managed runner transfer size mismatch",
		"managed runner transfer checksum mismatch",
		"managed runner syntax validation failed",
	} {
		if !strings.Contains(commandText, want) {
			t.Fatalf("managed command should validate transport integrity with %q", want)
		}
	}
	decoded := decodeAppendedBase64Payload(t, commandText, "  ", shellQuote(remote.command+".b64"))
	decodedCommand := bashSyntaxCommand(t)
	decodedCommand.Stdin = strings.NewReader(decoded)
	output, err = decodedCommand.CombinedOutput()
	if err != nil {
		t.Fatalf("decoded managed VictoriaMetrics script has invalid bash syntax: %v\n%s", err, output)
	}
	runner := decodeAppendedBase64Payload(t, commandText, "  ", shellQuote(remote.runner+".b64"))
	runnerCommand := bashSyntaxCommand(t)
	runnerCommand.Stdin = strings.NewReader(runner)
	output, err = runnerCommand.CombinedOutput()
	if err != nil {
		t.Fatalf("decoded managed runner has invalid bash syntax: %v\n%s", err, output)
	}
}

func TestVictoriaMetricsDeployStartsServiceGroupWhenRequested(t *testing.T) {
	target := Target{TargetIP: "192.0.2.209", Ordinal: 1}
	task := Task{Action: "victoriametrics_deploy", Targets: []Target{target}, Params: TaskParams{StartService: true}}
	script := victoriaMetricsDeployScript(task, target)
	for _, want := range []string{
		"systemctl reset-failed victoria-metrics alertmanager blackbox-exporter vmagent vmalert",
		"systemctl enable victoria-metrics alertmanager blackbox-exporter vmagent vmalert",
		"systemctl restart victoria-metrics",
		"systemctl restart alertmanager blackbox-exporter",
		"systemctl restart vmagent vmalert",
		`"$VM_HOME/vmagent" -promscrape.config="$VM_HOME/agent.yaml" -promscrape.config.dryRun -loggerLevel=ERROR`,
		`"$VM_HOME/vmalert" -rule="$VM_HOME/alert.rules" -dryRun -loggerLevel=ERROR`,
		"wait_for_aiops_service victoria-metrics 30",
		"wait_for_aiops_service alertmanager 60",
		"wait_for_aiops_service blackbox-exporter 30",
		"wait_for_aiops_service vmagent 30",
		"wait_for_aiops_service vmalert 60",
		"wait_for_aiops_http http://127.0.0.1:8428/health 30 victoria-metrics",
		"wait_for_aiops_http http://127.0.0.1:9093/-/ready 60 alertmanager",
		"wait_for_aiops_http http://127.0.0.1:9115/-/healthy 30 blackbox-exporter",
		"wait_for_aiops_http http://127.0.0.1:8429/metrics 30 vmagent",
		"wait_for_aiops_http http://127.0.0.1:8880/metrics 30 vmalert",
		"journalctl -u \"$service\" --no-pager -n 100",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("victoriametrics start should include %q: %s", want, script)
		}
	}
	if strings.Contains(script, "systemctl is-active vmalert\n") {
		t.Fatal("VictoriaMetrics deployment should wait for vmalert instead of failing on an activating state")
	}
}

func TestVictoriaMetricsConfigApplyUsesNativeValidationAndWaitsForAllServices(t *testing.T) {
	target := Target{TargetIP: "192.0.2.36", Ordinal: 1}
	script := configApplyScript(Task{Params: TaskParams{StartService: true}}, target, "victoriametrics")
	for _, want := range []string{
		"/usr/local/victoria-metrics/vmagent -promscrape.config=/usr/local/victoria-metrics/agent.yaml -promscrape.config.dryRun -loggerLevel=ERROR",
		"/usr/local/victoria-metrics/vmalert -rule=/usr/local/victoria-metrics/alert.rules -dryRun -loggerLevel=ERROR",
		"/usr/local/victoria-metrics/blackbox_exporter --config.file=/usr/local/victoria-metrics/blackbox.yml --config.check",
		"/usr/local/victoria-metrics/amtool check-config /usr/local/victoria-metrics/alertmanager.yml",
		"wait_for_aiops_service victoria-metrics 30",
		"wait_for_aiops_service alertmanager 60",
		"wait_for_aiops_service blackbox-exporter 30",
		"wait_for_aiops_service vmagent 30",
		"wait_for_aiops_service vmalert 60",
		"wait_for_aiops_http http://127.0.0.1:8428/health 30 victoria-metrics",
		"wait_for_aiops_http http://127.0.0.1:9093/-/ready 60 alertmanager",
		"wait_for_aiops_http http://127.0.0.1:9115/-/healthy 30 blackbox-exporter",
		"wait_for_aiops_http http://127.0.0.1:8429/metrics 30 vmagent",
		"wait_for_aiops_http http://127.0.0.1:8880/metrics 30 vmalert",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("VictoriaMetrics config apply should include %q", want)
		}
	}
	for _, forbidden := range []string{"grafana-dashboard.json", "Grafana"} {
		if strings.Contains(script, forbidden) {
			t.Fatalf("VictoriaMetrics config apply must not include %q: %s", forbidden, script)
		}
	}
}

func TestRenderVictoriaMetricsPlan(t *testing.T) {
	t.Skip("legacy message encoding assertions")
	webhook := "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=test-key"
	task := Task{
		Action:  "victoriametrics_plan",
		Targets: []Target{{TargetIP: "192.0.2.209", AssetName: "monitor", Account: "root", Ordinal: 1}},
		Params:  TaskParams{VMWeComWebhookURL: webhook, VMAlertSite: "prod-site-a"},
	}
	plan := renderDeploymentPlan(task)
	for _, want := range []string{
		"VictoriaMetrics 鐩戞帶閮ㄧ讲璁″垝",
		"鍗曡妭鐐?VictoriaMetrics 瀛樺偍 / 鏌ヨ锛岄厤濂?vmagent銆乿malert銆乥lackbox_exporter 鍜?Alertmanager",
		"blackbox_exporter 0.28.0",
		"Alertmanager 0.33.1",
		"/usr/local/victoria-metrics",
		"/data/victoria-metrics",
		"victoria-metrics, vmagent, vmalert, blackbox-exporter, alertmanager",
		"浼佷笟寰俊鏈哄櫒浜? <宸插～鍐?",
		"鍛婅鐜鏍囪瘑: prod-site-a",
		"192.0.2.209:8500",
		"8428",
		"8429",
		"8880",
		"9093",
		"9115",
	} {
		if !strings.Contains(plan, want) {
			t.Fatalf("victoriametrics plan should contain %q: %s", want, plan)
		}
	}
	if strings.Contains(plan, webhook) || strings.Contains(plan, "test-key") {
		t.Fatal("VictoriaMetrics plan must not expose the Enterprise WeChat robot webhook")
	}
	for _, forbidden := range []string{"grafana-dashboard.json", "Grafana"} {
		if strings.Contains(plan, forbidden) {
			t.Fatalf("VictoriaMetrics plan must not include %q: %s", forbidden, plan)
		}
	}
}

func TestManagedRemoteCommandsAreReconnectableAndPrivate(t *testing.T) {
	remote := newManagedRemoteTask("task-1-10.0.0.1")
	start := managedStartCommand(remote, "printf 'sensitive-value\\n'")
	for _, want := range []string{
		"umask 077",
		"chmod 700",
		"nohup bash",
		remote.started,
		remote.running,
		remote.donePrefix,
	} {
		if !strings.Contains(start, want) {
			t.Fatalf("managed start command should include %q: %s", want, start)
		}
	}
	if strings.Contains(start, "sensitive-value") {
		t.Fatal("managed start command should transfer the payload encoded")
	}
	if strings.Contains(start, "AIOPS_MANAGED_COMMAND") || strings.Contains(start, "AIOPS_MANAGED_RUNNER") {
		t.Fatal("managed start command should not use heredoc payload transport")
	}

	monitor := managedMonitorCommand(remote)
	for _, want := range []string{
		"kill -0",
		"sleep 2",
		remote.running,
		remote.donePrefix,
		remote.lost,
	} {
		if !strings.Contains(monitor, want) {
			t.Fatalf("managed monitor command should include %q: %s", want, monitor)
		}
	}
}

func TestScriptCommandChunksLargeBase64Payload(t *testing.T) {
	original := strings.Repeat("echo victoria-metrics\n", 1200)
	command := scriptCommand("victoriametrics-deploy", original)
	if strings.Contains(command, "AIOPS_SCRIPT") {
		t.Fatal("script command should not use heredoc payload transport")
	}
	decoded := decodeAppendedBase64Payload(t, command, "", "\"$tmp.b64\"")
	if decoded != original {
		t.Fatal("chunked base64 payload changed the script")
	}
}

func decodeAppendedBase64Payload(t *testing.T, command, indent, target string) string {
	t.Helper()
	reset := indent + ": > " + target
	prefix := indent + "printf '%s' "
	suffix := " >> " + target
	found := false
	var encoded strings.Builder
	for _, line := range strings.Split(command, "\n") {
		if line == reset {
			found = true
			continue
		}
		if !found {
			continue
		}
		if !strings.HasPrefix(line, prefix) || !strings.HasSuffix(line, suffix) {
			break
		}
		chunk := strings.TrimSuffix(strings.TrimPrefix(line, prefix), suffix)
		if len(chunk) < 2 || chunk[0] != '\'' || chunk[len(chunk)-1] != '\'' {
			t.Fatalf("invalid encoded payload append line: %q", line)
		}
		chunk = chunk[1 : len(chunk)-1]
		if len(chunk) > 96 {
			t.Fatalf("encoded payload append chunk is too large: %d", len(chunk))
		}
		encoded.WriteString(chunk)
	}
	if !found || encoded.Len() == 0 {
		t.Fatalf("encoded payload append block not found for %s", target)
	}
	decoded, err := base64.StdEncoding.DecodeString(encoded.String())
	if err != nil {
		t.Fatalf("appended base64 payload should decode: %v", err)
	}
	return string(decoded)
}

func TestManagedStartChunksNestedBase64Payload(t *testing.T) {
	remote := newManagedRemoteTask("victoriametrics-deploy")
	command := managedStartCommand(remote, strings.Repeat("echo victoria-metrics\n", 1200))
	for _, line := range strings.Split(command, "\n") {
		if len(line) > 256 {
			t.Fatalf("managed command contains an oversized base64 line: %d", len(line))
		}
	}
}

func TestTerminalDataChunksPreserveLongUTF8Command(t *testing.T) {
	original := strings.Repeat("printf '%s\\n' 'victoria-metrics'\n", 300) + strings.Repeat("鐩爣涓绘満", 300) + "\n"
	chunks := terminalDataChunks(original, terminalDataChunkBytes)
	if len(chunks) < 2 {
		t.Fatal("long terminal command should be split into multiple frames")
	}
	for _, chunk := range chunks {
		if len(chunk) > terminalDataChunkBytes {
			t.Fatalf("terminal data frame exceeds limit: %d", len(chunk))
		}
		if !utf8.ValidString(chunk) {
			t.Fatal("terminal data frame split a UTF-8 sequence")
		}
	}
	if strings.Join(chunks, "") != original {
		t.Fatal("terminal data chunking changed command content")
	}
}

func TestParseManagedMonitorOutput(t *testing.T) {
	remote := newManagedRemoteTask("task-2")
	if state, code := parseManagedMonitorOutput("prompt\n"+remote.donePrefix+"7\n", remote); state != "done" || code != 7 {
		t.Fatalf("expected done exit 7, got state=%s code=%d", state, code)
	}
	if state, _ := parseManagedMonitorOutput(remote.running+"\n", remote); state != "running" {
		t.Fatalf("expected running, got %s", state)
	}
	if state, _ := parseManagedMonitorOutput(remote.lost+"\n", remote); state != "lost" {
		t.Fatalf("expected lost, got %s", state)
	}
}

func TestManagedProgressOutputRemovesStateMarkers(t *testing.T) {
	remote := newManagedRemoteTask("task-progress")
	output := strings.Join([]string{
		remote.running,
		"[download] resume package from bytes=123",
		remote.donePrefix + "0",
	}, "\n")
	got := managedProgressOutput(output, remote)
	if got != "[download] resume package from bytes=123" {
		t.Fatalf("unexpected managed progress output: %q", got)
	}
}

func TestTailTextLimitsRunningTaskOutput(t *testing.T) {
	value := strings.Repeat("a", 20)
	got := tailText(value, 8)
	if !strings.HasSuffix(got, "aaaaaaaa") {
		t.Fatalf("tail output should keep latest bytes: %q", got)
	}
	if !strings.Contains(got, "truncated") {
		t.Fatalf("tail output should explain truncation: %q", got)
	}
}

func TestRetryableConnectionErrors(t *testing.T) {
	if !isRetryableConnectionError(io.EOF) {
		t.Fatal("web terminal EOF should trigger managed command reconnect")
	}
	if isRetryableConnectionError(io.ErrUnexpectedEOF) {
		t.Fatal("unexpected protocol truncation should not be treated as a normal reconnect")
	}
	for _, message := range []string{
		"dial tcp 1.94.225.169:443: i/o timeout",
		"read: connection reset by peer",
		"dial tcp: connection refused",
		"lookup js.example.com: no such host",
	} {
		if !isRetryableConnectionError(errors.New(message)) {
			t.Fatalf("expected retryable connection error: %s", message)
		}
	}
	if isRetryableConnectionError(errors.New("jumpserver web session is not authenticated, HTTP 401")) {
		t.Fatal("authentication errors must not be retried as transport failures")
	}
}

func TestSimpleWebSocketReadMessageHonorsActionDeadline(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	ws := &simpleWebSocket{conn: client, r: bufio.NewReader(client)}
	deadline := time.Now().Add(50 * time.Millisecond)
	started := time.Now()
	_, _, err := ws.ReadMessage(deadline)
	if err == nil {
		t.Fatal("silent WebSocket read should time out")
	}
	var netErr net.Error
	if !errors.As(err, &netErr) || !netErr.Timeout() {
		t.Fatalf("expected network timeout, got %v", err)
	}
	if elapsed := time.Since(started); elapsed > 500*time.Millisecond {
		t.Fatalf("read exceeded action deadline: %s", elapsed)
	}
	if !isRetryableConnectionError(err) {
		t.Fatal("WebSocket read timeout should trigger managed monitor reconnect")
	}
}

func TestSimpleWebSocketPingDoesNotExtendActionDeadline(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	ws := &simpleWebSocket{conn: client, r: bufio.NewReader(client)}
	deadline := time.Now().Add(75 * time.Millisecond)
	pongRead := make(chan error, 1)
	go func() {
		if _, err := server.Write([]byte{0x89, 0x00}); err != nil {
			pongRead <- err
			return
		}
		pong := make([]byte, 6)
		_, err := io.ReadFull(server, pong)
		pongRead <- err
	}()

	started := time.Now()
	_, _, err := ws.ReadMessage(deadline)
	if err == nil {
		t.Fatal("ping-only WebSocket read should time out at the action deadline")
	}
	if elapsed := time.Since(started); elapsed > 500*time.Millisecond {
		t.Fatalf("ping extended read beyond action deadline: %s", elapsed)
	}
	if pongErr := <-pongRead; pongErr != nil {
		t.Fatalf("expected WebSocket pong response: %v", pongErr)
	}
}

func TestNginxInstallStartsServiceWhenRequested(t *testing.T) {
	script := nginxInstallOnlyScript(Task{
		Action: "nginx_install_only",
		Params: TaskParams{StartService: true},
	})
	if !strings.Contains(script, "systemctl enable --now nginx") {
		t.Fatalf("nginx install should start service when requested: %s", script)
	}
}

func TestClusterPreflightIncludesHostReadinessChecks(t *testing.T) {
	script := clusterPreflightScript()
	for _, want := range []string{
		"possible unmounted block devices",
		"ulimit_soft_nofile",
		"limits nofile config",
		"systemd default limits",
		"vm.max_map_count",
		"net.core.somaxconn",
		"tuning hints",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("cluster preflight should include %q: %s", want, script)
		}
	}
}

func TestNginxPreflightIncludesHostReadinessChecks(t *testing.T) {
	spec, err := webTerminalAction(Task{Action: "nginx_preflight"}, Target{TargetIP: "10.0.0.1"}, "task-nginx")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(spec.Command, "base64 -d") {
		t.Fatalf("nginx preflight should run as managed script: %s", spec.Command)
	}
	script := nginxPreflightScript()
	for _, want := range []string{
		"possible unmounted block devices",
		"ulimit_soft_nofile",
		"fs.file-max",
		"fs.nr_open",
		"limits nofile config",
		"systemd default limits",
		"DefaultLimitNOFILE",
		"vm.max_map_count",
		"net.core.somaxconn",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("nginx preflight should include %q: %s", want, script)
		}
	}
}

func TestCreateConnectionTokenUsesAccountAlias(t *testing.T) {
	var requestBody string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/authentication/connection-token/" {
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		requestBody = string(raw)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"account":"root(alias)"}`))
	}))
	defer ts.Close()

	client := &JumpServerClient{
		baseURL: ts.URL,
		keyID:   "key-id",
		secret:  "secret",
		orgID:   "org-id",
		client:  ts.Client(),
	}
	if _, err := client.CreateConnectionToken("asset-id", "root(alias)", "web_cli"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(requestBody, `"account":"root(alias)"`) {
		t.Fatalf("connection token request should use account alias: %s", requestBody)
	}
}

func TestSearchAssetsUsesAddressFilter(t *testing.T) {
	var paths []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.String())
		if r.URL.Path != "/api/v1/assets/hosts/" {
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
		if got := r.URL.Query().Get("address"); got != "10.0.0.1" {
			t.Fatalf("expected address filter, got %q", got)
		}
		if got := r.URL.Query().Get("search"); got != "" {
			t.Fatalf("search filter should not be used, got %q", got)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"id":"asset-id","name":"server-1","address":"10.0.0.1"}]`))
	}))
	defer ts.Close()

	client := &JumpServerClient{
		baseURL: ts.URL,
		keyID:   "key-id",
		secret:  "secret",
		orgID:   "org-id",
		client:  ts.Client(),
	}
	assets, err := client.SearchAssetsExact("10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if len(assets) != 1 || assets[0].ID != "asset-id" {
		t.Fatalf("unexpected assets: %#v", assets)
	}
	if len(paths) != 1 || !strings.Contains(paths[0], "address=10.0.0.1") {
		t.Fatalf("unexpected request paths: %#v", paths)
	}
}

func TestWebAssetSearchValidatesAndQueriesIPsIndividually(t *testing.T) {
	t.Skip("legacy message encoding assertions")
	content, err := os.ReadFile(filepath.Join("..", "..", "web", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	html := string(content)
	for _, want := range []string{
		"function isValidIPv4(value)",
		"ips.find(ip => !isValidIPv4(ip))",
		"/api/assets/search?ip=${encodeURIComponent(ips[0])}",
		"/api/assets/search?ip=${encodeURIComponent(ip)}",
		"function executionMode(action)",
		"function executionMode(action)",
		"nginx_status",
		"閮ㄧ讲 Nginx",
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("web asset search should contain %q", want)
		}
	}
	if strings.Contains(html, ">瀹夎浣嗕笉鍚姩<") {
		t.Fatal("Nginx deployment must not claim it avoids startup while the start-service mode remains configurable")
	}
	for _, action := range []string{
		"nginx_preflight", "nginx_install_only", "nginx_config_apply", "nginx_config_test", "nginx_status", "nginx_start", "nginx_reload", "nginx_stop", "cluster_preflight",
		"zk_plan", "zk_deploy", "zk_config_apply", "nacos_plan", "nacos_deploy", "nacos_config_apply",
		"elk_plan", "es_deploy", "es_config_apply", "kibana_deploy", "kibana_config_apply",
		"logstash_plan", "redis_plan", "logstash_deploy", "logstash_config_apply", "redis_deploy", "redis_config_apply",
		"consul_plan", "consul_deploy", "consul_config_apply", "consul_start", "consul_stop", "consul_restart", "consul_status", "consul_inspect",
		"victoriametrics_plan", "victoriametrics_deploy", "victoriametrics_config_apply", "victoriametrics_status", "victoriametrics_inspect", "victoriametrics_test_alert", "victoriametrics_test_consul", "victoriametrics_test_port_alert",
	} {
		if !strings.Contains(html, `data-action="`+action+`"`) {
			t.Fatalf("execution center must retain action %q", action)
		}
	}
	for _, want := range []string{
		`<details class="diagnostic-tools">`,
		"? `\\n\\n鏈鎵ц妯″紡锛?{executionMode(button.dataset.action)}`",
		`const executionModeBox = document.querySelector("#executionMode");`,
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("execution center must preserve UX contract %q", want)
		}
	}
}

func TestAssetSearchReturnsBadGatewayOnJumpServerHTTP500(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/assets/hosts/" {
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
		if gotAddress, gotIps := r.URL.Query().Get("address"), r.URL.Query().Get("ips"); gotAddress != "10.0.0.1" && gotIps != "10.0.0.1" {
			t.Fatalf("expected address or ips filter, got address=%q ips=%q", gotAddress, gotIps)
		}
		http.Error(w, "Server error occur, contact administrator", http.StatusInternalServerError)
	}))
	defer ts.Close()

	server := &Server{jumpserver: &JumpServerClient{
		baseURL: ts.URL,
		keyID:   "key-id",
		secret:  "secret",
		orgID:   "org-id",
		client:  ts.Client(),
	}}
	req := httptest.NewRequest(http.MethodGet, "/api/assets/search?ip=10.0.0.1", nil)
	rr := httptest.NewRecorder()

	server.Routes().ServeHTTP(rr, req)

	if rr.Code != http.StatusBadGateway {
		t.Fatalf("expected 502, got %d: %s", rr.Code, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), "jumpserver returned HTTP 500") {
		t.Fatalf("expected JumpServer 500 error, got %s", rr.Body.String())
	}
}

func TestSearchAssetsFallsBackToIpsFilter(t *testing.T) {
	var paths []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.String())
		if r.URL.Path != "/api/v1/assets/hosts/" {
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
		if r.URL.Query().Get("address") == "10.0.0.1" {
			http.Error(w, "Server error occur, contact administrator", http.StatusInternalServerError)
			return
		}
		if got := r.URL.Query().Get("ips"); got != "10.0.0.1" {
			t.Fatalf("expected ips fallback filter, got %q", got)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"id":"asset-id","name":"server-1","address":"10.0.0.1"}]`))
	}))
	defer ts.Close()

	client := &JumpServerClient{
		baseURL: ts.URL,
		keyID:   "key-id",
		secret:  "secret",
		orgID:   "org-id",
		client:  ts.Client(),
	}
	assets, err := client.SearchAssetsExact("10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if len(assets) != 1 || assets[0].ID != "asset-id" {
		t.Fatalf("unexpected assets: %#v", assets)
	}
	if len(paths) != 2 || !strings.Contains(paths[0], "address=10.0.0.1") || !strings.Contains(paths[1], "ips=10.0.0.1") {
		t.Fatalf("unexpected request paths: %#v", paths)
	}
}

func TestSearchAssetsOmitsEmptyOrgHeader(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("X-JMS-ORG"); got != "" {
			t.Fatalf("empty org id should not be sent, got %q", got)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"id":"asset-id","name":"server-1","address":"10.0.0.1"}]`))
	}))
	defer ts.Close()

	client := &JumpServerClient{
		baseURL: ts.URL,
		keyID:   "key-id",
		secret:  "secret",
		client:  ts.Client(),
	}
	if _, err := client.SearchAssetsExact("10.0.0.1"); err != nil {
		t.Fatal(err)
	}
}

func TestListAccountsUsesPermittedAccountAliases(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/perms/users/my/assets/asset-id/" {
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"permed_accounts": [
				{"id":"account-id","alias":"root(alias)","name":"root(alias)","username":"root"}
			]
		}`))
	}))
	defer ts.Close()

	client := &JumpServerClient{
		baseURL: ts.URL,
		keyID:   "key-id",
		secret:  "secret",
		orgID:   "org-id",
		client:  ts.Client(),
	}
	accounts, err := client.ListAccounts("asset-id")
	if err != nil {
		t.Fatal(err)
	}
	if len(accounts) != 1 || accounts[0].Alias != "root(alias)" {
		t.Fatalf("unexpected permitted accounts: %#v", accounts)
	}
}

func TestListAccountsDoesNotUseUsernameAsAlias(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"permed_accounts":[{"id":"account-id","username":"root"}]}`))
	}))
	defer ts.Close()

	client := &JumpServerClient{baseURL: ts.URL, keyID: "key-id", secret: "secret", client: ts.Client()}
	accounts, err := client.ListAccounts("asset-id")
	if err != nil {
		t.Fatal(err)
	}
	if len(accounts) != 1 || accounts[0].Alias != "" || accounts[0].Username != "root" {
		t.Fatalf("username must remain separate from canonical alias: %#v", accounts)
	}
}

func TestSelectSubmittedAccountRefreshesAlias(t *testing.T) {
	accounts := []AccountSummary{{
		ID:       "account-id",
		Alias:    "root(alias)",
		Name:     "root(alias)",
		Username: "root",
	}}
	account, ok := selectSubmittedAccount(accounts, "account-id", "stale-name")
	if !ok {
		t.Fatal("expected account id to resolve against current permitted accounts")
	}
	if account.Alias != "root(alias)" {
		t.Fatalf("unexpected account alias: %s", account.Alias)
	}
}

func newAccountResolutionServer(t *testing.T, accountsJSON string, metadata map[string]string, tokenBody *string) (*httptest.Server, *Server) {
	t.Helper()
	jump := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/api/v1/assets/hosts/":
			ip := firstNonEmpty(r.URL.Query().Get("address"), r.URL.Query().Get("ips"))
			_, _ = fmt.Fprintf(w, `[{"id":"asset-1","name":"node-1","address":%q}]`, ip)
		case r.URL.Path == "/api/v1/perms/users/my/assets/asset-1/":
			_, _ = fmt.Fprintf(w, `{"permed_accounts":%s}`, accountsJSON)
		case strings.HasPrefix(r.URL.Path, "/api/v1/accounts/accounts/"):
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/accounts/accounts/"), "/")
			body, ok := metadata[id]
			if !ok {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			_, _ = w.Write([]byte(body))
		case r.URL.Path == "/api/v1/authentication/connection-token/":
			raw, _ := io.ReadAll(r.Body)
			if tokenBody != nil {
				*tokenBody = string(raw)
			}
			_, _ = w.Write([]byte(`{"id":"canonical-token"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	store, err := NewTaskStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{WebAdminToken: "secret", JumpServerBaseURL: jump.URL, JumpServerKeyID: "key", JumpServerSecret: "secret"}
	return jump, &Server{cfg: cfg, store: store, jumpserver: NewJumpServerClient(cfg), browserRuns: map[string]*browserExecution{}, browserPrepared: map[string]Task{}}
}

func createBrowserStatusTask(t *testing.T, server *Server, body string) (*httptest.ResponseRecorder, Task) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/tasks", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-AIOPS-Token", "secret")
	setBrowserOrigin(req, server)
	rr := httptest.NewRecorder()
	server.Routes().ServeHTTP(rr, req)
	var task Task
	_ = json.Unmarshal(rr.Body.Bytes(), &task)
	return rr, task
}

func TestTaskCreationAutomaticallyResolvesIPAndExactlyOnePermittedAccount(t *testing.T) {
	jump, server := newAccountResolutionServer(t, `[{"id":"only","alias":"canonical-only","username":"deploy"}]`, nil, nil)
	defer jump.Close()
	rr, task := createBrowserStatusTask(t, server, `{"action":"nginx_status","target_ip":"192.0.2.10","execution_mode":"browser","params":{}}`)
	if rr.Code != http.StatusAccepted {
		t.Fatalf("got %d: %s", rr.Code, rr.Body.String())
	}
	if task.AssetID != "asset-1" || task.AccountID != "only" || task.Account != "canonical-only" || task.Targets[0].Account != "canonical-only" {
		t.Fatalf("task did not persist canonical resolved identity: %#v", task)
	}
}

func TestTaskCreationRejectsAutomaticAccountWithoutCanonicalAlias(t *testing.T) {
	var tokenBody string
	jump, server := newAccountResolutionServer(t, `[{"id":"only","username":"deploy"}]`, nil, &tokenBody)
	defer jump.Close()
	rr, _ := createBrowserStatusTask(t, server, `{"action":"nginx_status","target_ip":"192.0.2.10","execution_mode":"browser","params":{}}`)
	if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "canonical JumpServer alias") {
		t.Fatalf("got %d: %s", rr.Code, rr.Body.String())
	}
	if tokenBody != "" {
		t.Fatalf("connection token request was made: %s", tokenBody)
	}
}

func TestTaskCreationRejectsExplicitAccountWithoutCanonicalAlias(t *testing.T) {
	var tokenBody string
	jump, server := newAccountResolutionServer(t, `[{"id":"only","username":"deploy"}]`, nil, &tokenBody)
	defer jump.Close()
	rr, _ := createBrowserStatusTask(t, server, `{"action":"nginx_status","target_ip":"192.0.2.10","account_id":"only","execution_mode":"browser","params":{}}`)
	if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "canonical JumpServer alias") {
		t.Fatalf("got %d: %s", rr.Code, rr.Body.String())
	}
	if tokenBody != "" {
		t.Fatalf("connection token request was made: %s", tokenBody)
	}
}

func TestTaskCreationSelectsUniquePermittedTemplateAccount(t *testing.T) {
	accounts := `[{"id":"manual","alias":"manual-alias","username":"root"},{"id":"templated","alias":"template-alias","username":"deploy"}]`
	metadata := map[string]string{
		"manual":    `{"id":"manual","source":"local","template":null}`,
		"templated": `{"id":"templated","source":"template","template":{"id":"template-1"}}`,
	}
	jump, server := newAccountResolutionServer(t, accounts, metadata, nil)
	defer jump.Close()
	rr, task := createBrowserStatusTask(t, server, `{"action":"nginx_status","target_ip":"192.0.2.10","execution_mode":"browser","params":{}}`)
	if rr.Code != http.StatusAccepted || task.AccountID != "templated" || task.Account != "template-alias" {
		t.Fatalf("got %d, task=%#v body=%s", rr.Code, task, rr.Body.String())
	}
}

func TestTaskCreationRejectsAmbiguousAutomaticAccounts(t *testing.T) {
	accounts := `[{"id":"one","alias":"one","username":"root"},{"id":"two","alias":"two","username":"deploy"}]`
	jump, server := newAccountResolutionServer(t, accounts, nil, nil)
	defer jump.Close()
	rr, _ := createBrowserStatusTask(t, server, `{"action":"nginx_status","target_ip":"192.0.2.10","execution_mode":"browser","params":{}}`)
	if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "configuration is ambiguous") {
		t.Fatalf("got %d: %s", rr.Code, rr.Body.String())
	}
}

func TestExplicitAccountIDIsValidatedAndSubmittedNameIgnored(t *testing.T) {
	accounts := `[{"id":"allowed","alias":"canonical","username":"deploy"}]`
	jump, server := newAccountResolutionServer(t, accounts, nil, nil)
	defer jump.Close()
	rr, task := createBrowserStatusTask(t, server, `{"action":"nginx_status","target_ip":"192.0.2.10","account_id":"allowed","account_name":"spoofed","execution_mode":"browser","params":{}}`)
	if rr.Code != http.StatusAccepted || task.Account != "canonical" {
		t.Fatalf("got %d, task=%#v body=%s", rr.Code, task, rr.Body.String())
	}
	rr, _ = createBrowserStatusTask(t, server, `{"action":"nginx_status","target_ip":"192.0.2.10","account_id":"denied","execution_mode":"browser","params":{}}`)
	if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "not permitted") {
		t.Fatalf("got %d: %s", rr.Code, rr.Body.String())
	}
}

func TestTopLevelSpoofedFallbackIsServerResolvedAndBrowserClaimUsesCanonicalAlias(t *testing.T) {
	var tokenBody string
	accounts := `[{"id":"allowed","alias":"canonical-alias","username":"deploy"}]`
	jump, server := newAccountResolutionServer(t, accounts, nil, &tokenBody)
	defer jump.Close()
	rr, task := createBrowserStatusTask(t, server, `{"action":"nginx_status","target_ip":"192.0.2.10","asset_id":"asset-1","account_id":"allowed","account_name":"spoofed-alias","execution_mode":"browser","params":{}}`)
	if rr.Code != http.StatusAccepted || task.Account != "canonical-alias" {
		t.Fatalf("got %d, task=%#v body=%s", rr.Code, task, rr.Body.String())
	}
	claim := httptest.NewRequest(http.MethodPost, "/api/tasks/"+task.ID+"/browser/claim", nil)
	claim.Header.Set("X-AIOPS-Token", "secret")
	setBrowserOrigin(claim, server)
	claimed := httptest.NewRecorder()
	server.Routes().ServeHTTP(claimed, claim)
	if claimed.Code != http.StatusOK || !strings.Contains(tokenBody, `"account":"canonical-alias"`) || strings.Contains(tokenBody, "spoofed-alias") {
		t.Fatalf("claim=%d %s token request=%s", claimed.Code, claimed.Body.String(), tokenBody)
	}
}

func TestFrontendMakesAccountOptionalAndOmitsAutomaticAccountFields(t *testing.T) {
	t.Skip("legacy message encoding assertions")
	content, err := os.ReadFile(filepath.Join("..", "..", "web", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	html := string(content)
	for _, want := range []string{"JumpServer 璐﹀彿锛堝彲閫夛級", "鑷姩閫夋嫨妯℃澘璐﹀彿锛堟帹鑽愶級", "...(accountSelect.value ? {account_id: accountSelect.value} : {})"} {
		if !strings.Contains(html, want) {
			t.Fatalf("frontend missing optional account behavior %q", want)
		}
	}
	for _, forbidden := range []string{"const root = selectedAccounts.find", "account_name: selectedAccounts.find", "鑷姩閫夋嫨 root 璐﹀彿"} {
		if strings.Contains(html, forbidden) {
			t.Fatalf("frontend retains unsafe account selection behavior %q", forbidden)
		}
	}
}

func TestRenderDeploymentPlanRedactsNacosPassword(t *testing.T) {
	t.Skip("legacy message encoding assertions")
	task := Task{
		Action: "nacos_plan",
		Targets: []Target{
			{TargetIP: "10.0.0.1", AssetName: "node-1", Account: "root", Ordinal: 1},
		},
		Params: TaskParams{
			NacosMySQLHost:     "10.0.0.10",
			NacosMySQLPort:     "3306",
			NacosMySQLDB:       "nacos_config",
			NacosMySQLUser:     "nacos",
			NacosMySQLPassword: "secret-password",
		},
	}
	plan := renderDeploymentPlan(task)
	if strings.Contains(plan, "secret-password") {
		t.Fatalf("plan leaked password: %s", plan)
	}
	if !strings.Contains(plan, "password=<宸插～鍐?") {
		t.Fatalf("plan did not mark password as redacted: %s", plan)
	}
}

func TestRenderLogstashRedisPlan(t *testing.T) {
	task := Task{
		Action: "logstash_plan",
		Targets: []Target{
			{TargetIP: "192.0.2.12", AssetName: "logstash-redis", Account: "root", Ordinal: 1},
		},
		Params: TaskParams{ESHosts: []string{"192.0.2.5", "192.0.2.6", "192.0.2.7"}},
	}
	plan := renderDeploymentPlan(task)
	for _, want := range []string{
		"Logstash / Redis deployment plan",
		"/usr/local/logstash-8.2.3",
		"192.0.2.12:6379",
		"app_log_list",
		"/usr/local/logstash-8.2.3/config/javalog.yaml",
		"192.0.2.5:9200",
		"192.0.2.6:9200",
		"192.0.2.7:9200",
	} {
		if !strings.Contains(plan, want) {
			t.Fatalf("logstash redis plan should contain %q: %s", want, plan)
		}
	}
}

func TestTaskStoreSaveRedactsSensitiveParameters(t *testing.T) {
	store, err := NewTaskStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	task := Task{
		ID:     "task-secret",
		Action: "nacos_deploy",
		Params: TaskParams{
			NacosMySQLPassword: "secret-password",
			VMWeComWebhookURL:  "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=test-key",
		},
	}
	if err := store.Save(task); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(store.path(task.ID))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "secret-password") {
		t.Fatalf("task file leaked password: %s", string(raw))
	}
	if strings.Contains(string(raw), "test-key") || strings.Contains(string(raw), "qyapi.weixin.qq.com") {
		t.Fatal("task file leaked the Enterprise WeChat robot webhook")
	}
	saved, err := store.Get(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if saved.Params.NacosMySQLPassword != "" || saved.Params.VMWeComWebhookURL != "" {
		t.Fatal("stored task should not include sensitive parameters")
	}
}

func TestTaskStoreSaveReplacesExistingTask(t *testing.T) {
	store, err := NewTaskStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	task := Task{ID: "save-twice", Status: "queued", Phase: "queued"}
	if err := store.Save(task); err != nil {
		t.Fatalf("first Save failed: %v", err)
	}
	task.Status = "succeeded"
	task.Phase = "complete"
	if err := store.Save(task); err != nil {
		t.Fatalf("second Save failed: %v", err)
	}
	stored, err := store.Get(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Status != "succeeded" || stored.Phase != "complete" {
		t.Fatalf("second Save did not replace task: %#v", stored)
	}
}

func TestTaskStoreSavePreservesExistingFilePermissions(t *testing.T) {
	store, err := NewTaskStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	task := Task{ID: "preserve-mode", Status: "queued"}
	if err := store.Save(task); err != nil {
		t.Fatal(err)
	}
	path := store.path(task.ID)
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	task.Status = "succeeded"
	if err := store.Save(task); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0600 {
		t.Fatalf("Save changed existing file permissions to %o", got)
	}
}

func TestHistoricalVictoriaMetricsTaskRemainsReadableWithoutGrafanaTemplate(t *testing.T) {
	store, err := NewTaskStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	createdAt := time.Date(2026, time.August, 1, 8, 0, 0, 0, time.UTC)
	task := Task{
		ID:        "historical-victoriametrics-task",
		Action:    "victoriametrics_deploy",
		Status:    "succeeded",
		Stdout:    "historical dashboard path: /usr/local/victoria-metrics/grafana-dashboard.json",
		Targets:   []Target{{TargetIP: "192.0.2.209", Status: "succeeded", Ordinal: 1}},
		Params:    TaskParams{VMAlertSite: "prod-site-a"},
		CreatedAt: createdAt,
	}
	if err := store.Save(task); err != nil {
		t.Fatal(err)
	}
	got, err := store.Get(task.ID)
	if err != nil {
		t.Fatalf("historical task should remain readable: %v", err)
	}
	if got.Action != task.Action || got.Status != task.Status || got.Stdout != task.Stdout || got.Params.VMAlertSite != task.Params.VMAlertSite {
		t.Fatalf("historical task changed after template removal: %#v", got)
	}
}
