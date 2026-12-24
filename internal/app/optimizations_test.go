package app

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestHandleListTasksReturnsNewestFirstRedactedSummaries(t *testing.T) {
	store, err := NewTaskStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	oldTask := Task{
		ID:        "20261202100000-aaaa1111",
		Action:    "zk_plan",
		TargetIP:  "10.0.0.1",
		Status:    "succeeded",
		Stdout:    strings.Repeat("large-output-", 200),
		CreatedAt: now.Add(-10 * time.Minute),
		UpdatedAt: now.Add(-9 * time.Minute),
	}
	newTask := Task{
		ID:        "20261202100500-bbbb2222",
		Action:    "nacos_deploy",
		TargetIP:  "10.0.0.2",
		Status:    "running",
		Params:    TaskParams{NacosMySQLPassword: "secret-password", VMWeComWebhookURL: "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=secret"},
		CreatedAt: now.Add(-1 * time.Minute),
		UpdatedAt: now,
	}
	if err := store.Save(oldTask); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(newTask); err != nil {
		t.Fatal(err)
	}
	s := &Server{cfg: Config{WebAdminToken: "admin"}, store: store}
	req := httptest.NewRequest(http.MethodGet, "/api/tasks", nil)
	req.Header.Set("X-AIOPS-Token", "admin")
	w := httptest.NewRecorder()
	s.Routes().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "secret-password") || strings.Contains(w.Body.String(), "large-output-") {
		t.Fatal("task list leaked secret or full stdout payload")
	}
	var resp struct {
		Tasks []taskListItem `json:"tasks"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Tasks) != 2 || resp.Tasks[0].ID != newTask.ID || resp.Tasks[1].ID != oldTask.ID {
		t.Fatalf("unexpected task order: %+v", resp.Tasks)
	}
}

func TestBridgeProfileCacheSkipsRedundantReadChecksButForcesWrites(t *testing.T) {
	var profileCalls int32
	jump := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/users/profile/":
			atomic.AddInt32(&profileCalls, 1)
			writeJSON(w, http.StatusOK, map[string]string{"id": "u1", "username": "alice"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer jump.Close()

	s, err := NewServer(Config{
		BrowserExtensionEnabled: true,
		BridgeEnabled:           true,
		WebAdminToken:           "admin",
		JumpServerBaseURL:       jump.URL,
		DataDir:                 t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	created, err := s.createUserSession("sessionid=ok; csrftoken=ok")
	if err != nil {
		t.Fatal(err)
	}
	token := created["session_token"].(string)
	if got := atomic.LoadInt32(&profileCalls); got != 1 {
		t.Fatalf("expected 1 profile call on session create, got %d", got)
	}

	// Multiple GET requests within TTL should use cached profile verification.
	for i := 0; i < 3; i++ {
		w := remoteTestRequest(s, http.MethodGet, "/api/tasks", token, "")
		if w.Code != http.StatusOK {
			t.Fatalf("GET /api/tasks failed: %d %s", w.Code, w.Body.String())
		}
	}
	if got := atomic.LoadInt32(&profileCalls); got != 1 {
		t.Fatalf("expected GET requests to reuse cached profile, got %d calls", got)
	}

	// POST request must force live profile verification.
	_ = remoteTestRequest(s, http.MethodPost, "/api/tasks", token, `{"action":"invalid"}`)
	if got := atomic.LoadInt32(&profileCalls); got != 2 {
		t.Fatalf("expected POST request to verify profile live, got %d calls", got)
	}
}

func TestConcurrentPreflightRunsTargetsInParallel(t *testing.T) {
	store, err := NewTaskStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var inFlight int32
	var maxInFlight int32
	allArrived := make(chan struct{})
	var arrived int32

	s := &Server{
		cfg:     Config{JumpServerBaseURL: "https://jump.example.test"},
		store:   store,
		webTerm: &WebTerminalExecutor{},
		taskRunner: func(ctx context.Context, task Task, target Target, onProgress func(string)) (string, string, int, error) {
			cur := atomic.AddInt32(&inFlight, 1)
			for {
				prev := atomic.LoadInt32(&maxInFlight)
				if cur <= prev || atomic.CompareAndSwapInt32(&maxInFlight, prev, cur) {
					break
				}
			}
			if atomic.AddInt32(&arrived, 1) == 3 {
				close(allArrived)
			}
			select {
			case <-allArrived:
			case <-time.After(2 * time.Second):
			}
			atomic.AddInt32(&inFlight, -1)
			return "ok-" + target.TargetIP, "", 0, nil
		},
	}

	task := Task{
		ID:     "20261202170000-preflight1",
		Action: "cluster_preflight",
		Targets: []Target{
			{TargetIP: "10.0.0.1", Ordinal: 1, Status: "queued"},
			{TargetIP: "10.0.0.2", Ordinal: 2, Status: "queued"},
			{TargetIP: "10.0.0.3", Ordinal: 3, Status: "queued"},
		},
		TotalTargets: 3,
		Status:       "queued",
		CreatedAt:    time.Now(),
		UpdatedAt:    time.Now(),
	}
	if err := store.Save(task); err != nil {
		t.Fatal(err)
	}
	s.runTask(task)

	if atomic.LoadInt32(&maxInFlight) < 2 {
		t.Fatalf("expected concurrent execution across targets, maxInFlight=%d", maxInFlight)
	}
	saved, err := store.Get(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if saved.Status != "succeeded" || saved.CompletedTargets != 3 {
		t.Fatalf("unexpected task result: status=%s completed=%d", saved.Status, saved.CompletedTargets)
	}
	idx1 := strings.Index(saved.Stdout, "ok-10.0.0.1")
	idx2 := strings.Index(saved.Stdout, "ok-10.0.0.2")
	idx3 := strings.Index(saved.Stdout, "ok-10.0.0.3")
	if !(idx1 >= 0 && idx2 > idx1 && idx3 > idx2) {
		t.Fatalf("combined stdout did not preserve deterministic target order: %s", saved.Stdout)
	}
}

func TestCleanupExpiredBridgeSessions(t *testing.T) {
	dataDir := t.TempDir()
	root := filepath.Join(dataDir, "bridge-sessions")
	expiredDir := filepath.Join(root, "expired-dir")
	recentDir := filepath.Join(root, "recent-dir")
	activeDir := filepath.Join(root, "active-dir")
	for _, dir := range []string{expiredDir, recentDir, activeDir} {
		if err := os.MkdirAll(filepath.Join(dir, "tasks"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	oldTime := time.Now().Add(-10 * 24 * time.Hour)
	for _, p := range []string{
		filepath.Join(expiredDir, "tasks"), expiredDir,
		filepath.Join(activeDir, "tasks"), activeDir,
	} {
		if err := os.Chtimes(p, oldTime, oldTime); err != nil {
			t.Fatal(err)
		}
	}

	s := &Server{
		cfg: Config{DataDir: dataDir},
		bridgeSessions: map[string]*bridgeSession{
			"tok": {partition: "active-dir", expiresAt: time.Now().Add(time.Hour)},
		},
	}
	removed := s.cleanupExpiredBridgeSessions(7 * 24 * time.Hour)
	if removed != 1 {
		t.Fatalf("expected 1 removed session dir, got %d", removed)
	}
	if _, err := os.Stat(expiredDir); !os.IsNotExist(err) {
		t.Fatal("expired session dir was not removed")
	}
	if _, err := os.Stat(recentDir); err != nil {
		t.Fatal("recent session dir should be preserved")
	}
	if _, err := os.Stat(activeDir); err != nil {
		t.Fatal("active session dir should be preserved")
	}
}

func TestRemoteTemplatesWritableOption(t *testing.T) {
	jump := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/users/profile/" {
			writeJSON(w, http.StatusOK, map[string]string{"id": "u1", "username": "alice"})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer jump.Close()

	// Default (RemoteTemplatesWritable=false) keeps remote template writes forbidden.
	sReadOnly, err := NewServer(Config{
		BrowserExtensionEnabled: true,
		BridgeEnabled:           true,
		WebAdminToken:           "admin",
		JumpServerBaseURL:       jump.URL,
		DataDir:                 t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	sess1, err := sReadOnly.createUserSession("sessionid=ok; csrftoken=ok")
	if err != nil {
		t.Fatal(err)
	}
	tok1 := sess1["session_token"].(string)
	if got := remoteTestRequest(sReadOnly, http.MethodGet, "/api/remote-login/mode", "", ""); got.Code != 200 || !strings.Contains(got.Body.String(), `"templates_writable":false`) {
		t.Fatalf("expected templates_writable:false, got %d %s", got.Code, got.Body.String())
	}
	if got := remoteTestRequest(sReadOnly, http.MethodPost, "/api/templates/redis/redis.conf", tok1, `{"source":"default"}`); got.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when remote_templates_writable=false, got %d", got.Code)
	}

	// Enabled (RemoteTemplatesWritable=true) allows authenticated PUT/POST with validation.
	sWritable, err := NewServer(Config{
		BrowserExtensionEnabled: true,
		BridgeEnabled:           true,
		RemoteTemplatesWritable: true,
		WebAdminToken:           "admin",
		JumpServerBaseURL:       jump.URL,
		DataDir:                 t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	sess2, err := sWritable.createUserSession("sessionid=ok; csrftoken=ok")
	if err != nil {
		t.Fatal(err)
	}
	tok2 := sess2["session_token"].(string)
	if got := remoteTestRequest(sWritable, http.MethodGet, "/api/remote-login/mode", "", ""); got.Code != 200 || !strings.Contains(got.Body.String(), `"templates_writable":true`) {
		t.Fatalf("expected templates_writable:true, got %d %s", got.Code, got.Body.String())
	}
	getResp := remoteTestRequest(sWritable, http.MethodGet, "/api/templates/redis/redis.conf", tok2, "")
	if getResp.Code != http.StatusOK {
		t.Fatalf("failed to get redis template: %d %s", getResp.Code, getResp.Body.String())
	}
	var info TemplateInfo
	if err := json.Unmarshal(getResp.Body.Bytes(), &info); err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(map[string]string{"content": info.Content + "\n# tuned-by-test\n"})
	putResp := remoteTestRequest(sWritable, http.MethodPut, "/api/templates/redis/redis.conf", tok2, string(payload))
	if putResp.Code != http.StatusOK || !strings.Contains(putResp.Body.String(), "tuned-by-test") {
		t.Fatalf("expected template save to succeed, got %d %s", putResp.Code, putResp.Body.String())
	}
	postResp := remoteTestRequest(sWritable, http.MethodPost, "/api/templates/redis/redis.conf", tok2, `{"source":"default"}`)
	if postResp.Code != http.StatusOK {
		t.Fatalf("expected template restore to succeed, got %d %s", postResp.Code, postResp.Body.String())
	}
}
