package app

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// The fake JumpServer rejects terminal tokens, so no target host is contacted.
func TestKafkaPlanAndRegisterTaskThroughHTTP(t *testing.T) {
	var tokenRequests int32
	jump := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/users/profile/":
			writeJSON(w, 200, map[string]string{"id": "operator", "username": "operator"})
		case "/api/v1/perms/users/self/assets/":
			ip := r.URL.Query().Get("address")
			assets := []map[string]string{}
			for _, want := range []string{"192.0.2.31", "192.0.2.32", "192.0.2.33"} {
				if ip == want {
					assets = append(assets, map[string]string{"id": "asset-" + ip, "name": "release-zk-" + ip, "address": ip})
				}
			}
			writeJSON(w, 200, map[string]any{"count": len(assets), "results": assets})
		case "/api/v1/authentication/connection-token/":
			atomic.AddInt32(&tokenRequests, 1)
			http.Error(w, "terminal disabled in test", http.StatusForbidden)
		default:
			if strings.HasPrefix(r.URL.Path, "/api/v1/perms/users/self/assets/asset-") {
				writeJSON(w, 200, map[string]any{"permed_accounts": []map[string]string{{"id": "root", "alias": "root", "username": "root"}}})
				return
			}
			t.Errorf("unexpected JumpServer request: %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer jump.Close()

	cfg := Config{BrowserExtensionEnabled: true, WebAdminToken: "admin", JumpServerBaseURL: jump.URL, DataDir: t.TempDir()}
	base, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	result, err := base.createUserSession("sessionid=operator; csrftoken=c")
	if err != nil {
		t.Fatal(err)
	}
	token := result["session_token"].(string)
	facade := base.bridgeSession(token).server

	targets := `[{"target_ip":"192.0.2.31","asset_id":"asset-192.0.2.31","account_id":"root"},{"target_ip":"192.0.2.32","asset_id":"asset-192.0.2.32","account_id":"root"},{"target_ip":"192.0.2.33","asset_id":"asset-192.0.2.33","account_id":"root"}]`
	body := func(action, params string) string {
		return `{"action":"` + action + `","targets":` + targets + `,"params":` + params + `}`
	}
	if response := remoteTestRequest(base, "POST", "/api/tasks", token, body("kafka_deploy", `{}`)); response.Code != http.StatusBadRequest {
		t.Fatalf("unconfirmed Kafka deployment: %d %s", response.Code, response.Body.String())
	}
	for _, tc := range []struct {
		action, params string
		start          bool
	}{
		{"kafka_plan", `{}`, false},
		{"kafka_preflight", `{}`, false},
		{"kafka_deploy", `{"deploy_confirmed":true}`, false},
		{"kafka_deploy", `{"deploy_confirmed":true,"start_service":true}`, true},
	} {
		response := remoteTestRequest(base, "POST", "/api/tasks", token, body(tc.action, tc.params))
		if response.Code != http.StatusAccepted {
			t.Fatalf("%s rejected: %d %s", tc.action, response.Code, response.Body.String())
		}
		var task Task
		if err := json.Unmarshal(response.Body.Bytes(), &task); err != nil {
			t.Fatal(err)
		}
		if task.Action != tc.action || len(task.Targets) != 3 || task.Targets[1].Ordinal != 2 || task.Params.StartService != tc.start {
			t.Fatalf("wrong Kafka task: %#v", task)
		}
		stored := waitForKafkaTask(t, facade, task.ID)
		if stored.Params.PackageURLs != nil {
			t.Fatal("package sources must not be persisted in the task")
		}
		if tc.action == "kafka_plan" {
			if stored.Status != "succeeded" || !strings.Contains(stored.Stdout, "192.0.2.31:2181,192.0.2.32:2181,192.0.2.33:2181") || atomic.LoadInt32(&tokenRequests) != 0 {
				t.Fatalf("invalid Kafka plan: status=%s output=%s", stored.Status, stored.Stdout)
			}
		} else if stored.Status != "failed" || stored.CompletedTargets != 3 {
			t.Fatalf("expected all simulated terminal attempts to fail: status=%s completed=%d", stored.Status, stored.CompletedTargets)
		}
		if tc.action == "kafka_deploy" && !strings.Contains(stored.PhaseMessage, "Kafka 集群尚未验收") {
			t.Fatalf("Kafka task did not report its unverified cluster status: %s", stored.PhaseMessage)
		}
		if code := remoteTestRequest(base, "GET", "/api/tasks/"+task.ID, token, "").Code; code != http.StatusOK {
			t.Fatalf("task cannot be viewed in audit: %d", code)
		}
	}
	if got := atomic.LoadInt32(&tokenRequests); got != 9 {
		t.Fatalf("terminal token requests = %d, want 9", got)
	}
}

func waitForKafkaTask(t *testing.T, s *Server, id string) Task {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		task, err := s.store.Get(id)
		if err != nil {
			t.Fatal(err)
		}
		s.taskLease.mu.Lock()
		active := s.taskLease.activeTasks
		s.taskLease.mu.Unlock()
		if (task.Status == "succeeded" || task.Status == "failed") && active == 0 {
			return task
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for Kafka task %s", id)
	return Task{}
}
