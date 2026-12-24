package app

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func retryTestServer(t *testing.T, ips ...string) (*Server, string, *Server) {
	t.Helper()
	jump := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/users/profile/":
			cookie, err := r.Cookie("sessionid")
			if err != nil {
				w.WriteHeader(401)
				return
			}
			writeJSON(w, 200, map[string]string{"id": cookie.Value, "username": cookie.Value})
		case "/api/v1/perms/users/self/assets/":
			ip := r.URL.Query().Get("address")
			assets := []map[string]string{}
			for _, want := range ips {
				if ip == want {
					assets = append(assets, map[string]string{"id": "asset-" + ip, "name": "host", "address": ip})
				}
			}
			writeJSON(w, 200, map[string]any{"count": len(assets), "results": assets})
		default:
			if strings.HasPrefix(r.URL.Path, "/api/v1/perms/users/self/assets/asset-") {
				writeJSON(w, 200, map[string]any{"permed_accounts": []map[string]string{{"id": "account", "alias": "root", "username": "root"}}})
				return
			}
			t.Errorf("unexpected upstream request: %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(jump.Close)
	s, err := NewServer(Config{BrowserExtensionEnabled: true, WebAdminToken: "admin", DataDir: t.TempDir(), JumpServerBaseURL: jump.URL})
	if err != nil {
		t.Fatal(err)
	}
	result, err := s.createUserSession("sessionid=alice; csrftoken=csrf")
	if err != nil {
		t.Fatal(err)
	}
	token := result["session_token"].(string)
	return s, token, s.bridgeSession(token).server
}

func failedKafkaDeployment() Task {
	task := Task{ID: "kafka-first", Action: "kafka_deploy", Status: "failed", Params: TaskParams{StartService: true, DeployConfirmed: true}}
	for i, status := range []string{"failed", "succeeded", "succeeded"} {
		ip := []string{"192.0.2.31", "192.0.2.32", "192.0.2.33"}[i]
		task.Targets = append(task.Targets, Target{TargetIP: ip, AssetID: "asset-" + ip, AccountID: "account", Account: "root", Ordinal: i + 1, Status: status})
	}
	return task
}

func TestKafkaRetryReinstallsOnlyTheFailedNodeWithTheOriginalEnsemble(t *testing.T) {
	s, token, facade := retryTestServer(t, "192.0.2.31", "192.0.2.32", "192.0.2.33")
	previous := failedKafkaDeployment()
	if err := facade.store.Save(previous); err != nil {
		t.Fatal(err)
	}
	ran := make(chan Task, 1)
	facade.taskRunner = func(ctx context.Context, task Task, target Target, onProgress func(string)) (string, string, int, error) {
		ran <- task
		return "", "", 0, nil
	}
	for _, body := range []string{
		`{"action":"zk_deploy","retry_task_id":"kafka-first","params":{"deploy_confirmed":true}}`,
		`{"action":"kafka_plan","retry_task_id":"kafka-first","params":{}}`,
	} {
		if got := remoteTestRequest(s, "POST", "/api/tasks", token, body); got.Code != http.StatusBadRequest {
			t.Fatalf("invalid retry accepted: %d %s", got.Code, got.Body.String())
		}
	}
	got := remoteTestRequest(s, "POST", "/api/tasks", token, `{"action":"kafka_deploy","retry_task_id":"kafka-first","params":{"deploy_confirmed":true,"start_service":false}}`)
	if got.Code != http.StatusAccepted {
		t.Fatalf("retry rejected: %d %s", got.Code, got.Body.String())
	}
	var created Task
	if err := json.Unmarshal(got.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	select {
	case retried := <-ran:
		if len(retried.Targets) != 1 || retried.Targets[0].TargetIP != "192.0.2.31" || retried.Targets[0].Ordinal != 1 || len(retried.ClusterTargets) != 3 || retried.RetryOfTaskID != "kafka-first" || !retried.Params.StartService {
			t.Fatalf("wrong retry task: %#v", retried)
		}
		spec, err := webTerminalAction(retried, retried.Targets[0], "kafka-retry-test")
		if err != nil {
			t.Fatal(err)
		}
		script := scriptWithDecodedTemplates(t, spec.Command)
		for _, want := range []string{"broker.id=1", "zookeeper.connect=192.0.2.31:2181,192.0.2.32:2181,192.0.2.33:2181", "keeping the existing installation and data"} {
			if !strings.Contains(script, want) {
				t.Errorf("retry script missing %q", want)
			}
		}
	case <-time.After(5 * time.Second):
		t.Fatal("retry did not run")
	}
	waitForKafkaTask(t, facade, created.ID)
}

func TestFirstKafkaDeploymentNeverRemovesAnExistingInstallation(t *testing.T) {
	targets := []Target{{TargetIP: "192.0.2.31", Ordinal: 1}, {TargetIP: "192.0.2.32", Ordinal: 2}, {TargetIP: "192.0.2.33", Ordinal: 3}}
	script := scriptWithDecodedTemplates(t, kafkaDeployScript(Task{Action: "kafka_deploy", Targets: targets}, targets[0]))
	for _, forbidden := range []string{"rm -rf -- /usr/local/kafka", "systemctl stop kafka"} {
		if strings.Contains(script, forbidden) {
			t.Fatalf("first deployment must not remove an existing installation: %q", forbidden)
		}
	}
}

func TestClusterRetryKeepsEveryPeerInTheRenderedConfiguration(t *testing.T) {
	peers := []Target{{TargetIP: "192.0.2.31", Ordinal: 1}, {TargetIP: "192.0.2.32", Ordinal: 2}, {TargetIP: "192.0.2.33", Ordinal: 3}}
	retry := Task{Action: "es_deploy", RetryOfTaskID: "first", ClusterTargets: peers, Targets: []Target{peers[1]}}
	script := scriptWithDecodedTemplates(t, elasticsearchDeployScript(retry, peers[1]))
	for _, want := range []string{"node.name: es-node-2", "192.0.2.31:9300", "192.0.2.32:9300", "192.0.2.33:9300"} {
		if !strings.Contains(script, want) {
			t.Errorf("retry lost a peer, missing %q", want)
		}
	}
}

func TestRetryTakesSecretsFromTheNewRequestAndKeepsTheOriginalStartChoice(t *testing.T) {
	previous := Task{Action: "nacos_deploy", Params: TaskParams{NacosMySQLHost: "192.0.2.40", NacosMySQLDB: "nacos", NacosMySQLUser: "nacos", StartService: true}}
	if _, err := mergeRetryParams(previous, TaskParams{}); err == nil {
		t.Fatal("retry without the database password was accepted")
	}
	params, err := mergeRetryParams(previous, TaskParams{NacosMySQLPassword: "new-secret", StartService: false})
	if err != nil {
		t.Fatal(err)
	}
	if params.NacosMySQLHost != "192.0.2.40" || params.NacosMySQLPassword != "new-secret" || !params.StartService || !params.DeployConfirmed {
		t.Fatalf("wrong retry parameters: %#v", params)
	}
}
