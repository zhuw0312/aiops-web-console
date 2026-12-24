package app

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestZooKeeperRetryKeepsOriginalEnsembleAndMyID(t *testing.T) {
	peers := []Target{{TargetIP: "192.0.2.11", Ordinal: 1}, {TargetIP: "192.0.2.12", Ordinal: 2}, {TargetIP: "192.0.2.13", Ordinal: 3}}
	task := Task{Action: "zk_deploy", ClusterTargets: peers, Targets: []Target{peers[2]}}
	script := scriptWithDecodedTemplates(t, zookeeperDeployScript(task, task.Targets[0]))
	for _, entry := range []string{"ZK_MYID='3'", "server.1=192.0.2.11:2888:3888", "server.2=192.0.2.12:2888:3888", "server.3=192.0.2.13:2888:3888"} {
		if !strings.Contains(script, entry) {
			t.Fatalf("retry changed topology: missing %s", entry)
		}
	}
}

func TestZooKeeperRetryOnlySelectsFailedNodesAndSupportsFurtherRetries(t *testing.T) {
	peers := []Target{{TargetIP: "192.0.2.11", Ordinal: 1, Status: "succeeded"}, {TargetIP: "192.0.2.12", Ordinal: 2, Status: "failed"}, {TargetIP: "192.0.2.13", Ordinal: 3, Status: "skipped"}}
	targets, err := deployRetryTargets(peers, peers)
	if err != nil || len(targets) != 2 || targets[0].Ordinal != 2 || targets[1].Ordinal != 3 {
		t.Fatalf("wrong retry set: %#v %v", targets, err)
	}
	targets[0].Status, targets[1].Status = "succeeded", "failed"
	again, err := deployRetryTargets(targets, peers)
	if err != nil || len(again) != 1 || again[0].Ordinal != 3 {
		t.Fatalf("second retry lost original myid: %#v %v", again, err)
	}
}

func TestFailedZooKeeperTaskRetainsSuccessfulNodesAsCandidates(t *testing.T) {
	store := historyTaskStore(t, t.TempDir(), "alice")
	task := Task{ID: "partial", Action: "zk_deploy", Status: "failed", Params: TaskParams{StartService: true}}
	for i, status := range []string{"failed", "succeeded", "succeeded"} {
		task.Targets = append(task.Targets, Target{TargetIP: []string{"192.0.2.11", "192.0.2.12", "192.0.2.13"}[i], AssetID: "asset", AccountID: "account", Status: status, Ordinal: i + 1})
	}
	if err := store.Save(task); err != nil {
		t.Fatal(err)
	}
	candidates, err := store.deploymentCandidates()
	if err != nil || len(candidates.Selections) != 2 || candidates.Selections[0].Target.TargetIP != "192.0.2.12" || candidates.Selections[1].Target.TargetIP != "192.0.2.13" {
		t.Fatalf("wrong successful candidates: %#v %v", candidates, err)
	}
}

func TestZooKeeperRetryRejectsMissingConfirmationAndForeignSession(t *testing.T) {
	s := discoveryTestServer(t)
	token, _ := discoveryLogin(t, s, "alice")
	for _, body := range []string{
		`{"action":"zk_deploy","retry_task_id":"previous","params":{"deploy_confirmed":false}}`,
		`{"action":"zk_deploy","retry_task_id":"previous","params":{"deploy_confirmed":true}}`,
	} {
		response := remoteTestRequest(s, "POST", "/api/tasks", token, body)
		if response.Code != http.StatusBadRequest {
			t.Fatalf("unsafe retry accepted: %d", response.Code)
		}
	}
}

func TestZooKeeperRetryRevalidatesTopologyBeforeExecuting(t *testing.T) {
	s := discoveryTestServer(t)
	_, facade := discoveryLogin(t, s, "alice")
	previous := Task{ID: "previous", Action: "zk_deploy", Status: "failed", Targets: []Target{
		{TargetIP: "192.0.2.20", AssetID: "asset-192.0.2.20", AccountID: "account", Account: "root", Ordinal: 1, Status: "failed"},
		{TargetIP: "192.0.2.99", AssetID: "unauthorized", AccountID: "account", Account: "root", Ordinal: 2, Status: "succeeded"},
	}}
	if err := facade.store.Save(previous); err != nil {
		t.Fatal(err)
	}
	recorder := httptest.NewRecorder()
	if facade.createDeployRetry(recorder, previous.ID, "zk_deploy", TaskParams{}) || recorder.Code != http.StatusBadRequest {
		t.Fatalf("unauthorized topology accepted: %d", recorder.Code)
	}
	var body map[string]string
	if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil || body["error"] == "" {
		t.Fatalf("missing rejection: %s", recorder.Body.String())
	}
}
