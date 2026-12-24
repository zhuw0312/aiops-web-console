package app

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func historyTaskStore(t *testing.T, root, user string) *TaskStore {
	t.Helper()
	store, err := NewTaskStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	store.history, err = newDeploymentHistory(root, "https://jump.example", user)
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func TestDeploymentHistoryConcurrentSessionsPublishWithoutLostCandidates(t *testing.T) {
	// Given
	root := t.TempDir()
	first := historyTaskStore(t, root, "alice")
	second := historyTaskStore(t, root, "alice")
	var workers sync.WaitGroup
	errors := make(chan error, 4)
	// When
	for _, store := range []*TaskStore{first, second} {
		for _, action := range []string{"nginx_install_only", "nacos_deploy"} {
			store, action := store, action
			workers.Add(1)
			go func() {
				defer workers.Done()
				errors <- store.Save(Task{ID: action, Action: action, Status: "succeeded", Params: TaskParams{StartService: true}, Targets: []Target{{TargetIP: "192.0.2.20", AssetID: "asset", AccountID: "account", Status: "succeeded"}}})
			}()
		}
	}
	workers.Wait()
	close(errors)
	// Then
	for err := range errors {
		if err != nil {
			t.Fatal(err)
		}
	}
	got, err := first.deploymentCandidates()
	if err != nil || len(got.Selections) != 1 || strings.Join(got.Selections[0].Middlewares, ",") != "nginx,nacos" {
		t.Fatalf("lost projection: %#v %v", got, err)
	}
}

func TestDeploymentHistoryRejectsCorruptScopedProjection(t *testing.T) {
	// Given
	store := historyTaskStore(t, t.TempDir(), "alice")
	if err := os.WriteFile(filepath.Join(store.history.dir, "broken.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	// When
	_, err := store.deploymentCandidates()
	// Then
	if err == nil {
		t.Fatal("corruption hidden")
	}
}

func TestDeploymentHistorySurvivesNewSessionWithoutSharingTasks(t *testing.T) {
	// Given
	root := t.TempDir()
	first := historyTaskStore(t, root, "alice")
	task := Task{ID: "new-deploy", Action: "nginx_install_only", Status: "succeeded", Params: TaskParams{StartService: true, NacosMySQLPassword: "secret"}, Targets: []Target{{TargetIP: "192.0.2.20", AssetID: "asset", AccountID: "account", Account: "root", Status: "succeeded", Stdout: "private-log"}}, Stdout: "private-log"}
	if err := first.Save(task); err != nil {
		t.Fatal(err)
	}
	// When
	second := historyTaskStore(t, root, "alice")
	got, err := second.deploymentCandidates()
	// Then
	if err != nil || len(got.Selections) != 1 || strings.Join(got.Selections[0].Middlewares, ",") != "nginx" {
		t.Fatalf("%#v %v", got, err)
	}
	if _, err := second.Get(task.ID); !os.IsNotExist(err) {
		t.Fatalf("task shared: %v", err)
	}
	bob := historyTaskStore(t, root, "bob")
	got, err = bob.deploymentCandidates()
	if err != nil || len(got.Selections) != 0 {
		t.Fatalf("cross-owner history: %#v %v", got, err)
	}
	entries, err := os.ReadDir(first.history.dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		data, err := os.ReadFile(filepath.Join(first.history.dir, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), "secret") || strings.Contains(string(data), "private-log") || strings.Contains(string(data), task.ID) {
			t.Fatalf("projection leaked: %s", data)
		}
		var p deploymentProjection
		if err := json.Unmarshal(data, &p); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDeploymentHistoryDoesNotImportLegacyOrIneligibleTasks(t *testing.T) {
	// Given
	root := t.TempDir()
	legacy, err := NewTaskStore(root)
	if err != nil {
		t.Fatal(err)
	}
	task := Task{ID: "legacy", Action: "nginx_install_only", Status: "succeeded", Params: TaskParams{StartService: true}, TargetIP: "192.0.2.20"}
	if err := legacy.Save(task); err != nil {
		t.Fatal(err)
	}
	store := historyTaskStore(t, root, "alice")
	for _, status := range []string{"failed", "running", "queued"} {
		task.Status = status
		if err := store.Save(task); err != nil {
			t.Fatal(err)
		}
	}
	task.Status, task.Params.StartService = "succeeded", false
	if err := store.Save(task); err != nil {
		t.Fatal(err)
	}
	// When
	got, err := store.deploymentCandidates()
	// Then
	if err != nil || len(got.Selections) != 0 {
		t.Fatalf("imported task: %#v %v", got, err)
	}
}

func TestDeploymentHistoryOwnerAndFailuresAreExplicit(t *testing.T) {
	// Given
	root := t.TempDir()
	if _, err := newDeploymentHistory(root, "https://jump.example", " "); err == nil {
		t.Fatal("empty owner accepted")
	}
	store := historyTaskStore(t, root, "alice")
	other, err := newDeploymentHistory(root, "https://other.example", "alice")
	if err != nil || other.dir == store.history.dir {
		t.Fatal("base URL scope lost", err)
	}
	store.history.dir = filepath.Join(root, "missing")
	// When
	err = store.Save(Task{ID: "deploy", Action: "nginx_install_only", Status: "succeeded", Params: TaskParams{StartService: true}, Targets: []Target{{TargetIP: "192.0.2.20", AssetID: "asset", AccountID: "account", Status: "succeeded"}}})
	// Then
	if err == nil {
		t.Fatal("publication failure hidden")
	}
	saved, getErr := store.Get("deploy")
	if getErr != nil || saved.Status != "succeeded" || store.historyErr == nil {
		t.Fatalf("saved task or publication error missing: %#v %v", saved, getErr)
	}
	if _, err := store.deploymentCandidates(); err == nil {
		t.Fatal("discovery concealed failed publication")
	}
}

func TestDeploymentHistoryRejectsUnverifiedTargetAndUnsupportedService(t *testing.T) {
	store := historyTaskStore(t, t.TempDir(), "alice")
	for _, task := range []Task{
		{ID: "logstash", Action: "logstash_deploy", Status: "succeeded", Params: TaskParams{StartService: true}, Targets: []Target{{TargetIP: "192.0.2.20", AssetID: "asset", AccountID: "account", Status: "succeeded"}}},
		{ID: "unresolved", Action: "nginx_install_only", Status: "succeeded", Params: TaskParams{StartService: true}, Targets: []Target{{TargetIP: "192.0.2.21", Status: "succeeded"}}},
		{ID: "failed-target", Action: "nacos_deploy", Status: "succeeded", Params: TaskParams{StartService: true}, Targets: []Target{{TargetIP: "192.0.2.22", AssetID: "asset", AccountID: "account", Status: "failed"}}},
	} {
		if err := store.Save(task); err != nil {
			t.Fatal(err)
		}
	}
	got, err := store.deploymentCandidates()
	if err != nil || len(got.Selections) != 0 {
		t.Fatalf("ineligible candidates persisted: %#v %v", got, err)
	}
}
