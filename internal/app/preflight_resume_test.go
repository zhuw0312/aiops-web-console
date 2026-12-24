package app

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestPreflightRetryOnlyRunsFailedNodesAndThenReusesAll(t *testing.T) {
	s, token, facade := retryTestServer(t, "192.0.2.31", "192.0.2.32")
	counts := map[string]int{}
	var mu sync.Mutex
	facade.taskRunner = func(_ context.Context, _ Task, target Target, _ func(string)) (string, string, int, error) {
		mu.Lock()
		defer mu.Unlock()
		counts[target.TargetIP]++
		if target.TargetIP == "192.0.2.32" && counts[target.TargetIP] == 1 {
			return "", "fixture failure", 1, nil
		}
		return "[ok] fixture\n", "", 0, nil
	}
	body := `{"action":"cluster_preflight","target_ips":["192.0.2.31","192.0.2.32"],"preflight_scope":"zk"}`
	submit := func(body string) Task {
		t.Helper()
		r := remoteTestRequest(s, "POST", "/api/tasks", token, body)
		if r.Code != http.StatusAccepted {
			t.Fatalf("POST: %d %s", r.Code, r.Body.String())
		}
		var task Task
		if err := json.Unmarshal(r.Body.Bytes(), &task); err != nil {
			t.Fatal(err)
		}
		return task
	}
	first := waitForKafkaTask(t, facade, submit(body).ID)
	if first.Status != "failed" {
		t.Fatalf("first task: %#v", first)
	}
	second := waitForKafkaTask(t, facade, submit(body).ID)
	if second.Status != "succeeded" || second.ReusedPreflightTargets != 1 || second.Targets[0].Phase != "preflight_reused" || second.CompletedTargets != 2 ||
		!second.Targets[0].FinishedAt.Equal(*first.Targets[0].FinishedAt) {
		t.Fatalf("second task: %#v", second)
	}
	third := submit(body)
	if third.Status != "succeeded" || third.ReusedPreflightTargets != 2 || third.CompletedTargets != 2 {
		t.Fatalf("third task: %#v", third)
	}
	mu.Lock()
	if counts["192.0.2.31"] != 1 || counts["192.0.2.32"] != 2 {
		t.Fatalf("unnecessary host execution: %v", counts)
	}
	mu.Unlock()
	fresh := waitForKafkaTask(t, facade, submit(strings.Replace(body, "zk", "nacos", 1)).ID)
	if fresh.ReusedPreflightTargets != 0 || fresh.Status != "succeeded" {
		t.Fatalf("other module reused evidence: %#v", fresh)
	}
}

func TestPreflightCheckpointRequiresCurrentCleanEvidence(t *testing.T) {
	now := time.Now()
	good := now.Add(-time.Minute)
	expired := now.Add(-20 * time.Minute)
	code := 0
	makeTask := func() Task {
		x := Task{Action: "nginx_preflight", Targets: []Target{{TargetIP: "192.0.2.31", AssetID: "asset", AccountID: "account", Ordinal: 1}}, CreatedAt: now}
		x.PreflightResumeKey = preflightResumeKey(x, "nginx")
		return x
	}
	base := makeTask()
	prior := makeTask()
	prior.CreatedAt, prior.Status = good, "succeeded"
	prior.Targets[0].Status, prior.Targets[0].ExitCode, prior.Targets[0].FinishedAt = "succeeded", &code, &good
	for name, tweak := range map[string]func(*Task, *Task, *[]Task){
		"fresh":           func(_, _ *Task, _ *[]Task) {},
		"expired":         func(_, p *Task, _ *[]Task) { p.Targets[0].FinishedAt = &expired },
		"missing":         func(_, p *Task, _ *[]Task) { p.Targets[0].Stdout = "[miss] pcre2-devel" },
		"changed account": func(t, _ *Task, _ *[]Task) { t.Targets[0].AccountID = "other" },
		"changed configuration": func(t, _ *Task, _ *[]Task) {
			t.Params.StartService = true
			t.PreflightResumeKey = preflightResumeKey(*t, "nginx")
		},
		"changed host": func(t, _ *Task, _ *[]Task) {
			t.Targets[0].TargetIP = "192.0.2.32"
			t.PreflightResumeKey = preflightResumeKey(*t, "nginx")
		},
		"recent change": func(_, p *Task, h *[]Task) {
			*h = append(*h, Task{Action: "nginx_dependencies_install", Status: "succeeded", UpdatedAt: now.Add(-time.Second), Targets: p.Targets})
		},
		"ambiguous": func(_, p *Task, _ *[]Task) { p.Targets[0].ExitCode = nil },
	} {
		t.Run(name, func(t *testing.T) {
			task, old := base, prior
			task.Targets, old.Targets = append([]Target(nil), base.Targets...), append([]Target(nil), prior.Targets...)
			var history []Task
			tweak(&task, &old, &history)
			resumePreflight(&task, append(history, old), now)
			if (task.ReusedPreflightTargets == 1) != (name == "fresh") {
				t.Fatalf("unexpected reuse for %s: %#v", name, task)
			}
		})
	}
}

func TestStaleDeploymentRetryRejectedBeforeAnyTargetWork(t *testing.T) {
	for action := range allowedActions {
		if !isDeployAction(action) {
			continue
		}
		t.Run(action, func(t *testing.T) {
			s, token, facade := retryTestServer(t)
			first := Task{ID: "first-deployment", Action: action, Status: "failed"}
			next := Task{ID: "second-deployment", Action: action, Status: "succeeded", RetryOfTaskID: first.ID}
			for _, x := range []Task{first, next} {
				if err := facade.store.Save(x); err != nil {
					t.Fatal(err)
				}
			}
			payload := `{"action":"` + action + `","retry_task_id":"first-deployment","params":{"deploy_confirmed":true}}`
			got := remoteTestRequest(s, "POST", "/api/tasks", token, payload)
			if got.Code != http.StatusConflict {
				t.Fatalf("stale %s retry: %d %s", action, got.Code, got.Body.String())
			}
		})
	}
}
