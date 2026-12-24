package app

import (
	"context"
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestStopTerminatesTheCurrentNodeAndSkipsTheRest(t *testing.T) {
	s, token, facade := retryTestServer(t)
	started := make(chan string, 3)
	facade.taskRunner = func(ctx context.Context, task Task, target Target, onProgress func(string)) (string, string, int, error) {
		started <- target.TargetIP
		<-ctx.Done()
		return "", "", 1, ctx.Err()
	}
	stoppedRemotely := make(chan string, 3)
	facade.remoteStopper = func(task Task, target Target) error {
		stoppedRemotely <- target.TargetIP
		return nil
	}
	now := time.Now()
	task := Task{ID: "stop-me", Action: "zk_deploy", Status: "queued", Params: TaskParams{StartService: true}, Targets: []Target{
		{TargetIP: "192.0.2.31", Ordinal: 1}, {TargetIP: "192.0.2.32", Ordinal: 2}, {TargetIP: "192.0.2.33", Ordinal: 3},
	}, TotalTargets: 3, CreatedAt: now, UpdatedAt: now}
	if err := facade.store.Save(task); err != nil {
		t.Fatal(err)
	}
	if !facade.taskLease.acquireTask() {
		t.Fatal("task lease was already taken")
	}
	go facade.runTask(task)
	var first string
	select {
	case first = <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("task did not reach the first node")
	}
	if got := remoteTestRequest(s, "POST", "/api/tasks/stop-me/stop", token, ""); got.Code != http.StatusAccepted {
		t.Fatalf("stop rejected: %d %s", got.Code, got.Body.String())
	}
	stored := waitForKafkaTask(t, facade, task.ID)
	if stored.Status != "failed" || !stored.StopRequested || !strings.Contains(stored.PhaseMessage, "任务已停止") {
		t.Fatalf("stopped task was not finalized as stopped: %#v", stored)
	}
	if stored.Targets[0].Status != "failed" || stored.Targets[0].Phase != "stopped" || stored.Targets[1].Status != "skipped" || stored.Targets[2].Status != "skipped" {
		t.Fatalf("wrong node states after stop: %#v", stored.Targets)
	}
	select {
	case ip := <-stoppedRemotely:
		if ip != first {
			t.Fatalf("remote process of %s was stopped instead of %s", ip, first)
		}
	default:
		t.Fatal("the remote deployment process was not stopped")
	}
	select {
	case ip := <-started:
		t.Fatalf("node %s started after the task was stopped", ip)
	default:
	}
	if got := remoteTestRequest(s, "POST", "/api/tasks/stop-me/stop", token, ""); got.Code != http.StatusConflict {
		t.Fatalf("stopping a finished task returned %d", got.Code)
	}
	if got := remoteTestRequest(s, "GET", "/api/tasks/stop-me/stop", token, ""); got.Code != http.StatusMethodNotAllowed {
		t.Fatalf("stop must only accept POST, got %d", got.Code)
	}
}

func TestStoppingABrowserTaskRejectsFurtherOutputAndEndsAsStopped(t *testing.T) {
	store, err := NewTaskStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	task := Task{ID: "browser-stop", Action: "nginx_install_only", ExecutionMode: "browser", Status: "running", Phase: "install", Targets: []Target{{TargetIP: "192.0.2.10", Status: "running"}}, BrowserClaimedAt: &now, BrowserDeadline: ptrTime(now.Add(time.Minute))}
	if err := store.Save(task); err != nil {
		t.Fatal(err)
	}
	lease := "lease-secret"
	op := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	server := &Server{cfg: Config{WebAdminToken: "secret", JumpServerBaseURL: "https://jump.example.test"}, store: store,
		browserRuns: map[string]*browserExecution{task.ID: {task: task, leaseHash: sha256.Sum256([]byte(lease)), deadline: now.Add(time.Minute), managed: true,
			remote: newManagedRemoteTask(task.ID + "-192.0.2.10"), operation: "managed_probe", generation: 1, operationHash: sha256.Sum256([]byte(op))}}}
	stoppedRemotely := make(chan string, 1)
	server.remoteStopper = func(task Task, target Target) error {
		stoppedRemotely <- target.TargetIP
		return nil
	}
	post := func(path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/tasks/"+task.ID+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-AIOPS-Token", "secret")
		setBrowserOrigin(req, server)
		rr := httptest.NewRecorder()
		server.Routes().ServeHTTP(rr, req)
		return rr
	}
	operation := `"lease_token":"` + lease + `","operation_token":"` + op + `","generation":1`
	if got := post("/browser/chunks", `{`+operation+`,"sequence":1,"data":"progress"}`); got.Code != http.StatusNoContent {
		t.Fatalf("output before stop was rejected: %d %s", got.Code, got.Body.String())
	}
	if got := post("/stop", ""); got.Code != http.StatusAccepted {
		t.Fatalf("stop rejected: %d %s", got.Code, got.Body.String())
	}
	for path, body := range map[string]string{"/browser/chunks": `{` + operation + `,"sequence":2,"data":"more"}`, "/browser/probe": `{` + operation + `}`} {
		if got := post(path, body); got.Code != http.StatusConflict {
			t.Fatalf("%s accepted after stop: %d", path, got.Code)
		}
	}
	if got := post("/browser/failure", `{`+operation+`,"message":"任务已请求停止"}`); got.Code != http.StatusOK {
		t.Fatalf("stopped browser task could not report its end: %d %s", got.Code, got.Body.String())
	}
	stored, err := store.Get(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Status != "failed" || !stored.StopRequested || stored.PhaseMessage != "任务已停止" || stored.Targets[0].Phase != "stopped" {
		t.Fatalf("browser task was not finalized as stopped: %#v", stored)
	}
	select {
	case <-stoppedRemotely:
	default:
		t.Fatal("the remote managed process was not stopped")
	}
	if _, exists := server.browserRuns[task.ID]; exists {
		t.Fatal("stopped browser task kept its execution state")
	}
}

func TestManagedStopScriptOnlyKillsItsOwnDeploymentProcess(t *testing.T) {
	remote := newManagedRemoteTask("stop-syntax")
	probe := bashSyntaxCommand(t)
	probe.Stdin = strings.NewReader(managedStopScript(remote))
	if output, err := probe.CombinedOutput(); err != nil {
		t.Fatalf("invalid stop script: %v\n%s", err, output)
	}
	for _, want := range []string{`kill -TERM -- "-$managed_pgid"`, `kill -KILL -- "-$managed_pgid"`, `"$managed_pgid" != "$managed_own_pgid"`, remote.runner, `rm -rf -- "$managed_dir"`} {
		if !strings.Contains(managedStopScript(remote), want) {
			t.Fatalf("stop script missing %q", want)
		}
	}
}

func TestManagedStopScriptTerminatesTheRemoteProcessGroup(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the stop script relies on Linux /proc and setsid")
	}
	dir := t.TempDir()
	remote := managedRemoteTask{dir: dir, pid: filepath.Join(dir, "pid"), runner: filepath.Join(dir, "runner.sh")}
	if err := os.WriteFile(remote.runner, []byte("sleep 6317\n"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "stop.sh"), []byte(managedStopScript(remote)), 0755); err != nil {
		t.Fatal(err)
	}
	probe := bashSyntaxCommand(t)
	probe.Args = []string{probe.Path, "-c", `set -uo pipefail
cd "$1"
other_seconds=6318
setsid sleep "$other_seconds" </dev/null >/dev/null 2>&1 &
other=$!
printf '%s\n' "$other" > pid
sleep 1
bash stop.sh
unverified_rc=$?
unverified_dir=removed
if [ -f stop.sh ]; then unverified_dir=kept; fi
kill -KILL -- "-$other" 2>/dev/null || true
setsid bash "$PWD/runner.sh" </dev/null >/dev/null 2>&1 &
pid=$!
printf '%s\n' "$pid" > pid
sleep 1
bash stop.sh
stop_rc=$?
managed_wait=0
while kill -0 "$pid" 2>/dev/null && [ "$managed_wait" -lt 15 ]; do
  sleep 1
  managed_wait=$((managed_wait + 1))
done
wait_rc=alive
if kill -0 "$pid" 2>/dev/null; then
  kill -KILL -- "-$pid" 2>/dev/null || true
else
  wait "$pid"
  wait_rc=$?
fi
leftovers=0
for cmdline in /proc/[0-9]*/cmdline; do
  if tr '\0' ' ' < "$cmdline" 2>/dev/null | grep -q 'sleep 631[78]'; then leftovers=$((leftovers + 1)); fi
done
printf 'unverified_rc=%s unverified_dir=%s stop_rc=%s wait_rc=%s leftovers=%s\n' "$unverified_rc" "$unverified_dir" "$stop_rc" "$wait_rc" "$leftovers"
`, "_", dir}
	output, err := probe.CombinedOutput()
	text := string(output)
	for _, want := range []string{
		"unverified_rc=1 unverified_dir=kept", "remote deployment process: unverified",
		"stop_rc=0", "remote deployment process: terminated", "wait_rc=143", "leftovers=0",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("stop script behaved wrong, missing %q (error: %v):\n%s", want, err, text)
		}
	}
}

func TestConsoleRestartMarksInterruptedTasksInsteadOfLeavingThemRunning(t *testing.T) {
	dataDir := t.TempDir()
	session, err := NewTaskStore(filepath.Join(dataDir, "bridge-sessions", "abc"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	interrupted := Task{ID: "interrupted", Action: "kafka_deploy", Status: "running", Phase: "install", CurrentTarget: "192.0.2.31", Targets: []Target{
		{TargetIP: "192.0.2.31", Status: "running"}, {TargetIP: "192.0.2.32", Status: "queued"}, {TargetIP: "192.0.2.30", Status: "succeeded"},
	}, CreatedAt: now, UpdatedAt: now}
	finished := Task{ID: "finished", Action: "zk_deploy", Status: "succeeded", Targets: []Target{{TargetIP: "192.0.2.21", Status: "succeeded"}}, CreatedAt: now, UpdatedAt: now}
	for _, task := range []Task{interrupted, finished} {
		if err := session.Save(task); err != nil {
			t.Fatal(err)
		}
	}
	recoverInterruptedTasks(dataDir)
	stored, err := session.Get(interrupted.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Status != "failed" || stored.Phase != "interrupted" || !strings.Contains(stored.Error, "控制台服务重启") || stored.FinishedAt == nil {
		t.Fatalf("interrupted task was not finalized: %#v", stored)
	}
	if stored.Targets[0].Status != "failed" || stored.Targets[1].Status != "failed" || stored.Targets[2].Status != "succeeded" {
		t.Fatalf("wrong node states after recovery: %#v", stored.Targets)
	}
	untouched, err := session.Get(finished.ID)
	if err != nil || untouched.Status != "succeeded" {
		t.Fatalf("finished task was modified: %#v %v", untouched, err)
	}
}
