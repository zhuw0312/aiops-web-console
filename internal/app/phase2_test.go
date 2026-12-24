package app

import (
	"bufio"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestKafkaLifecycleActionsAndConsulInventory(t *testing.T) {
	targets := []Target{
		{TargetIP: "192.0.2.31", Ordinal: 1},
		{TargetIP: "192.0.2.32", Ordinal: 2},
		{TargetIP: "192.0.2.33", Ordinal: 3},
	}

	// All new Kafka actions must be whitelisted and properly classified.
	for _, action := range []string{"kafka_config_apply", "kafka_status", "kafka_inspect", "kafka_start", "kafka_stop", "kafka_restart"} {
		if _, ok := allowedActions[action]; !ok {
			t.Fatalf("missing allowed action %s", action)
		}
		if got := actionMiddleware(action); got != "kafka" {
			t.Fatalf("actionMiddleware(%s) = %q, want kafka", action, got)
		}
	}
	for _, action := range []string{"kafka_config_apply", "kafka_start", "kafka_stop", "kafka_restart"} {
		if !requiresConfirmation(action) {
			t.Fatalf("%s must require confirmation", action)
		}
	}
	if !isConfigApplyAction("kafka_config_apply") {
		t.Fatal("kafka_config_apply must be a config apply action")
	}
	if err := validateActionTargets("kafka_config_apply", targets[:2]); err == nil {
		t.Fatal("kafka_config_apply should reject fewer than 3 targets")
	}
	if err := validateActionTargets("kafka_config_apply", targets); err != nil {
		t.Fatalf("kafka_config_apply rejected valid 3 targets: %v", err)
	}

	// Generated scripts must include ownership guards and valid bash syntax.
	task := Task{ID: "kafka-ops-1", Action: "kafka_config_apply", Targets: targets, Params: TaskParams{StartService: true}}
	spec, err := webTerminalAction(task, targets[0], task.ID)
	if err != nil {
		t.Fatalf("kafka_config_apply spec error: %v", err)
	}
	if !spec.Managed || !strings.Contains(spec.Command, "kafka_ownership") || !strings.Contains(spec.Command, "server.properties") {
		t.Fatalf("kafka_config_apply script missing ownership guard or config: %s", spec.Command)
	}
	for _, tc := range []struct {
		name   string
		script string
	}{
		{"config_apply", spec.Command},
		{"inspect", kafkaInspectScript()},
		{"start", kafkaServiceActionScript("start", targets[0].TargetIP)},
		{"stop", kafkaServiceActionScript("stop", targets[0].TargetIP)},
		{"restart", kafkaServiceActionScript("restart", targets[0].TargetIP)},
	} {
		t.Run("bash_"+tc.name, func(t *testing.T) {
			cmd := bashSyntaxCommand(t)
			cmd.Stdin = strings.NewReader(tc.script)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("bash -n failed for %s: %v\n%s", tc.name, err, string(out))
			}
			if tc.name != "inspect" && !strings.Contains(tc.script, "kafka_ownership") {
				t.Fatalf("%s script must verify console ownership", tc.name)
			}
		})
	}

	// Consul batch registration inventory must include Kafka broker on TCP 9092.
	items, err := managedConsulRegistrations([]ConsulRegistrationSelection{{
		Target:      targets[0],
		Middlewares: []string{"kafka"},
	}})
	if err != nil {
		t.Fatalf("Consul registration rejected kafka: %v", err)
	}
	if len(items) != 1 || items[0].Payload.Port != 9092 || items[0].Payload.Name != "kafka" || !eligibleBatchMiddleware("kafka") {
		t.Fatalf("unexpected Kafka Consul registration item: %#v", items)
	}
	if got := consulMiddlewareByDeployAction["kafka_deploy"]; got != "kafka" {
		t.Fatalf("kafka_deploy not mapped to kafka candidate: %q", got)
	}
}

func TestConcurrentReadOnlyActionsExcludeMutatingActions(t *testing.T) {
	readOnly := []string{
		"cluster_preflight", "kafka_preflight", "nginx_preflight",
		"nginx_status", "nginx_config_test",
		"consul_status", "consul_inspect",
		"victoriametrics_status", "victoriametrics_inspect",
		"kafka_status", "kafka_inspect",
	}
	for _, action := range readOnly {
		if !isConcurrentPreflightAction(action) {
			t.Fatalf("read-only action %s should run concurrently", action)
		}
	}
	mutating := []string{
		"nginx_install_only", "nginx_start", "nginx_stop", "nginx_reload", "nginx_config_apply",
		"zk_deploy", "zk_config_apply", "kafka_deploy", "kafka_config_apply", "kafka_restart",
		"nacos_deploy", "es_deploy", "consul_deploy", "consul_restart", "victoriametrics_deploy",
	}
	for _, action := range mutating {
		if isConcurrentPreflightAction(action) {
			t.Fatalf("mutating action %s must not run concurrently", action)
		}
	}
}

func TestTaskStorePruneKeepsActiveAndNewestTasks(t *testing.T) {
	store, err := NewTaskStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	store.maxRetained = 2
	store.maxAge = 24 * time.Hour

	now := time.Now().UTC()
	writeTask := func(id, status string, ts time.Time) {
		task := Task{ID: id, Action: "nginx_status", Status: status, CreatedAt: ts, UpdatedAt: ts}
		data, err := json.Marshal(task)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(store.dir, id+".json"), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeTask("running-old", "running", now.Add(-48*time.Hour))
	writeTask("queued-old", "queued", now.Add(-48*time.Hour))
	writeTask("done-expired", "succeeded", now.Add(-36*time.Hour))
	writeTask("done-overlimit", "failed", now.Add(-3*time.Hour))
	writeTask("done-keep-2", "succeeded", now.Add(-2*time.Hour))
	writeTask("done-keep-1", "succeeded", now.Add(-1*time.Hour))

	removed, err := store.Prune(now)
	if err != nil {
		t.Fatal(err)
	}
	if removed != 2 {
		t.Fatalf("Prune removed %d tasks, want 2", removed)
	}
	for _, keep := range []string{"running-old", "queued-old", "done-keep-1", "done-keep-2"} {
		if _, err := store.Get(keep); err != nil {
			t.Fatalf("expected task %s to be kept: %v", keep, err)
		}
	}
	for _, gone := range []string{"done-expired", "done-overlimit"} {
		if _, err := store.Get(gone); err == nil {
			t.Fatalf("expected task %s to be pruned", gone)
		}
	}
}

func TestAuditLoggerRecordsRedactedEntriesAndServesAPI(t *testing.T) {
	dir := t.TempDir()
	server, err := NewServer(Config{
		WebAddr:           "127.0.0.1:0",
		WebAdminToken:     "test-token",
		DataDir:           dir,
		JumpServerBaseURL: "https://js.example.com",
		JumpServerKeyID:   "k",
		JumpServerSecret:  "s",
	})
	if err != nil {
		t.Fatal(err)
	}
	server.actor = "alice"
	finished := time.Now().UTC()
	code := 0
	server.recordTaskAudit("task_finished", Task{
		ID:         "task-audit-1",
		Action:     "nacos_deploy",
		Targets:    []Target{{TargetIP: "192.0.2.10"}},
		Status:     "succeeded",
		ExitCode:   &code,
		CreatedAt:  finished.Add(-2 * time.Second),
		FinishedAt: &finished,
		Params: TaskParams{
			NacosMySQLPassword: "super-secret-db-password",
			VMWeComWebhookURL:  "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=secret-key",
		},
	})
	server.recordTemplateAudit("template_saved", "nginx", "nginx.conf")

	raw, err := os.ReadFile(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "super-secret-db-password") || strings.Contains(string(raw), "secret-key") {
		t.Fatalf("audit log leaked sensitive values: %s", string(raw))
	}

	req := httptest.NewRequest(http.MethodGet, "/api/audit?limit=10", nil)
	req.Header.Set("X-AIOPS-Token", "test-token")
	rr := httptest.NewRecorder()
	server.Routes().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/audit status=%d body=%s", rr.Code, rr.Body.String())
	}
	var resp struct {
		Entries []AuditEntry `json:"entries"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Entries) != 2 || resp.Entries[0].Event != "template_saved" || resp.Entries[1].Actor != "alice" {
		t.Fatalf("unexpected audit entries: %#v", resp.Entries)
	}
}

func TestTaskEventsSSEStreamsRedactedTaskAndClosesOnTerminal(t *testing.T) {
	dir := t.TempDir()
	server, err := NewServer(Config{
		WebAddr:           "127.0.0.1:0",
		WebAdminToken:     "test-token",
		DataDir:           dir,
		JumpServerBaseURL: "https://js.example.com",
		JumpServerKeyID:   "k",
		JumpServerSecret:  "s",
	})
	if err != nil {
		t.Fatal(err)
	}
	task := Task{
		ID:      "sse-task-1",
		Action:  "nacos_plan",
		Status:  "succeeded",
		Summary: "plan ok",
		Params: TaskParams{
			NacosMySQLPassword: "secret-should-not-stream",
		},
	}
	if err := server.store.Save(task); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/tasks/sse-task-1/events", nil)
	req.Header.Set("X-AIOPS-Token", "test-token")
	rr := httptest.NewRecorder()
	server.Routes().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("SSE status=%d body=%s", rr.Code, rr.Body.String())
	}
	if ct := rr.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("unexpected content-type: %q", ct)
	}
	if strings.Contains(rr.Body.String(), "secret-should-not-stream") {
		t.Fatal("SSE leaked secret parameter")
	}
	var dataLine string
	scanner := bufio.NewScanner(strings.NewReader(rr.Body.String()))
	for scanner.Scan() {
		if strings.HasPrefix(scanner.Text(), "data: ") {
			dataLine = strings.TrimPrefix(scanner.Text(), "data: ")
			break
		}
	}
	if dataLine == "" {
		t.Fatalf("missing SSE data payload: %s", rr.Body.String())
	}
	var streamed Task
	if err := json.Unmarshal([]byte(dataLine), &streamed); err != nil {
		t.Fatalf("invalid SSE JSON: %v", err)
	}
	if streamed.ID != "sse-task-1" || streamed.Status != "succeeded" {
		t.Fatalf("unexpected streamed task: %#v", streamed)
	}
}

func TestTemplateGetIncludesDefaultContentAndPlaceholders(t *testing.T) {
	store, err := NewTemplateStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	info, err := store.Get("nacos", "application.properties")
	if err != nil {
		t.Fatal(err)
	}
	if info.DefaultContent == "" || info.DefaultContent != info.Content {
		t.Fatalf("expected DefaultContent populated for default template")
	}
	found := false
	for _, p := range info.Placeholders {
		if p == "NACOS_MYSQL_PASSWORD" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected NACOS_MYSQL_PASSWORD in Placeholders: %#v", info.Placeholders)
	}
}
