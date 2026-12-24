package app

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestConsulRegistrationCandidatesUseOnlySuccessfulStartedDeployments(t *testing.T) {
	tasks := []Task{
		{ID: "nginx", Action: "nginx_install_only", Status: "succeeded", Params: TaskParams{StartService: true}, Targets: []Target{{TargetIP: "192.0.2.21", Status: "succeeded"}}},
		{ID: "nacos", Action: "nacos_deploy", Status: "succeeded", Params: TaskParams{StartService: true}, Targets: []Target{{TargetIP: "192.0.2.20", Status: "succeeded"}}},
		{ID: "nginx-again", Action: "nginx_install_only", Status: "succeeded", Params: TaskParams{StartService: true}, Targets: []Target{{TargetIP: "192.0.2.21", Status: "succeeded"}}},
		{ID: "redis-failed", Action: "redis_deploy", Status: "failed", Params: TaskParams{StartService: true}, Targets: []Target{{TargetIP: "192.0.2.20", Status: "failed"}}},
		{ID: "kibana-stopped", Action: "kibana_deploy", Status: "succeeded", Params: TaskParams{StartService: false}, Targets: []Target{{TargetIP: "192.0.2.20", Status: "succeeded"}}},
		{ID: "logstash", Action: "logstash_deploy", Status: "succeeded", Params: TaskParams{StartService: true}, Targets: []Target{{TargetIP: "192.0.2.20", Status: "succeeded"}}},
	}
	got := consulRegistrationCandidatesFromTasks(tasks, "vm-source")
	if got.SourceTaskID != "vm-source" || len(got.Selections) != 2 {
		t.Fatalf("unexpected candidates: %#v", got)
	}
	if got.Selections[0].Target.TargetIP != "192.0.2.20" || strings.Join(got.Selections[0].Middlewares, ",") != "nacos" {
		t.Fatalf("wrong first selection: %#v", got.Selections[0])
	}
	if got.Selections[1].Target.TargetIP != "192.0.2.21" || strings.Join(got.Selections[1].Middlewares, ",") != "nginx" {
		t.Fatalf("wrong second selection: %#v", got.Selections[1])
	}
}

func TestConsulRegistrationCandidateEndpointRequiresEligibleVMSource(t *testing.T) {
	store, err := NewTaskStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	source := Task{ID: "vm-source", Action: "victoriametrics_deploy", Status: "succeeded", Params: TaskParams{StartService: true}, Targets: []Target{{TargetIP: "192.0.2.10", Status: "succeeded"}}}
	deploy := Task{ID: "nginx", Action: "nginx_install_only", Status: "succeeded", Params: TaskParams{StartService: true}, Targets: []Target{{TargetIP: "192.0.2.20", Status: "succeeded"}}}
	if err := store.Save(source); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(deploy); err != nil {
		t.Fatal(err)
	}
	server := &Server{store: store}
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/api/tasks/vm-source/consul-registration-candidates", nil)
	server.handleGetTask(recorder, request)
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), `"middlewares":["nginx"]`) {
		t.Fatalf("candidate endpoint failed: %d %s", recorder.Code, recorder.Body.String())
	}

	source.Params.StartService = false
	if err := store.Save(source); err != nil {
		t.Fatal(err)
	}
	recorder = httptest.NewRecorder()
	server.handleGetTask(recorder, request)
	if recorder.Code != http.StatusConflict {
		t.Fatalf("ineligible VM source returned %d", recorder.Code)
	}
}

func testBusinessSelections() []ConsulRegistrationSelection {
	return []ConsulRegistrationSelection{
		{Target: Target{TargetIP: "192.0.2.20"}, Middlewares: []string{"nginx", "nacos"}},
		{Target: Target{TargetIP: "192.0.2.21"}, Middlewares: []string{"redis", "kibana"}},
	}
}

func TestBusinessRegistrationDoesNotInferVMHostInventory(t *testing.T) {
	items, err := managedConsulRegistrations(testBusinessSelections())
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 4 {
		t.Fatalf("got %d items, want 4", len(items))
	}
	for _, item := range items {
		if item.Payload.Address == "192.0.2.10" {
			t.Fatalf("control-plane address leaked into business inventory: %#v", item)
		}
		if item.Middleware == "victoria-metrics" || item.Middleware == "vmagent" || item.Middleware == "vmalert" || item.Middleware == "blackbox-exporter" || item.Middleware == "alertmanager" {
			t.Fatalf("VM component inferred: %#v", item)
		}
	}
}

func TestBusinessSelectionsProduceTargetCorrectFixedInventory(t *testing.T) {
	items, err := managedConsulRegistrations(testBusinessSelections())
	if err != nil {
		t.Fatal(err)
	}
	want := []struct {
		middleware, role, address string
		port, targetOrdinal       int
	}{
		{"nginx", "http", "192.0.2.20", 80, 1}, {"nacos", "http", "192.0.2.20", 8848, 1},
		{"redis", "primary", "192.0.2.21", 6379, 2}, {"kibana", "http", "192.0.2.21", 5601, 2},
	}
	for i := range want {
		item := items[i]
		if item.Middleware != want[i].middleware || item.Role != want[i].role || item.Payload.Address != want[i].address || item.Payload.Port != want[i].port || item.TargetOrdinal != want[i].targetOrdinal {
			t.Fatalf("item %d is target-incorrect: %#v", i, item)
		}
		if item.Payload.ID != stableConsulServiceID(want[i].middleware, want[i].role, want[i].address) {
			t.Fatalf("wrong stable ID: %s", item.Payload.ID)
		}
		if !containsString(item.Payload.Tags, "blackbox_tcp") || item.Payload.Meta["managed_by"] != consulRegistrationManagedBy {
			t.Fatalf("unsafe fixed payload: %#v", item.Payload)
		}
	}
}

func TestBusinessSelectionRejectsForbiddenInventoryAndAddresses(t *testing.T) {
	for _, middleware := range []string{"logstash", "victoria-metrics", "unknown"} {
		_, err := managedConsulRegistrations([]ConsulRegistrationSelection{{Target: Target{TargetIP: "192.0.2.20"}, Middlewares: []string{middleware}}})
		if err == nil {
			t.Fatalf("accepted forbidden middleware %s", middleware)
		}
	}
	for _, address := range []string{"127.0.0.1", "0.0.0.0", "bad"} {
		_, err := managedConsulRegistrations([]ConsulRegistrationSelection{{Target: Target{TargetIP: address}, Middlewares: []string{"nginx"}}})
		if err == nil {
			t.Fatalf("accepted address %s", address)
		}
	}
}

func TestValidateBusinessRegistrationItemsRejectsTampering(t *testing.T) {
	selections := testBusinessSelections()
	items, _ := managedConsulRegistrations(selections)
	targets := []Target{selections[0].Target, selections[1].Target}
	if err := validateConsulRegistrationItems(targets, items, true); err != nil {
		t.Fatal(err)
	}
	mutations := []func(*ConsulRegistrationItem){
		func(item *ConsulRegistrationItem) { item.Payload.Port++ },
		func(item *ConsulRegistrationItem) { item.Payload.ID = "injected" },
		func(item *ConsulRegistrationItem) { item.Payload.Tags = append(item.Payload.Tags, "injected") },
		func(item *ConsulRegistrationItem) { item.Payload.Meta["token"] = "secret" },
		func(item *ConsulRegistrationItem) { item.Middleware = "logstash" },
		func(item *ConsulRegistrationItem) { item.TargetOrdinal = 2 },
	}
	for i, mutate := range mutations {
		copyItems, _ := managedConsulRegistrations(selections)
		mutate(&copyItems[0])
		if err := validateConsulRegistrationItems(targets, copyItems, true); err == nil {
			t.Fatalf("mutation %d accepted", i)
		}
	}
}

func TestConsulRegistrationScriptsUseValidVariablesDependenciesAndBash(t *testing.T) {
	items, _ := managedConsulRegistrations(testBusinessSelections())
	for name, script := range map[string]string{"plan": consulRegistrationPlanScript(items, Target{}, "http://192.0.2.10:8500"), "item": consulRegistrationItemScript(items[0], Target{}, "http://192.0.2.10:8500")} {
		if strings.Contains(script, "verify_registration.py=") {
			t.Fatalf("%s uses invalid dotted variable", name)
		}
		for _, command := range []string{"curl", "base64", "mktemp", "grep"} {
			if !strings.Contains(script, "require_command "+command) {
				t.Fatalf("%s misses dependency %s", name, command)
			}
		}
		if name == "item" && !strings.Contains(script, "require_command python3") {
			t.Fatal("item misses python3 dependency")
		}
		cmd := bashSyntaxCommand(t)
		cmd.Stdin = strings.NewReader(script)
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s invalid Bash: %v\n%s", name, err, output)
		}
	}
}

func TestZooKeeperRegistrationDeclaresTimeoutDependency(t *testing.T) {
	items, _ := managedConsulRegistrations([]ConsulRegistrationSelection{{Target: Target{TargetIP: "192.0.2.20"}, Middlewares: []string{"zookeeper"}}})
	if check := consulRegistrationHealthCheck(items[0]); !strings.Contains(check, "require_command timeout") {
		t.Fatalf("missing timeout dependency: %s", check)
	}
}

func TestManagedConsulWriteRetainsSafetyPolicy(t *testing.T) {
	items, _ := managedConsulRegistrations(testBusinessSelections())
	items[0].Decision = "update"
	script := consulRegistrationItemScript(items[0], Target{}, "http://192.0.2.10:8500")
	if health, write := strings.Index(script, "endpoint health check"), strings.Index(script, "/v1/agent/service/register"); health < 0 || write < 0 || health > write {
		t.Fatal("health check must precede write")
	}
	for _, want := range []string{"already_matching", "managed mismatch is not permitted", "unmanaged Consul service conflict", "planned_decision='update'", "--data-binary", "readback_file", `current.get("ID")`, `current.get("Service")`, `current.get("Address")`, `current.get("Port")`, `current.get("Tags")`, `current.get("Meta")`} {
		if !strings.Contains(scriptWithDecodedTemplates(t, script), want) {
			t.Fatalf("safety/readback logic missing %q", want)
		}
	}
	if strings.Contains(script, "deregister") || strings.Contains(script, "systemctl") {
		t.Fatal("registration must not alter business services")
	}
	payload, _ := json.Marshal(items[0].Payload)
	if strings.Contains(script, string(payload)) {
		t.Fatal("raw JSON shell interpolation")
	}
}

func TestManagedConsulClassificationAndLookupFailure(t *testing.T) {
	items, _ := managedConsulRegistrations(testBusinessSelections())
	expected := items[0].Payload
	if classifyConsulRegistration(expected, consulRegistration{}) != "create" || classifyConsulRegistration(expected, expected) != "already_matching" {
		t.Fatal("basic classification failed")
	}
	managed := expected
	managed.Port++
	if classifyConsulRegistration(expected, managed) != "update" {
		t.Fatal("managed mismatch not update")
	}
	unmanaged := expected
	unmanaged.Meta = map[string]string{}
	if classifyConsulRegistration(expected, unmanaged) != "conflict" {
		t.Fatal("external conflict not blocked")
	}
	if _, err := applyConsulPlanDecisions(items[:1], fmt.Sprintf("__AIOPS_CONSUL_PLAN__|%s|lookup_error", items[0].Payload.ID)); err == nil {
		t.Fatal("lookup failure accepted")
	}
}

func TestConsulRegistrationActiveGuardRejectsPlanAndTaskOverlap(t *testing.T) {
	s := &Server{activeConsulRegistrations: map[string]string{}}
	if !s.claimConsulRegistration("source-1", "plan") {
		t.Fatal("first plan claim rejected")
	}
	if s.claimConsulRegistration("source-1", "task-1") {
		t.Fatal("task overlapped active plan")
	}
	s.releaseConsulRegistration("source-1", "plan")
	if !s.claimConsulRegistration("source-1", "task-1") || s.claimConsulRegistration("source-1", "plan") {
		t.Fatal("plan/task guard failed")
	}
}

func TestConsulAPIAddressIsValidated(t *testing.T) {
	if got, err := consulAPIAddress("192.0.2.10"); err != nil || got != "http://192.0.2.10:8500" {
		t.Fatalf("got %q, %v", got, err)
	}
	for _, ip := range []string{"127.0.0.1", "0.0.0.0", "bad"} {
		if _, err := consulAPIAddress(ip); err == nil {
			t.Fatalf("accepted %q", ip)
		}
	}
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
