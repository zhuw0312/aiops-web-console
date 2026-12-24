package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"
)

func awaitRegistrationTask(t *testing.T, s *Server, id string) Task {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		task, err := s.store.Get(id)
		if err != nil {
			t.Fatal(err)
		}
		if task.Status == "failed" || task.Status == "succeeded" {
			s.consulRegistrationMu.Lock()
			active := s.activeConsulRegistrations[task.SourceTaskID]
			s.consulRegistrationMu.Unlock()
			if active == "" {
				return task
			}
		}
		runtime.Gosched()
	}
	t.Fatal("registration did not finish")
	return Task{}
}

func TestIndependentConsulRegistrationConfirmedSerialRetrySameTarget(t *testing.T) {
	// Given
	s := discoveryTestServer(t)
	token, facade := discoveryLogin(t, s, "alice")
	facade.consulPlanRunner = func(task Task, _ Target, _ string) (string, error) {
		var output strings.Builder
		for _, item := range task.RegistrationItems {
			fmt.Fprintf(&output, "__AIOPS_CONSUL_PLAN__|%s|create\n", item.Payload.ID)
		}
		return output.String(), nil
	}
	response := remoteTestRequest(s, "POST", "/api/consul-registration/plan", token, independentPlanBody)
	if response.Code != 200 {
		t.Fatalf("%d %s", response.Code, response.Body.String())
	}
	var plan ConsulRegistrationPlan
	if err := json.Unmarshal(response.Body.Bytes(), &plan); err != nil {
		t.Fatal(err)
	}
	request := fmt.Sprintf(`{"action":"consul_register_middleware","consul_plan_ref":%q,"params":{"deploy_confirmed":true}}`, plan.Reference)
	if got := remoteTestRequest(s, "POST", "/api/tasks", token, strings.Replace(request, "true", "false", 1)); got.Code != 400 {
		t.Fatal("unconfirmed registration accepted")
	}
	facade.consulItemRunner = func(_ Task, _ Target, _ ConsulRegistrationItem) (string, string, int, error) {
		return "", "", 1, errors.New("fixture endpoint failure")
	}
	failedResponse := remoteTestRequest(s, "POST", "/api/tasks", token, request)
	if failedResponse.Code != 202 {
		t.Fatalf("%d %s", failedResponse.Code, failedResponse.Body.String())
	}
	var task Task
	if err := json.Unmarshal(failedResponse.Body.Bytes(), &task); err != nil {
		t.Fatal(err)
	}
	failed := awaitRegistrationTask(t, facade, task.ID)
	if failed.Status != "failed" || failed.RegistrationItems[0].Status != "failed" || failed.RegistrationItems[1].Status != "skipped" {
		t.Fatalf("not fail-stop: %#v", failed)
	}
	var ordinals []int
	facade.consulItemRunner = func(_ Task, target Target, item ConsulRegistrationItem) (string, string, int, error) {
		if target.TargetIP != "192.0.2.20" {
			return "", "", 1, errors.New("wrong business target")
		}
		ordinals = append(ordinals, item.Ordinal)
		return "", "", 0, nil
	}
	retryRequest := fmt.Sprintf(`{"action":"consul_register_middleware","consul_plan_ref":%q,"retry_task_id":%q,"params":{"deploy_confirmed":true}}`, plan.Reference, failed.ID)
	// When
	retryResponse := remoteTestRequest(s, "POST", "/api/tasks", token, retryRequest)
	// Then
	if retryResponse.Code != 202 {
		t.Fatalf("%d %s", retryResponse.Code, retryResponse.Body.String())
	}
	if err := json.Unmarshal(retryResponse.Body.Bytes(), &task); err != nil {
		t.Fatal(err)
	}
	finished := awaitRegistrationTask(t, facade, task.ID)
	if finished.Status != "succeeded" || len(finished.Targets) != 1 || len(ordinals) != 2 || ordinals[0] != 1 || ordinals[1] != 2 {
		t.Fatalf("bad serial retry: %#v %v", finished, ordinals)
	}
}
