package app

import "testing"

func TestKibanaRequiresOneExecutionTarget(t *testing.T) {
	for _, action := range []string{"kibana_deploy", "kibana_config_apply"} {
		for _, size := range []int{0, 1, 2} {
			if err := validateActionTargets(action, make([]Target, size)); (err == nil) != (size == 1) {
				t.Fatalf("%s with %d targets: %v", action, size, err)
			}
		}
	}
}
func TestKibanaRetryPreservesESCluster(t *testing.T) {
	original := Task{Action: "kibana_deploy", Params: TaskParams{ESHosts: []string{"192.0.2.1", "192.0.2.2"}}}
	params, err := mergeRetryParams(original, TaskParams{ESHosts: []string{"192.0.2.3"}})
	if err != nil || len(params.ESHosts) != 2 || params.ESHosts[0] != "192.0.2.1" {
		t.Fatalf("ES cluster changed on retry: %v %v", params.ESHosts, err)
	}
}
