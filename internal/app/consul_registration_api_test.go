package app

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func discoveryTestServer(t *testing.T) *Server {
	t.Helper()
	jump := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie("sessionid")
		if err != nil {
			w.WriteHeader(401)
			return
		}
		switch {
		case r.URL.Path == "/api/v1/users/profile/":
			writeJSON(w, 200, map[string]string{"id": cookie.Value, "username": cookie.Value})
		case r.URL.Path == "/api/v1/perms/users/self/assets/":
			ip := r.URL.Query().Get("address")
			assets := []map[string]string{}
			if cookie.Value == "alice" && (ip == "192.0.2.10" || ip == "192.0.2.20") {
				assets = append(assets, map[string]string{"id": "asset-" + ip, "name": "host", "address": ip})
			}
			writeJSON(w, 200, map[string]any{"count": len(assets), "results": assets})
		case strings.HasPrefix(r.URL.Path, "/api/v1/perms/users/self/assets/asset-"):
			writeJSON(w, 200, map[string]any{"permed_accounts": []map[string]string{{"id": "account", "alias": "root", "username": "root"}}})
		default:
			t.Errorf("unexpected upstream request: %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(jump.Close)
	return &Server{cfg: Config{RemoteLoginEnabled: true, WebAdminToken: "admin", DataDir: t.TempDir(), JumpServerBaseURL: jump.URL}}
}

func discoveryLogin(t *testing.T, s *Server, user string) (string, *Server) {
	t.Helper()
	result, err := s.createUserSession("sessionid=" + user + "; csrftoken=csrf")
	if err != nil {
		t.Fatal(err)
	}
	token := result["session_token"].(string)
	return token, s.bridgeSession(token).server
}

func TestDiscoveryAPIUsesVerifiedOwnerAcrossReloginAndRestart(t *testing.T) {
	// Given
	s := discoveryTestServer(t)
	_, first := discoveryLogin(t, s, "alice")
	if err := first.store.Save(Task{ID: "deploy", Action: "redis_deploy", Status: "succeeded", Params: TaskParams{StartService: true}, Targets: []Target{{TargetIP: "192.0.2.20", AssetID: "asset-192.0.2.20", AccountID: "account", Account: "root", Status: "succeeded"}}}); err != nil {
		t.Fatal(err)
	}
	restarted := &Server{cfg: s.cfg}
	// When
	token, second := discoveryLogin(t, restarted, "alice")
	got := remoteTestRequest(restarted, "GET", "/api/consul-registration/candidates", token, "")
	// Then
	if got.Code != 200 || !strings.Contains(got.Body.String(), `"middlewares":["redis"]`) || strings.Contains(got.Body.String(), `"status"`) {
		t.Fatalf("%d %s", got.Code, got.Body.String())
	}
	if response := remoteTestRequest(restarted, "GET", "/api/tasks/deploy", token, ""); response.Code != 404 {
		t.Fatal("historical task exposed")
	}
	bob, _ := discoveryLogin(t, restarted, "bob")
	if response := remoteTestRequest(restarted, "GET", "/api/consul-registration/candidates", bob, ""); response.Code != 200 || strings.TrimSpace(response.Body.String()) != `{"selections":[]}` {
		t.Fatalf("cross-user discovery: %d %s", response.Code, response.Body.String())
	}
	if response := remoteTestRequest(restarted, "GET", "/api/consul-registration/candidates", "", ""); response.Code != 401 {
		t.Fatal("anonymous discovery accepted")
	}
	second.jumpserver.expectedUserID = "different-user"
	if response := remoteTestRequest(restarted, "GET", "/api/consul-registration/candidates", token, ""); response.Code != 401 {
		t.Fatal("changed identity accepted")
	}
}

const independentPlanBody = `{"consul_target":{"target_ip":"192.0.2.10","asset_id":"asset-192.0.2.10","account_id":"account"},"selections":[{"target":{"target_ip":"192.0.2.20","asset_id":"asset-192.0.2.20","account_id":"account"},"middlewares":["nginx","nacos"]}]}`

func TestIndependentConsulPlanCreatesSessionLocalSourceAndRejectsUnauthorizedTargets(t *testing.T) {
	// Given
	s := discoveryTestServer(t)
	token, facade := discoveryLogin(t, s, "alice")
	facade.consulPlanRunner = func(task Task, target Target, ref string) (string, error) {
		if target.TargetIP != "192.0.2.10" || task.Action != "consul_registration_plan" {
			t.Fatal("wrong inspection target")
		}
		var output strings.Builder
		for _, item := range task.RegistrationItems {
			fmt.Fprintf(&output, "__AIOPS_CONSUL_PLAN__|%s|create\n", item.Payload.ID)
		}
		return output.String(), nil
	}
	// When
	response := remoteTestRequest(s, "POST", "/api/consul-registration/plan", token, independentPlanBody)
	// Then
	if response.Code != 200 {
		t.Fatalf("%d %s", response.Code, response.Body.String())
	}
	var plan ConsulRegistrationPlan
	if err := json.Unmarshal(response.Body.Bytes(), &plan); err != nil {
		t.Fatal(err)
	}
	if plan.Reference == "" || len(plan.Items) != 2 || plan.Counts.Create != 2 {
		t.Fatalf("bad plan: %#v", plan)
	}
	source, err := facade.store.Get(plan.SourceTaskID)
	if err != nil || source.Action != "consul_registration_source" || !registrationSourceEligible(source) {
		t.Fatalf("bad source: %#v %v", source, err)
	}
	newToken, _ := discoveryLogin(t, s, "alice")
	if got := remoteTestRequest(s, "POST", "/api/tasks", newToken, fmt.Sprintf(`{"action":"consul_register_middleware","consul_plan_ref":%q,"params":{"deploy_confirmed":true}}`, plan.Reference)); got.Code != 400 {
		t.Fatalf("old plan shared: %d %s", got.Code, got.Body.String())
	}
	for _, body := range []string{
		strings.Replace(independentPlanBody, "192.0.2.10", "192.0.2.99", -1),
		strings.Replace(independentPlanBody, "192.0.2.20", "192.0.2.99", -1),
		strings.Replace(independentPlanBody, `"account"`, `"unauthorized"`, -1),
		strings.Replace(independentPlanBody, `"nginx"`, `"logstash"`, -1),
		independentPlanBody + `{}`,
	} {
		if got := remoteTestRequest(s, "POST", "/api/consul-registration/plan", token, body); got.Code != 400 {
			t.Fatalf("invalid selection accepted: %d %s", got.Code, got.Body.String())
		}
	}
	bob, bobFacade := discoveryLogin(t, s, "bob")
	bobFacade.consulPlanRunner = facade.consulPlanRunner
	if got := remoteTestRequest(s, "POST", "/api/consul-registration/plan", bob, independentPlanBody); got.Code != 400 {
		t.Fatalf("unauthorized user accepted: %d %s", got.Code, got.Body.String())
	}
}

func TestIndependentConsulPlanAcceptsRedis6379(t *testing.T) {
	s := discoveryTestServer(t)
	token, facade := discoveryLogin(t, s, "alice")
	facade.consulPlanRunner = func(task Task, _ Target, _ string) (string, error) {
		if len(task.RegistrationItems) != 1 || task.RegistrationItems[0].Payload.Port != 6379 {
			t.Fatalf("wrong Redis registration: %#v", task.RegistrationItems)
		}
		return "__AIOPS_CONSUL_PLAN__|" + task.RegistrationItems[0].Payload.ID + "|create\n", nil
	}
	body := strings.Replace(independentPlanBody, `"nginx","nacos"`, `"redis"`, 1)
	response := remoteTestRequest(s, "POST", "/api/consul-registration/plan", token, body)
	if response.Code != http.StatusOK {
		t.Fatalf("Redis plan rejected: %d %s", response.Code, response.Body.String())
	}
}
