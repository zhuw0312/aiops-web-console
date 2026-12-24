package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAtomicWriteFileReplacesExistingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "template.tmpl")
	if err := atomicWriteFile(path, []byte("first"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := atomicWriteFile(path, []byte("second"), 0600); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "second" {
		t.Fatalf("unexpected replacement content: %q", data)
	}
}

func TestTemplateStoreSaveAndRestorePrevious(t *testing.T) {
	store, err := NewTemplateStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	original, err := store.Get("redis", "redis.conf")
	if err != nil {
		t.Fatal(err)
	}
	first := strings.Replace(original.Content, "tcp-backlog 511", "tcp-backlog 512", 1)
	if _, err := store.Save("redis", "redis.conf", first); err != nil {
		t.Fatal(err)
	}
	second := strings.Replace(first, "tcp-backlog 512", "tcp-backlog 513", 1)
	if _, err := store.Save("redis", "redis.conf", second); err != nil {
		t.Fatal(err)
	}
	restored, err := store.Restore("redis", "redis.conf", "previous")
	if err != nil {
		t.Fatal(err)
	}
	if restored.Content != normalizeTemplateContent(first) {
		t.Fatal("restore previous did not recover the prior template")
	}
}

func TestTemplateStoreListsVictoriaMetricsMonitoringTemplates(t *testing.T) {
	store, err := NewTemplateStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	names := strings.Join(store.List()["victoriametrics"], ",")
	for _, want := range []string{
		"victoria-metrics.env",
		"agent.yaml",
		"alert.rules",
		"alertmanager.yml",
		"blackbox.yml",
		"wecom-webhook.url",
		"victoria-metrics.service",
		"alertmanager.service",
		"blackbox-exporter.service",
		"vmagent.service",
		"vmalert.service",
	} {
		if !strings.Contains(names, want) {
			t.Fatalf("victoriametrics templates should include %q, got %s", want, names)
		}
	}
	if strings.Contains(names, "grafana-dashboard.json") {
		t.Fatalf("victoriametrics templates must not include Grafana dashboard, got %s", names)
	}
}

func TestTemplateStoreListsConsulTemplates(t *testing.T) {
	store, err := NewTemplateStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	names := strings.Join(store.List()["consul"], ",")
	for _, want := range []string{"consul.hcl", "consul.service", "business-port-service.json.example"} {
		if !strings.Contains(names, want) {
			t.Fatalf("Consul templates should include %q, got %s", want, names)
		}
	}

	config := defaultTemplateDefinitions()[templateKey("consul", "consul.hcl")]
	for _, want := range []string{"server = true", "bootstrap_expect = 1", `bind_addr = "{{CONSUL_BIND_IP}}"`, "prometheus_retention_time"} {
		if !strings.Contains(config.Default, want) {
			t.Fatalf("Consul configuration should contain %q", want)
		}
	}
}

func TestVictoriaMetricsWeComWebhookTemplateCannotStoreLiteralSecret(t *testing.T) {
	def := defaultTemplateDefinitions()[templateKey("victoriametrics", "wecom-webhook.url")]
	if err := validateTemplate(def, def.Default); err != nil {
		t.Fatalf("default Enterprise WeChat webhook template should be valid: %v", err)
	}
	literal := "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=test-key\n"
	if err := validateTemplate(def, literal); err == nil {
		t.Fatal("Enterprise WeChat webhook template must reject a literal secret URL")
	}
}

func TestTemplateValidationRejectsMissingPlaceholderAndSensitiveValue(t *testing.T) {
	def := defaultTemplateDefinitions()[templateKey("nacos", "application.properties")]
	missing := strings.ReplaceAll(def.Default, "{{NACOS_MYSQL_PASSWORD}}", "")
	if err := validateTemplate(def, missing); err == nil || !strings.Contains(err.Error(), "required placeholder") {
		t.Fatalf("expected missing placeholder rejection, got %v", err)
	}
	sensitive := def.Default + "\nweb_admin_token=secret\n"
	if err := validateTemplate(def, sensitive); err == nil || !strings.Contains(err.Error(), "forbidden sensitive field") {
		t.Fatalf("expected sensitive field rejection, got %v", err)
	}
}

func TestTemplateValidationLocksSystemdExecStart(t *testing.T) {
	def := defaultTemplateDefinitions()[templateKey("redis", "redis.service")]
	changed := strings.Replace(def.Default,
		"ExecStart=/usr/local/redis/bin/redis-server /data/redis/redis.conf",
		"ExecStart=/bin/sh -c unsafe",
		1,
	)
	if err := validateTemplate(def, changed); err == nil || !strings.Contains(err.Error(), "ExecStart is locked") {
		t.Fatalf("expected locked ExecStart rejection, got %v", err)
	}
}

func TestDefaultLogstashRedisInput(t *testing.T) {
	task := Task{Action: "logstash_deploy", Params: TaskParams{ESHosts: []string{"192.0.2.10"}}}
	_, files, err := renderedMiddlewareFiles(task, Target{TargetIP: "192.0.2.11", Ordinal: 1}, "logstash")
	if err != nil {
		t.Fatal(err)
	}
	pipeline := files[templateKey("logstash", "javalog.yaml")]
	_, redis, ok := strings.Cut(pipeline, "redis {")
	if !ok {
		t.Fatal("missing Redis input")
	}
	redis, _, _ = strings.Cut(redis, "}")
	for _, setting := range []string{"data_type => \"list\"", "threads => 4", "batch_count => 500"} {
		if !strings.Contains(redis, setting+"\n") {
			t.Errorf("missing Redis input setting %q", setting)
		}
	}
}

func TestDefaultVictoriaMetricsAlertRulesUseValidIndentation(t *testing.T) {
	def := defaultTemplateDefinitions()[templateKey("victoriametrics", "alert.rules")]
	if strings.Contains(def.Default, "\t") {
		t.Fatal("VictoriaMetrics alert rules must not contain tab indentation")
	}
	for _, want := range []string{
		"  - alert: VictoriaMetricsDown",
		"  - alert: VMAgentDown",
		"  - alert: AlertmanagerDown",
		"  - alert: BlackboxExporterDown",
		"  - alert: BlackboxProbeFailed",
		"  - alert: ConsulDown",
		"  - alert: BusinessPortDown",
		"    expr: up{job=\"vmagent\"} == 0",
		"      severity: warning",
	} {
		if !strings.Contains(def.Default, want) {
			t.Fatalf("VictoriaMetrics alert rules should contain %q", want)
		}
	}
}

func TestDefaultVictoriaMetricsAlertmanagerUsesWeComRobotPayload(t *testing.T) {
	def := defaultTemplateDefinitions()[templateKey("victoriametrics", "alertmanager.yml")]
	for _, want := range []string{
		"receiver: wecom-robot",
		"url_file: /usr/local/victoria-metrics/wecom-webhook.url",
		"send_resolved: true",
		"msgtype: markdown",
		"markdown:",
		"<font color=\"warning\">{{VM_ALERT_SITE}}-资源告警:",
		"<font color=\"info\">{{VM_ALERT_SITE}}告警恢复:",
		"告警时间：",
		"告警实例：{{ .Labels.instance }}",
		"告警详情：{{ .Annotations.summary }}",
		"告警描述：{{ .Annotations.description }}",
		"tz \"Asia/Shanghai\"",
	} {
		if !strings.Contains(def.Default, want) {
			t.Fatalf("Alertmanager Enterprise WeChat configuration should contain %q", want)
		}
	}
}

func TestVictoriaMetricsGrafanaDashboardTemplateIsRemoved(t *testing.T) {
	store, err := NewTemplateStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := defaultTemplateDefinitions()[templateKey("victoriametrics", "grafana-dashboard.json")]; ok {
		t.Fatal("Grafana dashboard definition must be removed")
	}
	bundle, err := store.Bundle("victoriametrics")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := bundle[templateKey("victoriametrics", "grafana-dashboard.json")]; ok {
		t.Fatal("VictoriaMetrics bundle must not include Grafana dashboard")
	}
	for _, operation := range []func() error{
		func() error { _, err := store.Get("victoriametrics", "grafana-dashboard.json"); return err },
		func() error { _, err := store.Save("victoriametrics", "grafana-dashboard.json", "{}"); return err },
		func() error {
			_, err := store.Restore("victoriametrics", "grafana-dashboard.json", "default")
			return err
		},
	} {
		if err := operation(); err == nil || !strings.Contains(err.Error(), "unknown template") {
			t.Fatalf("removed template operation should return unknown template error, got %v", err)
		}
	}
}

func TestConfigApplyInstallsRollbackBeforeWritingFiles(t *testing.T) {
	target := Target{TargetIP: "192.0.2.12", Ordinal: 1}
	script := configApplyScript(Task{Params: TaskParams{StartService: false}}, target, "redis")
	trapIndex := strings.Index(script, "trap rollback_config ERR EXIT")
	writeIndex := strings.Index(script, ": > ")
	if trapIndex < 0 || writeIndex < 0 || trapIndex > writeIndex {
		t.Fatal("rollback trap must be installed before configuration writes")
	}
	if strings.Contains(script, "--test-memory") {
		t.Fatal("redis configuration validation must not run a memory test")
	}
	for _, want := range []string{
		"grep -Eq '^[[:space:]]*bind",
		"systemd-analyze verify '/etc/systemd/system/redis.service'",
		"backup_ready_1=0",
		"elif [ \"$had_1\" -eq 0 ]",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("config apply script should include %q", want)
		}
	}
}

func TestConfigApplyRollsBackOnExplicitExit(t *testing.T) {
	target := Target{TargetIP: "192.0.2.12", Ordinal: 1}
	script := configApplyScript(Task{Params: TaskParams{StartService: true}}, target, "nacos")
	if !strings.Contains(script, "trap rollback_config ERR EXIT") {
		t.Fatal("configuration apply must roll back on explicit exit as well as command errors")
	}
	if !strings.Contains(script, "apply_complete=1\ntrap - ERR EXIT") {
		t.Fatal("successful configuration apply must disable the rollback traps")
	}
}

func TestNacosPasswordIsEscapedForJavaProperties(t *testing.T) {
	values := templateValues(Task{Params: TaskParams{NacosMySQLPassword: "  p\\ass\tword\n"}}, Target{}, "nacos")
	if got, want := values["NACOS_MYSQL_PASSWORD"], `\ \ p\\ass\tword\n`; got != want {
		t.Fatalf("escaped password mismatch: got %q want %q", got, want)
	}
}

func TestNacosConfigApplyUpdatesDatabasePasswordOnFirstNode(t *testing.T) {
	task := Task{Params: TaskParams{
		NacosMySQLHost:     "10.0.0.10",
		NacosMySQLPort:     "3306",
		NacosMySQLUser:     "nacos",
		NacosUpdateDBPass:  true,
		NacosMySQLOldPass:  "old-password",
		NacosMySQLPassword: "new-password",
		StartService:       true,
	}}
	first := configApplyScript(task, Target{TargetIP: "10.0.0.11", Ordinal: 1}, "nacos")
	if !strings.Contains(first, "校验并更新 Nacos 数据库账号密码") || !strings.Contains(first, "db_password_changed=1") {
		t.Fatal("first Nacos node must update the database account password")
	}
	if !strings.Contains(first, "restore previous Nacos database password") {
		t.Fatal("database password update must participate in rollback")
	}
	if !strings.Contains(first, "yum install mysql -y") {
		t.Fatal("Nacos database password update must install a missing mysql client with yum")
	}
	if !strings.Contains(first, "authenticate with the current password") || !strings.Contains(first, "verify credentials with the new password") {
		t.Fatal("Nacos database password update must identify current and new password stages")
	}
	if !strings.Contains(first, "new database password is already active; skip ALTER USER") {
		t.Fatal("Nacos database password update must recover when the new password is already active")
	}
	second := configApplyScript(task, Target{TargetIP: "10.0.0.12", Ordinal: 2}, "nacos")
	if strings.Contains(second, "ALTER USER CURRENT_USER()") {
		t.Fatal("database password must only be updated once")
	}
}

func TestNacosConfigApplySkipsDatabasePasswordUpdateByDefault(t *testing.T) {
	task := Task{Params: TaskParams{
		NacosMySQLHost:     "10.0.0.10",
		NacosMySQLPort:     "3306",
		NacosMySQLUser:     "nacos",
		NacosMySQLPassword: "database-password",
		StartService:       true,
	}}
	script := configApplyScript(task, Target{TargetIP: "10.0.0.11", Ordinal: 1}, "nacos")
	if strings.Contains(script, "yum install mysql -y") || strings.Contains(script, "authenticate with the current password") {
		t.Fatal("Nacos configuration-only apply must not change the database password")
	}
}

func TestMySQLStringLiteralEscapesQuoteAndBackslash(t *testing.T) {
	if got, want := mysqlStringLiteral(`p'ass\word`), `p''ass\\word`; got != want {
		t.Fatalf("escaped SQL literal mismatch: got %q want %q", got, want)
	}
}

func TestTaskRedactsSensitiveTaskParameters(t *testing.T) {
	task := Task{Params: TaskParams{
		NacosMySQLOldPass:  "old-password",
		NacosMySQLPassword: "new-password",
		VMWeComWebhookURL:  "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=test-key",
		VMAlertSite:        "prod-site-a",
	}}
	redacted := task.Redacted()
	if redacted.Params.NacosMySQLOldPass != "" || redacted.Params.NacosMySQLPassword != "" || redacted.Params.VMWeComWebhookURL != "" {
		t.Fatal("Nacos passwords and the Enterprise WeChat webhook must be redacted")
	}
	if redacted.Params.VMAlertSite != "prod-site-a" {
		t.Fatal("non-sensitive VictoriaMetrics alert site should remain available")
	}
}
