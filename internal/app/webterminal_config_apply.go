package app

import (
	"encoding/base64"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

func phaseCommand(phase string, percent int, message string) string {
	return "printf '%s\\n' " + shellQuote(fmt.Sprintf("__AIOPS_PHASE__|%s|%d|%s", phase, percent, message)) + "\n"
}

func templateContent(task Task, middleware, name string) string {
	key := templateKey(middleware, name)
	if content := task.Templates[key]; content != "" {
		return content
	}
	return defaultTemplateDefinitions()[key].Default
}

func templateValues(task Task, target Target, middleware string) map[string]string {
	peers := targetIPs(deploymentPeers(task))
	nodeNames := make([]string, 0, len(peers))
	for i := range peers {
		nodeNames = append(nodeNames, fmt.Sprintf("es-node-%d", i+1))
	}
	var zkServers strings.Builder
	for i, ip := range peers {
		fmt.Fprintf(&zkServers, "server.%d=%s:2888:3888\n", i+1, ip)
	}
	return map[string]string{
		"TARGET_IP":              target.TargetIP,
		"TARGET_ORDINAL":         strconv.Itoa(target.Ordinal),
		"ZK_SERVERS":             strings.TrimSpace(zkServers.String()),
		"KAFKA_BROKER_ID":        strconv.Itoa(target.Ordinal),
		"KAFKA_BIND_IP":          target.TargetIP,
		"KAFKA_ZK_CONNECT":       kafkaZooKeeperConnect(deploymentPeers(task)),
		"NACOS_CLUSTER":          strings.Join(appendPort(peers, "8848"), "\n"),
		"NACOS_MYSQL_HOST":       task.Params.NacosMySQLHost,
		"NACOS_MYSQL_PORT":       firstNonEmpty(task.Params.NacosMySQLPort, "3306"),
		"NACOS_MYSQL_DB":         task.Params.NacosMySQLDB,
		"NACOS_MYSQL_USER":       task.Params.NacosMySQLUser,
		"NACOS_MYSQL_PASSWORD":   escapeJavaPropertiesValue(task.Params.NacosMySQLPassword),
		"NACOS_IDENTITY_KEY":     "aiops-nacos-server-identity",
		"NACOS_IDENTITY_VALUE":   nacosIdentityValue(task),
		"NACOS_TOKEN_SECRET_KEY": nacosTokenSecretKey(task),
		"ES_NODE_NAME":           fmt.Sprintf("es-node-%d", target.Ordinal),
		"ES_SEED_HOSTS":          yamlList(appendPort(peers, "9300")),
		"ES_MASTER_NODES":        yamlList(nodeNames),
		"LOGSTASH_REDIS_HOST":    "192.0.2.12",
		"LOGSTASH_REDIS_PORT":    "6379",
		"LOGSTASH_REDIS_KEY":     "app_log_list",
		"LOGSTASH_ES_HOSTS":      strings.Join(quoteList(appendPort(task.Params.ESHosts, "9200")), ", "),
		"REDIS_BIND_IP":          target.TargetIP,
		"CONSUL_BIND_IP":         target.TargetIP,
		"CONSUL_NODE_NAME":       "consul-" + strings.ReplaceAll(target.TargetIP, ".", "-"),
		"KIBANA_ES_HOSTS":        yamlList(appendHTTP(task.Params.ESHosts, "9200")),
		"VM_CONSUL_SERVER":       target.TargetIP + ":8500",
		"VM_REMOTE_WRITE_URL":    "http://127.0.0.1:8428/api/v1/write",
		"VM_WECOM_WEBHOOK_URL":   task.Params.VMWeComWebhookURL,
		"VM_ALERT_SITE":          task.Params.VMAlertSite,
	}
}

func renderedMiddlewareFiles(task Task, target Target, middleware string) ([]TemplateDefinition, map[string]string, error) {
	definitions := defaultTemplateDefinitions()
	values := templateValues(task, target, middleware)
	defs := make([]TemplateDefinition, 0)
	rendered := map[string]string{}
	for key, def := range definitions {
		if def.Middleware != middleware {
			continue
		}
		content, err := renderTemplate(templateContent(task, middleware, def.Name), values)
		if err != nil {
			return nil, nil, fmt.Errorf("%s/%s: %w", middleware, def.Name, err)
		}
		if middleware == "redis" {
			switch def.Name {
			case "redis.service":
				// Preserve legacy customized units while changing the managed config path.
				content = strings.ReplaceAll(content, "/etc/redis/redis.conf", "/data/redis/redis.conf")
			case "redis.conf":
				dirs := 0
				for _, line := range strings.Split(content, "\n") {
					fields := strings.Fields(line)
					if len(fields) == 0 {
						continue
					}
					switch strings.ToLower(fields[0]) {
					case "dir":
						dirs++
						if len(fields) != 2 || fields[1] != "/data/redis" {
							return nil, nil, fmt.Errorf("redis/redis.conf: dir must be /data/redis")
						}
					case "include":
						return nil, nil, fmt.Errorf("redis/redis.conf: include is not supported in the managed template")
					}
				}
				if dirs != 1 {
					return nil, nil, fmt.Errorf("redis/redis.conf: exactly one dir /data/redis is required")
				}
			}
		}
		defs = append(defs, def)
		rendered[key] = content
	}
	sort.Slice(defs, func(i, j int) bool { return defs[i].Name < defs[j].Name })
	return defs, rendered, nil
}

func middlewareTemplateCommands(task Task, target Target, middleware string) string {
	defs, rendered, err := renderedMiddlewareFiles(task, target, middleware)
	if err != nil {
		return "echo " + shellQuote("[error] template render failed: "+err.Error()) + " >&2\nexit 1\n"
	}
	var out strings.Builder
	for _, def := range defs {
		out.WriteString(renderedFileCommand(def.TargetPath, rendered[templateKey(def.Middleware, def.Name)], def.Mode))
	}
	return out.String()
}

func configApplyScript(task Task, target Target, middleware string) string {
	defs, rendered, err := renderedMiddlewareFiles(task, target, middleware)
	if err != nil {
		return "set -euo pipefail\necho " + shellQuote("[error] template render failed: "+err.Error()) + " >&2\nexit 1\n"
	}
	services := middlewareServices(middleware)
	updateNacosPassword := middleware == "nacos" && target.Ordinal == 1 && task.Params.NacosUpdateDBPass
	rotateNacosPassword := updateNacosPassword && task.Params.NacosMySQLOldPass != task.Params.NacosMySQLPassword
	var prepare strings.Builder
	var rollback strings.Builder
	prepare.WriteString("backup_dir=/tmp/aiops-config-backup-$(date +%Y%m%d%H%M%S)-$$\nmkdir -p \"$backup_dir\"\n")
	if updateNacosPassword {
		prepare.WriteString("db_password_changed=0\ndb_sql_file=\"$backup_dir/update-db-password.sql\"\ndb_rollback_sql_file=\"$backup_dir/rollback-db-password.sql\"\ndb_verify_sql_file=\"$backup_dir/verify-db-password.sql\"\ndb_java_file=\"$backup_dir/NacosDBPassword.java\"\n")
		prepare.WriteString(nacosDatabaseClientSetupCommand(task))
	}
	rollback.WriteString("apply_complete=0\nrollback_config() {\n  rc=$?\n  trap - ERR EXIT\n  if [ \"$apply_complete\" -eq 1 ]; then exit \"$rc\"; fi\n  echo '[rollback] restore previous configuration' >&2\n")
	for i, def := range defs {
		index := i + 1
		targetPath := def.TargetPath
		fmt.Fprintf(&prepare, "had_%d=0\nbackup_ready_%d=0\n", index, index)
		fmt.Fprintf(&rollback, "  rm -f -- %s %s\n", shellQuote(targetPath+".tmp"), shellQuote(targetPath+".b64"))
		fmt.Fprintf(&rollback, "  if [ \"$backup_ready_%d\" -eq 1 ]; then cp -a \"$backup_dir/%d\" %s; elif [ \"$had_%d\" -eq 0 ]; then rm -f -- %s; fi\n", index, index, shellQuote(targetPath), index, shellQuote(targetPath))
	}
	rollback.WriteString("  systemctl daemon-reload || true\n")
	if rotateNacosPassword {
		rollback.WriteString(nacosDatabasePasswordRollbackCommand(task))
	}
	for i, service := range services {
		fmt.Fprintf(&rollback, "  if [ \"$was_active_%d\" -eq 1 ]; then systemctl restart %s || true; fi\n", i+1, service)
	}
	rollback.WriteString("  exit \"$rc\"\n}\ntrap rollback_config ERR EXIT\n")

	var script strings.Builder
	script.WriteString("set -euo pipefail\n")
	script.WriteString("if [ \"$(id -u)\" -ne 0 ]; then echo '[error] must run as root' >&2; exit 1; fi\n")
	if middleware == "kafka" {
		script.WriteString(kafkaOwnershipCheck(consoleKafkaLayout()))
		script.WriteString("if [ \"$kafka_ownership\" != ours ]; then echo '[error] Kafka on this host is not managed by this console; refusing config apply' >&2; exit 1; fi\n")
	}
	script.WriteString(phaseCommand("prepare", 10, "准备配置更新"))
	if len(services) == 0 {
		script.WriteString("was_active_1=0\n")
	}
	for i, service := range services {
		fmt.Fprintf(&script, "was_active_%d=0\nif systemctl is-active --quiet %s; then was_active_%d=1; fi\n", i+1, service, i+1)
	}
	script.WriteString(prepare.String())
	script.WriteString(rollback.String())
	for i, def := range defs {
		index := i + 1
		targetPath := def.TargetPath
		fmt.Fprintf(&script, "if [ -f %s ]; then had_%d=1; cp -a %s \"$backup_dir/%d\"; backup_ready_%d=1; fi\n", shellQuote(targetPath), index, shellQuote(targetPath), index, index)
	}
	if updateNacosPassword {
		script.WriteString(nacosDatabasePasswordUpdateCommand(task))
	}
	for _, def := range defs {
		targetPath := def.TargetPath
		script.WriteString(renderedFileCommand(targetPath, rendered[templateKey(def.Middleware, def.Name)], def.Mode))
	}
	script.WriteString(phaseCommand("configure", 45, "写入配置模板"))
	script.WriteString(configValidationCommand(middleware))
	for _, def := range defs {
		if def.Systemd {
			fmt.Fprintf(&script, "if command -v systemd-analyze >/dev/null 2>&1; then systemd-analyze verify %s; fi\n", shellQuote(def.TargetPath))
		}
	}
	script.WriteString(phaseCommand("validate", 65, "配置校验通过"))
	script.WriteString("systemctl daemon-reload\n")
	if task.Params.StartService {
		script.WriteString(phaseCommand("start", 80, "重启服务"))
		for i, service := range services {
			fmt.Fprintf(&script, "systemctl enable %s\nif [ \"$was_active_%d\" -eq 1 ]; then systemctl restart %s; else systemctl start %s; fi\n", service, i+1, service, service)
		}
		script.WriteString(healthCheckCommand(middleware, target))
	} else {
		script.WriteString("echo '[info] configuration applied; start_service=false, skip service restart'\n")
	}
	script.WriteString("apply_complete=1\ntrap - ERR EXIT\nrm -rf -- \"$backup_dir\"\n")
	script.WriteString(phaseCommand("complete", 100, "配置更新完成"))
	return script.String()
}

func nacosDatabasePasswordUpdateCommand(task Task) string {
	oldPassword := task.Params.NacosMySQLOldPass
	newPassword := task.Params.NacosMySQLPassword
	var script strings.Builder
	script.WriteString(phaseCommand("database", 30, "校验并更新 Nacos 数据库账号密码"))
	verifySQL := "SELECT 1;\n"
	fmt.Fprintf(&script, "printf '%%s' %s | base64 -d > \"$db_verify_sql_file\"\nchmod 0600 \"$db_verify_sql_file\"\n", shellQuote(base64.StdEncoding.EncodeToString([]byte(verifySQL))))
	if oldPassword == newPassword {
		script.WriteString("echo '[database] verify credentials with the current password'\n")
		fmt.Fprintf(&script, "run_nacos_db_sql %s \"$db_verify_sql_file\" >/dev/null\n", shellQuote(newPassword))
		script.WriteString("echo '[info] database password unchanged; credentials verified'\n")
		return script.String()
	}
	updateSQL := "ALTER USER CURRENT_USER() IDENTIFIED BY '" + mysqlStringLiteral(newPassword) + "';\n"
	rollbackSQL := "ALTER USER CURRENT_USER() IDENTIFIED BY '" + mysqlStringLiteral(oldPassword) + "';\n"
	fmt.Fprintf(&script, "printf '%%s' %s | base64 -d > \"$db_sql_file\"\nchmod 0600 \"$db_sql_file\"\n", shellQuote(base64.StdEncoding.EncodeToString([]byte(updateSQL))))
	fmt.Fprintf(&script, "printf '%%s' %s | base64 -d > \"$db_rollback_sql_file\"\nchmod 0600 \"$db_rollback_sql_file\"\n", shellQuote(base64.StdEncoding.EncodeToString([]byte(rollbackSQL))))
	script.WriteString("echo '[database] authenticate with the current password'\n")
	fmt.Fprintf(&script, "if run_nacos_db_sql %s \"$db_verify_sql_file\" >/dev/null; then\n", shellQuote(oldPassword))
	script.WriteString("  echo '[database] current password verified; update the database account password'\n")
	fmt.Fprintf(&script, "  run_nacos_db_sql %s \"$db_sql_file\"\n", shellQuote(oldPassword))
	script.WriteString("  db_password_changed=1\n")
	script.WriteString("  echo '[database] verify credentials with the new password'\n")
	fmt.Fprintf(&script, "  run_nacos_db_sql %s \"$db_verify_sql_file\" >/dev/null\n", shellQuote(newPassword))
	script.WriteString("  echo '[info] Nacos database account password updated and verified'\n")
	script.WriteString("else\n  echo '[database] current password was rejected; check whether the new password is already active'\n")
	fmt.Fprintf(&script, "  if run_nacos_db_sql %s \"$db_verify_sql_file\" >/dev/null; then\n", shellQuote(newPassword))
	script.WriteString("    echo '[info] new database password is already active; skip ALTER USER'\n  else\n    echo '[error] both current and new database passwords were rejected' >&2\n    exit 1\n  fi\nfi\n")
	return script.String()
}

func nacosDatabasePasswordRollbackCommand(task Task) string {
	return fmt.Sprintf("  if [ \"$db_password_changed\" -eq 1 ]; then\n    echo '[rollback] restore previous Nacos database password' >&2\n    run_nacos_db_sql %s \"$db_rollback_sql_file\" || true\n  fi\n",
		shellQuote(task.Params.NacosMySQLPassword))
}

func nacosDatabaseClientSetupCommand(task Task) string {
	javaSource := `import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.Statement;

class NacosDBPassword {
    public static void main(String[] args) throws Exception {
        String sql = Files.readString(Path.of(args[0]));
        try (Connection connection = DriverManager.getConnection(
                System.getenv("DB_URL"), System.getenv("DB_USER"), System.getenv("DB_PASSWORD"));
             Statement statement = connection.createStatement()) {
            statement.execute(sql);
        }
    }
}
`
	jdbcURL := fmt.Sprintf("jdbc:mysql://%s:%s/%s?connectTimeout=10000&socketTimeout=10000&useSSL=false&allowPublicKeyRetrieval=true",
		task.Params.NacosMySQLHost, firstNonEmpty(task.Params.NacosMySQLPort, "3306"), task.Params.NacosMySQLDB)
	var script strings.Builder
	script.WriteString("db_cli=$(command -v mysql || command -v mariadb || true)\n")
	script.WriteString("if [ -z \"$db_cli\" ]; then\n  echo '[info] mysql client is missing; install it with yum'\n  if ! command -v yum >/dev/null 2>&1; then echo '[error] yum is required to install the mysql client' >&2; exit 1; fi\n  yum install mysql -y\n  db_cli=$(command -v mysql || command -v mariadb || true)\nfi\n")
	script.WriteString("db_java=$(command -v java || true)\n")
	script.WriteString("db_connector_jar=$(find /usr/local/nacos-3.0.2 -type f \\( -name 'mysql-connector-j-*.jar' -o -name 'mysql-connector-java-*.jar' \\) -print -quit 2>/dev/null || true)\n")
	fmt.Fprintf(&script, "printf '%%s' %s | base64 -d > \"$db_java_file\"\nchmod 0600 \"$db_java_file\"\n", shellQuote(base64.StdEncoding.EncodeToString([]byte(javaSource))))
	script.WriteString("run_nacos_db_sql() {\n  db_password=$1\n  db_sql=$2\n  if [ -n \"$db_cli\" ]; then\n")
	fmt.Fprintf(&script, "    MYSQL_PWD=\"$db_password\" \"$db_cli\" --protocol=TCP --connect-timeout=10 -h %s -P %s -u %s < \"$db_sql\"\n",
		shellQuote(task.Params.NacosMySQLHost), shellQuote(firstNonEmpty(task.Params.NacosMySQLPort, "3306")), shellQuote(task.Params.NacosMySQLUser))
	script.WriteString("    return\n  fi\n  if [ -z \"$db_java\" ] || [ -z \"$db_connector_jar\" ]; then\n    echo '[error] mysql client installation failed and no Nacos MySQL JDBC driver is available' >&2\n    return 1\n  fi\n")
	fmt.Fprintf(&script, "  DB_URL=%s DB_USER=%s DB_PASSWORD=\"$db_password\" \"$db_java\" --class-path \"$db_connector_jar\" \"$db_java_file\" \"$db_sql\"\n}\n",
		shellQuote(jdbcURL), shellQuote(task.Params.NacosMySQLUser))
	return script.String()
}

func mysqlStringLiteral(value string) string {
	value = strings.ReplaceAll(value, `\`, `\\`)
	return strings.ReplaceAll(value, "'", "''")
}

func middlewareService(middleware string) string {
	switch middleware {
	case "zookeeper":
		return "zookeeper"
	case "elasticsearch":
		return "elasticsearch"
	case "victoriametrics":
		return "victoria-metrics"
	default:
		return middleware
	}
}

func middlewareServices(middleware string) []string {
	if middleware == "victoriametrics" {
		return []string{"victoria-metrics", "alertmanager", "blackbox-exporter", "vmagent", "vmalert"}
	}
	service := middlewareService(middleware)
	if service == "" {
		return nil
	}
	return []string{service}
}

func configValidationCommand(middleware string) string {
	switch middleware {
	case "nginx":
		return "/usr/local/nginx/sbin/nginx -t -c /usr/local/nginx/conf/nginx.conf\n"
	case "zookeeper":
		return "grep -q '^clientPort=' /usr/local/zookeeper/conf/zoo.cfg\ngrep -q '^dataDir=' /usr/local/zookeeper/conf/zoo.cfg\n"
	case "kafka":
		return "test -x /usr/local/kafka/bin/kafka-server-start.sh\n" +
			"grep -q '^broker.id=' /usr/local/kafka/config/server.properties\n" +
			"grep -q '^listeners=' /usr/local/kafka/config/server.properties\n" +
			"grep -q '^zookeeper.connect=' /usr/local/kafka/config/server.properties\n" +
			"grep -q '^log.dirs=' /usr/local/kafka/config/server.properties\n"
	case "nacos":
		return "grep -q '^nacos.server.main.port=' /usr/local/nacos-3.0.2/conf/application.properties\ngrep -q '^db.url.0=' /usr/local/nacos-3.0.2/conf/application.properties\ntest -s /usr/local/nacos-3.0.2/conf/cluster.conf\n"
	case "elasticsearch":
		return "grep -q '^cluster.name:' /usr/local/elasticsearch/config/elasticsearch.yml\ngrep -q '^node.name:' /usr/local/elasticsearch/config/elasticsearch.yml\ntest -s /usr/local/elasticsearch/config/jvm.options.d/aiops.options\n"
	case "logstash":
		return "/usr/local/logstash-8.2.3/bin/logstash --config.test_and_exit -f /usr/local/logstash-8.2.3/config/javalog.yaml\n"
	case "redis":
		return "grep -Eq '^[[:space:]]*bind[[:space:]]+[^[:space:]]+' /data/redis/redis.conf\n" +
			"grep -Eq '^[[:space:]]*port[[:space:]]+[0-9]+' /data/redis/redis.conf\n" +
			"grep -Eq '^[[:space:]]*dir[[:space:]]+/data/redis[[:space:]]*$' /data/redis/redis.conf\n" +
			"grep -Eq '^[[:space:]]*daemonize[[:space:]]+no([[:space:]]|$)' /data/redis/redis.conf\n" +
			"grep -Eq '^[[:space:]]*appendonly[[:space:]]+yes([[:space:]]|$)' /data/redis/redis.conf\n"
	case "consul":
		return "test -x /usr/local/bin/consul\n" +
			"grep -Eq '^[[:space:]]*server[[:space:]]*=[[:space:]]*true' /etc/consul.d/consul.hcl\n" +
			"grep -Eq '^[[:space:]]*bootstrap_expect[[:space:]]*=[[:space:]]*1' /etc/consul.d/consul.hcl\n" +
			"/usr/local/bin/consul validate /etc/consul.d\n"
	case "kibana":
		return "grep -q '^server.port:' /usr/local/kibana/config/kibana.yml\ngrep -q '^elasticsearch.hosts:' /usr/local/kibana/config/kibana.yml\n"
	case "victoriametrics":
		return "test -x /usr/local/victoria-metrics/vmagent\n" +
			"test -x /usr/local/victoria-metrics/vmalert\n" +
			"test -x /usr/local/victoria-metrics/blackbox_exporter\n" +
			"test -x /usr/local/victoria-metrics/alertmanager\n" +
			"test -x /usr/local/victoria-metrics/amtool\n" +
			"grep -q 'job_name: victoria-metrics' /usr/local/victoria-metrics/agent.yaml\n" +
			"grep -q 'job_name: blackbox-http' /usr/local/victoria-metrics/agent.yaml\n" +
			"grep -q 'job_name: blackbox-tcp-consul' /usr/local/victoria-metrics/agent.yaml\n" +
			"grep -q 'job_name: consul' /usr/local/victoria-metrics/agent.yaml\n" +
			"grep -q 'job_name: node-exporter-consul' /usr/local/victoria-metrics/agent.yaml\n" +
			"grep -q 'VictoriaMetricsDown' /usr/local/victoria-metrics/alert.rules\n" +
			"grep -q 'BlackboxProbeFailed' /usr/local/victoria-metrics/alert.rules\n" +
			"grep -q 'BusinessPortDown' /usr/local/victoria-metrics/alert.rules\n" +
			"grep -q 'ConsulDown' /usr/local/victoria-metrics/alert.rules\n" +
			"test -s /usr/local/victoria-metrics/wecom-webhook.url\n" +
			"/usr/local/victoria-metrics/vmagent -promscrape.config=/usr/local/victoria-metrics/agent.yaml -promscrape.config.dryRun -loggerLevel=ERROR\n" +
			"/usr/local/victoria-metrics/vmalert -rule=/usr/local/victoria-metrics/alert.rules -dryRun -loggerLevel=ERROR\n" +
			"/usr/local/victoria-metrics/blackbox_exporter --config.file=/usr/local/victoria-metrics/blackbox.yml --config.check\n" +
			"/usr/local/victoria-metrics/amtool check-config /usr/local/victoria-metrics/alertmanager.yml\n"
	default:
		return "echo '[error] unsupported middleware configuration' >&2\nexit 1\n"
	}
}

func healthCheckCommand(middleware string, target Target) string {
	if middleware == "victoriametrics" {
		return phaseCommand("health_check", 92, "执行健康检查") + systemdServiceWaitFunction() +
			"wait_for_aiops_service victoria-metrics 30\n" +
			"wait_for_aiops_service alertmanager 60\n" +
			"wait_for_aiops_service blackbox-exporter 30\n" +
			"wait_for_aiops_service vmagent 30\n" +
			"wait_for_aiops_service vmalert 60\n" +
			"wait_for_aiops_http http://127.0.0.1:8428/health 30 victoria-metrics\n" +
			"wait_for_aiops_http http://127.0.0.1:9093/-/ready 60 alertmanager\n" +
			"wait_for_aiops_http http://127.0.0.1:9115/-/healthy 30 blackbox-exporter\n" +
			"wait_for_aiops_http http://127.0.0.1:8429/metrics 30 vmagent\n" +
			"wait_for_aiops_http http://127.0.0.1:8880/metrics 30 vmalert\n"
	}
	service := middlewareService(middleware)
	var check string
	waitSeconds := 3
	switch middleware {
	case "nginx":
		check = "ss -lntp | grep -E ':(80|443)\\s' >/dev/null"
	case "zookeeper":
		check = "ss -lntp | grep -E ':2181\\s' >/dev/null"
	case "kafka":
		check = "timeout 5 /usr/local/kafka/bin/kafka-broker-api-versions.sh --bootstrap-server " + shellQuote(target.TargetIP+":9092") + " >/dev/null 2>&1"
		waitSeconds = 5
	case "nacos":
		check = "ss -lntp | grep -E ':8848\\s' >/dev/null"
		waitSeconds = 60
	case "elasticsearch":
		check = "curl -fsS http://127.0.0.1:9200/ >/dev/null"
		waitSeconds = 15
	case "logstash":
		check = "systemctl is-active --quiet logstash"
		waitSeconds = 5
	case "redis":
		check = "/usr/local/redis/bin/redis-cli -h " + shellQuote(target.TargetIP) + " -p 6379 ping | grep -qx PONG"
	case "consul":
		check = consulLeaderCheckCommand()
		waitSeconds = 1
	case "kibana":
		check = "curl -fsS http://127.0.0.1:5601/api/status >/dev/null"
		waitSeconds = 5
	}
	return phaseCommand("health_check", 92, "执行健康检查") +
		fmt.Sprintf("sleep %d\n"+
			"if ! systemctl is-active --quiet %s; then\n"+
			"  echo '[health_check] %s is not active'\n"+
			"  systemctl status %s --no-pager -l 2>&1 | tail -n 50 || true\n"+
			"  journalctl -u %s --no-pager -n 80 2>&1 || true\n"+
			"  exit 1\n"+
			"fi\n"+
			"if ! %s; then\n"+
			"  echo '[health_check] %s endpoint check failed'\n"+
			"  ss -lntp 2>/dev/null || true\n"+
			"  systemctl status %s --no-pager -l 2>&1 | tail -n 50 || true\n"+
			"  journalctl -u %s --no-pager -n 80 2>&1 || true\n"+
			"  exit 1\n"+
			"fi\n",
			waitSeconds, service, service, service, service, check, middleware, service, service)
}

func escapeJavaPropertiesValue(value string) string {
	var out strings.Builder
	leadingSpace := true
	for _, r := range value {
		switch r {
		case '\\':
			out.WriteString(`\\`)
		case '\t':
			out.WriteString(`\t`)
		case '\n':
			out.WriteString(`\n`)
		case '\r':
			out.WriteString(`\r`)
		case '\f':
			out.WriteString(`\f`)
		case ' ':
			if leadingSpace {
				out.WriteString(`\ `)
			} else {
				out.WriteRune(r)
			}
		default:
			out.WriteRune(r)
		}
		if r != ' ' {
			leadingSpace = false
		}
	}
	return out.String()
}
