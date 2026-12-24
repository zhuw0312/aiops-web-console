package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const maxTemplateBytes = 256 * 1024

var placeholderPattern = regexp.MustCompile(`\{\{([A-Z0-9_]+)\}\}`)

type TemplateDefinition struct {
	Middleware   string
	Name         string
	TargetPath   string
	Default      string
	Placeholders []string
	Systemd      bool
	Mode         string
}

type TemplateInfo struct {
	Middleware     string   `json:"middleware"`
	Name           string   `json:"name"`
	TargetPath     string   `json:"target_path"`
	Content        string   `json:"content"`
	DefaultContent string   `json:"default_content"`
	Placeholders   []string `json:"placeholders,omitempty"`
	Customized     bool     `json:"customized"`
	HasPrevious    bool     `json:"has_previous"`
}

type TemplateStore struct {
	dir         string
	definitions map[string]TemplateDefinition
}

func NewTemplateStore(dataDir string) (*TemplateStore, error) {
	dir := filepath.Join(dataDir, "templates")
	if err := os.MkdirAll(dir, 0755); err != nil {
		return nil, err
	}
	return &TemplateStore{dir: dir, definitions: defaultTemplateDefinitions()}, nil
}

func (s *TemplateStore) List() map[string][]string {
	out := map[string][]string{}
	for _, def := range s.definitions {
		out[def.Middleware] = append(out[def.Middleware], def.Name)
	}
	for middleware := range out {
		sort.Strings(out[middleware])
	}
	return out
}

func (s *TemplateStore) Get(middleware, name string) (TemplateInfo, error) {
	def, err := s.definition(middleware, name)
	if err != nil {
		return TemplateInfo{}, err
	}
	content, customized, err := s.load(def)
	if err != nil {
		return TemplateInfo{}, err
	}
	_, previousErr := os.Stat(s.previousPath(def))
	return TemplateInfo{
		Middleware:     def.Middleware,
		Name:           def.Name,
		TargetPath:     def.TargetPath,
		Content:        content,
		DefaultContent: def.Default,
		Placeholders:   append([]string(nil), def.Placeholders...),
		Customized:     customized,
		HasPrevious:    previousErr == nil,
	}, nil
}

func (s *TemplateStore) Save(middleware, name, content string) (TemplateInfo, error) {
	def, err := s.definition(middleware, name)
	if err != nil {
		return TemplateInfo{}, err
	}
	content = normalizeTemplateContent(content)
	if err := validateTemplate(def, content); err != nil {
		return TemplateInfo{}, err
	}
	if err := os.MkdirAll(filepath.Dir(s.path(def)), 0755); err != nil {
		return TemplateInfo{}, err
	}
	current, _, err := s.load(def)
	if err != nil {
		return TemplateInfo{}, err
	}
	if err := atomicWriteFile(s.previousPath(def), []byte(current), 0600); err != nil {
		return TemplateInfo{}, err
	}
	if err := atomicWriteFile(s.path(def), []byte(content), 0600); err != nil {
		return TemplateInfo{}, err
	}
	return s.Get(middleware, name)
}

func (s *TemplateStore) Restore(middleware, name, source string) (TemplateInfo, error) {
	def, err := s.definition(middleware, name)
	if err != nil {
		return TemplateInfo{}, err
	}
	switch source {
	case "default":
		current, _, loadErr := s.load(def)
		if loadErr != nil {
			return TemplateInfo{}, loadErr
		}
		if err := os.MkdirAll(filepath.Dir(s.path(def)), 0755); err != nil {
			return TemplateInfo{}, err
		}
		if err := atomicWriteFile(s.previousPath(def), []byte(current), 0600); err != nil {
			return TemplateInfo{}, err
		}
		if err := os.Remove(s.path(def)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return TemplateInfo{}, err
		}
	case "previous":
		previous, readErr := os.ReadFile(s.previousPath(def))
		if readErr != nil {
			return TemplateInfo{}, fmt.Errorf("previous template is unavailable: %w", readErr)
		}
		current, _, loadErr := s.load(def)
		if loadErr != nil {
			return TemplateInfo{}, loadErr
		}
		if err := validateTemplate(def, string(previous)); err != nil {
			return TemplateInfo{}, fmt.Errorf("previous template is invalid: %w", err)
		}
		if err := atomicWriteFile(s.path(def), previous, 0600); err != nil {
			return TemplateInfo{}, err
		}
		if err := atomicWriteFile(s.previousPath(def), []byte(current), 0600); err != nil {
			return TemplateInfo{}, err
		}
	default:
		return TemplateInfo{}, errors.New("restore source must be previous or default")
	}
	return s.Get(middleware, name)
}

func (s *TemplateStore) Bundle(middleware string) (map[string]string, error) {
	middleware = strings.TrimSpace(strings.ToLower(middleware))
	out := map[string]string{}
	for _, def := range s.definitions {
		if def.Middleware != middleware {
			continue
		}
		content, _, err := s.load(def)
		if err != nil {
			return nil, err
		}
		out[templateKey(def.Middleware, def.Name)] = content
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("unknown middleware: %s", middleware)
	}
	return out, nil
}

func (s *TemplateStore) definition(middleware, name string) (TemplateDefinition, error) {
	key := templateKey(middleware, name)
	def, ok := s.definitions[key]
	if !ok {
		return TemplateDefinition{}, fmt.Errorf("unknown template: %s/%s", middleware, name)
	}
	return def, nil
}

func (s *TemplateStore) load(def TemplateDefinition) (string, bool, error) {
	data, err := os.ReadFile(s.path(def))
	if errors.Is(err, os.ErrNotExist) {
		return normalizeTemplateContent(def.Default), false, nil
	}
	if err != nil {
		return "", false, err
	}
	content := normalizeTemplateContent(string(data))
	if err := validateTemplate(def, content); err != nil {
		return "", false, fmt.Errorf("stored template %s/%s is invalid: %w", def.Middleware, def.Name, err)
	}
	return content, true, nil
}

func (s *TemplateStore) path(def TemplateDefinition) string {
	return filepath.Join(s.dir, def.Middleware, def.Name+".tmpl")
}

func (s *TemplateStore) previousPath(def TemplateDefinition) string {
	return filepath.Join(s.dir, def.Middleware, def.Name+".previous.tmpl")
}

func templateKey(middleware, name string) string {
	return strings.ToLower(strings.TrimSpace(middleware)) + "/" + strings.TrimSpace(name)
}

func normalizeTemplateContent(content string) string {
	content = strings.ReplaceAll(content, "\r\n", "\n")
	content = strings.ReplaceAll(content, "\r", "\n")
	return strings.TrimSpace(content) + "\n"
}

func validateTemplate(def TemplateDefinition, content string) error {
	if len(content) > maxTemplateBytes {
		return fmt.Errorf("template exceeds %d bytes", maxTemplateBytes)
	}
	if strings.IndexByte(content, 0) >= 0 {
		return errors.New("template contains NUL byte")
	}
	allowed := map[string]bool{}
	for _, name := range def.Placeholders {
		allowed[name] = true
	}
	for _, match := range placeholderPattern.FindAllStringSubmatch(content, -1) {
		if !allowed[match[1]] {
			return fmt.Errorf("placeholder is not allowed: %s", match[1])
		}
	}
	for _, name := range def.Placeholders {
		if !strings.Contains(content, "{{"+name+"}}") {
			return fmt.Errorf("required placeholder is missing: %s", name)
		}
	}
	if def.Middleware == "nacos" && def.Name == "application.properties" {
		for _, line := range strings.Split(content, "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "db.password.0=") && line != "db.password.0={{NACOS_MYSQL_PASSWORD}}" {
				return errors.New("nacos database password must use {{NACOS_MYSQL_PASSWORD}}")
			}
		}
	}
	if def.Middleware == "victoriametrics" && def.Name == "wecom-webhook.url" && strings.TrimSpace(content) != "{{VM_WECOM_WEBHOOK_URL}}" {
		return errors.New("Enterprise WeChat robot webhook must use {{VM_WECOM_WEBHOOK_URL}}")
	}
	lower := strings.ToLower(content)
	for _, forbidden := range []string{
		"jumpserver_secret=",
		"jumpserver_web_cookie=",
		"web_admin_token=",
		"authorization: bearer ",
	} {
		if strings.Contains(lower, forbidden) {
			return fmt.Errorf("template contains forbidden sensitive field: %s", forbidden)
		}
	}
	if def.Systemd {
		if err := validateLockedSystemdFields(def.Default, content); err != nil {
			return err
		}
	}
	return nil
}

func validateLockedSystemdFields(defaultContent, candidate string) error {
	for _, key := range []string{"User", "Group", "ExecStart", "ExecStop"} {
		want := systemdValues(defaultContent, key)
		got := systemdValues(candidate, key)
		if strings.Join(want, "\x00") != strings.Join(got, "\x00") {
			return fmt.Errorf("systemd field %s is locked", key)
		}
	}
	return nil
}

func systemdValues(content, key string) []string {
	prefix := key + "="
	values := []string{}
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, prefix) {
			values = append(values, line)
		}
	}
	return values
}

func renderTemplate(content string, values map[string]string) (string, error) {
	missing := map[string]bool{}
	rendered := placeholderPattern.ReplaceAllStringFunc(content, func(token string) string {
		match := placeholderPattern.FindStringSubmatch(token)
		value, ok := values[match[1]]
		if !ok {
			missing[match[1]] = true
			return token
		}
		return value
	})
	if len(missing) > 0 {
		names := make([]string, 0, len(missing))
		for name := range missing {
			names = append(names, name)
		}
		sort.Strings(names)
		return "", fmt.Errorf("missing template values: %s", strings.Join(names, ", "))
	}
	return normalizeTemplateContent(rendered), nil
}

func atomicWriteFile(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	backupPath := ""
	if _, err := os.Stat(path); err == nil {
		backup, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".backup-*")
		if err != nil {
			return err
		}
		backupPath = backup.Name()
		if err := backup.Close(); err != nil {
			return err
		}
		if err := os.Remove(backupPath); err != nil {
			return err
		}
		if err := os.Rename(path, backupPath); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		if backupPath != "" {
			_ = os.Rename(backupPath, path)
		}
		return err
	}
	if backupPath != "" {
		if err := os.Remove(backupPath); err != nil {
			return err
		}
	}
	return nil
}

func renderedFileCommand(path, content, mode string) string {
	if mode == "" {
		mode = "0644"
	}
	return strings.Join([]string{
		"install -d -m 0755 " + shellQuote(filepath.ToSlash(filepath.Dir(path))),
		appendBase64Payload(shellQuote(path+".b64"), []byte(content), ""),
		"base64 -d " + shellQuote(path+".b64") + " > " + shellQuote(path+".tmp"),
		"chmod " + mode + " " + shellQuote(path+".tmp"),
		"mv -f " + shellQuote(path+".tmp") + " " + shellQuote(path),
		"rm -f -- " + shellQuote(path+".b64"),
	}, "\n") + "\n"
}

func defaultTemplateDefinitions() map[string]TemplateDefinition {
	defs := []TemplateDefinition{
		{
			Middleware: "nginx", Name: "nginx.conf", TargetPath: "/usr/local/nginx/conf/nginx.conf", Mode: "0644",
			Default: `worker_processes auto;
error_log /data/wwwlogs/error.log notice;
pid /usr/local/nginx/logs/nginx.pid;

events {
    worker_connections 4096;
}

http {
    include mime.types;
    default_type application/octet-stream;
    log_format main '$remote_addr - $remote_user [$time_local] "$request" '
                    '$status $body_bytes_sent "$http_referer" '
                    '"$http_user_agent" "$http_x_forwarded_for"';
    access_log /data/wwwlogs/access.log main;
    sendfile on;
    keepalive_timeout 65;

    server {
        listen 80;
        server_name _;
        location / {
            root /data/www;
            index index.html;
        }
    }
}`,
		},
		{
			Middleware: "nginx", Name: "nginx.service", TargetPath: "/etc/systemd/system/nginx.service", Systemd: true, Mode: "0644",
			Default: `[Unit]
Description=Tengine
After=network.target

[Service]
Type=forking
User=root
Group=root
PIDFile=/usr/local/nginx/logs/nginx.pid
ExecStartPre=/usr/local/nginx/sbin/nginx -t -c /usr/local/nginx/conf/nginx.conf
ExecStart=/usr/local/nginx/sbin/nginx -c /usr/local/nginx/conf/nginx.conf
ExecReload=/usr/local/nginx/sbin/nginx -s reload
ExecStop=/usr/local/nginx/sbin/nginx -s quit
Restart=on-failure
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target`,
		},
		{
			Middleware: "zookeeper", Name: "zoo.cfg", TargetPath: "/usr/local/zookeeper/conf/zoo.cfg", Mode: "0644",
			Placeholders: []string{"ZK_SERVERS"},
			Default: `tickTime=2000
initLimit=10
syncLimit=5
dataDir=/data/zookeeper/data
clientPort=2181
maxClientCnxns=6000
dataLogDir=/data/zookeeper/log
autopurge.snapRetainCount=60
autopurge.purgeInterval=24
{{ZK_SERVERS}}`,
		},
		{
			Middleware: "zookeeper", Name: "zookeeper.service", TargetPath: "/etc/systemd/system/zookeeper.service", Systemd: true, Mode: "0644",
			Default: `[Unit]
Description=Apache Zookeeper
After=network.target

[Service]
Type=simple
User=root
Group=root
WorkingDirectory=/usr/local/zookeeper
Environment=JAVA_HOME=/usr/local/jdk1.8.0_371
Environment=PATH=/usr/local/jdk1.8.0_371/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
EnvironmentFile=-/etc/sysconfig/aiops-zookeeper-java
Environment=ZOO_LOG_DIR=/data/zookeeper/log
ExecStart=/usr/local/zookeeper/bin/zkServer.sh start-foreground
Restart=on-failure
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target`,
		},
		{
			Middleware: "nacos", Name: "application.properties", TargetPath: "/usr/local/nacos-3.0.2/conf/application.properties", Mode: "0600",
			Placeholders: []string{"NACOS_MYSQL_HOST", "NACOS_MYSQL_PORT", "NACOS_MYSQL_DB", "NACOS_MYSQL_USER", "NACOS_MYSQL_PASSWORD", "NACOS_TOKEN_SECRET_KEY", "NACOS_IDENTITY_KEY", "NACOS_IDENTITY_VALUE"},
			Default: `nacos.server.main.port=8848
spring.sql.init.platform=mysql
db.num=1
db.url.0=jdbc:mysql://{{NACOS_MYSQL_HOST}}:{{NACOS_MYSQL_PORT}}/{{NACOS_MYSQL_DB}}?characterEncoding=utf8&connectTimeout=1000&socketTimeout=3000&autoReconnect=true&useSSL=false
db.user.0={{NACOS_MYSQL_USER}}
db.password.0={{NACOS_MYSQL_PASSWORD}}
nacos.core.auth.enabled=false
nacos.core.auth.plugin.nacos.token.secret.key={{NACOS_TOKEN_SECRET_KEY}}
nacos.core.auth.server.identity.key={{NACOS_IDENTITY_KEY}}
nacos.core.auth.server.identity.value={{NACOS_IDENTITY_VALUE}}
nacos.console.port=8080
nacos.console.remote.server.context-path=/nacos`,
		},
		{
			Middleware: "nacos", Name: "cluster.conf", TargetPath: "/usr/local/nacos-3.0.2/conf/cluster.conf", Mode: "0644",
			Placeholders: []string{"NACOS_CLUSTER"},
			Default:      `{{NACOS_CLUSTER}}`,
		},
		{
			Middleware: "nacos", Name: "nacos.service", TargetPath: "/etc/systemd/system/nacos.service", Systemd: true, Mode: "0644",
			Default: `[Unit]
Description=Nacos Server
After=network.target

[Service]
Type=forking
User=root
Group=root
Environment=NACOS_HOME=/usr/local/nacos-3.0.2
Environment=JAVA_HOME=/usr/local/jdk-17.0.21.1
Environment=PATH=/usr/local/jdk-17.0.21.1/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
EnvironmentFile=-/etc/sysconfig/aiops-nacos-java
WorkingDirectory=/usr/local/nacos-3.0.2
ExecStart=/usr/local/nacos-3.0.2/bin/startup.sh
ExecStop=/usr/local/nacos-3.0.2/bin/shutdown.sh
Restart=always
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target`,
		},
		{
			Middleware: "elasticsearch", Name: "elasticsearch.yml", TargetPath: "/usr/local/elasticsearch/config/elasticsearch.yml", Mode: "0644",
			Placeholders: []string{"ES_NODE_NAME", "ES_SEED_HOSTS", "ES_MASTER_NODES"},
			Default: `cluster.name: game-ops-es
node.name: {{ES_NODE_NAME}}
node.roles: [ master, data, ingest ]
path.data: /data/elasticsearch
path.logs: /var/log/elasticsearch
network.host: 0.0.0.0
http.port: 9200
transport.port: 9300
discovery.seed_hosts:
{{ES_SEED_HOSTS}}
cluster.initial_master_nodes:
{{ES_MASTER_NODES}}
xpack.security.enabled: false
xpack.security.enrollment.enabled: false`,
		},
		{
			Middleware: "elasticsearch", Name: "jvm.options", TargetPath: "/usr/local/elasticsearch/config/jvm.options.d/aiops.options", Mode: "0644",
			Default: `-Xms2g
-Xmx2g`,
		},
		{
			Middleware: "elasticsearch", Name: "elasticsearch.service", TargetPath: "/etc/systemd/system/elasticsearch.service", Systemd: true, Mode: "0644",
			Default: `[Unit]
Description=Elasticsearch
After=network.target

[Service]
Type=simple
User=es
Group=es
Environment=ES_HOME=/usr/local/elasticsearch
Environment=ES_PATH_CONF=/usr/local/elasticsearch/config
ExecStart=/usr/local/elasticsearch/bin/elasticsearch
Restart=always
LimitNOFILE=65535
LimitNPROC=4096
TimeoutStopSec=120

[Install]
WantedBy=multi-user.target`,
		},
		{
			Middleware: "logstash", Name: "javalog.yaml", TargetPath: "/usr/local/logstash-8.2.3/config/javalog.yaml", Mode: "0644",
			Placeholders: []string{"LOGSTASH_REDIS_HOST", "LOGSTASH_REDIS_PORT", "LOGSTASH_REDIS_KEY", "LOGSTASH_ES_HOSTS"},
			Default: `input {
  redis {
    host => "{{LOGSTASH_REDIS_HOST}}"
    port => {{LOGSTASH_REDIS_PORT}}
    type => "app_log_list"
    data_type => "list"
    threads => 4
    batch_count => 500
    key => "{{LOGSTASH_REDIS_KEY}}"
  }
}
output {
  elasticsearch {
    hosts => [{{LOGSTASH_ES_HOSTS}}]
    index => "app_log_%{+YYYY.MM.dd}"
    sniffing => true
    template_overwrite => true
  }
}`,
		},
		{
			Middleware: "logstash", Name: "logstash.service", TargetPath: "/etc/systemd/system/logstash.service", Systemd: true, Mode: "0644",
			Default: `[Unit]
Description=Logstash
After=network.target

[Service]
Type=simple
User=root
Group=root
ExecStart=/usr/local/logstash-8.2.3/bin/logstash -f /usr/local/logstash-8.2.3/config/javalog.yaml
Restart=always
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target`,
		},
		{
			Middleware: "redis", Name: "redis.conf", TargetPath: "/data/redis/redis.conf", Mode: "0640",
			Placeholders: []string{"REDIS_BIND_IP"},
			Default: `bind {{REDIS_BIND_IP}}
protected-mode yes
port 6379
tcp-backlog 511
timeout 0
tcp-keepalive 300
daemonize no
supervised no
pidfile /run/redis/redis-server.pid
loglevel notice
logfile /var/log/redis/redis.log
databases 16
always-show-logo no
dir /data/redis
dbfilename dump.rdb
stop-writes-on-bgsave-error yes
rdbcompression yes
rdbchecksum yes
save 900 1
save 300 10
save 60 10000
appendonly yes
appendfilename "appendonly.aof"
appendfsync everysec
no-appendfsync-on-rewrite no
auto-aof-rewrite-percentage 100
auto-aof-rewrite-min-size 64mb
aof-load-truncated yes
aof-use-rdb-preamble yes`,
		},
		{
			Middleware: "redis", Name: "redis.service", TargetPath: "/etc/systemd/system/redis.service", Systemd: true, Mode: "0644",
			Placeholders: []string{"REDIS_BIND_IP"},
			Default: `[Unit]
Description=Redis 6.2.7
After=network.target

[Service]
Type=simple
User=root
Group=root
RuntimeDirectory=redis
RuntimeDirectoryMode=0750
ExecStart=/usr/local/redis/bin/redis-server /data/redis/redis.conf
ExecStop=/usr/local/redis/bin/redis-cli -h {{REDIS_BIND_IP}} -p 6379 shutdown
Restart=on-failure
RestartSec=3
LimitNOFILE=65535
TimeoutStopSec=30
UMask=0027

[Install]
WantedBy=multi-user.target`,
		},
		{
			Middleware: "consul", Name: "consul.hcl", TargetPath: "/etc/consul.d/consul.hcl", Mode: "0644",
			Placeholders: []string{"CONSUL_BIND_IP", "CONSUL_NODE_NAME"},
			Default: `datacenter = "dc1"
data_dir = "/data/consul"
node_name = "{{CONSUL_NODE_NAME}}"
server = true
bootstrap_expect = 1
bind_addr = "{{CONSUL_BIND_IP}}"
advertise_addr = "{{CONSUL_BIND_IP}}"
client_addr = "0.0.0.0"
leave_on_terminate = true
rejoin_after_leave = true
disable_update_check = true
enable_script_checks = false
enable_local_script_checks = false
log_level = "INFO"

ui_config {
  enabled = true
}

telemetry {
  prometheus_retention_time = "60s"
  disable_hostname = true
}

ports {
  http = 8500
  https = -1
  grpc = -1
  grpc_tls = -1
  dns = 8600
}`,
		},
		{
			Middleware: "consul", Name: "business-port-service.json.example", TargetPath: "/usr/local/consul/examples/business-port-service.json", Mode: "0644",
			Default: `{
  "ID": "example-business-10.0.0.10-8080",
  "Name": "example-business",
  "Address": "10.0.0.10",
  "Port": 8080,
  "Tags": ["blackbox_tcp"],
  "Meta": {
    "environment": "change-me",
    "description": "change-me"
  }
}`,
		},
		{
			Middleware: "consul", Name: "consul.service", TargetPath: "/etc/systemd/system/consul.service", Systemd: true, Mode: "0644",
			Default: `[Unit]
Description=HashiCorp Consul single-node server
Documentation=https://developer.hashicorp.com/consul/docs
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
User=consul
Group=consul
ExecStart=/usr/local/bin/consul agent -config-dir=/etc/consul.d
ExecReload=/bin/kill -HUP $MAINPID
KillSignal=SIGINT
TimeoutStartSec=0
TimeoutStopSec=30
Restart=on-failure
RestartSec=3
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target`,
		},
		{
			Middleware: "kibana", Name: "kibana.yml", TargetPath: "/usr/local/kibana/config/kibana.yml", Mode: "0644",
			Placeholders: []string{"KIBANA_ES_HOSTS"},
			Default: `server.port: 5601
server.host: "0.0.0.0"
elasticsearch.hosts:
{{KIBANA_ES_HOSTS}}
i18n.locale: "zh-CN"`,
		},
		{
			Middleware: "kibana", Name: "kibana.service", TargetPath: "/etc/systemd/system/kibana.service", Systemd: true, Mode: "0644",
			Default: `[Unit]
Description=Kibana
After=network.target

[Service]
Type=simple
User=root
Group=root
ExecStart=/usr/local/kibana/bin/kibana --allow-root
Restart=always
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target`,
		},
		{
			Middleware: "victoriametrics", Name: "victoria-metrics.env", TargetPath: "/usr/local/victoria-metrics/victoria-metrics.env", Mode: "0644",
			Placeholders: []string{"VM_REMOTE_WRITE_URL"},
			Default: `VICTORIA_METRICS_ARGS=-httpListenAddr=:8428 -storageDataPath=/data/victoria-metrics -retentionPeriod=7d
VMAGENT_ARGS=-httpListenAddr=:8429 -promscrape.config=/usr/local/victoria-metrics/agent.yaml -remoteWrite.url={{VM_REMOTE_WRITE_URL}}
VMALERT_ARGS=-httpListenAddr=:8880 -rule=/usr/local/victoria-metrics/alert.rules -datasource.url=http://127.0.0.1:8428 -notifier.url=http://127.0.0.1:9093 -remoteWrite.url={{VM_REMOTE_WRITE_URL}} -remoteRead.url=http://127.0.0.1:8428
BLACKBOX_EXPORTER_ARGS=--web.listen-address=:9115 --config.file=/usr/local/victoria-metrics/blackbox.yml
ALERTMANAGER_ARGS=--web.listen-address=:9093 --config.file=/usr/local/victoria-metrics/alertmanager.yml --storage.path=/data/victoria-metrics/alertmanager`,
		},
		{
			Middleware: "victoriametrics", Name: "agent.yaml", TargetPath: "/usr/local/victoria-metrics/agent.yaml", Mode: "0644",
			Placeholders: []string{"VM_CONSUL_SERVER"},
			Default: `global:
  scrape_interval: 30s
  scrape_timeout: 10s

scrape_configs:
- job_name: victoria-metrics
  static_configs:
  - targets:
    - 127.0.0.1:8428

- job_name: vmagent
  static_configs:
  - targets:
    - 127.0.0.1:8429

- job_name: vmalert
  static_configs:
  - targets:
    - 127.0.0.1:8880

- job_name: alertmanager
  static_configs:
  - targets:
    - 127.0.0.1:9093

- job_name: blackbox-exporter
  static_configs:
  - targets:
    - 127.0.0.1:9115

- job_name: blackbox-http
  metrics_path: /probe
  params:
    module: [http_2xx]
  static_configs:
  - targets:
    - http://127.0.0.1:8428/health
    - http://127.0.0.1:8429/metrics
    - http://127.0.0.1:8880/metrics
    - http://127.0.0.1:9093/-/ready
  relabel_configs:
  - source_labels: [__address__]
    target_label: __param_target
  - source_labels: [__param_target]
    target_label: instance
  - target_label: __address__
    replacement: 127.0.0.1:9115

- job_name: consul
  metrics_path: /v1/agent/metrics
  params:
    format: [prometheus]
  static_configs:
  - targets:
    - "{{VM_CONSUL_SERVER}}"

- job_name: blackbox-tcp-consul
  metrics_path: /probe
  params:
    module: [tcp_connect]
  consul_sd_configs:
  - server: "{{VM_CONSUL_SERVER}}"
    allow_stale: true
    tags: ["blackbox_tcp"]
  relabel_configs:
  - source_labels: [__address__]
    target_label: __param_target
  - source_labels: [__param_target]
    target_label: instance
  - source_labels: [__meta_consul_service]
    target_label: service
  - source_labels: [__meta_consul_service_id]
    target_label: service_id
  - source_labels: [__meta_consul_service_address]
    target_label: ip
  - source_labels: [__meta_consul_service_port]
    target_label: port
  - source_labels: [__meta_consul_service_id]
    target_label: svc
  - source_labels: [__meta_consul_node]
    target_label: consul_node
  - target_label: __address__
    replacement: 127.0.0.1:9115

- job_name: node-exporter-consul
  consul_sd_configs:
  - server: "{{VM_CONSUL_SERVER}}"
    allow_stale: true
    tags: ["node_exporter"]
  relabel_configs:
  - source_labels: [__meta_consul_service_address]
    target_label: ip
  - source_labels: [__meta_consul_service_port]
    target_label: port
  - source_labels: [__meta_consul_service_id]
    target_label: svc
  - source_labels: [__address__]
    target_label: instance`,
		},
		{
			Middleware: "victoriametrics", Name: "alert.rules", TargetPath: "/usr/local/victoria-metrics/alert.rules", Mode: "0644",
			Default: `groups:
- name: aiops-self-monitoring
  rules:
  - alert: VictoriaMetricsDown
    expr: up{job="victoria-metrics"} == 0
    for: 2m
    labels:
      severity: critical
    annotations:
      summary: "VictoriaMetrics is down"
      description: "VictoriaMetrics target {{ $labels.instance }} has been unreachable for more than 2 minutes."
  - alert: VMAgentDown
    expr: up{job="vmagent"} == 0
    for: 2m
    labels:
      severity: warning
    annotations:
      summary: "vmagent is down"
      description: "vmagent target {{ $labels.instance }} has been unreachable for more than 2 minutes."
  - alert: AlertmanagerDown
    expr: up{job="alertmanager"} == 0
    for: 2m
    labels:
      severity: critical
    annotations:
      summary: "Alertmanager is down"
      description: "Alertmanager target {{ $labels.instance }} has been unreachable for more than 2 minutes."
  - alert: BlackboxExporterDown
    expr: up{job="blackbox-exporter"} == 0
    for: 2m
    labels:
      severity: critical
    annotations:
      summary: "blackbox_exporter is down"
      description: "blackbox_exporter target {{ $labels.instance }} has been unreachable for more than 2 minutes."
  - alert: BlackboxProbeFailed
    expr: probe_success{job="blackbox-http"} == 0
    for: 2m
    labels:
      severity: critical
    annotations:
      summary: "HTTP endpoint probe failed"
      description: "Endpoint {{ $labels.instance }} has failed blackbox probing for more than 2 minutes."
  - alert: ConsulDown
    expr: up{job="consul"} == 0
    for: 2m
    labels:
      severity: critical
    annotations:
      summary: "Consul 服务发现不可用"
      description: "Consul {{ $labels.instance }} 已连续 2 分钟无法采集，新的业务端口发现可能停止。"
  - alert: BusinessPortDown
    expr: probe_success{job="blackbox-tcp-consul"} == 0
    for: 1m
    labels:
      severity: critical
    annotations:
      summary: "业务端口不可达"
      description: "Consul 服务 {{ $labels.service }} 的端口 {{ $labels.instance }} 已连续 1 分钟无法建立 TCP 连接。"`,
		},
		{
			Middleware: "victoriametrics", Name: "blackbox.yml", TargetPath: "/usr/local/victoria-metrics/blackbox.yml", Mode: "0644",
			Default: `modules:
  http_2xx:
    prober: http
    timeout: 10s
    http:
      preferred_ip_protocol: ip4
      follow_redirects: true
  tcp_connect:
    prober: tcp
    timeout: 5s`,
		},
		{
			Middleware: "victoriametrics", Name: "alertmanager.yml", TargetPath: "/usr/local/victoria-metrics/alertmanager.yml", Mode: "0644",
			Placeholders: []string{"VM_ALERT_SITE"},
			Default: `global:
  resolve_timeout: 5m

route:
  receiver: wecom-robot
  group_by: [alertname, job, instance]
  group_wait: 30s
  group_interval: 5m
  repeat_interval: 4h

receivers:
- name: wecom-robot
  webhook_configs:
  - send_resolved: true
    url_file: /usr/local/victoria-metrics/wecom-webhook.url
    timeout: 10s
    max_alerts: 5
    payload:
      msgtype: markdown
      markdown:
        content: |-
          {{ if eq .Status "firing" }}<font color="warning">{{VM_ALERT_SITE}}-资源告警: {{ .CommonLabels.alertname }}</font>{{ else }}<font color="info">{{VM_ALERT_SITE}}告警恢复: {{ .CommonLabels.alertname }}</font>{{ end }}
          {{ range .Alerts -}}
          告警时间：{{ .StartsAt | tz "Asia/Shanghai" | date "2006-01-02 15:04:05" }}
          告警实例：{{ .Labels.instance }}
          告警详情：{{ .Annotations.summary }}
          告警描述：{{ .Annotations.description }}
          {{ end }}`,
		},
		{
			Middleware: "victoriametrics", Name: "wecom-webhook.url", TargetPath: "/usr/local/victoria-metrics/wecom-webhook.url", Mode: "0600",
			Placeholders: []string{"VM_WECOM_WEBHOOK_URL"},
			Default:      `{{VM_WECOM_WEBHOOK_URL}}`,
		},
		{
			Middleware: "victoriametrics", Name: "victoria-metrics.service", TargetPath: "/etc/systemd/system/victoria-metrics.service", Systemd: true, Mode: "0644",
			Default: `[Unit]
Description=VictoriaMetrics single-node
After=network.target

[Service]
Type=simple
User=root
Group=root
EnvironmentFile=-/usr/local/victoria-metrics/victoria-metrics.env
ExecStart=/usr/local/victoria-metrics/victoria-metrics $VICTORIA_METRICS_ARGS
Restart=always
RestartSec=3
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target`,
		},
		{
			Middleware: "victoriametrics", Name: "vmagent.service", TargetPath: "/etc/systemd/system/vmagent.service", Systemd: true, Mode: "0644",
			Default: `[Unit]
Description=VictoriaMetrics vmagent
After=network.target victoria-metrics.service

[Service]
Type=simple
User=root
Group=root
EnvironmentFile=-/usr/local/victoria-metrics/victoria-metrics.env
ExecStart=/usr/local/victoria-metrics/vmagent $VMAGENT_ARGS
Restart=always
RestartSec=3
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target`,
		},
		{
			Middleware: "victoriametrics", Name: "vmalert.service", TargetPath: "/etc/systemd/system/vmalert.service", Systemd: true, Mode: "0644",
			Default: `[Unit]
Description=VictoriaMetrics vmalert
After=network.target victoria-metrics.service alertmanager.service
Wants=alertmanager.service

[Service]
Type=simple
User=root
Group=root
EnvironmentFile=-/usr/local/victoria-metrics/victoria-metrics.env
ExecStart=/usr/local/victoria-metrics/vmalert $VMALERT_ARGS
Restart=always
RestartSec=3
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target`,
		},
		{
			Middleware: "victoriametrics", Name: "blackbox-exporter.service", TargetPath: "/etc/systemd/system/blackbox-exporter.service", Systemd: true, Mode: "0644",
			Default: `[Unit]
Description=Prometheus blackbox_exporter
After=network.target

[Service]
Type=simple
User=root
Group=root
EnvironmentFile=-/usr/local/victoria-metrics/victoria-metrics.env
ExecStart=/usr/local/victoria-metrics/blackbox_exporter $BLACKBOX_EXPORTER_ARGS
Restart=always
RestartSec=3
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target`,
		},
		{
			Middleware: "victoriametrics", Name: "alertmanager.service", TargetPath: "/etc/systemd/system/alertmanager.service", Systemd: true, Mode: "0644",
			Default: `[Unit]
Description=Prometheus Alertmanager
After=network.target

[Service]
Type=simple
User=root
Group=root
EnvironmentFile=-/usr/local/victoria-metrics/victoria-metrics.env
ExecStart=/usr/local/victoria-metrics/alertmanager $ALERTMANAGER_ARGS
Restart=always
RestartSec=3
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target`,
		},
		{
			Middleware: "kafka", Name: "server.properties", TargetPath: "/usr/local/kafka/config/server.properties", Mode: "0644",
			Placeholders: []string{"KAFKA_BROKER_ID", "KAFKA_BIND_IP", "KAFKA_ZK_CONNECT"},
			Default: `broker.id={{KAFKA_BROKER_ID}}
listeners=PLAINTEXT://{{KAFKA_BIND_IP}}:9092
advertised.listeners=PLAINTEXT://{{KAFKA_BIND_IP}}:9092
zookeeper.connect={{KAFKA_ZK_CONNECT}}
log.dirs=/data/kafka-logs
num.network.threads=3
num.io.threads=8
socket.send.buffer.bytes=102400
socket.receive.buffer.bytes=102400
socket.request.max.bytes=104857600
num.partitions=3
num.recovery.threads.per.data.dir=1
log.retention.hours=168
log.retention.check.interval.ms=300000
zookeeper.connection.timeout.ms=18000
group.initial.rebalance.delay.ms=0
default.replication.factor=3
offsets.topic.replication.factor=3
transaction.state.log.replication.factor=3
transaction.state.log.min.isr=2
min.insync.replicas=2
`,
		},
		{
			Middleware: "kafka", Name: "kafka.service", TargetPath: "/etc/systemd/system/kafka.service", Systemd: true, Mode: "0644",
			Default: `[Unit]
Description=Release system Kafka broker
After=network-online.target zookeeper.service
Wants=network-online.target

[Service]
Type=simple
User=root
Group=root
EnvironmentFile=/etc/sysconfig/aiops-kafka-java
Environment=LOG_DIR=/data/kafka/logs
ExecStart=/usr/local/kafka/bin/kafka-server-start.sh /usr/local/kafka/config/server.properties
Restart=on-failure
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target`,
		},
	}
	out := make(map[string]TemplateDefinition, len(defs))
	for _, def := range defs {
		def.Default = normalizeTemplateContent(def.Default)
		out[templateKey(def.Middleware, def.Name)] = def
	}
	return out
}

func encodeJSON(value any) string {
	data, _ := json.Marshal(value)
	return string(bytes.TrimSpace(data))
}
