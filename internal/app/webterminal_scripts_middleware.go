package app

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

func nginxPreflightScript() string {
	return `set -euo pipefail
echo "[preflight] host=$(hostname -f 2>/dev/null || hostname)"
echo "[preflight] user=$(id -un) uid=$(id -u)"
if [ -f /etc/redhat-release ]; then cat /etc/redhat-release; fi
uname -a
echo "[preflight] nginx build/runtime prerequisites"
for bin in gcc make openssl systemctl ss awk sed grep tar gzip; do
  if command -v "$bin" >/dev/null 2>&1; then echo "[ok] $bin=$(command -v "$bin")"; else echo "[miss] $bin"; fi
done
` + nginxDependencyCheckScript() + `test -d /usr/local/nginx && echo "[warn] /usr/local/nginx_exists" || true
test -f /usr/local/bin/nginx && /usr/local/bin/nginx -v 2>&1 || true
echo "[preflight] nginx ports"
ss -lntp | grep -E ':(80|443)\s' || true
` + hostReadinessScript()
}

func clusterPreflightScript() string {
	return `set -euo pipefail
echo "[preflight] host=$(hostname -f 2>/dev/null || hostname)"
echo "[preflight] user=$(id -un) uid=$(id -u)"
if [ "$(id -u)" -ne 0 ]; then echo "[error] must run as root"; exit 1; fi
if [ -f /etc/redhat-release ]; then cat /etc/redhat-release; fi
uname -a
echo "[preflight] cpu=$(nproc 2>/dev/null || echo unknown)"
free -m || true
df -h /usr/local /data /var/log 2>/dev/null || df -h
` + hostReadinessScript() + `for bin in curl wget tar gzip unzip systemctl ss awk sed grep lsblk findmnt sysctl; do
  if command -v "$bin" >/dev/null 2>&1; then echo "[ok] $bin=$(command -v "$bin")"; else echo "[miss] $bin"; fi
done
java -version 2>&1 || true
echo "[preflight] listening ports"
ss -lntp | grep -E ':(2181|2888|3888|8848|9848|9849|9200|9300|5601|6379)\s' || true
`
}

func hostReadinessScript() string {
	return `
echo "[preflight] disk layout"
lsblk -o NAME,TYPE,SIZE,FSTYPE,MOUNTPOINT,UUID 2>/dev/null || true
echo "[preflight] possible unmounted block devices"
while read -r name type size fstype mountpoint; do
  if [ "$type" = "disk" ]; then
    child_count=$(lsblk -nr "/dev/$name" 2>/dev/null | awk 'NR > 1 {count++} END {print count + 0}')
    if [ "$child_count" -eq 0 ] && [ -z "${mountpoint:-}" ]; then
      echo "[warn] unpartitioned_or_unmounted_disk NAME=$name TYPE=$type SIZE=$size FSTYPE=${fstype:-} MOUNTPOINT=${mountpoint:-}"
    fi
  fi
done < <(lsblk -dn -o NAME,TYPE,SIZE,FSTYPE,MOUNTPOINT 2>/dev/null || true)
lsblk -nr -o NAME,TYPE,SIZE,FSTYPE,MOUNTPOINT 2>/dev/null | awk '$2 ~ /^(part|lvm)$/ && $5 == "" {print "[warn] unmounted", $0}' || true
echo "[preflight] fstab"
grep -vE '^\s*(#|$)' /etc/fstab 2>/dev/null || true
echo "[preflight] mount summary"
findmnt -rn -o TARGET,SOURCE,FSTYPE,OPTIONS / /usr/local /data /var/log 2>/dev/null || true
echo "[preflight] open file limits"
echo "ulimit_soft_nofile=$(ulimit -Sn 2>/dev/null || echo unknown)"
echo "ulimit_hard_nofile=$(ulimit -Hn 2>/dev/null || echo unknown)"
cat /proc/sys/fs/file-max 2>/dev/null | awk '{print "fs.file-max="$1}' || true
cat /proc/sys/fs/nr_open 2>/dev/null | awk '{print "fs.nr_open="$1}' || true
echo "[preflight] limits nofile config"
grep -HE '^\s*[^#[:space:]]+\s+(soft|hard|-)\s+nofile\s+' /etc/security/limits.conf /etc/security/limits.d/*.conf 2>/dev/null || echo "[info] no explicit nofile limits config"
echo "[preflight] systemd default limits"
systemctl show --property DefaultLimitNOFILE --property DefaultLimitNPROC 2>/dev/null || true
grep -HE '^\s*(DefaultLimitNOFILE|DefaultLimitNPROC)=' /etc/systemd/system.conf /etc/systemd/user.conf 2>/dev/null || echo "[info] no explicit systemd DefaultLimitNOFILE/DefaultLimitNPROC config"
echo "[preflight] sysctl baseline"
for key in \
  vm.max_map_count \
  vm.swappiness \
  vm.overcommit_memory \
  fs.file-max \
  fs.nr_open \
  net.core.somaxconn \
  net.core.netdev_max_backlog \
  net.ipv4.tcp_max_syn_backlog \
  net.ipv4.ip_local_port_range \
  net.ipv4.tcp_tw_reuse \
  net.ipv4.tcp_fin_timeout \
  net.ipv4.tcp_keepalive_time \
  kernel.pid_max; do
  sysctl -n "$key" >/tmp/aiops-sysctl-value 2>/dev/null && echo "$key=$(cat /tmp/aiops-sysctl-value)" || echo "[miss] $key"
done
rm -f /tmp/aiops-sysctl-value
echo "[preflight] tuning hints"
max_map_count=$(sysctl -n vm.max_map_count 2>/dev/null || echo 0)
if [ "$max_map_count" -lt 262144 ] 2>/dev/null; then echo "[hint] vm.max_map_count < 262144, Elasticsearch deployment should tune it"; fi
nofile_soft=$(ulimit -Sn 2>/dev/null || echo 0)
if [ "$nofile_soft" -lt 65535 ] 2>/dev/null; then echo "[hint] soft nofile < 65535, middleware service units or limits should tune it"; fi
somaxconn=$(sysctl -n net.core.somaxconn 2>/dev/null || echo 0)
if [ "$somaxconn" -lt 1024 ] 2>/dev/null; then echo "[hint] net.core.somaxconn < 1024, high-connection services may need tuning"; fi
`
}

func zookeeperDeployScript(task Task, target Target) string {
	configFiles := middlewareTemplateCommands(task, target, "zookeeper")
	return commonInstallPrefix() + shellAssign("ZK_MYID", strconv.Itoa(target.Ordinal)) +
		phaseCommand("download", 25, "准备 Zookeeper 安装包") + `
ZK_HOME=/usr/local/zookeeper
JAVA8_HOME=/usr/local/jdk1.8.0_371
mkdir -p /usr/local "$ZK_HOME" /data/zookeeper/data /data/zookeeper/log
cd /usr/local
` + javaRuntimeCheck("/usr/local/jdk1.8.0_371", 8) + `
if [ -z "$selected_java_home" ]; then
  if [ ! -f jdk-8u371-linux-x64.tar.gz ]; then
    download_file jdk-8u371-linux-x64.tar.gz https://packages.example.com/jdk-8u371-linux-x64.tar.gz
  fi
  tar zxf jdk-8u371-linux-x64.tar.gz -C /usr/local
  selected_java_home="$JAVA8_HOME"
fi
` + javaServiceEnvironment("zookeeper") + javaLoginEnvironment("/etc/profile.d") + `
if [ ! -f apache-zookeeper-3.9.7-bin.tar.gz ]; then
  download_file apache-zookeeper-3.9.7-bin.tar.gz https://packages.example.com/apache-zookeeper-3.9.7-bin.tar.gz
fi
if [ ! -x "$ZK_HOME/bin/zkServer.sh" ]; then
  ` + phaseCommand("install", 55, "安装 Zookeeper") + `
  extract_dir=/usr/local/zookeeper-3.9.7-aiops-$(date +%Y%m%d%H%M%S)
  rm -rf "$extract_dir"
  mkdir -p "$extract_dir"
  tar zxf apache-zookeeper-3.9.7-bin.tar.gz -C "$extract_dir"
  cp -a "$extract_dir/apache-zookeeper-3.9.7-bin/." "$ZK_HOME/"
  rm -rf "$extract_dir"
fi
` + phaseCommand("configure", 70, "写入 Zookeeper 配置") + configFiles + `
echo "$ZK_MYID" > /data/zookeeper/data/myid
chown -R root:root /usr/local/zookeeper /data/zookeeper
` + systemdDeployControl("zookeeper", task.Params.StartService, 3) + phaseCommand("complete", 100, "Zookeeper 部署完成")
}

func nacosDeployScript(task Task, target Target) string {
	configFiles := middlewareTemplateCommands(task, target, "nacos")
	return commonInstallPrefix() + phaseCommand("download", 25, "准备 Nacos 安装包") + `NACOS_HOME=/usr/local/nacos-3.0.2
JAVA_HOME_FALLBACK=/usr/local/jdk-17.0.21.1
for required_cmd in unzip; do
  require_command "$required_cmd"
done
mkdir -p /usr/local "$NACOS_HOME" "$NACOS_HOME/logs"
cd /usr/local
` + javaRuntimeCheck("/usr/local/jdk-17.0.21.1", 17) + `
if [ -z "$selected_java_home" ]; then
  if [ ! -f jdk-17.0.21.1_linux-x64_bin.tar.gz ]; then
    download_file jdk-17.0.21.1_linux-x64_bin.tar.gz https://packages.example.com/jdk-17.0.21.1_linux-x64_bin.tar.gz
  fi
  tar zxf jdk-17.0.21.1_linux-x64_bin.tar.gz -C /usr/local
  selected_java_home="$JAVA_HOME_FALLBACK"
fi
` + javaServiceEnvironment("nacos") + `
java_version_text=$("$JAVA_HOME/bin/java" -version 2>&1 | head -n 1)
if echo "$java_version_text" | grep -Eq '"1\.'; then
  java_major=$(echo "$java_version_text" | sed -E 's/.*"1\.([0-9]+).*/\1/')
else
  java_major=$(echo "$java_version_text" | sed -E 's/.*"([0-9]+).*/\1/')
fi
if ! echo "$java_major" | grep -Eq '^[0-9]+$' || [ "$java_major" -lt 17 ]; then
  echo "[error] Nacos 3.0.2 requires Java 17+, current=${java_version_text}" >&2
  exit 1
fi
if [ ! -f nacos-server-3.0.2.zip ]; then
  download_file nacos-server-3.0.2.zip https://github.com/alibaba/nacos/releases/download/3.0.2/nacos-server-3.0.2.zip
fi
if [ ! -x "$NACOS_HOME/bin/startup.sh" ]; then
  ` + phaseCommand("install", 55, "安装 Nacos") + `
  extract_dir=/usr/local/nacos-3.0.2-aiops-$(date +%Y%m%d%H%M%S)
  rm -rf "$extract_dir"
  mkdir -p "$extract_dir"
  unzip -q nacos-server-3.0.2.zip -d "$extract_dir"
  if [ -d "$extract_dir/nacos" ]; then
    cp -a "$extract_dir/nacos/." "$NACOS_HOME/"
  else
    cp -a "$extract_dir/." "$NACOS_HOME/"
  fi
  rm -rf "$extract_dir"
fi
mkdir -p "$NACOS_HOME/conf" "$NACOS_HOME/logs"
` + phaseCommand("configure", 70, "写入 Nacos 配置") + configFiles + `
chown -R root:root "$NACOS_HOME"
` + systemdDeployControl("nacos", task.Params.StartService, 8) + phaseCommand("complete", 100, "Nacos 部署完成")
}

func nacosIdentityValue(task Task) string {
	seed := strings.Join([]string{
		"aiops-nacos-identity-v1",
		task.Params.NacosMySQLHost,
		firstNonEmpty(task.Params.NacosMySQLPort, "3306"),
		task.Params.NacosMySQLDB,
		task.Params.NacosMySQLUser,
		task.Params.NacosMySQLPassword,
	}, "|")
	sum := sha256.Sum256([]byte(seed))
	return hex.EncodeToString(sum[:])
}

func nacosTokenSecretKey(task Task) string {
	seed := strings.Join([]string{
		"aiops-nacos-token-secret-v1",
		task.Params.NacosMySQLHost,
		firstNonEmpty(task.Params.NacosMySQLPort, "3306"),
		task.Params.NacosMySQLDB,
		task.Params.NacosMySQLUser,
		task.Params.NacosMySQLPassword,
	}, "|")
	sum := sha256.Sum256([]byte(seed))
	return base64.StdEncoding.EncodeToString(sum[:])
}

func elasticsearchDeployScript(task Task, target Target) string {
	configFiles := middlewareTemplateCommands(task, target, "elasticsearch")
	return commonInstallPrefix() + phaseCommand("download", 25, "准备 Elasticsearch 安装包") + `require_command useradd
if ! id es >/dev/null 2>&1; then useradd -r -m -s /sbin/nologin es; fi
sysctl -w vm.max_map_count=262144
grep -q '^vm.max_map_count=262144$' /etc/sysctl.conf || echo 'vm.max_map_count=262144' >> /etc/sysctl.conf
ES_HOME=/usr/local/elasticsearch
mkdir -p /usr/local "$ES_HOME" /data/elasticsearch /var/log/elasticsearch
cd /usr/local
if [ ! -f elasticsearch-8.2.3-linux-x86_64.tar.gz ]; then
  download_file elasticsearch-8.2.3-linux-x86_64.tar.gz https://artifacts.elastic.co/downloads/elasticsearch/elasticsearch-8.2.3-linux-x86_64.tar.gz
fi
if [ ! -x "$ES_HOME/bin/elasticsearch" ]; then
  ` + phaseCommand("install", 55, "安装 Elasticsearch") + `
  extract_dir=/usr/local/elasticsearch-8.2.3-aiops-$(date +%Y%m%d%H%M%S)
  rm -rf "$extract_dir"
  mkdir -p "$extract_dir"
  tar zxf elasticsearch-8.2.3-linux-x86_64.tar.gz -C "$extract_dir"
  cp -a "$extract_dir/elasticsearch-8.2.3/." "$ES_HOME/"
  rm -rf "$extract_dir"
fi
mkdir -p "$ES_HOME/config/jvm.options.d"
` + phaseCommand("configure", 70, "写入 Elasticsearch 配置") + configFiles + `
chown -R es:es /usr/local/elasticsearch /data/elasticsearch /var/log/elasticsearch
` + systemdDeployControl("elasticsearch", task.Params.StartService, 10) + phaseCommand("complete", 100, "Elasticsearch 部署完成")
}

func logstashDeployScript(task Task, target Target) string {
	configFiles := middlewareTemplateCommands(task, target, "logstash")
	return commonInstallPrefix() + phaseCommand("download", 20, "准备 Logstash 安装包") + `LOGSTASH_HOME=/usr/local/logstash-8.2.3
mkdir -p /usr/local "$LOGSTASH_HOME"
cd /usr/local
if [ ! -f logstash-8.2.3-linux-x86_64.tar.gz ]; then
  download_file logstash-8.2.3-linux-x86_64.tar.gz https://artifacts.elastic.co/downloads/logstash/logstash-8.2.3-linux-x86_64.tar.gz
fi
if [ ! -x "$LOGSTASH_HOME/bin/logstash" ]; then
  ` + phaseCommand("install", 55, "安装 Logstash") + `
  extract_dir=/usr/local/logstash-8.2.3-aiops-$(date +%Y%m%d%H%M%S)
  rm -rf "$extract_dir"
  mkdir -p "$extract_dir"
  tar zxf logstash-8.2.3-linux-x86_64.tar.gz -C "$extract_dir"
  cp -a "$extract_dir/logstash-8.2.3/." "$LOGSTASH_HOME/"
  rm -rf "$extract_dir"
fi
mkdir -p "$LOGSTASH_HOME/config"
` + phaseCommand("configure", 70, "写入 Logstash 配置") + configFiles + `
chown -R root:root "$LOGSTASH_HOME"
` + systemdDeployControl("logstash", task.Params.StartService, 5) + phaseCommand("complete", 100, "Logstash 部署完成")
}

func redisDeployScript(task Task, target Target) string {
	configFiles := middlewareTemplateCommands(task, target, "redis")
	control := systemdDeployControl("redis", task.Params.StartService, 3)
	if task.Params.StartService {
		control += `/usr/local/redis/bin/redis-cli -h "$REDIS_BIND_IP" -p 6379 ping | grep -qx PONG
`
	}
	return commonInstallPrefix() + shellAssign("REDIS_BIND_IP", target.TargetIP) + phaseCommand("download", 25, "准备 Redis 安装包") + `REDIS_HOME=/usr/local/redis
REDIS_CONF=/data/redis/redis.conf
for required_cmd in gcc make install; do
  require_command "$required_cmd"
done
install -d -o root -g root -m 0755 /usr/local "$REDIS_HOME"
install -d -o root -g root -m 0750 /data/redis /var/log/redis
cd /usr/local
if [ ! -f redis-6.2.7.tar.gz ]; then
  download_file redis-6.2.7.tar.gz \
    https://download.redis.io/releases/redis-6.2.7.tar.gz \
    https://github.com/redis/redis/archive/refs/tags/6.2.7.tar.gz
fi
if [ ! -x "$REDIS_HOME/bin/redis-server" ]; then
  ` + phaseCommand("install", 55, "编译安装 Redis") + `
  extract_dir=/usr/local/redis-6.2.7-aiops-$(date +%Y%m%d%H%M%S)
  rm -rf "$extract_dir"
  mkdir -p "$extract_dir"
  tar zxf redis-6.2.7.tar.gz -C "$extract_dir"
  source_dir="$extract_dir/redis-6.2.7"
  if [ ! -f "$source_dir/Makefile" ]; then
    echo "[error] Redis source archive layout is invalid" >&2
    exit 1
  fi
  build_jobs=$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 1)
  make -C "$source_dir" -j "$build_jobs"
  make -C "$source_dir" PREFIX="$REDIS_HOME" install
  rm -rf "$extract_dir"
fi
if [ ! -x "$REDIS_HOME/bin/redis-server" ] || [ ! -x "$REDIS_HOME/bin/redis-cli" ]; then
  echo "[error] Redis 6.2.7 install failed" >&2
  exit 1
fi
` + phaseCommand("configure", 70, "写入 Redis 配置") + configFiles + `
chown root:root "$REDIS_CONF"
chmod 0640 "$REDIS_CONF"
chown -R root:root /data/redis /var/log/redis
` + appendBase64Payload(shellQuote("/etc/logrotate.d/redis"), []byte("/var/log/redis/*.log {\n    daily\n    rotate 14\n    missingok\n    notifempty\n    compress\n    delaycompress\n    copytruncate\n}\n"), "") + `
"$REDIS_HOME/bin/redis-server" --version
` + control + phaseCommand("complete", 100, "Redis 部署完成")
}

func consulDeployScript(task Task, target Target) string {
	configFiles := middlewareTemplateCommands(task, target, "consul")
	control := systemdDeployControl("consul", task.Params.StartService, 5)
	if task.Params.StartService {
		control += "if ! " + consulLeaderCheckCommand() + "; then echo '[error] Consul leader was not elected within 60 seconds' >&2; exit 1; fi\n/usr/local/bin/consul members\n"
	}
	return commonInstallPrefix() + phaseCommand("download", 25, "准备 Consul 安装包") + `
CONSUL_VERSION=1.22.7
CONSUL_SHA256=fe25cecd8dd3552a8e5b0941cde1d79bb6004eac384aa45679dd1398f947201d
CONSUL_ARCHIVE="consul_${CONSUL_VERSION}_linux_amd64.zip"
CONSUL_URL="https://releases.hashicorp.com/consul/${CONSUL_VERSION}/${CONSUL_ARCHIVE}"
CONSUL_BIN=/usr/local/bin/consul
mkdir -p /usr/local /usr/local/consul/examples /etc/consul.d /data/consul
cd /usr/local

if ! command -v unzip >/dev/null 2>&1; then
  if command -v yum >/dev/null 2>&1; then
    yum install -y unzip
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y unzip
  else
    echo '[error] unzip is required and no supported package manager is available' >&2
    exit 1
  fi
fi
require_command unzip

verify_consul_archive() {
  printf '%s  %s\n' "$CONSUL_SHA256" "$CONSUL_ARCHIVE" | sha256sum -c - >/dev/null 2>&1 && unzip -tq "$CONSUL_ARCHIVE" >/dev/null 2>&1
}

archive_ready=0
for attempt in 1 2; do
  if [ ! -f "$CONSUL_ARCHIVE" ]; then
    download_file "$CONSUL_ARCHIVE" "$CONSUL_URL"
  fi
  if verify_consul_archive; then
    archive_ready=1
    break
  fi
  echo "[download] Consul archive validation failed on attempt ${attempt}; retrying" >&2
  rm -f -- "$CONSUL_ARCHIVE"
done
if [ "$archive_ready" -ne 1 ]; then
  echo '[error] Consul archive checksum or ZIP validation failed' >&2
  exit 1
fi

` + phaseCommand("install", 55, "安装 Consul") + `
consul_tmp=$(mktemp /tmp/consul.XXXXXX)
unzip -p "$CONSUL_ARCHIVE" consul > "$consul_tmp"
chmod 0755 "$consul_tmp"
"$consul_tmp" version | grep -F "Consul v${CONSUL_VERSION}"
install -o root -g root -m 0755 "$consul_tmp" "$CONSUL_BIN"
rm -f -- "$consul_tmp"

if ! id -u consul >/dev/null 2>&1; then
  consul_shell=/sbin/nologin
  if [ ! -x "$consul_shell" ]; then consul_shell=/bin/false; fi
  useradd --system --home-dir /etc/consul.d --shell "$consul_shell" consul
fi
install -d -o root -g root -m 0755 /usr/local/consul /usr/local/consul/examples /etc/consul.d
install -d -o consul -g consul -m 0750 /data/consul
` + phaseCommand("configure", 72, "写入 Consul 配置") + configFiles + `
chown -R root:root /usr/local/consul
chown -R consul:consul /data/consul
/usr/local/bin/consul validate /etc/consul.d
` + control + phaseCommand("complete", 100, "Consul 部署完成")
}

func consulStatusCommand() string {
	return strings.Join([]string{
		"systemctl status consul --no-pager || true",
		"ss -lntup | grep -E ':(8300|8301|8302|8500|8600)[[:space:]]' || true",
		"curl -fsS --max-time 10 http://127.0.0.1:8500/v1/status/leader || true",
		"/usr/local/bin/consul members 2>/dev/null || true",
		"/usr/local/bin/consul catalog services 2>/dev/null || true",
	}, "\n")
}

func consulLeaderCheckCommand() string {
	return `{ leader_ready=0; for attempt in $(seq 1 30); do if curl -fsS --max-time 10 http://127.0.0.1:8500/v1/status/leader | grep -Eq '"[^" ]+"'; then leader_ready=1; break; fi; sleep 2; done; [ "$leader_ready" -eq 1 ]; }`
}

func consulServiceActionScript(action string) string {
	return "set -euo pipefail\nsystemctl daemon-reload\nsystemctl " + action + " consul\nif ! " + consulLeaderCheckCommand() + "; then echo '[error] Consul leader was not elected within 60 seconds' >&2; exit 1; fi\n"
}

func consulInspectScript() string {
	return `set -euo pipefail
echo '[inspect] Consul binary'
if [ -x /usr/local/bin/consul ]; then
  /usr/local/bin/consul version || true
else
  echo '[missing] /usr/local/bin/consul'
fi
echo '[inspect] configuration'
if [ -d /etc/consul.d ]; then
  find /etc/consul.d -maxdepth 1 -type f -printf '%m|%u|%g|%s|%p\n' 2>/dev/null | sort
  /usr/local/bin/consul validate /etc/consul.d 2>&1 || true
  sed -n '1,200p' /etc/consul.d/consul.hcl 2>/dev/null | sed -E 's/((token|secret|password)[^=]*=[[:space:]]*).*/\1<redacted>/Ig' || true
else
  echo '[missing] /etc/consul.d'
fi
echo '[inspect] service'
systemctl status consul --no-pager 2>&1 | sed -n '1,100p' || true
echo '[inspect] cluster'
curl -fsS --max-time 10 http://127.0.0.1:8500/v1/status/leader 2>/dev/null || true
printf '\n'
/usr/local/bin/consul members 2>/dev/null || true
echo '[inspect] listening ports'
ss -lntup 2>/dev/null | grep -E ':(8300|8301|8302|8500|8600)[[:space:]]' || true
`
}

func consulRegistrationPlanScript(items []ConsulRegistrationItem, target Target, consulAPI string) string {
	var b strings.Builder
	b.WriteString("set -euo pipefail\nrequire_command() { command -v \"$1\" >/dev/null 2>&1 || { echo \"[error] required command missing: $1\" >&2; exit 1; }; }\nrequire_command curl\nrequire_command base64\nrequire_command mktemp\nrequire_command grep\nCONSUL_URL=" + shellQuote(consulAPI) + "\n")
	b.WriteString("curl -fsS --max-time 10 \"$CONSUL_URL/v1/status/leader\" | grep -Eq '\"[^\"]+\"'\n")
	b.WriteString("current_file=$(mktemp /tmp/aiops-consul-plan.XXXXXX.json)\ntrap 'rm -f -- \"$current_file\"' EXIT\n")
	for _, item := range items {
		fmt.Fprintf(&b, "service_id=%s\nhttp_code=$(curl -sS --max-time 10 --output \"$current_file\" --write-out '%%{http_code}' \"$CONSUL_URL/v1/agent/service/$service_id\") || { echo '[error] Consul service lookup failed' >&2; exit 1; }\n", shellQuote(item.Payload.ID))
		fmt.Fprintf(&b, "case \"$http_code\" in \"200\") printf '__AIOPS_CONSUL_PLAN__|%s|current|'; base64 -w0 \"$current_file\"; printf '\\n' ;; \"404\") echo '__AIOPS_CONSUL_PLAN__|%s|create' ;; *) echo '[error] Consul service lookup failed HTTP='\"$http_code\" >&2; exit 1 ;; esac\n", item.Payload.ID, item.Payload.ID)
	}
	return b.String()
}

func consulRegistrationItemScript(item ConsulRegistrationItem, target Target, consulAPI string) string {
	payload, _ := json.Marshal(item.Payload)
	verifySource := `import json, sys
expected = json.load(open(sys.argv[1], encoding="utf-8"))
current = json.load(open(sys.argv[2], encoding="utf-8"))
actual = {"id": current.get("ID"), "name": current.get("Service"), "address": current.get("Address"), "port": current.get("Port"), "tags": sorted(current.get("Tags") or []), "meta": current.get("Meta") or {}}
expected["tags"] = sorted(expected.get("tags") or [])
if actual != expected:
    raise SystemExit("Consul registration object mismatch")
`
	var b strings.Builder
	b.WriteString("set -euo pipefail\nrequire_command() { command -v \"$1\" >/dev/null 2>&1 || { echo \"[error] required command missing: $1\" >&2; exit 1; }; }\nrequire_command curl\nrequire_command base64\nrequire_command mktemp\nrequire_command grep\nrequire_command python3\n")
	b.WriteString("CONSUL_URL=" + shellQuote(consulAPI) + "\n")
	b.WriteString("if ! curl -fsS --max-time 10 \"$CONSUL_URL/v1/status/leader\" | grep -Eq '\"[^\"]+\"'; then echo '[error] Consul is not healthy' >&2; exit 1; fi\n")
	b.WriteString(consulRegistrationHealthCheck(item))
	b.WriteString("payload_file=$(mktemp /tmp/aiops-consul-registration.XXXXXX.json)\ncurrent_file=$(mktemp /tmp/aiops-consul-current.XXXXXX.json)\nreadback_file=$(mktemp /tmp/aiops-consul-readback.XXXXXX.json)\nverify_registration_py=$(mktemp /tmp/aiops-consul-verify.XXXXXX.py)\ntrap 'rm -f -- \"$payload_file\" \"$payload_file.b64\" \"$current_file\" \"$readback_file\" \"$verify_registration_py\" \"$verify_registration_py.b64\"' EXIT\n")
	b.WriteString(appendBase64Payload("\"$payload_file.b64\"", payload, ""))
	b.WriteString("\n" + appendBase64Payload("\"$verify_registration_py.b64\"", []byte(verifySource), ""))
	b.WriteString("\nbase64 -d \"$payload_file.b64\" > \"$payload_file\"\nbase64 -d \"$verify_registration_py.b64\" > \"$verify_registration_py\"\nchmod 0600 \"$payload_file\" \"$payload_file.b64\" \"$verify_registration_py\" \"$verify_registration_py.b64\"\n")
	fmt.Fprintf(&b, "service_id=%s\nplanned_decision=%s\n", shellQuote(item.Payload.ID), shellQuote(item.Decision))
	b.WriteString("http_code=$(curl -sS --max-time 10 --output \"$current_file\" --write-out '%{http_code}' \"$CONSUL_URL/v1/agent/service/$service_id\") || { echo '[error] Consul service lookup failed' >&2; exit 1; }\n")
	b.WriteString("case \"$http_code\" in\n  \"404\") result=created ;;\n  \"200\")\n    if python3 \"$verify_registration_py\" \"$payload_file\" \"$current_file\" >/dev/null 2>&1; then echo '__AIOPS_CONSUL_RESULT__|already_matching'; exit 0; fi\n    if ! grep -Eq '\"managed_by\"[[:space:]]*:[[:space:]]*\"aiops-web-console\"' \"$current_file\"; then echo '[error] unmanaged Consul service conflict' >&2; exit 1; fi\n")
	fmt.Fprintf(&b, "    if ! grep -Eq %s \"$current_file\" || ! grep -Eq %s \"$current_file\"; then echo '[error] unmanaged Consul service conflict' >&2; exit 1; fi\n", shellQuote(`\"middleware\"[[:space:]]*:[[:space:]]*\"`+item.Payload.Meta["middleware"]+`\"`), shellQuote(`\"role\"[[:space:]]*:[[:space:]]*\"`+item.Payload.Meta["role"]+`\"`))
	b.WriteString("    if [ \"$planned_decision\" != 'update' ]; then echo '[error] managed mismatch is not permitted by the approved plan' >&2; exit 1; fi\n    result=updated ;;\n  *) echo '[error] Consul service lookup failed HTTP='\"$http_code\" >&2; exit 1 ;;\nesac\n")
	b.WriteString("curl -fsS --max-time 10 -X PUT -H 'Content-Type: application/json' --data-binary @\"$payload_file\" \"$CONSUL_URL/v1/agent/service/register\" >/dev/null\n")
	b.WriteString("curl -fsS --max-time 10 \"$CONSUL_URL/v1/agent/service/$service_id\" > \"$readback_file\"\npython3 \"$verify_registration_py\" \"$payload_file\" \"$readback_file\"\nprintf '__AIOPS_CONSUL_RESULT__|%s\\n' \"$result\"\n")
	return b.String()
}

func consulRegistrationHealthCheck(item ConsulRegistrationItem) string {
	a := shellQuote(item.Payload.Address)
	p := strconv.Itoa(item.Payload.Port)
	switch item.Middleware {
	case "nginx":
		return "curl -fsS --max-time 10 http://" + item.Payload.Address + ":" + p + "/ >/dev/null || { echo '[error] endpoint health check failed' >&2; exit 1; }\n"
	case "zookeeper":
		return "require_command timeout\nprintf 'ruok\\n' | timeout 10 bash -c 'cat >/dev/tcp/" + item.Payload.Address + "/" + p + "' || { echo '[error] endpoint health check failed' >&2; exit 1; }\n"
	case "kafka":
		return "require_command timeout\ntimeout 5 bash -c ': > /dev/tcp/" + item.Payload.Address + "/" + p + "' || { echo '[error] endpoint health check failed' >&2; exit 1; }\n"
	case "redis":
		return "/usr/local/redis/bin/redis-cli -h " + a + " -p " + p + " ping | grep -qx PONG || { echo '[error] endpoint health check failed' >&2; exit 1; }\n"
	case "consul":
		return "curl -fsS --max-time 10 http://" + item.Payload.Address + ":" + p + "/v1/status/leader | grep -Eq '\"[^\"]+\"' || { echo '[error] endpoint health check failed' >&2; exit 1; }\n"
	case "kibana":
		return "curl -fsS --max-time 10 http://" + item.Payload.Address + ":" + p + "/api/status >/dev/null || { echo '[error] endpoint health check failed' >&2; exit 1; }\n"
	case "victoria-metrics":
		return "curl -fsS --max-time 10 http://" + item.Payload.Address + ":" + p + "/health >/dev/null || { echo '[error] endpoint health check failed' >&2; exit 1; }\n"
	case "blackbox-exporter":
		return "curl -fsS --max-time 10 http://" + item.Payload.Address + ":" + p + "/-/healthy >/dev/null || { echo '[error] endpoint health check failed' >&2; exit 1; }\n"
	case "alertmanager":
		return "curl -fsS --max-time 10 http://" + item.Payload.Address + ":" + p + "/-/ready >/dev/null || { echo '[error] endpoint health check failed' >&2; exit 1; }\n"
	case "nacos":
		return "curl -fsS --max-time 10 http://" + item.Payload.Address + ":" + p + "/nacos/ >/dev/null || { echo '[error] endpoint health check failed' >&2; exit 1; }\n"
	case "elasticsearch":
		return "curl -fsS --max-time 10 http://" + item.Payload.Address + ":" + p + "/ >/dev/null || { echo '[error] endpoint health check failed' >&2; exit 1; }\n"
	default:
		return "curl -fsS --max-time 10 http://" + item.Payload.Address + ":" + p + "/metrics >/dev/null || { echo '[error] endpoint health check failed' >&2; exit 1; }\n"
	}
}

func kibanaDeployScript(task Task, target Target) string {
	configFiles := middlewareTemplateCommands(task, target, "kibana")
	return commonInstallPrefix() + phaseCommand("download", 25, "准备 Kibana 安装包") + `KIBANA_HOME=/usr/local/kibana
mkdir -p /usr/local "$KIBANA_HOME"
cd /usr/local
if [ ! -f kibana-8.2.3-linux-x86_64.tar.gz ]; then
  download_file kibana-8.2.3-linux-x86_64.tar.gz https://artifacts.elastic.co/downloads/kibana/kibana-8.2.3-linux-x86_64.tar.gz
fi
if [ ! -x "$KIBANA_HOME/bin/kibana" ]; then
  ` + phaseCommand("install", 55, "安装 Kibana") + `
  extract_dir=/usr/local/kibana-8.2.3-aiops-$(date +%Y%m%d%H%M%S)
  rm -rf "$extract_dir"
  mkdir -p "$extract_dir"
  tar zxf kibana-8.2.3-linux-x86_64.tar.gz -C "$extract_dir"
  cp -a "$extract_dir/kibana-8.2.3/." "$KIBANA_HOME/"
  rm -rf "$extract_dir"
fi
` + phaseCommand("configure", 70, "写入 Kibana 配置") + configFiles + `
chown -R root:root /usr/local/kibana
` + systemdDeployControl("kibana", task.Params.StartService, 5) + phaseCommand("complete", 100, "Kibana 部署完成")
}

func installDownloadPrelude() string {
	return `set -euo pipefail
printf '%s\n' '__AIOPS_PHASE__|prepare|10|准备目标主机'
if [ "$(id -u)" -ne 0 ]; then echo "[error] must run as root"; exit 1; fi
require_command() {
  command -v "$1" >/dev/null 2>&1 || { echo "[error] required command missing: $1" >&2; exit 1; }
}
for required_cmd in curl tar gzip; do
  require_command "$required_cmd"
done
download_file() {
  local file_name="$1"
  shift
  local partial_file="${file_name}.tmp"
  local lock_dir="${partial_file}.lock"
  local url
  local curl_rc
  local url_index=0
  while ! mkdir "$lock_dir" 2>/dev/null; do
    local lock_pid=""
    if [ -f "$lock_dir/pid" ]; then lock_pid=$(cat "$lock_dir/pid" 2>/dev/null || true); fi
    if [ -n "$lock_pid" ] && kill -0 "$lock_pid" 2>/dev/null; then
      echo "[download] another deployment is downloading ${file_name}; waiting pid=${lock_pid}"
      sleep 15
      if [ -f "$file_name" ]; then return 0; fi
      continue
    fi
    echo "[download] remove stale download lock for ${file_name}"
    rm -rf "$lock_dir"
  done
  printf '%s\n' "$$" > "$lock_dir/pid"
  if [ -f "$file_name" ]; then
    rm -rf "$lock_dir"
    return 0
  fi
  for url in "$@"; do
    url_index=$((url_index + 1))
    if [ "$url_index" -gt 1 ] && [ -e "$partial_file" ]; then
      echo "[download] switching mirror, discard partial file for previous URL"
      rm -f "$partial_file"
    fi
    local attempt=0
    while [ "$attempt" -lt 12 ]; do
      attempt=$((attempt + 1))
      echo "[download] ${file_name} <- ${url} attempt=${attempt}/12"
      if [ -s "$partial_file" ]; then
        echo "[download] resume ${file_name} from bytes=$(wc -c < "$partial_file")"
        if curl -fL --silent --show-error --connect-timeout 20 --speed-limit 1024 --speed-time 120 --continue-at - --output "$partial_file" "$url"; then
          mv "$partial_file" "$file_name"
          echo "[download] completed ${file_name} bytes=$(wc -c < "$file_name")"
          rm -rf "$lock_dir"
          return 0
        else
          curl_rc=$?
        fi
		if [ "$curl_rc" -eq 33 ] || [ "$curl_rc" -eq 36 ]; then
          echo "[download] server does not support resume, retry full download"
          rm -f "$partial_file"
        else
          echo "[warn] download interrupted with curl exit code ${curl_rc}; preserving bytes=$(wc -c < "$partial_file" 2>/dev/null || echo 0)" >&2
        fi
      else
        if curl -fL --silent --show-error --connect-timeout 20 --speed-limit 1024 --speed-time 120 --output "$partial_file" "$url"; then
          mv "$partial_file" "$file_name"
          echo "[download] completed ${file_name} bytes=$(wc -c < "$file_name")"
          rm -rf "$lock_dir"
          return 0
        else
          curl_rc=$?
        fi
        echo "[warn] download failed with curl exit code ${curl_rc}; preserving bytes=$(wc -c < "$partial_file" 2>/dev/null || echo 0)" >&2
      fi
      sleep 3
    done
  done
  rm -rf "$lock_dir"
  echo "[error] failed to download ${file_name}" >&2
  return 1
}
`
}

func commonInstallPrefix() string {
	return installDownloadPrelude() + `for required_cmd in sha256sum lsblk awk tr wipefs mkfs.xfs blkid mount findmnt systemctl id sysctl grep cp; do
  require_command "$required_cmd"
done
configure_data_mount() {
  mkdir -p /data
  if findmnt -rn /data >/dev/null 2>&1; then
    local current_fs
    current_fs=$(findmnt -rn -o FSTYPE /data 2>/dev/null || true)
    if [ "$current_fs" != "xfs" ]; then
      echo "[error] /data is already mounted as ${current_fs:-unknown}; expected xfs" >&2
      exit 1
    fi
    echo "[ok] /data already mounted as xfs"
    return 0
  fi
  if grep -Eq '[[:space:]]/data[[:space:]]' /etc/fstab; then
    mount /data
    local mounted_fs
    mounted_fs=$(findmnt -rn -o FSTYPE /data 2>/dev/null || true)
    if [ "$mounted_fs" != "xfs" ]; then
      echo "[error] /data fstab mount is ${mounted_fs:-unknown}; expected xfs" >&2
      exit 1
    fi
    echo "[ok] /data mounted from existing fstab as xfs"
    return 0
  fi
  local candidates=()
  local dev
  while read -r dev; do
    [ -n "$dev" ] || continue
    local child_count
    child_count=$(lsblk -nr "$dev" 2>/dev/null | awk 'NR > 1 {count++} END {print count + 0}')
    local fstype
    fstype=$(lsblk -dn -o FSTYPE "$dev" 2>/dev/null | tr -d '[:space:]')
    local mountpoint
    mountpoint=$(lsblk -dn -o MOUNTPOINT "$dev" 2>/dev/null | tr -d '[:space:]')
    if [ "$child_count" -eq 0 ] && [ -z "$fstype" ] && [ -z "$mountpoint" ]; then
      if wipefs -n "$dev" 2>/dev/null | awk 'NR > 1 {found=1} END {exit found ? 0 : 1}'; then
        echo "[warn] skip $dev because filesystem signatures still exist"
      else
        candidates+=("$dev")
      fi
    fi
  done < <(lsblk -dnrp -o NAME,TYPE 2>/dev/null | awk '$2 == "disk" {print $1}')
  if [ "${#candidates[@]}" -eq 0 ]; then
    echo "[info] /data is not mounted and no blank disk found; skip data mount"
    return 0
  fi
  if [ "${#candidates[@]}" -gt 1 ]; then
    echo "[error] /data is not mounted and multiple blank disk candidates=${#candidates[@]}; refuse automatic mkfs.xfs" >&2
    printf '[candidate] %s\n' "${candidates[@]}" >&2
    exit 1
  fi
  dev="${candidates[0]}"
  echo "[prepare] mkfs.xfs $dev and mount to /data"
  mkfs.xfs -f "$dev"
  local uuid
  uuid=$(blkid -s UUID -o value "$dev")
  if [ -z "$uuid" ]; then
    echo "[error] failed to read UUID from $dev" >&2
    exit 1
  fi
  cp -a /etc/fstab "/etc/fstab.aiops.$(date +%Y%m%d%H%M%S).bak"
  echo "UUID=$uuid /data xfs defaults,noatime,nofail 0 2" >> /etc/fstab
  mount /data
  findmnt -rn -o TARGET,SOURCE,FSTYPE /data
}
configure_host_limits() {
` + appendBase64Payload(shellQuote("/etc/security/limits.d/99-aiops-middleware.conf"), []byte("* soft nofile 65535\n* hard nofile 65535\n* soft nproc 65535\n* hard nproc 65535\nes soft nofile 65535\nes hard nofile 65535\nes soft nproc 65535\nes hard nproc 65535\n"), "  ") + `
  mkdir -p /etc/systemd/system.conf.d
` + appendBase64Payload(shellQuote("/etc/systemd/system.conf.d/99-aiops-limits.conf"), []byte("[Manager]\nDefaultLimitNOFILE=65535\nDefaultLimitNPROC=65535\n"), "  ") + `
  systemctl daemon-reload
  systemctl daemon-reexec || true
}
configure_sysctl() {
` + appendBase64Payload(shellQuote("/etc/sysctl.d/99-aiops-middleware.conf"), []byte("vm.max_map_count=262144\nvm.swappiness=10\nvm.overcommit_memory=1\nfs.file-max=2097152\nfs.nr_open=1048576\nnet.core.somaxconn=4096\nnet.core.netdev_max_backlog=10000\nnet.ipv4.tcp_max_syn_backlog=4096\nnet.ipv4.ip_local_port_range=10240 60999\nnet.ipv4.tcp_tw_reuse=1\nnet.ipv4.tcp_fin_timeout=30\nnet.ipv4.tcp_keepalive_time=600\nkernel.pid_max=4194304\n"), "  ") + `
  sysctl --system
}
prepare_host_for_deploy() {
  echo "[prepare] host data mount, limits and sysctl"
  configure_data_mount
  configure_host_limits
  configure_sysctl
}
prepare_host_for_deploy
`
}

func systemdDeployControl(service string, start bool, waitSeconds int) string {
	if start {
		return phaseCommand("start", 85, "启动服务") +
			fmt.Sprintf("systemctl daemon-reload\nsystemctl enable --now %s\nsleep %d\nsystemctl is-active %s\n", service, waitSeconds, service) +
			phaseCommand("health_check", 95, "服务状态检查通过")
	}
	return fmt.Sprintf("systemctl daemon-reload\necho '[info] %s installed; start_service=false, skip systemctl enable --now'\n", service)
}

func targetIPs(targets []Target) []string {
	ips := make([]string, 0, len(targets))
	for _, target := range targets {
		if target.TargetIP != "" {
			ips = append(ips, target.TargetIP)
		}
	}
	return ips
}

func appendPort(values []string, port string) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		out = append(out, value+":"+port)
	}
	return out
}

func appendHTTP(values []string, port string) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		out = append(out, "http://"+value+":"+port)
	}
	return out
}

func yamlList(values []string) string {
	var out strings.Builder
	for _, value := range values {
		out.WriteString("  - ")
		out.WriteString(value)
		out.WriteString("\n")
	}
	return strings.TrimRight(out.String(), "\n")
}

func quoteList(values []string) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		out = append(out, `"`+strings.ReplaceAll(value, `"`, `\"`)+`"`)
	}
	return out
}

func shellAssign(name, value string) string {
	return name + "=" + shellQuote(value) + "\n"
}

// nginxPrefixMode only changes the prefix directory, never its contents.
func nginxPrefixMode(path string) string {
	prefix := shellQuote(path)
	return "if [ -L " + prefix + " ]; then echo '[error] Nginx prefix must not be a symlink' >&2; exit 1; fi\n" +
		"mkdir -p -- " + prefix + "\n" +
		"chmod 0755 -- " + prefix + "\n"
}

func nginxInstallOnlyScript(task Task) string {
	configFiles := middlewareTemplateCommands(task, Target{}, "nginx")
	return commonInstallPrefix() + phaseCommand("download", 25, "准备 Tengine 安装包") + `mkdir -p /usr/local /data/wwwlogs /data/www
` + nginxPrefixMode("/usr/local/nginx") + `if [ ! -x /usr/local/nginx/sbin/nginx ]; then
  for required_cmd in gcc make; do
    require_command "$required_cmd"
  done
  if command -v rpm >/dev/null 2>&1; then
    missing_pkg=0
    ` + nginxBuildLibraryPackagesScript() + `for required_pkg in openssl-devel "${nginx_pcre_packages[1]}" "$nginx_zlib_devel"; do
      if ! rpm -q "$required_pkg" >/dev/null 2>&1; then
        echo "[error] required rpm package missing: $required_pkg" >&2
        missing_pkg=1
      fi
    done
    if [ "$missing_pkg" -ne 0 ]; then
      exit 1
    fi
  fi
  cd /usr/local
  download_file tengine-3.1.0.tar.gz \
    http://tengine.taobao.org/download/tengine-3.1.0.tar.gz
  build_dir=tengine-3.1.0-aiops-$(date +%Y%m%d%H%M%S)
  rm -rf "$build_dir"
  mkdir -p "$build_dir"
  tar zxf tengine-3.1.0.tar.gz -C "$build_dir" --strip-components=1
  cd "$build_dir"
  ` + phaseCommand("install", 55, "编译安装 Tengine") + `
  ./configure --prefix=/usr/local/nginx --with-select_module --with-poll_module --with-threads --with-file-aio --with-http_ssl_module --with-http_v2_module --with-http_realip_module --with-http_gunzip_module --with-pcre --with-stream --with-stream=dynamic --add-module=./modules/ngx_http_upstream_check_module
  make
  make install
  cd /usr/local
  rm -rf -- "$build_dir"
else
  echo 'nginx already installed, skip build'
fi
` + nginxPrefixMode("/usr/local/nginx") + `if [ -x /usr/local/nginx/sbin/nginx ]; then
  cp /usr/local/nginx/sbin/nginx /usr/local/bin/nginx
  ` + phaseCommand("configure", 70, "写入 Nginx 配置") + configFiles + `
  /usr/local/bin/nginx -t -c /usr/local/nginx/conf/nginx.conf
else
  echo "[error] /usr/local/nginx/sbin/nginx not found after Tengine source build" >&2
  exit 1
fi
` + systemdDeployControl("nginx", task.Params.StartService, 2) + phaseCommand("complete", 100, "Nginx 部署完成")
}
