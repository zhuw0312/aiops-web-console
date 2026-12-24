package app

import (
	"fmt"
	"net"
	"strings"
)

const kafkaVersion = "3.9.2"
const kafkaArchive = "kafka_2.13-" + kafkaVersion + ".tgz"
const kafkaDefaultURL = "https://packages.example.com/" + kafkaArchive
const kafkaManagedExecStart = "/usr/local/kafka/bin/kafka-server-start.sh /usr/local/kafka/config/"
const kafkaInstallMarker = "/usr/local/kafka/.aiops-managed-install"

type kafkaHostLayout struct {
	unitFiles []string
	marker    string
	owned     []string
}

func consoleKafkaLayout() kafkaHostLayout {
	return kafkaHostLayout{
		unitFiles: []string{"/etc/systemd/system/kafka.service", "/usr/lib/systemd/system/kafka.service", "/lib/systemd/system/kafka.service"},
		marker:    kafkaInstallMarker,
		owned:     []string{"/usr/local/kafka", "/data/kafka", "/data/kafka-logs"},
	}
}

func kafkaZooKeeperConnect(targets []Target) string {
	return strings.Join(appendPort(targetIPs(targets), "2181"), ",")
}

func validateKafkaTargets(targets []Target) error {
	if len(targets) != 3 {
		return fmt.Errorf("Kafka requires exactly three hosts running the same ZooKeeper cluster")
	}
	seen := make(map[string]bool)
	for _, target := range targets {
		ip := net.ParseIP(target.TargetIP)
		if ip == nil || ip.To4() == nil || ip.String() != target.TargetIP || !ip.IsGlobalUnicast() || seen[ip.String()] {
			return fmt.Errorf("Kafka requires distinct, non-loopback IPv4 hosts: %s", target.TargetIP)
		}
		seen[ip.String()] = true
	}
	return nil
}

func shellQuotedList(values []string) string {
	quoted := make([]string, 0, len(values))
	for _, value := range values {
		quoted = append(quoted, shellQuote(value))
	}
	return strings.Join(quoted, " ")
}

// Only an installation this console made may be reused or changed; anything
// else present on the host is foreign and must never be overwritten.
func kafkaOwnershipCheck(layout kafkaHostLayout) string {
	paths := append(append([]string{}, layout.unitFiles...), layout.owned...)
	return `kafka_ownership=absent
kafka_present_path=''
for path in ` + shellQuotedList(paths) + `; do
  if [ -e "$path" ] || [ -L "$path" ]; then
    kafka_present_path="$path"
  fi
done
if command -v systemctl >/dev/null 2>&1 && systemctl cat kafka.service >/dev/null 2>&1; then
  kafka_present_path="${kafka_present_path:-kafka.service}"
fi
if [ -n "$kafka_present_path" ]; then
  kafka_ownership=foreign
  if [ -f ` + shellQuote(layout.marker) + ` ]; then
    kafka_ownership=ours
  fi
  for unit in ` + shellQuotedList(layout.unitFiles) + `; do
    if [ -f "$unit" ] && grep -Fq -- ` + shellQuote(kafkaManagedExecStart) + ` "$unit"; then
      kafka_ownership=ours
    fi
  done
fi
`
}

// kafkaPreflightScript checks the same hosts used by the deployment without
// installing packages, starting services, or changing existing files.
func kafkaPreflightScript(targets []Target) string {
	return kafkaPreflightScriptForLayout(targets, consoleKafkaLayout())
}

func kafkaPreflightScriptForPaths(targets []Target, paths []string) string {
	return kafkaPreflightScriptForLayout(targets, kafkaHostLayout{marker: "/dev/null/aiops-kafka-marker", owned: paths})
}

func kafkaPreflightScriptForLayout(targets []Target, layout kafkaHostLayout) string {
	peers := make([]string, 0, len(targets))
	for _, target := range targets {
		peers = append(peers, shellQuote(target.TargetIP))
	}
	return `set -euo pipefail
failed=0
echo '[preflight] Kafka host requirements'
for required_cmd in id bash curl tar gzip timeout systemctl install base64 readlink sed flock ss; do
  if ! command -v "$required_cmd" >/dev/null 2>&1; then
    echo "[error] required command missing: $required_cmd" >&2
    failed=1
  fi
done
if command -v id >/dev/null 2>&1 && [ "$(id -u)" -ne 0 ]; then
  echo '[error] Kafka installation requires root' >&2
  failed=1
fi
` + kafkaOwnershipCheck(layout) + `case "$kafka_ownership" in
  ours)
    echo '[info] Kafka on this host was installed by this console; deployment keeps it and only checks the service'
    ;;
  foreign)
    printf '[error] existing Kafka installation or data at %s; it was not installed by this console\n' "$kafka_present_path" >&2
    failed=1
    ;;
esac
if command -v ss >/dev/null 2>&1; then
  if ! listeners=$(ss -H -lnt 'sport = :9092' 2>&1); then
    echo '[error] unable to check TCP 9092 listeners' >&2
    failed=1
  elif [ -n "$listeners" ]; then
    if [ "$kafka_ownership" = ours ]; then
      echo '[info] TCP 9092 is used by the Kafka broker installed by this console'
    else
      echo '[error] TCP 9092 is already in use' >&2
      failed=1
    fi
  else
    echo '[ok] TCP 9092 is available'
  fi
fi
if command -v timeout >/dev/null 2>&1 && command -v bash >/dev/null 2>&1; then
  for peer in ` + strings.Join(peers, " ") + `; do
    if timeout 5 bash -c 'exec 3<>/dev/tcp/"$1"/2181' _ "$peer" >/dev/null 2>&1; then
      printf '[ok] ZooKeeper TCP %s:2181 is reachable\n' "$peer"
    else
      printf '[error] ZooKeeper TCP %s:2181 is unreachable\n' "$peer" >&2
      failed=1
    fi
  done
fi
echo '[info] TCP reachability does not establish ZooKeeper quorum or ensemble identity'
exit "$failed"
`
}

func kafkaDeployScript(task Task, target Target) string {
	configFiles := middlewareTemplateCommands(task, target, "kafka")
	return installDownloadPrelude() + shellAssign("KAFKA_ZK_HOST", target.TargetIP) + `require_command timeout
require_command systemctl
require_command install
require_command base64
require_command readlink
require_command sed
require_command flock
exec 9>/run/lock/aiops-kafka-install.lock
if ! flock -n 9; then
  echo '[error] another Kafka installation is active on this host' >&2
  exit 1
fi
if ! timeout 5 bash -c ': > /dev/tcp/"$1"/2181' _ "$KAFKA_ZK_HOST"; then
  echo '[error] ZooKeeper on the selected Kafka host is not reachable on TCP 2181' >&2
  exit 1
fi
` + kafkaOwnershipCheck(consoleKafkaLayout()) + `if [ "$kafka_ownership" = foreign ]; then
  printf '[error] existing Kafka installation or data at %s; it was not installed by this console, refusing to overwrite it\n' "$kafka_present_path" >&2
  exit 1
fi
cd /usr/local
` + javaRuntimeCheck("/usr/local/jdk-17.0.21.1", 17) + `if [ -z "$selected_java_home" ]; then
  download_file jdk-17.0.21.1_linux-x64_bin.tar.gz ` + kafkaDownloadURLs(task, "jdk17") + `
  tar zxf jdk-17.0.21.1_linux-x64_bin.tar.gz -C /usr/local
  selected_java_home=/usr/local/jdk-17.0.21.1
fi
` + javaServiceEnvironment("kafka") + `if [ "$kafka_ownership" = ours ]; then
  echo '[info] Kafka on this host was already installed by this console; keeping the existing installation and data'
else
` + phaseCommand("download", 25, "下载 Kafka 安装包") +
		"download_file " + kafkaArchive + " " + kafkaDownloadURLs(task, "kafka") + "\n" + `stage=$(mktemp -d /usr/local/.aiops-kafka.XXXXXX)
trap 'rm -rf -- "$stage"' EXIT
printf '%s\n' 'installing' > "$stage/` + strings.TrimPrefix(kafkaInstallMarker, "/usr/local/kafka/") + `"
tar zxf ` + kafkaArchive + ` -C "$stage" --strip-components=1 --no-same-owner
test -x "$stage/bin/kafka-server-start.sh"
if [ ! -f "$stage/libs/kafka-server-` + kafkaVersion + `.jar" ]; then
  echo '[error] Kafka archive does not contain the expected ` + kafkaVersion + ` server jar' >&2
  exit 1
fi
chmod 0755 "$stage"
install -d -o root -g root -m 0755 /data/kafka /data/kafka/logs /data/kafka-logs
mv -T "$stage" /usr/local/kafka
trap - EXIT
fi
` + configFiles + kafkaStartCommand(task.Params.StartService, target.TargetIP)
}

func kafkaDownloadURLs(task Task, key string) string {
	urls := task.Params.PackageURLs[key]
	if len(urls) == 0 {
		urls = defaultPackageURLs()[key]
	}
	trimmed := make([]string, 0, len(urls))
	for _, url := range urls {
		trimmed = append(trimmed, strings.TrimSpace(url))
	}
	return shellQuotedList(trimmed)
}

func kafkaStartCommand(start bool, ip string) string {
	if !start {
		return "systemctl daemon-reload\necho '[ok] Kafka installed without starting'\n"
	}
	return phaseCommand("start", 85, "启动 Kafka") + `systemctl daemon-reload
systemctl enable --now kafka
for attempt in {1..12}; do
  if systemctl is-active --quiet kafka && timeout 5 /usr/local/kafka/bin/kafka-broker-api-versions.sh --bootstrap-server ` + shellQuote(ip+":9092") + ` >/dev/null 2>&1; then
    echo '[ok] local Kafka broker responds'
    exit 0
  fi
  sleep 3
done
echo '[error] Kafka broker did not become ready' >&2
journalctl -u kafka -n 30 --no-pager >&2 || true
exit 1
`
}

func kafkaStatusCommand() string {
	return "systemctl status kafka --no-pager -l || true; ss -lntp | grep -E ':9092\\s' || true"
}

func kafkaInspectScript() string {
	return `set -euo pipefail
echo '[inspect] Kafka installation status'
` + kafkaOwnershipCheck(consoleKafkaLayout()) + `printf 'ownership=%s\n' "$kafka_ownership"
if [ -n "$kafka_present_path" ]; then
  printf 'present_path=%s\n' "$kafka_present_path"
fi
if [ -f /usr/local/kafka/libs/kafka-server-` + kafkaVersion + `.jar ]; then
  echo 'version=` + kafkaVersion + `'
else
  ls /usr/local/kafka/libs/kafka-server-*.jar 2>/dev/null || echo 'version=absent'
fi
if [ -f /usr/local/kafka/config/server.properties ]; then
  grep -E '^(broker\.id|listeners|advertised\.listeners|zookeeper\.connect|log\.dirs)=' /usr/local/kafka/config/server.properties || true
else
  echo 'server.properties=absent'
fi
if [ -d /data/kafka-logs ]; then
  du -sh /data/kafka-logs 2>/dev/null || true
else
  echo 'data_dir=absent'
fi
systemctl status kafka --no-pager -l 2>&1 | head -n 25 || true
ss -lntp 2>/dev/null | grep -E ':9092\s' || echo 'port_9092=not_listening'
`
}

func kafkaServiceActionScript(action, ip string) string {
	script := `set -euo pipefail
if [ "$(id -u)" -ne 0 ]; then
  echo '[error] must run as root' >&2
  exit 1
fi
` + kafkaOwnershipCheck(consoleKafkaLayout()) + `if [ "$kafka_ownership" != ours ]; then
  echo '[error] Kafka on this host is not managed by this console; refusing service action' >&2
  exit 1
fi
`
	switch action {
	case "stop":
		return script + "systemctl stop kafka\necho '[ok] Kafka stopped'\n"
	case "start", "restart":
		return script + "systemctl " + action + ` kafka
for attempt in {1..12}; do
  if systemctl is-active --quiet kafka && timeout 5 /usr/local/kafka/bin/kafka-broker-api-versions.sh --bootstrap-server ` + shellQuote(ip+":9092") + ` >/dev/null 2>&1; then
    echo '[ok] Kafka service is active and broker responds'
    exit 0
  fi
  sleep 3
done
echo '[error] Kafka broker did not become ready' >&2
journalctl -u kafka -n 30 --no-pager >&2 || true
exit 1
`
	default:
		return script + "echo '[error] unsupported Kafka service action' >&2\nexit 1\n"
	}
}
