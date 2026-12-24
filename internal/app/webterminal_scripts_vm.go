package app

import "strings"

func victoriaMetricsDeployScript(task Task, target Target) string {
	configFiles := middlewareTemplateCommands(task, target, "victoriametrics")
	control := victoriaMetricsDeployControl(task.Params.StartService)
	return commonInstallPrefix() + phaseCommand("download", 25, "准备 VictoriaMetrics 安装包") + `VM_HOME=/usr/local/victoria-metrics
VM_DATA=/data/victoria-metrics
VM_VERSION=v1.146.0
BLACKBOX_VERSION=0.28.0
ALERTMANAGER_VERSION=0.33.1
BLACKBOX_SHA256=caf5d242fb1cf6d5cb678f3f799f22703d4fafea26b03dcbbd7e1f1825e06329
ALERTMANAGER_SHA256=93d802cba6a8d27239d747ce117df7648d326ab67394e32247540b030e9842ba
VM_SERVER_ARCHIVE=victoria-metrics-linux-amd64-${VM_VERSION}.tar.gz
VM_UTILS_ARCHIVE=vmutils-linux-amd64-${VM_VERSION}.tar.gz
BLACKBOX_ARCHIVE=blackbox_exporter-${BLACKBOX_VERSION}.linux-amd64.tar.gz
ALERTMANAGER_ARCHIVE=alertmanager-${ALERTMANAGER_VERSION}.linux-amd64.tar.gz
VM_SERVER_URL="https://github.com/VictoriaMetrics/VictoriaMetrics/releases/download/${VM_VERSION}/${VM_SERVER_ARCHIVE}"
VM_UTILS_URL="https://github.com/VictoriaMetrics/VictoriaMetrics/releases/download/${VM_VERSION}/${VM_UTILS_ARCHIVE}"
BLACKBOX_URL="https://github.com/prometheus/blackbox_exporter/releases/download/v${BLACKBOX_VERSION}/${BLACKBOX_ARCHIVE}"
ALERTMANAGER_URL="https://github.com/prometheus/alertmanager/releases/download/v${ALERTMANAGER_VERSION}/${ALERTMANAGER_ARCHIVE}"
install -d -o root -g root -m 0755 /usr/local "$VM_HOME"
install -d -o root -g root -m 0750 "$VM_DATA" "$VM_DATA/alertmanager"
cd /usr/local
if [ ! -f "$VM_SERVER_ARCHIVE" ]; then
  download_file "$VM_SERVER_ARCHIVE" "$VM_SERVER_URL"
fi
if [ ! -f "$VM_UTILS_ARCHIVE" ]; then
  download_file "$VM_UTILS_ARCHIVE" "$VM_UTILS_URL"
fi
if [ ! -f "$BLACKBOX_ARCHIVE" ]; then
  download_file "$BLACKBOX_ARCHIVE" "$BLACKBOX_URL"
fi
if [ ! -f "$ALERTMANAGER_ARCHIVE" ]; then
  download_file "$ALERTMANAGER_ARCHIVE" "$ALERTMANAGER_URL"
fi
verify_vm_archive() {
  local archive="$1"
  local url="$2"
  if tar tzf "$archive" >/dev/null 2>&1; then return 0; fi
  echo "[warn] invalid or incomplete archive: $archive; downloading again" >&2
  rm -f "$archive" "${archive}.tmp"
  download_file "$archive" "$url"
  if ! tar tzf "$archive" >/dev/null 2>&1; then
    rm -f "$archive"
    echo "[error] archive validation failed after download: $archive" >&2
    exit 1
  fi
}
verify_vm_archive "$VM_SERVER_ARCHIVE" "$VM_SERVER_URL"
verify_vm_archive "$VM_UTILS_ARCHIVE" "$VM_UTILS_URL"
verify_vm_archive "$BLACKBOX_ARCHIVE" "$BLACKBOX_URL"
verify_vm_archive "$ALERTMANAGER_ARCHIVE" "$ALERTMANAGER_URL"
verify_monitoring_checksum() {
  local archive="$1"
  local url="$2"
  local expected="$3"
  if printf '%s  %s\n' "$expected" "$archive" | sha256sum -c - >/dev/null 2>&1; then return 0; fi
  echo "[warn] checksum mismatch: $archive; downloading again" >&2
  rm -f "$archive" "${archive}.tmp"
  download_file "$archive" "$url"
  if ! printf '%s  %s\n' "$expected" "$archive" | sha256sum -c - >/dev/null 2>&1; then
    rm -f "$archive"
    echo "[error] checksum validation failed after download: $archive" >&2
    exit 1
  fi
}
verify_monitoring_checksum "$BLACKBOX_ARCHIVE" "$BLACKBOX_URL" "$BLACKBOX_SHA256"
verify_monitoring_checksum "$ALERTMANAGER_ARCHIVE" "$ALERTMANAGER_URL" "$ALERTMANAGER_SHA256"
if [ ! -x "$VM_HOME/victoria-metrics" ] || [ ! -x "$VM_HOME/vmagent" ] || [ ! -x "$VM_HOME/vmalert" ]; then
  ` + phaseCommand("install", 55, "安装 VictoriaMetrics 二进制") + `
  extract_dir=/usr/local/victoria-metrics-${VM_VERSION}-aiops-$(date +%Y%m%d%H%M%S)
  rm -rf "$extract_dir"
  mkdir -p "$extract_dir"
  tar zxf "$VM_SERVER_ARCHIVE" -C "$extract_dir"
  tar zxf "$VM_UTILS_ARCHIVE" -C "$extract_dir"
  for bin in victoria-metrics vmagent vmalert vmalert-tool vmctl vmbackup vmrestore vmauth; do
    source_bin="$extract_dir/${bin}-prod"
    if [ ! -f "$source_bin" ]; then source_bin="$extract_dir/$bin"; fi
    if [ -f "$source_bin" ]; then
      echo "[install] $(basename "$source_bin") -> $VM_HOME/$bin"
      install -o root -g root -m 0755 "$source_bin" "$VM_HOME/$bin"
    fi
  done
  rm -rf "$extract_dir"
fi
if [ ! -x "$VM_HOME/blackbox_exporter" ]; then
  ` + phaseCommand("install", 60, "安装 blackbox_exporter") + `
  extract_dir=/usr/local/blackbox-exporter-${BLACKBOX_VERSION}-aiops-$(date +%Y%m%d%H%M%S)
  rm -rf "$extract_dir"
  mkdir -p "$extract_dir"
  tar zxf "$BLACKBOX_ARCHIVE" -C "$extract_dir"
  install -o root -g root -m 0755 "$extract_dir/blackbox_exporter-${BLACKBOX_VERSION}.linux-amd64/blackbox_exporter" "$VM_HOME/blackbox_exporter"
  rm -rf "$extract_dir"
fi
if [ ! -x "$VM_HOME/alertmanager" ] || [ ! -x "$VM_HOME/amtool" ]; then
  ` + phaseCommand("install", 65, "安装 Alertmanager") + `
  extract_dir=/usr/local/alertmanager-${ALERTMANAGER_VERSION}-aiops-$(date +%Y%m%d%H%M%S)
  rm -rf "$extract_dir"
  mkdir -p "$extract_dir"
  tar zxf "$ALERTMANAGER_ARCHIVE" -C "$extract_dir"
  for bin in alertmanager amtool; do
    install -o root -g root -m 0755 "$extract_dir/alertmanager-${ALERTMANAGER_VERSION}.linux-amd64/$bin" "$VM_HOME/$bin"
  done
  rm -rf "$extract_dir"
fi
for bin in victoria-metrics vmagent vmalert blackbox_exporter alertmanager amtool; do
  if [ ! -x "$VM_HOME/$bin" ]; then echo "[error] missing monitoring binary: $VM_HOME/$bin" >&2; exit 1; fi
done
` + phaseCommand("configure", 70, "写入 VictoriaMetrics 配置") + configFiles + `
chown -R root:root "$VM_HOME"
chown -R root:root "$VM_DATA"
"$VM_HOME/vmagent" -promscrape.config="$VM_HOME/agent.yaml" -promscrape.config.dryRun -loggerLevel=ERROR
"$VM_HOME/vmalert" -rule="$VM_HOME/alert.rules" -dryRun -loggerLevel=ERROR
"$VM_HOME/blackbox_exporter" --config.file="$VM_HOME/blackbox.yml" --config.check
"$VM_HOME/amtool" check-config "$VM_HOME/alertmanager.yml"
"$VM_HOME/victoria-metrics" --version || true
"$VM_HOME/vmagent" --version || true
"$VM_HOME/vmalert" --version || true
"$VM_HOME/blackbox_exporter" --version || true
"$VM_HOME/alertmanager" --version || true
` + control + phaseCommand("complete", 100, "VictoriaMetrics 部署完成")
}

func victoriaMetricsDeployControl(start bool) string {
	if !start {
		return "systemctl daemon-reload\necho '[info] victoria-metrics installed; start_service=false, skip systemctl enable --now'\n"
	}
	return phaseCommand("start", 85, "启动 VictoriaMetrics 服务组") + systemdServiceWaitFunction() + `systemctl daemon-reload
systemctl reset-failed victoria-metrics alertmanager blackbox-exporter vmagent vmalert || true
systemctl enable victoria-metrics alertmanager blackbox-exporter vmagent vmalert
systemctl restart victoria-metrics
wait_for_aiops_service victoria-metrics 30
systemctl restart alertmanager blackbox-exporter
wait_for_aiops_service alertmanager 60
wait_for_aiops_service blackbox-exporter 30
systemctl restart vmagent vmalert
wait_for_aiops_service vmagent 30
wait_for_aiops_service vmalert 60
wait_for_aiops_http http://127.0.0.1:8428/health 30 victoria-metrics
wait_for_aiops_http http://127.0.0.1:9093/-/ready 60 alertmanager
wait_for_aiops_http http://127.0.0.1:9115/-/healthy 30 blackbox-exporter
wait_for_aiops_http http://127.0.0.1:8429/metrics 30 vmagent
wait_for_aiops_http http://127.0.0.1:8880/metrics 30 vmalert
` + phaseCommand("health_check", 95, "VictoriaMetrics 服务组检查通过")
}

func systemdServiceWaitFunction() string {
	return `wait_for_aiops_service() {
  local service="$1"
  local timeout_seconds="$2"
  local elapsed=0
  local state=""
  while [ "$elapsed" -lt "$timeout_seconds" ]; do
    state=$(systemctl is-active "$service" 2>/dev/null || true)
    if [ "$state" = "active" ]; then
      echo "[ok] $service is active"
      return 0
    fi
    sleep 2
    elapsed=$((elapsed + 2))
  done
  echo "[error] $service did not become active within ${timeout_seconds}s; state=${state:-unknown}" >&2
  systemctl status "$service" --no-pager -l 2>&1 | tail -n 60 || true
  journalctl -u "$service" --no-pager -n 100 2>&1 || true
  return 1
}
wait_for_aiops_http() {
  local url="$1"
  local timeout_seconds="$2"
  local service="$3"
  local elapsed=0
  while [ "$elapsed" -lt "$timeout_seconds" ]; do
    if curl -fsS --connect-timeout 2 --max-time 5 "$url" >/dev/null; then
      echo "[ok] endpoint is ready: $url"
      return 0
    fi
    sleep 2
    elapsed=$((elapsed + 2))
  done
  echo "[error] endpoint did not become ready within ${timeout_seconds}s: $url" >&2
  systemctl status "$service" --no-pager -l 2>&1 | tail -n 60 || true
  journalctl -u "$service" --no-pager -n 100 2>&1 || true
  return 1
}
`
}

func victoriaMetricsStatusCommand() string {
	return strings.Join([]string{
		"systemctl status victoria-metrics alertmanager blackbox-exporter vmagent vmalert --no-pager || true",
		"ss -lntp | grep -E ':(8428|8429|8880|9093|9115)[[:space:]]' || true",
		"curl -fsS http://127.0.0.1:8428/health || true",
		"curl -fsS http://127.0.0.1:9093/-/ready || true",
		"curl -fsS http://127.0.0.1:9115/-/healthy || true",
		"echo '[discovery] Consul scrape status'",
		"curl -fsSG --max-time 10 --data-urlencode 'query=up{job=\"consul\"}' http://127.0.0.1:8428/api/v1/query || true",
		"echo '[discovery] Consul business TCP target count'",
		"curl -fsSG --max-time 10 --data-urlencode 'query=count(probe_success{job=\"blackbox-tcp-consul\"})' http://127.0.0.1:8428/api/v1/query || true",
		"ps -eo pid,ppid,user,lstart,cmd --cols 240 | grep -E '[v]ictoria-metrics|[v]magent|[v]malert|[a]lertmanager|[b]lackbox_exporter' || true",
	}, "\n")
}

func victoriaMetricsTestAlertScript(target Target) string {
	return `set -euo pipefail
ALERTMANAGER_URL=http://127.0.0.1:9093
TARGET_IP=` + shellQuote(target.TargetIP) + `
printf '%s\n' '__AIOPS_PHASE__|preflight|10|检查 Alertmanager'
command -v curl >/dev/null 2>&1 || { echo '[error] curl is required' >&2; exit 1; }
curl -fsS --max-time 10 "$ALERTMANAGER_URL/-/ready" >/dev/null

metric_sum() {
  local metric_name="$1"
  curl -fsS --max-time 10 "$ALERTMANAGER_URL/metrics" | awk -v metric_name="$metric_name" '
    index($0, metric_name "{") == 1 && index($0, "integration=\"webhook\"") > 0 { sum += $NF }
    END { printf "%.0f\n", sum + 0 }
  '
}

build_payload() {
  local ends_at="$1"
  printf '[{"labels":{"alertname":"AIOPSWeComTest","severity":"warning","instance":"%s","job":"aiops-web-console","test_id":"%s"},"annotations":{"summary":"AIOps 企业微信告警链路测试","description":"这是由 AIOps Web 控制台发起的测试告警，无需处理。"},"startsAt":"%s","endsAt":"%s","generatorURL":"http://127.0.0.1:8880"}]' \
    "$TARGET_IP" "$test_id" "$started_at" "$ends_at"
}

before_total=$(metric_sum alertmanager_notifications_total)
before_failed=$(metric_sum alertmanager_notifications_failed_total)
test_id="aiops-$(date -u +%Y%m%dT%H%M%SZ)-$$"
started_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)
ends_at=$(date -u -d '+10 minutes' +%Y-%m-%dT%H:%M:%SZ)
payload=$(build_payload "$ends_at")

printf '%s\n' '__AIOPS_PHASE__|submit|25|提交测试告警'
curl -fsS --max-time 10 \
  -H 'Content-Type: application/json' \
  -X POST \
  --data-binary "$payload" \
  "$ALERTMANAGER_URL/api/v2/alerts" >/dev/null

accepted=0
for attempt in $(seq 1 12); do
  active_alerts=$(curl -fsS --max-time 10 "$ALERTMANAGER_URL/api/v2/alerts")
  if printf '%s' "$active_alerts" | grep -Fq "$test_id"; then
    accepted=1
    break
  fi
  sleep 2
done
if [ "$accepted" -ne 1 ]; then
  echo '[error] Alertmanager did not retain the test alert' >&2
  exit 1
fi

printf '%s\n' '__AIOPS_PHASE__|notify|45|等待企业微信通知'
notified=0
for attempt in $(seq 1 18); do
  sleep 5
  current_total=$(metric_sum alertmanager_notifications_total)
  current_failed=$(metric_sum alertmanager_notifications_failed_total)
  if [ "$current_failed" -gt "$before_failed" ]; then
    echo '[error] Alertmanager webhook notification failed' >&2
    exit 1
  fi
  if [ "$current_total" -gt "$before_total" ]; then
    notified=1
    break
  fi
done
if [ "$notified" -ne 1 ]; then
  echo '[error] no Enterprise WeChat webhook delivery attempt was observed within 90 seconds' >&2
  exit 1
fi

printf '%s\n' '__AIOPS_PHASE__|resolve|90|恢复测试告警'
resolved_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)
payload=$(build_payload "$resolved_at")
curl -fsS --max-time 10 \
  -H 'Content-Type: application/json' \
  -X POST \
  --data-binary "$payload" \
  "$ALERTMANAGER_URL/api/v2/alerts" >/dev/null

echo '[ok] Alertmanager accepted the test alert, delivered the webhook request, and marked the alert resolved'
printf '%s\n' '__AIOPS_PHASE__|complete|100|企业微信测试告警已发送并恢复'
`
}

func victoriaMetricsTestConsulDiscoveryScript(target Target) string {
	return `set -euo pipefail
CONSUL_URL=http://127.0.0.1:8500
VICTORIA_URL=http://127.0.0.1:8428
BLACKBOX_URL=http://127.0.0.1:9115
TARGET_IP=` + shellQuote(target.TargetIP) + `
TEST_ID=aiops-blackbox-discovery-test

cleanup() {
  curl -fsS --max-time 10 -X PUT "$CONSUL_URL/v1/agent/service/deregister/$TEST_ID" >/dev/null 2>&1 || true
}
trap cleanup EXIT

printf '%s\n' '__AIOPS_PHASE__|preflight|10|检查 Consul 与监控组件'
curl -fsS --max-time 10 "$CONSUL_URL/v1/status/leader" | grep -Eq '"[^" ]+"'
curl -fsS --max-time 10 "$VICTORIA_URL/health" >/dev/null
curl -fsS --max-time 10 "$BLACKBOX_URL/-/healthy" >/dev/null
cleanup

payload=$(printf '{"ID":"%s","Name":"aiops-blackbox-discovery-test","Address":"%s","Port":8500,"Tags":["blackbox_tcp"],"Meta":{"purpose":"temporary-aiops-discovery-test"}}' "$TEST_ID" "$TARGET_IP")
printf '%s\n' '__AIOPS_PHASE__|register|25|注册临时业务端口'
curl -fsS --max-time 10 \
  -H 'Content-Type: application/json' \
  -X PUT \
  --data-binary "$payload" \
  "$CONSUL_URL/v1/agent/service/register" >/dev/null
curl -fsS --max-time 10 "$CONSUL_URL/v1/agent/service/$TEST_ID" | grep -Fq "$TEST_ID"

printf '%s\n' '__AIOPS_PHASE__|discover|45|等待 vmagent 动态发现与 blackbox TCP 探测'
query='probe_success{job="blackbox-tcp-consul",service_id="aiops-blackbox-discovery-test"}'
discovered=0
for attempt in $(seq 1 75); do
  result=$(curl -fsSG --max-time 10 --data-urlencode "query=$query" "$VICTORIA_URL/api/v1/query")
  if printf '%s' "$result" | grep -Fq '"service_id":"aiops-blackbox-discovery-test"' && printf '%s' "$result" | grep -Eq '"value":\[[^]]*,"1"\]'; then
    discovered=1
    break
  fi
  sleep 2
done
if [ "$discovered" -ne 1 ]; then
  echo '[error] Consul target was not discovered as a successful blackbox TCP probe within 150 seconds' >&2
  exit 1
fi

printf '%s\n' '__AIOPS_PHASE__|cleanup|90|注销临时业务端口'
cleanup
trap - EXIT
echo '[ok] Consul registration, vmagent discovery, blackbox TCP probing, and VictoriaMetrics storage are working'
printf '%s\n' '__AIOPS_PHASE__|complete|100|Consul 动态端口发现链路测试通过'
`
}

func victoriaMetricsTestPortAlertScript(target Target) string {
	return `set -euo pipefail
CONSUL_URL=http://127.0.0.1:8500
VICTORIA_URL=http://127.0.0.1:8428
VMALERT_URL=http://127.0.0.1:8880
ALERTMANAGER_URL=http://127.0.0.1:9093
TARGET_IP=` + shellQuote(target.TargetIP) + `
TEST_ID=aiops-port-alert-test-$$
TEST_PORT=$((40000 + (RANDOM % 20000)))

while ss -lnt 2>/dev/null | awk '{print $4}' | grep -Eq ":${TEST_PORT}$"; do
  TEST_PORT=$((TEST_PORT + 1))
  if [ "${TEST_PORT}" -gt 59999 ]; then
    echo '[error] no unused test port is available' >&2
    exit 1
  fi
done

cleanup() {
  curl -fsS --max-time 10 -X PUT "$CONSUL_URL/v1/agent/service/deregister/${TEST_ID}" >/dev/null 2>&1 || true
}
trap cleanup EXIT

printf '%s\n' '__AIOPS_PHASE__|preflight|10|检查 Consul、vmalert 和 Alertmanager'
curl -fsS --max-time 10 "$CONSUL_URL/v1/status/leader" | grep -Eq '"[^" ]+"'
curl -fsS --max-time 10 "$VICTORIA_URL/health" >/dev/null
curl -fsS --max-time 10 "$VMALERT_URL/metrics" >/dev/null
curl -fsS --max-time 10 "$ALERTMANAGER_URL/-/ready" >/dev/null

before_total=$(curl -fsS --max-time 10 "$ALERTMANAGER_URL/metrics" | awk '
  index($0, "alertmanager_notifications_total{") == 1 && index($0, "integration=\"webhook\"") > 0 { sum += $NF }
  END { printf "%.0f\n", sum + 0 }
')

cleanup
payload=$(printf '{"ID":"%s","Name":"aiops-port-alert-test","Address":"%s","Port":%s,"Tags":["blackbox_tcp"],"Meta":{"purpose":"temporary-aiops-port-alert-test"}}' "${TEST_ID}" "${TARGET_IP}" "${TEST_PORT}")
printf '%s\n' '__AIOPS_PHASE__|register|20|注册临时故障端口'
curl -fsS --max-time 10 -H 'Content-Type: application/json' -X PUT --data-binary "$payload" "$CONSUL_URL/v1/agent/service/register" >/dev/null

query='probe_success{job="blackbox-tcp-consul",service_id="'"${TEST_ID}"'"}'
printf '%s\n' '__AIOPS_PHASE__|probe|35|等待黑盒探测返回端口故障'
probe_failed=0
for attempt in $(seq 1 90); do
  probe_json=$(curl -fsSG --max-time 10 --data-urlencode "query=$query" "$VICTORIA_URL/api/v1/query" || true)
  if printf '%s' "$probe_json" | grep -Eq '"value":\[[^]]*,"0([.]0*)?"\]'; then
    probe_failed=1
    break
  fi
  if [ $((attempt % 10)) -eq 0 ]; then
    printf '%s\n' "[test] still waiting for failed probe attempt=${attempt}/90"
  fi
  sleep 2
done
if [ "$probe_failed" -ne 1 ]; then
  echo '[error] blackbox probe did not report the temporary port as down' >&2
  exit 1
fi

printf '%s\n' '__AIOPS_PHASE__|labels|45|校验 Consul 标签到告警标签的映射'
for expected_label in '"service":"aiops-port-alert-test"' '"service_id":"'"$TEST_ID"'"' '"ip":"'"$TARGET_IP"'"' '"port":"'"$TEST_PORT"'"' '"svc":"'"$TEST_ID"'"'; do
  if ! printf '%s' "$probe_json" | grep -Fq "$expected_label"; then
    echo "[error] Consul label mapping is missing: $expected_label" >&2
    exit 1
  fi
done

printf '%s\n' '__AIOPS_PHASE__|alert|60|等待 vmalert 和 Alertmanager 触发告警'
alerted=0
for attempt in $(seq 1 90); do
  vmalert_alerts=$(curl -fsS --max-time 10 "$VMALERT_URL/api/v1/alerts" || true)
  alertmanager_alerts=$(curl -fsS --max-time 10 "$ALERTMANAGER_URL/api/v2/alerts?active=true&silenced=false&inhibited=false" || true)
  all_alerts=$vmalert_alerts$alertmanager_alerts
  if printf '%s' "$all_alerts" | grep -Fq "${TEST_ID}" &&
    printf '%s' "$all_alerts" | grep -Fq 'BusinessPortDown' &&
    printf '%s' "$all_alerts" | grep -Fq 'Port Alert'; then
    alerted=1
    break
  fi
  if [ $((attempt % 10)) -eq 0 ]; then
    printf '%s\n' "[test] still waiting for alert evaluation attempt=${attempt}/90"
  fi
  sleep 2
done
if [ "$alerted" -ne 1 ]; then
  echo '[error] BusinessPortDown and custom Port Alert were not both observed' >&2
  exit 1
fi

printf '%s\n' '__AIOPS_PHASE__|notify|85|确认企业微信通知链路'
notified=0
for attempt in $(seq 1 35); do
  current_total=$(curl -fsS --max-time 10 "$ALERTMANAGER_URL/metrics" | awk '
    index($0, "alertmanager_notifications_total{") == 1 && index($0, "integration=\"webhook\"") > 0 { sum += $NF }
    END { printf "%.0f\n", sum + 0 }
  ')
  if [ "$current_total" -gt "$before_total" ]; then
    notified=1
    break
  fi
  if [ $((attempt % 5)) -eq 0 ]; then
    printf '%s\n' "[test] still waiting for webhook notification attempt=${attempt}/35"
  fi
  sleep 2
done
if [ "$notified" -ne 1 ]; then
  echo '[error] Alertmanager did not record a webhook notification for the port alert' >&2
  exit 1
fi

printf '%s\n' '__AIOPS_PHASE__|cleanup|95|注销临时故障端口'
cleanup
trap - EXIT
echo "[ok] temporary port ${TARGET_IP}:${TEST_PORT} produced BusinessPortDown and custom Port Alert, and webhook delivery was recorded"
printf '%s\n' '__AIOPS_PHASE__|complete|100|端口故障告警链路测试通过'
`
}

func victoriaMetricsInspectScript() string {
	return `set -euo pipefail
BASE=/usr/local/victoria-metrics
echo "[inspect] host"
hostname || true
id || true
uname -a || true
echo "[inspect] base"
if [ ! -e "$BASE" ]; then
  echo "[missing] $BASE"
  exit 0
fi
stat "$BASE" || true
echo "[inspect] top-level and depth-2 entries"
find "$BASE" -maxdepth 2 -mindepth 1 -printf '%y|%m|%u|%g|%s|%TY-%Tm-%Td %TH:%TM|%p\n' 2>/dev/null | sort | head -200
echo "[inspect] executable files"
find "$BASE" -maxdepth 4 -type f -perm /111 -printf '%m|%s|%p\n' 2>/dev/null | sort | head -100
echo "[inspect] likely config files"
find "$BASE" -maxdepth 4 -type f \( -name '*.yml' -o -name '*.yaml' -o -name '*.rules' -o -name '*.conf' -o -name '*.flags' -o -name '*.env' -o -name '*.service' \) -printf '%s|%p\n' 2>/dev/null | sort -n | head -80
echo "[inspect] small config excerpts redacted"
while IFS='|' read -r size path; do
  [ -n "${path:-}" ] || continue
  if [ "$size" -le 65536 ] 2>/dev/null; then
    echo "--- $path"
    sed -n '1,160p' "$path" 2>/dev/null | sed -E 's/((password|passwd|secret|token|key)[^:= ]*[[:space:]]*[:=][[:space:]]*).*/\1<redacted>/Ig'
  else
    echo "--- $path skipped size=$size"
  fi
done < <(find "$BASE" -maxdepth 4 -type f \( -name '*.yml' -o -name '*.yaml' -o -name '*.rules' -o -name '*.conf' -o -name '*.flags' -o -name '*.env' -o -name '*.service' \) -printf '%s|%p\n' 2>/dev/null | sort -n | head -20)
echo "[inspect] systemd units"
for service in victoria-metrics victoriametrics alertmanager blackbox-exporter vmagent vmalert; do
  echo "--- systemctl status $service"
  systemctl status "$service" --no-pager 2>&1 | sed -n '1,80p' || true
  echo "--- systemctl cat $service"
  systemctl cat "$service" --no-pager 2>&1 | sed -n '1,160p' | sed -E 's/((password|passwd|secret|token|key)[^:= ]*[[:space:]]*[:=][[:space:]]*).*/\1<redacted>/Ig' || true
done
echo "[inspect] processes"
ps -eo pid,ppid,user,lstart,cmd --cols 240 2>/dev/null | grep -E '[v]ictoria|[v]magent|[v]malert|[v]minsert|[v]mselect|[v]mstorage|[a]lertmanager|[b]lackbox_exporter' || true
echo "[inspect] proc cmdline"
for pid in $(pgrep -f 'victoria-metrics|vmagent|vmalert|vminsert|vmselect|vmstorage|alertmanager|blackbox_exporter' 2>/dev/null || true); do
  [ -r "/proc/$pid/cmdline" ] || continue
  printf '%s|' "$pid"
  tr '\0' ' ' < "/proc/$pid/cmdline" | sed -E 's/((password|passwd|secret|token|key)[^:= ]*[[:space:]]*[:=][[:space:]]*).*/\1<redacted>/Ig'
  printf '\n'
done
echo "[inspect] listening ports"
ss -lntp 2>/dev/null | grep -E ':(8427|8428|8429|8430|8480|8481|8482|8880|9093|9115)[[:space:]]' || true
echo "[inspect] disk"
df -h "$BASE" /data 2>/dev/null | sort -u || true
`
}
