package app

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

type WebTerminalExecutor struct {
	mu          sync.RWMutex
	cfg         Config
	jumpserver  *JumpServerClient
	client      *http.Client
	sessionAuth bool
}

type terminalMessage struct {
	ID   string `json:"id"`
	Type string `json:"type"`
	Data string `json:"data"`
	Err  string `json:"err"`
}

type webTerminalActionSpec struct {
	Command string
	Timeout time.Duration
	Managed bool
}

func clonePackageURLs(values map[string][]string) map[string][]string {
	result := make(map[string][]string, len(values))
	for key, urls := range values {
		result[key] = append([]string(nil), urls...)
	}
	return result
}

func renderPackageURLs(script string, configured map[string][]string) string {
	defaults := defaultPackageURLs()
	for key, original := range defaults {
		values := configured[key]
		if len(values) == 0 {
			values = original
		}
		replacement := strings.Join(values, " \\\n    ")
		if len(original) > 1 {
			script = strings.ReplaceAll(script, strings.Join(original, " \\\n    "), replacement)
		} else {
			script = strings.ReplaceAll(script, original[0], replacement)
		}
	}
	return script
}

func NewWebTerminalExecutor(cfg Config, jumpserver *JumpServerClient) (*WebTerminalExecutor, error) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	executor := &WebTerminalExecutor{
		cfg:        cfg,
		jumpserver: jumpserver,
		client:     &http.Client{Jar: jar, Timeout: 30 * time.Second},
	}
	if jumpserver != nil && jumpserver.sessionAuth {
		executor.sessionAuth = true
		executor.client = jumpserver.client
	}
	if cfg.JumpServerWebCookie != "" {
		executor.setCookieHeader(cfg.JumpServerWebCookie)
	}
	return executor, nil
}

func (e *WebTerminalExecutor) Run(task Task, target Target) (string, string, int, error) {
	return e.RunWithProgress(task, target, nil)
}

func (e *WebTerminalExecutor) RunWithProgress(task Task, target Target, onProgress func(string)) (string, string, int, error) {
	return e.RunWithProgressContext(context.Background(), task, target, onProgress)
}

func (e *WebTerminalExecutor) RunWithProgressContext(ctx context.Context, task Task, target Target, onProgress func(string)) (string, string, int, error) {
	if net.ParseIP(target.TargetIP) == nil {
		return "", "", 2, errors.New("target_ip is invalid")
	}
	if e.sessionAuth {
		if _, err := e.jumpserver.Profile(); err != nil {
			return "", "", 2, err
		}
	} else {
		e.mu.Lock()
		err := e.prepareWebSessionLocked()
		e.mu.Unlock()
		if err != nil {
			return "", "", 2, err
		}
	}
	e.mu.RLock()
	defer e.mu.RUnlock()

	taskID := task.ID + "-" + target.TargetIP
	spec, err := webTerminalAction(task, target, taskID)
	if err != nil {
		return "", "", 2, err
	}
	if spec.Managed {
		output, code, err := e.runManagedCommand(ctx, target, spec.Command, taskID, spec.Timeout, onProgress)
		return output, "", code, err
	}
	token, err := e.jumpserver.CreateConnectionToken(target.AssetID, target.Account, "web_cli")
	if err != nil {
		return "", "", 2, err
	}
	output, code, err := e.runCommandContext(ctx, token, spec.Command, taskID, spec.Timeout)
	if err != nil {
		return output, "", code, err
	}
	return output, "", code, nil
}

func (e *WebTerminalExecutor) runCommand(token ConnectionTokenResult, command, taskID string, timeout time.Duration) (string, int, error) {
	return e.runCommandContext(context.Background(), token, command, taskID, timeout)
}

func (e *WebTerminalExecutor) runCommandContext(ctx context.Context, token ConnectionTokenResult, command, taskID string, timeout time.Duration) (string, int, error) {
	return e.runCommandWithProgressContext(ctx, token, command, taskID, timeout, nil)
}

func (e *WebTerminalExecutor) runCommandWithProgressContext(ctx context.Context, token ConnectionTokenResult, command, taskID string, timeout time.Duration, onProgress func(string)) (string, int, error) {
	wsURLs, err := e.wsURLs(token)
	if err != nil {
		return "", 2, err
	}
	header := http.Header{}
	if cookie := e.cookieHeader(); cookie != "" {
		header.Set("Cookie", cookie)
	}
	header.Set("Origin", e.cfg.JumpServerBaseURL)
	header.Set("Accept-Language", "zh-CN")
	conn, err := dialAnySimpleWebSocket(wsURLs, header)
	if err != nil {
		return "", 2, err
	}
	defer conn.Close()
	if ctx.Err() != nil {
		return "", 1, ctx.Err()
	}
	result := make(chan terminalCommandResult, 1)
	go func() {
		output, code, err := readTerminalCommand(conn, command, taskID, timeout, onProgress)
		result <- terminalCommandResult{output: output, code: code, err: err}
	}()
	select {
	case done := <-result:
		return done.output, done.code, done.err
	case <-ctx.Done():
		_ = conn.Close()
		done := <-result
		return done.output, 1, ctx.Err()
	}
}

type terminalCommandResult struct {
	output string
	code   int
	err    error
}

func readTerminalCommand(conn *simpleWebSocket, command, taskID string, timeout time.Duration, onProgress func(string)) (string, int, error) {
	marker := "AIOPS_" + taskIDPattern.ReplaceAllString(taskID, "_")
	wrapped := "printf '\\n__" + marker + "_BEGIN__\\n'; " + command + "; rc=$?; printf '\\n__" + marker + "_END__:%s\\n' \"$rc\"\n"
	var out bytes.Buffer
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	deadline := time.Now().Add(timeout)
	terminalID := ""
	commandSent := false
	endPattern := regexp.MustCompile(`__` + regexp.QuoteMeta(marker) + `_END__:(\d+)`)
	lastProgressAt := time.Time{}

	for time.Now().Before(deadline) {
		msgType, data, err := conn.ReadMessage(deadline)
		if err != nil {
			output := stripCommandMarkers(cleanTerminalText(out.String()), marker)
			if onProgress != nil {
				onProgress(output)
			}
			return output, 1, err
		}
		switch msgType {
		case wsBinaryMessage:
			out.Write(data)
		case wsTextMessage:
			var msg terminalMessage
			if err := json.Unmarshal(data, &msg); err != nil {
				continue
			}
			switch msg.Type {
			case "CONNECT":
				terminalID = msg.ID
				initData, _ := json.Marshal(map[string]any{"cols": 120, "rows": 40, "code": ""})
				if err := writeTerminalMessage(conn, terminalID, "TERMINAL_INIT", string(initData)); err != nil {
					return cleanTerminalText(out.String()), 1, err
				}
			case "ERROR", "TERMINAL_ERROR":
				return stripCommandMarkers(cleanTerminalText(out.String()), marker), 1, errors.New(msg.Err)
			case "TERMINAL_SESSION":
				if !commandSent {
					_ = writeTerminalMessage(conn, terminalID, "TERMINAL_DATA", "stty -echo 2>/dev/null || true\n")
					time.Sleep(150 * time.Millisecond)
					if err := writeTerminalDataPaced(conn, terminalID, wrapped); err != nil {
						return cleanTerminalText(out.String()), 1, err
					}
					commandSent = true
				}
			case "CLOSE":
				return stripCommandMarkers(cleanTerminalText(out.String()), marker), 1, errors.New("jumpserver web terminal closed")
			}
		}
		cleaned := cleanTerminalText(out.String())
		if onProgress != nil && (lastProgressAt.IsZero() || time.Since(lastProgressAt) >= 2*time.Second) {
			onProgress(stripCommandMarkers(cleaned, marker))
			lastProgressAt = time.Now()
		}
		if matches := endPattern.FindStringSubmatch(cleaned); len(matches) == 2 {
			code, _ := strconv.Atoi(matches[1])
			_ = writeTerminalMessage(conn, terminalID, "TERMINAL_DATA", "stty echo 2>/dev/null || true\nexit\n")
			output := stripCommandMarkers(cleaned, marker)
			if onProgress != nil {
				onProgress(output)
			}
			return output, code, nil
		}
	}
	return stripCommandMarkers(cleanTerminalText(out.String()), marker), 1, errors.New("jumpserver web terminal command timeout")
}

func (e *WebTerminalExecutor) wsURLs(token ConnectionTokenResult) ([]string, error) {
	if token.ID == "" {
		return nil, errors.New("jumpserver connection token id is empty")
	}
	base, err := url.Parse(e.cfg.JumpServerBaseURL)
	if err != nil {
		return nil, err
	}
	if host := connectionTokenEndpointHost(token.ClientURL); host != "" {
		base.Host = host
	}
	scheme := "wss"
	if base.Scheme == "http" {
		scheme = "ws"
	}
	prefix := scheme + "://" + base.Host
	return []string{
		prefix + "/koko/ws/terminal/?token=" + url.QueryEscape(token.ID),
	}, nil
}

func (e *WebTerminalExecutor) cookieHeader() string {
	base, _ := url.Parse(e.cfg.JumpServerBaseURL)
	cookies := e.client.Jar.Cookies(base)
	parts := make([]string, 0, len(cookies))
	for _, cookie := range cookies {
		parts = append(parts, cookie.Name+"="+cookie.Value)
	}
	return strings.Join(parts, "; ")
}

func (e *WebTerminalExecutor) cookieValue(name string) string {
	base, _ := url.Parse(e.cfg.JumpServerBaseURL)
	for _, cookie := range e.client.Jar.Cookies(base) {
		if cookie.Name == name {
			return cookie.Value
		}
	}
	return ""
}

func connectionTokenEndpointHost(clientURL string) string {
	const prefix = "jms://"
	if !strings.HasPrefix(clientURL, prefix) {
		return ""
	}
	encoded := strings.TrimPrefix(clientURL, prefix)
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return ""
	}
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil {
		return ""
	}
	endpoint, ok := payload["endpoint"].(map[string]any)
	if !ok {
		return ""
	}
	host, _ := endpoint["host"].(string)
	host = strings.TrimSpace(host)
	if host == "" {
		return ""
	}
	if _, err := url.Parse("https://" + host); err != nil {
		return ""
	}
	return host
}

func writeTerminalMessage(conn *simpleWebSocket, id, typ, data string) error {
	msg := terminalMessage{ID: id, Type: typ, Data: data}
	raw, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	return conn.WriteText(raw)
}

const (
	terminalDataChunkBytes = 384
	terminalDataChunkDelay = 20 * time.Millisecond
)

func writeTerminalDataPaced(conn *simpleWebSocket, id, data string) error {
	chunks := terminalDataChunks(data, terminalDataChunkBytes)
	for i, chunk := range chunks {
		if err := writeTerminalMessage(conn, id, "TERMINAL_DATA", chunk); err != nil {
			return err
		}
		if i+1 < len(chunks) {
			time.Sleep(terminalDataChunkDelay)
		}
	}
	return nil
}

func terminalDataChunks(data string, maxBytes int) []string {
	if data == "" {
		return nil
	}
	if maxBytes < 4 {
		maxBytes = 4
	}
	chunks := make([]string, 0, (len(data)+maxBytes-1)/maxBytes)
	var current strings.Builder
	flush := func() {
		if current.Len() == 0 {
			return
		}
		chunks = append(chunks, current.String())
		current.Reset()
	}
	for _, line := range strings.SplitAfter(data, "\n") {
		if line == "" {
			continue
		}
		if len(line) <= maxBytes {
			if current.Len()+len(line) > maxBytes {
				flush()
			}
			current.WriteString(line)
			continue
		}
		flush()
		for len(line) > maxBytes {
			cut := maxBytes
			for cut > 0 && line[cut]&0xc0 == 0x80 {
				cut--
			}
			if cut == 0 {
				cut = maxBytes
			}
			chunks = append(chunks, line[:cut])
			line = line[cut:]
		}
		current.WriteString(line)
	}
	flush()
	return chunks
}

func webTerminalAction(task Task, target Target, taskID string) (webTerminalActionSpec, error) {
	withPackageURLs := func(spec webTerminalActionSpec) webTerminalActionSpec {
		spec.Command = renderPackageURLs(spec.Command, task.Params.PackageURLs)
		return spec
	}
	switch task.Action {
	case "nginx_preflight":
		return webTerminalActionSpec{
			Command: scriptCommand(taskID, nginxPreflightScript()),
			Timeout: 3 * time.Minute,
		}, nil
	case "nginx_dependencies_install":
		return webTerminalActionSpec{Command: nginxDependencyInstallScript(), Timeout: 20 * time.Minute, Managed: true}, nil
	case "nginx_install_only":
		return withPackageURLs(webTerminalActionSpec{
			Command: nginxInstallOnlyScript(task),
			Timeout: 45 * time.Minute,
			Managed: true,
		}), nil
	case "nginx_config_test":
		return webTerminalActionSpec{Command: "/usr/local/bin/nginx -t -c /usr/local/nginx/conf/nginx.conf", Timeout: 2 * time.Minute}, nil
	case "nginx_config_apply", "zk_config_apply", "nacos_config_apply", "es_config_apply", "logstash_config_apply", "redis_config_apply", "consul_config_apply", "kibana_config_apply", "victoriametrics_config_apply":
		return webTerminalActionSpec{
			Command: configApplyScript(task, target, actionMiddleware(task.Action)),
			Timeout: 15 * time.Minute,
			Managed: true,
		}, nil
	case "kafka_config_apply":
		ensemble := deploymentPeers(task)
		if err := validateKafkaTargets(ensemble); err != nil {
			return webTerminalActionSpec{}, err
		}
		if target.Ordinal < 1 || target.Ordinal > len(ensemble) || ensemble[target.Ordinal-1].TargetIP != target.TargetIP {
			return webTerminalActionSpec{}, errors.New("Kafka broker ID does not match the deployment target order")
		}
		return webTerminalActionSpec{
			Command: configApplyScript(task, target, "kafka"),
			Timeout: 15 * time.Minute,
			Managed: true,
		}, nil
	case "nginx_status":
		return webTerminalActionSpec{Command: "systemctl status nginx --no-pager || true; ss -lntp | grep -E ':(80|443)\\s' || true", Timeout: 2 * time.Minute}, nil
	case "nginx_start":
		return webTerminalActionSpec{Command: "systemctl start nginx", Timeout: 2 * time.Minute}, nil
	case "nginx_stop":
		return webTerminalActionSpec{Command: "systemctl stop nginx", Timeout: 2 * time.Minute}, nil
	case "nginx_reload":
		return webTerminalActionSpec{Command: "/usr/local/bin/nginx -s reload", Timeout: 2 * time.Minute}, nil
	case "cluster_preflight":
		return webTerminalActionSpec{Command: scriptCommand(taskID, clusterPreflightScript()), Timeout: 3 * time.Minute}, nil
	case "zk_deploy":
		return withPackageURLs(webTerminalActionSpec{Command: zookeeperDeployScript(task, target), Timeout: 20 * time.Minute, Managed: true}), nil
	case "kafka_preflight":
		if err := validateKafkaTargets(task.Targets); err != nil {
			return webTerminalActionSpec{}, err
		}
		return webTerminalActionSpec{Command: scriptCommand(taskID, kafkaPreflightScript(task.Targets)), Timeout: 3 * time.Minute}, nil
	case "kafka_deploy":
		ensemble := deploymentPeers(task)
		if err := validateKafkaTargets(ensemble); err != nil {
			return webTerminalActionSpec{}, err
		}
		if target.Ordinal < 1 || target.Ordinal > len(ensemble) || ensemble[target.Ordinal-1].TargetIP != target.TargetIP {
			return webTerminalActionSpec{}, errors.New("Kafka broker ID does not match the deployment target order")
		}
		return webTerminalActionSpec{Command: kafkaDeployScript(task, target), Timeout: 30 * time.Minute, Managed: true}, nil
	case "kafka_status":
		return webTerminalActionSpec{Command: kafkaStatusCommand(), Timeout: 2 * time.Minute}, nil
	case "kafka_inspect":
		return webTerminalActionSpec{Command: scriptCommand(taskID, kafkaInspectScript()), Timeout: 3 * time.Minute}, nil
	case "kafka_start":
		return webTerminalActionSpec{Command: scriptCommand(taskID, kafkaServiceActionScript("start", target.TargetIP)), Timeout: 3 * time.Minute}, nil
	case "kafka_stop":
		return webTerminalActionSpec{Command: scriptCommand(taskID, kafkaServiceActionScript("stop", target.TargetIP)), Timeout: 2 * time.Minute}, nil
	case "kafka_restart":
		return webTerminalActionSpec{Command: scriptCommand(taskID, kafkaServiceActionScript("restart", target.TargetIP)), Timeout: 3 * time.Minute}, nil
	case "nacos_deploy":
		return withPackageURLs(webTerminalActionSpec{Command: nacosDeployScript(task, target), Timeout: 25 * time.Minute, Managed: true}), nil
	case "es_deploy":
		return withPackageURLs(webTerminalActionSpec{Command: elasticsearchDeployScript(task, target), Timeout: 35 * time.Minute, Managed: true}), nil
	case "logstash_deploy":
		return withPackageURLs(webTerminalActionSpec{Command: logstashDeployScript(task, target), Timeout: 2 * time.Hour, Managed: true}), nil
	case "redis_deploy":
		return withPackageURLs(webTerminalActionSpec{Command: redisDeployScript(task, target), Timeout: 30 * time.Minute, Managed: true}), nil
	case "consul_deploy":
		return withPackageURLs(webTerminalActionSpec{Command: consulDeployScript(task, target), Timeout: 20 * time.Minute, Managed: true}), nil
	case "consul_status":
		return webTerminalActionSpec{Command: consulStatusCommand(), Timeout: 2 * time.Minute}, nil
	case "consul_start":
		return webTerminalActionSpec{Command: scriptCommand(taskID, consulServiceActionScript("start")), Timeout: 2 * time.Minute}, nil
	case "consul_stop":
		return webTerminalActionSpec{Command: "systemctl stop consul", Timeout: 2 * time.Minute}, nil
	case "consul_restart":
		return webTerminalActionSpec{Command: scriptCommand(taskID, consulServiceActionScript("restart")), Timeout: 2 * time.Minute}, nil
	case "consul_inspect":
		return webTerminalActionSpec{Command: scriptCommand(taskID, consulInspectScript()), Timeout: 3 * time.Minute}, nil
	case "consul_registration_plan":
		return webTerminalActionSpec{Command: scriptCommand(taskID, consulRegistrationPlanScript(task.RegistrationItems, target, task.Params.ConsulAPI)), Timeout: 5 * time.Minute, Managed: true}, nil
	case "consul_register_middleware":
		if len(task.RegistrationItems) != 1 {
			return webTerminalActionSpec{}, errors.New("registration task must contain exactly one active item")
		}
		return webTerminalActionSpec{Command: scriptCommand(taskID, consulRegistrationItemScript(task.RegistrationItems[0], target, task.Params.ConsulAPI)), Timeout: 3 * time.Minute, Managed: true}, nil
	case "kibana_deploy":
		return withPackageURLs(webTerminalActionSpec{Command: kibanaDeployScript(task, target), Timeout: 25 * time.Minute, Managed: true}), nil
	case "victoriametrics_deploy":
		return withPackageURLs(webTerminalActionSpec{Command: victoriaMetricsDeployScript(task, target), Timeout: 30 * time.Minute, Managed: true}), nil
	case "victoriametrics_status":
		return webTerminalActionSpec{Command: victoriaMetricsStatusCommand(), Timeout: 2 * time.Minute}, nil
	case "victoriametrics_inspect":
		return webTerminalActionSpec{Command: scriptCommand(taskID, victoriaMetricsInspectScript()), Timeout: 3 * time.Minute}, nil
	case "victoriametrics_test_alert":
		return webTerminalActionSpec{Command: victoriaMetricsTestAlertScript(target), Timeout: 3 * time.Minute, Managed: true}, nil
	case "victoriametrics_test_consul":
		return webTerminalActionSpec{Command: victoriaMetricsTestConsulDiscoveryScript(target), Timeout: 4 * time.Minute, Managed: true}, nil
	case "victoriametrics_test_port_alert":
		return webTerminalActionSpec{Command: victoriaMetricsTestPortAlertScript(target), Timeout: 6 * time.Minute, Managed: true}, nil
	default:
		return webTerminalActionSpec{}, fmt.Errorf("unsupported action: %s", task.Action)
	}
}

func scriptCommand(taskID, script string) string {
	if !strings.HasSuffix(script, "\n") {
		script += "\n"
	}
	name := "aiops_" + taskIDPattern.ReplaceAllString(taskID, "_")
	return strings.Join([]string{
		"tmp=/tmp/" + name + ".sh",
		appendBase64Payload("\"$tmp.b64\"", []byte(script), ""),
		"base64 -d \"$tmp.b64\" > \"$tmp\"",
		"chmod 700 \"$tmp\"",
		"bash \"$tmp\"",
		"script_rc=$?",
		"rm -f \"$tmp\" \"$tmp.b64\"",
		"test \"$script_rc\" -eq 0",
	}, "\n")
}

func chunkBase64Payload(value []byte) string {
	encoded := base64.StdEncoding.EncodeToString(value)
	const chunkSize = 256
	lines := make([]string, 0, (len(encoded)+chunkSize-1)/chunkSize)
	for start := 0; start < len(encoded); start += chunkSize {
		end := start + chunkSize
		if end > len(encoded) {
			end = len(encoded)
		}
		lines = append(lines, encoded[start:end])
	}
	return strings.Join(lines, "\n")
}

func appendBase64Payload(target string, value []byte, indent string) string {
	encoded := base64.StdEncoding.EncodeToString(value)
	const chunkSize = 96
	lines := []string{indent + ": > " + target}
	for start := 0; start < len(encoded); start += chunkSize {
		end := start + chunkSize
		if end > len(encoded) {
			end = len(encoded)
		}
		lines = append(lines, indent+"printf '%s' "+shellQuote(encoded[start:end])+" >> "+target)
	}
	return strings.Join(lines, "\n")
}
