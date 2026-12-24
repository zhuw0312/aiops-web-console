package app

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type browserExecution struct {
	task          Task
	leaseHash     [sha256.Size]byte
	sequence      int
	marker        string
	output        string
	completed     bool
	deadline      time.Time
	managed       bool
	remote        managedRemoteTask
	operation     string
	generation    uint64
	operationHash [sha256.Size]byte
}

const browserDiagnosticLimit = 1024
const browserQueueTimeout = 5 * time.Minute

type browserExecutionDescriptor struct {
	LeaseToken     string `json:"lease_token"`
	WebSocketPath  string `json:"websocket_path"`
	Subprotocol    string `json:"subprotocol"`
	Command        string `json:"command"`
	CleanupCommand string `json:"cleanup_command,omitempty"`
	Marker         string `json:"marker"`
	TimeoutSeconds int    `json:"timeout_seconds"`
	Operation      string `json:"operation"`
	OperationToken string `json:"operation_token"`
	Generation     uint64 `json:"generation"`
	LastSequence   int    `json:"last_sequence"`
}

type browserOperationRequest struct {
	LeaseToken     string `json:"lease_token"`
	OperationToken string `json:"operation_token"`
	Generation     uint64 `json:"generation"`
}

func browserDirectAction(action string) bool {
	switch action {
	case "nginx_preflight", "cluster_preflight", "nginx_config_test", "nginx_status", "consul_status", "consul_inspect", "victoriametrics_status", "victoriametrics_inspect":
		return true
	default:
		return false
	}
}

func submittedTargetCount(targetIP string, targetIPs []string, explicit []Target) int {
	if len(explicit) > 0 {
		return len(explicit)
	}
	return len(normalizeIPs(targetIP, targetIPs))
}

func canonicalJumpServerOrigin(rawURL string) (string, error) {
	if err := validateJumpServerBaseURL(rawURL); err != nil {
		return "", err
	}
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return "", err
	}
	scheme := strings.ToLower(parsed.Scheme)
	hostname := strings.ToLower(parsed.Hostname())
	return formatOrigin(scheme, hostname, parsed.Port()), nil
}

func canonicalRequestOrigin(rawOrigin string) (string, error) {
	rawOrigin = strings.TrimSpace(rawOrigin)
	if rawOrigin == "" || strings.EqualFold(rawOrigin, "null") {
		return "", errors.New("origin is missing")
	}
	parsed, err := url.Parse(rawOrigin)
	if err != nil || parsed.Scheme == "" || parsed.Hostname() == "" || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" {
		return "", errors.New("origin is invalid")
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", errors.New("origin scheme is invalid")
	}
	return formatOrigin(scheme, strings.ToLower(parsed.Hostname()), parsed.Port()), nil
}

func formatOrigin(scheme, hostname, port string) string {
	if port == "" || scheme == "https" && port == "443" || scheme == "http" && port == "80" {
		if strings.Contains(hostname, ":") {
			hostname = "[" + hostname + "]"
		}
		return scheme + "://" + hostname
	}
	return scheme + "://" + net.JoinHostPort(hostname, port)
}

func (s *Server) browserOriginAllowed(r *http.Request) bool {
	want, err := canonicalJumpServerOrigin(s.cfg.JumpServerBaseURL)
	if err != nil {
		return false
	}
	got, err := canonicalRequestOrigin(r.Header.Get("Origin"))
	return err == nil && got == want
}

func browserEligibleAction(action string, params TaskParams) bool {
	if browserDirectAction(action) {
		return true
	}
	return (isDeployAction(action) || isConfigApplyAction(action)) && params.DeployConfirmed && !(action == "nacos_config_apply" && params.NacosUpdateDBPass)
}

func browserMarker(taskID, targetIP string) string {
	data := make([]byte, 16)
	if _, err := rand.Read(data); err != nil {
		return ""
	}
	return "AIOPS_" + hex.EncodeToString(data)
}

func wrapBrowserCommand(command, marker string) string {
	return "printf '\\n__" + marker + "_BEGIN__\\n'; " + command + "; rc=$?; printf '\\n__" + marker + "_END__:%s\\n' \"$rc\"\n"
}

func (s *Server) handleBrowserClaim(w http.ResponseWriter, r *http.Request, taskID string) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	s.browserMu.Lock()
	defer s.browserMu.Unlock()
	if _, exists := s.browserRuns[taskID]; exists {
		writeError(w, http.StatusConflict, "browser task has already been claimed")
		return
	}
	task, err := s.store.Get(taskID)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeError(w, http.StatusNotFound, "task not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if task.ExecutionMode != "browser" || task.Status != "queued" || len(task.Targets) != 1 || !browserEligibleAction(task.Action, task.Params) {
		writeError(w, http.StatusConflict, "task is not eligible for browser terminal execution")
		return
	}
	if task.BrowserDeadline != nil && !time.Now().Before(*task.BrowserDeadline) {
		failQueuedBrowserTask(&task, time.Now())
		if err := s.store.Save(task); err != nil {
			writeError(w, http.StatusInternalServerError, "unable to persist browser queue expiry")
			return
		}
		writeError(w, http.StatusConflict, "browser task claim deadline has expired")
		return
	}
	if prepared, ok := s.browserPrepared[taskID]; ok {
		task = prepared
	} else if isDeployAction(task.Action) || isConfigApplyAction(task.Action) {
		failQueuedBrowserTask(&task, time.Now())
		_ = s.store.Save(task)
		writeError(w, http.StatusConflict, "browser task preparation is unavailable after restart")
		return
	}
	target := task.Targets[0]
	spec, err := webTerminalAction(task, target, task.ID+"-"+target.TargetIP)
	if err != nil {
		writeError(w, http.StatusConflict, "task is not eligible for browser terminal execution")
		return
	}
	token, err := s.jumpserver.CreateConnectionToken(target.AssetID, target.Account, "web_cli")
	if err != nil || token.ID == "" {
		writeError(w, http.StatusBadGateway, firstNonEmpty(errorText(err), "JumpServer connection token is unavailable"))
		return
	}
	lease, err := newBrowserToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	managed := spec.Managed
	remote := managedRemoteTask{}
	marker := browserMarker(task.ID, target.TargetIP)
	if marker == "" {
		writeError(w, http.StatusInternalServerError, "unable to create command marker")
		return
	}
	if managed {
		remote = newManagedRemoteTask(task.ID + "-" + target.TargetIP)
		marker = remote.started
	}
	now := time.Now()
	deadline := now.Add(spec.Timeout)
	task.Status = "running"
	task.Phase = "connecting"
	task.PhaseMessage = "等待浏览器连接 JumpServer 终端"
	task.CurrentTarget = target.TargetIP
	task.Targets[0].Status = "running"
	task.Targets[0].Phase = "connecting"
	task.Targets[0].PhaseMessage = task.PhaseMessage
	task.Targets[0].ProgressPercent = 5
	task.Targets[0].StartedAt = &now
	task.BrowserClaimedAt, task.BrowserDeadline = &now, &deadline
	addTaskEvent(&task, "info", "connecting", target.TargetIP, task.PhaseMessage)
	if err := s.store.Save(task); err != nil {
		writeError(w, http.StatusInternalServerError, "unable to persist browser claim")
		return
	}
	operation := map[bool]string{true: "managed_start", false: "direct"}[managed]
	operationToken, err := newBrowserToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.browserRuns[taskID] = &browserExecution{task: task, leaseHash: sha256.Sum256([]byte(lease)), marker: marker, deadline: deadline, managed: managed, remote: remote, operation: operation, generation: 1, operationHash: sha256.Sum256([]byte(operationToken))}
	delete(s.browserPrepared, taskID)
	command := wrapBrowserCommand(spec.Command, marker)
	if managed {
		// Browser terminal input needs Enter; the server executor wraps commands separately.
		command = managedStartCommand(remote, spec.Command) + "\n"
	}
	cleanupCommand := ""
	if managed {
		cleanupCommand = managedCleanupCommand(remote)
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, browserExecutionDescriptor{
		LeaseToken: lease, WebSocketPath: "/koko/ws/terminal/?token=" + url.QueryEscape(token.ID), Subprotocol: "JMS-KOKO",
		Command: command, CleanupCommand: cleanupCommand, Marker: marker, TimeoutSeconds: int(spec.Timeout.Seconds()), Operation: operation, OperationToken: operationToken, Generation: 1,
	})
}

func (s *Server) handleBrowserProbe(w http.ResponseWriter, r *http.Request, taskID string) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req browserOperationRequest
	if err := decodeBrowserRequest(w, r, 4096, &req); err != nil || !validBrowserOperationRequest(req) {
		writeError(w, http.StatusBadRequest, "browser probe request is invalid")
		return
	}
	s.browserMu.Lock()
	defer s.browserMu.Unlock()
	run, err := s.browserRunLocked(taskID, req.LeaseToken)
	if err != nil {
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}
	if s.taskStopRequested(taskID) {
		writeError(w, http.StatusConflict, "任务已请求停止")
		return
	}
	if !run.managed {
		writeError(w, http.StatusConflict, "browser probe is only available for managed execution")
		return
	}
	if err := matchBrowserOperation(run, req); err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	// A probe is also the recovery operation after the initial start socket is
	// lost. The fixed remote directory is the authority; never rerun start.
	if run.operation != "managed_start" && run.operation != "managed_probe" {
		writeError(w, http.StatusConflict, "managed probe is not valid for the active operation")
		return
	}
	target := run.task.Targets[0]
	token, err := s.jumpserver.CreateConnectionToken(target.AssetID, target.Account, "web_cli")
	if err != nil || token.ID == "" {
		writeError(w, http.StatusBadGateway, firstNonEmpty(errorText(err), "JumpServer connection token is unavailable"))
		return
	}
	// Every accepted probe replaces the current monitor operation. Rotating the
	// identity while holding browserMu makes callbacks from the replaced socket
	// stale before the new descriptor is returned.
	operationToken, err := newBrowserToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	run.operation = "managed_probe"
	run.generation++
	run.operationHash = sha256.Sum256([]byte(operationToken))
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, browserExecutionDescriptor{
		LeaseToken: req.LeaseToken, WebSocketPath: "/koko/ws/terminal/?token=" + url.QueryEscape(token.ID), Subprotocol: "JMS-KOKO",
		Command: managedMonitorCommand(run.remote) + "\n", CleanupCommand: managedCleanupCommand(run.remote), Marker: run.remote.marker, TimeoutSeconds: int(time.Until(run.deadline).Seconds()), Operation: run.operation, OperationToken: operationToken, Generation: run.generation, LastSequence: run.sequence,
	})
}

func newBrowserToken() (string, error) {
	data := make([]byte, 32)
	if _, err := rand.Read(data); err != nil {
		return "", err
	}
	return hex.EncodeToString(data), nil
}

func decodeBrowserRequest(w http.ResponseWriter, r *http.Request, limit int64, value any) error {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return err
	}
	if decoder.Decode(&struct{}{}) != io.EOF {
		return errors.New("request contains trailing data")
	}
	return nil
}

func validBrowserOperationRequest(req browserOperationRequest) bool {
	if req.LeaseToken == "" || len(req.LeaseToken) > 128 || req.Generation == 0 || len(req.OperationToken) != 64 {
		return false
	}
	_, err := hex.DecodeString(req.OperationToken)
	return err == nil
}

func matchBrowserOperation(run *browserExecution, req browserOperationRequest) error {
	operationHash := sha256.Sum256([]byte(req.OperationToken))
	if req.Generation != run.generation || subtle.ConstantTimeCompare(run.operationHash[:], operationHash[:]) != 1 {
		return errors.New("browser callback does not match the active operation")
	}
	return nil
}

func (s *Server) browserRun(taskID, lease string) (*browserExecution, error) {
	s.browserMu.Lock()
	defer s.browserMu.Unlock()
	return s.browserRunLocked(taskID, lease)
}

func (s *Server) browserRunLocked(taskID, lease string) (*browserExecution, error) {
	run := s.browserRuns[taskID]
	leaseHash := sha256.Sum256([]byte(lease))
	if run == nil || run.completed || !time.Now().Before(run.deadline) || subtle.ConstantTimeCompare(run.leaseHash[:], leaseHash[:]) != 1 {
		return nil, errors.New("browser execution lease is invalid")
	}
	return run, nil
}

func (s *Server) handleBrowserChunk(w http.ResponseWriter, r *http.Request, taskID string) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		LeaseToken     string `json:"lease_token"`
		OperationToken string `json:"operation_token"`
		Generation     uint64 `json:"generation"`
		Sequence       int    `json:"sequence"`
		Data           string `json:"data"`
	}
	if err := decodeBrowserRequest(w, r, 64*1024, &req); err != nil || !validBrowserOperationRequest(browserOperationRequest{LeaseToken: req.LeaseToken, OperationToken: req.OperationToken, Generation: req.Generation}) {
		writeError(w, http.StatusBadRequest, "browser output is invalid")
		return
	}
	s.browserMu.Lock()
	defer s.browserMu.Unlock()
	run, err := s.browserRunLocked(taskID, req.LeaseToken)
	if err != nil {
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}
	if err := matchBrowserOperation(run, browserOperationRequest{LeaseToken: req.LeaseToken, OperationToken: req.OperationToken, Generation: req.Generation}); err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	if s.taskStopRequested(taskID) {
		writeError(w, http.StatusConflict, "任务已请求停止")
		return
	}
	if req.Sequence != run.sequence+1 || req.Sequence < 1 {
		writeError(w, http.StatusConflict, "browser output sequence is invalid")
		return
	}
	candidate := *run
	candidate.sequence = req.Sequence
	candidate.output = tailText(run.output+req.Data, 256*1024)
	cleaned, phase, percent, message := parseProgressOutput(stripCommandMarkers(cleanTerminalText(candidate.output), candidate.marker))
	task := cloneBrowserTask(candidate.task)
	target := &task.Targets[0]
	target.Stdout = cleaned
	if phase != "" {
		target.Phase, target.PhaseMessage, target.ProgressPercent = phase, message, percent
		task.Phase, task.PhaseMessage, task.ProgressPercent = phase, message, percent
	}
	task.Stdout = renderTargetOutputs(task.Targets, false)
	candidate.task = task
	if err := s.store.Save(task); err != nil {
		writeError(w, http.StatusInternalServerError, "unable to persist browser output")
		return
	}
	*run = candidate
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleBrowserComplete(w http.ResponseWriter, r *http.Request, taskID string) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		LeaseToken     string `json:"lease_token"`
		OperationToken string `json:"operation_token"`
		Generation     uint64 `json:"generation"`
		LastSequence   int    `json:"last_sequence"`
		TerminalEvent  string `json:"terminal_event"`
	}
	if err := decodeBrowserRequest(w, r, 4096, &req); err != nil || !validBrowserOperationRequest(browserOperationRequest{LeaseToken: req.LeaseToken, OperationToken: req.OperationToken, Generation: req.Generation}) {
		writeError(w, http.StatusBadRequest, "browser completion is invalid")
		return
	}
	s.browserMu.Lock()
	defer s.browserMu.Unlock()
	run, err := s.browserRunLocked(taskID, req.LeaseToken)
	if err != nil {
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}
	if err := matchBrowserOperation(run, browserOperationRequest{LeaseToken: req.LeaseToken, OperationToken: req.OperationToken, Generation: req.Generation}); err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	if (run.managed && run.operation != "managed_probe") || (!run.managed && run.operation != "direct") {
		writeError(w, http.StatusConflict, "browser completion does not match the active operation")
		return
	}
	if req.LastSequence != run.sequence || (req.TerminalEvent != "marker_seen" && req.TerminalEvent != "managed_done") {
		writeError(w, http.StatusConflict, "browser completion does not match the active execution")
		return
	}
	endPattern := regexp.MustCompile(`__` + regexp.QuoteMeta(run.marker) + `_END__:(\d+)`)
	if run.managed {
		endPattern = regexp.MustCompile(regexp.QuoteMeta(run.remote.donePrefix) + `(\d+)`)
	}
	matches := endPattern.FindStringSubmatch(cleanTerminalText(run.output))
	if len(matches) != 2 {
		writeError(w, http.StatusConflict, "browser completion marker was not observed")
		return
	}
	code, _ := strconv.Atoi(matches[1])
	task := cloneBrowserTask(run.task)
	target := &task.Targets[0]
	output := cleanTerminalText(run.output)
	if run.managed {
		output = managedProgressOutput(output, run.remote)
	} else {
		output = stripCommandMarkers(output, run.marker)
	}
	target.Stdout = sanitizeOutput(output)
	target.ExitCode = &code
	now := time.Now()
	target.FinishedAt, task.FinishedAt = &now, &now
	task.CompletedTargets, task.ProgressPercent = 1, 100
	task.ExitCode = &code
	if code == 0 {
		target.Status, target.Phase, target.PhaseMessage = "succeeded", "complete", "执行成功"
		task.Status, task.Phase, task.PhaseMessage, task.Summary = "succeeded", "complete", "执行成功", "任务执行成功"
		addTaskEvent(&task, "success", "complete", target.TargetIP, target.PhaseMessage)
	} else {
		target.Status, target.Phase, target.PhaseMessage = "failed", "failed", "远程命令返回非零退出码"
		task.Status, task.Phase, task.PhaseMessage, task.Summary = "failed", "failed", target.PhaseMessage, target.PhaseMessage
		addTaskEvent(&task, "error", "failed", target.TargetIP, target.PhaseMessage)
	}
	task.Stdout = renderTargetOutputs(task.Targets, false)
	candidate := task
	if err := s.store.Save(candidate); err != nil {
		writeError(w, http.StatusInternalServerError, "unable to persist browser completion")
		return
	}
	delete(s.browserRuns, taskID)
	s.clearTaskStop(taskID)
	writeJSON(w, http.StatusOK, task.Redacted())
}

func boundedBrowserDiagnostic(message string) string {
	message = strings.Join(strings.Fields(strings.TrimSpace(message)), " ")
	message = strings.ReplaceAll(message, "\x00", "")
	if len(message) > browserDiagnosticLimit {
		message = message[:browserDiagnosticLimit]
	}
	if message == "" {
		return "浏览器执行失败"
	}
	return message
}

func (s *Server) handleBrowserFailure(w http.ResponseWriter, r *http.Request, taskID string) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		LeaseToken     string `json:"lease_token"`
		OperationToken string `json:"operation_token"`
		Generation     uint64 `json:"generation"`
		Message        string `json:"message"`
	}
	if err := decodeBrowserRequest(w, r, browserDiagnosticLimit+4096, &req); err != nil || !validBrowserOperationRequest(browserOperationRequest{LeaseToken: req.LeaseToken, OperationToken: req.OperationToken, Generation: req.Generation}) {
		writeError(w, http.StatusBadRequest, "browser failure is invalid")
		return
	}
	s.browserMu.Lock()
	defer s.browserMu.Unlock()
	run, err := s.browserRunLocked(taskID, req.LeaseToken)
	if err != nil {
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}
	if err := matchBrowserOperation(run, browserOperationRequest{LeaseToken: req.LeaseToken, OperationToken: req.OperationToken, Generation: req.Generation}); err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	stopped := s.taskStopRequested(taskID)
	if run.managed && run.operation == "managed_start" && !stopped {
		writeError(w, http.StatusConflict, "managed start failure requires a server-authorized probe")
		return
	}
	now := time.Now()
	task := cloneBrowserTask(run.task)
	target := &task.Targets[0]
	target.Status, target.Phase, target.PhaseMessage, target.Error = "failed", "failed", "浏览器执行失败", boundedBrowserDiagnostic(req.Message)
	if stopped {
		target.Phase, target.PhaseMessage, target.Error = "stopped", "任务已停止", "任务已被用户停止"
		task.StopRequested = true
	}
	target.FinishedAt, task.FinishedAt = &now, &now
	task.Status, task.Phase, task.PhaseMessage, task.Error, task.Summary = "failed", "failed", target.PhaseMessage, target.Error, target.Error
	task.CompletedTargets, task.ProgressPercent = 1, 100
	addTaskEvent(&task, "error", "failed", target.TargetIP, target.Error)
	if stopped && run.managed {
		s.stopRemoteManaged(&task, target)
	}
	if err := s.store.Save(task); err != nil {
		writeError(w, http.StatusInternalServerError, "unable to persist browser failure")
		return
	}
	delete(s.browserRuns, taskID)
	s.clearTaskStop(taskID)
	writeJSON(w, http.StatusOK, task.Redacted())
}

func (s *Server) expireBrowserRuns(now time.Time) {
	s.browserMu.Lock()
	defer s.browserMu.Unlock()
	for _, run := range s.browserRuns {
		if run.completed || now.Before(run.deadline) {
			continue
		}
		task := cloneBrowserTask(run.task)
		finished := now
		target := &task.Targets[0]
		timeoutMessage := "浏览器执行超时"
		if run.managed {
			timeoutMessage = "浏览器执行监控超时，远端状态未知"
		}
		target.Status, target.Phase, target.PhaseMessage, target.Error = "failed", "timeout", timeoutMessage, timeoutMessage
		target.FinishedAt, task.FinishedAt = &finished, &finished
		task.Status, task.Phase, task.PhaseMessage, task.Error, task.Summary = "failed", "timeout", target.PhaseMessage, target.Error, target.Error
		task.CompletedTargets, task.ProgressPercent = 1, 100
		addTaskEvent(&task, "error", "timeout", target.TargetIP, target.Error)
		if err := s.store.Save(task); err == nil {
			delete(s.browserRuns, task.ID)
		}
	}
	tasks, err := s.store.List()
	if err != nil {
		return
	}
	for _, task := range tasks {
		if task.ExecutionMode != "browser" || task.Status != "queued" || task.BrowserDeadline == nil || now.Before(*task.BrowserDeadline) {
			continue
		}
		failQueuedBrowserTask(&task, now)
		_ = s.store.Save(task)
		delete(s.browserPrepared, task.ID)
	}
}

func failQueuedBrowserTask(task *Task, finished time.Time) {
	task.Status, task.Phase, task.PhaseMessage, task.Error, task.Summary = "failed", "timeout", "浏览器任务排队超时", "浏览器任务未在期限内被认领", "浏览器任务未在期限内被认领"
	task.FinishedAt, task.CompletedTargets, task.ProgressPercent = &finished, 1, 100
	if len(task.Targets) > 0 {
		task.Targets[0].Status, task.Targets[0].Phase, task.Targets[0].PhaseMessage, task.Targets[0].Error = "failed", "timeout", task.PhaseMessage, task.Error
		task.Targets[0].FinishedAt = &finished
	}
	addTaskEvent(task, "error", "timeout", task.TargetIP, task.Error)
}

func cloneBrowserTask(task Task) Task {
	task.Targets = append([]Target(nil), task.Targets...)
	task.Events = append([]TaskEvent(nil), task.Events...)
	return task
}

func (s *Server) browserWatchdog() {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for now := range ticker.C {
		s.expireBrowserRuns(now)
	}
}

func (s *Server) recoverBrowserTasks() error {
	tasks, err := s.store.List()
	if err != nil {
		return err
	}
	for _, task := range tasks {
		if task.ExecutionMode != "browser" || task.Status != "running" {
			continue
		}
		now := time.Now()
		targetIP := task.TargetIP
		if len(task.Targets) > 0 {
			targetIP = task.Targets[0].TargetIP
		}
		task.Status, task.Phase, task.PhaseMessage, task.Error, task.Summary = "failed", "recovery", "浏览器任务在服务重启时中断", "服务重启导致浏览器执行中断", "服务重启导致浏览器执行中断"
		task.FinishedAt = &now
		task.CompletedTargets, task.ProgressPercent = 1, 100
		if len(task.Targets) > 0 {
			task.Targets[0].Status, task.Targets[0].Phase, task.Targets[0].PhaseMessage, task.Targets[0].Error = "failed", "recovery", task.PhaseMessage, task.Error
			task.Targets[0].FinishedAt = &now
		}
		addTaskEvent(&task, "error", "recovery", targetIP, task.Error)
		if err := s.store.Save(task); err != nil {
			return err
		}
	}
	return nil
}
