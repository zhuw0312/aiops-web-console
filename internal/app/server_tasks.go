package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

func (s *Server) handleCreateTask(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		s.handleListTasks(w, r)
		return
	}
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if s.taskLease != nil && !s.taskLease.acquireTask() {
		writeError(w, http.StatusConflict, "another task is active in this session")
		return
	}
	releaseLease := s.taskLease != nil
	defer func() {
		if releaseLease {
			s.taskLease.releaseTask()
		}
	}()
	var req struct {
		Action         string     `json:"action"`
		TargetIP       string     `json:"target_ip"`
		TargetIPs      []string   `json:"target_ips"`
		Targets        []Target   `json:"targets"`
		AssetID        string     `json:"asset_id"`
		AssetName      string     `json:"asset_name"`
		AccountID      string     `json:"account_id"`
		AccountName    string     `json:"account_name"`
		Params         TaskParams `json:"params"`
		ExecutionMode  string     `json:"execution_mode"`
		ConsulPlanRef  string     `json:"consul_plan_ref"`
		RetryTaskID    string     `json:"retry_task_id"`
		PreflightScope string     `json:"preflight_scope"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "request body is invalid")
		return
	}
	req.Action = strings.TrimSpace(req.Action)
	req.TargetIP = strings.TrimSpace(req.TargetIP)
	req.AssetID = strings.TrimSpace(req.AssetID)
	req.AccountID = strings.TrimSpace(req.AccountID)
	req.AccountName = strings.TrimSpace(req.AccountName)
	req.ExecutionMode = strings.TrimSpace(req.ExecutionMode)
	if s.cfg.userSessionRequired() && req.ExecutionMode != "" {
		writeError(w, http.StatusBadRequest, "remote login requires server-managed execution")
		return
	}
	req.ConsulPlanRef = strings.TrimSpace(req.ConsulPlanRef)
	req.RetryTaskID = strings.TrimSpace(req.RetryTaskID)
	if req.ExecutionMode != "" && req.ExecutionMode != "browser" {
		writeError(w, http.StatusBadRequest, "execution_mode is invalid")
		return
	}
	if _, ok := allowedActions[req.Action]; !ok {
		writeError(w, http.StatusBadRequest, "action is not allowed")
		return
	}
	obviousBrowserRequest := req.ExecutionMode == "browser"
	if obviousBrowserRequest && !s.browserOriginAllowed(r) {
		writeError(w, http.StatusForbidden, "browser execution requires the configured JumpServer origin")
		return
	}
	if req.Action == "consul_register_middleware" {
		if releaseLease {
			s.taskLease.releaseTask()
			releaseLease = false
		}
		s.handleCreateConsulRegistrationTask(w, req.ConsulPlanRef, req.RetryTaskID, req.Params)
		return
	}
	if req.RetryTaskID != "" {
		if !isDeployAction(req.Action) || req.ExecutionMode != "" || !req.Params.DeployConfirmed {
			writeError(w, http.StatusBadRequest, "retry requires a deploy action, deploy_confirmed=true and server execution")
			return
		}
		if s.createDeployRetry(w, req.RetryTaskID, req.Action, normalizeTaskParams(req.Params)) {
			releaseLease = false
		}
		return
	}
	targets, err := s.resolveTargets(req.TargetIP, req.TargetIPs, req.Targets, Target{
		TargetIP:  req.TargetIP,
		AssetID:   req.AssetID,
		AssetName: req.AssetName,
		AccountID: req.AccountID,
		Account:   req.AccountName,
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	// A posted target is only an identity selector, not a source of task state.
	for i, target := range targets {
		targets[i] = Target{TargetIP: target.TargetIP, AssetID: target.AssetID, AssetName: target.AssetName, AccountID: target.AccountID, Account: target.Account}
	}
	assignTargetOrdinals(targets)
	if err := validateActionTargets(req.Action, targets); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Action == "kafka_plan" || req.Action == "kafka_preflight" || req.Action == "kafka_deploy" {
		req.Params.StartServiceSet = true
	}
	params := normalizeTaskParams(req.Params)
	params.PackageURLs = mergePackageURLs(s.cfg.PackageURLs)
	if err := validateActionParams(req.Action, params); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.ExecutionMode == "browser" && (!browserEligibleAction(req.Action, params) || len(targets) != 1) {
		writeError(w, http.StatusBadRequest, "action is not eligible for browser terminal execution")
		return
	}
	if req.ExecutionMode == "browser" && !s.browserOriginAllowed(r) {
		writeError(w, http.StatusForbidden, "browser execution requires the configured JumpServer origin")
		return
	}
	if req.ExecutionMode != "browser" && !isPlanAction(req.Action) {
		if err := s.validateManagedExecutionSession(); err != nil {
			writeError(w, http.StatusServiceUnavailable, err.Error())
			return
		}
	}

	id, err := newTaskID()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	now := time.Now()
	task := Task{
		ID:              id,
		Action:          req.Action,
		TargetIP:        targets[0].TargetIP,
		Targets:         targets,
		AssetID:         targets[0].AssetID,
		AssetName:       targets[0].AssetName,
		AccountID:       targets[0].AccountID,
		Account:         targets[0].Account,
		Params:          params,
		Status:          "queued",
		Phase:           "queued",
		PhaseMessage:    "任务已创建，等待执行",
		ProgressPercent: 0,
		TotalTargets:    len(targets),
		CreatedAt:       now,
		UpdatedAt:       now,
		ExecutionMode:   req.ExecutionMode,
	}
	if task.ExecutionMode == "browser" {
		deadline := now.Add(browserQueueTimeout)
		task.BrowserDeadline = &deadline
	}
	if middleware := actionMiddleware(req.Action); middleware != "" && (isDeployAction(req.Action) || isConfigApplyAction(req.Action)) {
		task.Templates, err = s.templates.Bundle(middleware)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	// Resolve and authorize targets first, then reuse observations only from this
	// authenticated session's task store and identical preflight inputs.
	task.PreflightResumeKey = preflightResumeKey(task, req.PreflightScope)
	if task.PreflightResumeKey != "" {
		s.store.preflightMu.Lock()
		defer s.store.preflightMu.Unlock()
		if history, err := s.store.List(); err == nil {
			for _, prior := range history {
				if prior.PreflightResumeKey == task.PreflightResumeKey && (prior.Status == "queued" || prior.Status == "running") {
					writeError(w, http.StatusConflict, "同一批目标已有基础预检正在执行，请查看已有任务")
					return
				}
			}
			resumePreflight(&task, history, now)
		}
	}
	if err := s.store.Save(task); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if task.Status == "succeeded" {
		s.recordTaskAudit("task_created", task)
		s.recordTaskAudit("task_finished", task)
		writeJSON(w, http.StatusAccepted, task.Redacted())
		return
	}
	if task.ExecutionMode == "browser" {
		s.browserMu.Lock()
		if s.browserPrepared == nil {
			s.browserPrepared = make(map[string]Task)
		}
		s.browserPrepared[task.ID] = task
		s.browserMu.Unlock()
	}

	if task.ExecutionMode != "browser" {
		if s.taskLease != nil {
			releaseLease = false
		}
		go s.runTask(task)
	}
	s.recordTaskAudit("task_created", task)
	writeJSON(w, http.StatusAccepted, task.Redacted())
}

type taskListItem struct {
	ID               string     `json:"id"`
	Action           string     `json:"action"`
	TargetIP         string     `json:"target_ip"`
	Targets          []string   `json:"targets,omitempty"`
	Status           string     `json:"status"`
	ExitCode         *int       `json:"exit_code,omitempty"`
	Error            string     `json:"error,omitempty"`
	Phase            string     `json:"phase,omitempty"`
	PhaseMessage     string     `json:"phase_message,omitempty"`
	ProgressPercent  int        `json:"progress_percent,omitempty"`
	CompletedTargets int        `json:"completed_targets,omitempty"`
	TotalTargets     int        `json:"total_targets,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
	UpdatedAt        time.Time  `json:"updated_at"`
	FinishedAt       *time.Time `json:"finished_at,omitempty"`
}

func (s *Server) handleListTasks(w http.ResponseWriter, r *http.Request) {
	tasks, err := s.store.List()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	sort.Slice(tasks, func(i, j int) bool {
		if tasks[i].CreatedAt.Equal(tasks[j].CreatedAt) {
			return tasks[i].ID > tasks[j].ID
		}
		return tasks[i].CreatedAt.After(tasks[j].CreatedAt)
	})
	const maxListTasks = 100
	if len(tasks) > maxListTasks {
		tasks = tasks[:maxListTasks]
	}
	items := make([]taskListItem, 0, len(tasks))
	for _, t := range tasks {
		t = t.Redacted()
		ips := targetIPs(t.Targets)
		if len(ips) == 0 && strings.TrimSpace(t.TargetIP) != "" {
			ips = []string{strings.TrimSpace(t.TargetIP)}
		}
		items = append(items, taskListItem{
			ID:               t.ID,
			Action:           t.Action,
			TargetIP:         t.TargetIP,
			Targets:          ips,
			Status:           t.Status,
			ExitCode:         t.ExitCode,
			Error:            t.Error,
			Phase:            t.Phase,
			PhaseMessage:     t.PhaseMessage,
			ProgressPercent:  t.ProgressPercent,
			CompletedTargets: t.CompletedTargets,
			TotalTargets:     t.TotalTargets,
			CreatedAt:        t.CreatedAt,
			UpdatedAt:        t.UpdatedAt,
			FinishedAt:       t.FinishedAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"tasks": items})
}

func (s *Server) handleGetTask(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/api/tasks/")
	parts := strings.Split(path, "/")
	if len(parts) == 2 && parts[1] == "events" {
		s.handleTaskEvents(w, r, parts[0])
		return
	}
	if len(parts) == 2 && parts[1] == "consul-registration-candidates" {
		s.handleConsulRegistrationCandidates(w, r, parts[0])
		return
	}
	if len(parts) == 2 && parts[1] == "consul-registration-plan" {
		s.handleConsulRegistrationPlan(w, r, parts[0])
		return
	}
	if len(parts) == 2 && parts[1] == "stop" {
		s.handleTaskStop(w, r, parts[0])
		return
	}
	if len(parts) == 3 && parts[1] == "browser" {
		if !s.browserOriginAllowed(r) {
			writeError(w, http.StatusForbidden, "browser execution requires the configured JumpServer origin")
			return
		}
		switch parts[2] {
		case "claim":
			s.handleBrowserClaim(w, r, parts[0])
			return
		case "chunks":
			s.handleBrowserChunk(w, r, parts[0])
			return
		case "complete":
			s.handleBrowserComplete(w, r, parts[0])
			return
		case "failure":
			s.handleBrowserFailure(w, r, parts[0])
			return
		case "probe":
			s.handleBrowserProbe(w, r, parts[0])
			return
		}
	}
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	id := path
	if id == "" || strings.Contains(id, "/") {
		writeError(w, http.StatusBadRequest, "task id is invalid")
		return
	}
	task, err := s.store.Get(id)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeError(w, http.StatusNotFound, "task not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, task.Redacted())
}

func (s *Server) runTask(task Task) {
	if s.taskLease != nil {
		defer s.taskLease.releaseTask()
	}
	if task.Action == "consul_register_middleware" {
		s.runConsulRegistrationTask(task)
		return
	}
	task.Status = "running"
	task.Phase = "starting"
	task.PhaseMessage = "开始执行任务"
	task.TotalTargets = len(task.Targets)
	addTaskEvent(&task, "info", "starting", "", "任务开始执行")
	_ = s.store.Save(task)

	if isPlanAction(task.Action) {
		code := 0
		now := time.Now()
		task.Stdout = renderDeploymentPlan(task)
		task.Status = "succeeded"
		task.Phase = "complete"
		task.PhaseMessage = "部署计划已生成"
		task.ProgressPercent = 100
		task.Summary = "部署计划生成成功"
		addTaskEvent(&task, "success", "complete", "", task.Summary)
		task.ExitCode = &code
		task.FinishedAt = &now
		_ = s.store.Save(task)
		return
	}

	if s.webTerm == nil {
		code := 2
		now := time.Now()
		task.Status = "failed"
		task.Phase = "failed"
		task.PhaseMessage = task.Error
		task.ProgressPercent = 100
		task.Summary = task.Error
		addTaskEvent(&task, "error", "failed", "", task.Error)
		task.ExitCode = &code
		task.Error = "jumpserver web terminal executor is not configured"
		task.FinishedAt = &now
		_ = s.store.Save(task)
		return
	}
	task.JumpHost = s.cfg.JumpServerBaseURL
	_ = s.store.Save(task)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.registerTaskCancel(task.ID, cancel)
	defer func() {
		s.unregisterTaskCancel(task.ID)
		s.clearTaskStop(task.ID)
	}()
	stopped := false
	failed := false
	maxCode := 0
	var combinedStdout strings.Builder
	var combinedStderr strings.Builder
	if isConcurrentPreflightAction(task.Action) && len(task.Targets) > 1 {
		stopped, failed, maxCode = s.runConcurrentPreflightTargets(ctx, &task, &combinedStdout, &combinedStderr)
	} else {
		for i := range task.Targets {
			target := &task.Targets[i]
			if target.Phase == "preflight_reused" {
				writeTargetOutput(&combinedStdout, target.TargetIP, target.Stdout)
				writeTargetOutput(&combinedStderr, target.TargetIP, target.Stderr)
				continue
			}
			if ctx.Err() != nil {
				target.Status, target.Phase, target.PhaseMessage = "skipped", "skipped", "任务已停止，未执行"
				continue
			}
			target.Status = "running"
			target.Phase = "connecting"
			target.PhaseMessage = "连接目标机器"
			target.ProgressPercent = 5
			startedAt := time.Now()
			target.StartedAt = &startedAt
			task.CurrentTarget = target.TargetIP
			task.Phase = target.Phase
			task.PhaseMessage = target.PhaseMessage
			task.ProgressPercent = aggregateProgress(task.CompletedTargets, target.ProgressPercent, task.TotalTargets)
			addTaskEvent(&task, "info", target.Phase, target.TargetIP, target.PhaseMessage)
			_ = s.store.Save(task)

			lastProgressSave := time.Time{}
			stdout, stderr, code, err := s.runTarget(ctx, task, *target, func(progress string) {
				cleaned, phase, percent, message := parseProgressOutput(progress)
				cleaned = tailText(cleaned, 256*1024)
				if cleaned == "" && phase == "" {
					return
				}
				if cleaned != "" {
					target.Stdout = cleaned
				}
				if phase != "" {
					if target.Phase != phase || target.PhaseMessage != message {
						addTaskEvent(&task, "info", phase, target.TargetIP, message)
					}
					target.Phase = phase
					target.PhaseMessage = message
					target.ProgressPercent = percent
					task.Phase = phase
					task.PhaseMessage = message
					task.ProgressPercent = aggregateProgress(task.CompletedTargets, percent, task.TotalTargets)
				}
				task.Stdout = renderTargetOutputs(task.Targets, false)
				task.Summary = renderTaskSummary(task)
				if lastProgressSave.IsZero() || time.Since(lastProgressSave) >= 2*time.Second {
					_ = s.store.Save(task)
					lastProgressSave = time.Now()
				}
			})
			target.Stdout = sanitizeOutput(stdout)
			target.Stderr = sanitizeOutput(stderr)
			target.ExitCode = &code
			finishedAt := time.Now()
			target.FinishedAt = &finishedAt
			if err != nil && ctx.Err() != nil {
				stopped = true
				target.Status, target.Phase, target.PhaseMessage = "failed", "stopped", "任务已停止"
				target.Error = "任务已被用户停止，该节点可能处于部分部署状态"
				target.ProgressPercent = 100
				failed = true
				addTaskEvent(&task, "error", "stopped", target.TargetIP, target.PhaseMessage)
				s.stopRemoteManaged(&task, target)
			} else if err != nil || code != 0 {
				target.Status = "failed"
				target.Phase = "failed"
				target.PhaseMessage = firstNonEmpty(errorText(err), "执行失败")
				target.ProgressPercent = 100
				failed = true
				if err != nil {
					target.Error = err.Error()
				}
				addTaskEvent(&task, "error", "failed", target.TargetIP, target.PhaseMessage)
			} else {
				target.Status = "succeeded"
				target.Phase = "complete"
				target.PhaseMessage = "执行成功"
				target.ProgressPercent = 100
				addTaskEvent(&task, "success", "complete", target.TargetIP, "执行成功")
			}
			task.CompletedTargets++
			task.ProgressPercent = aggregateProgress(task.CompletedTargets, 0, task.TotalTargets)
			if code > maxCode {
				maxCode = code
			}
			writeTargetOutput(&combinedStdout, target.TargetIP, target.Stdout)
			writeTargetOutput(&combinedStderr, target.TargetIP, strings.TrimSpace(strings.Join([]string{target.Stderr, target.Error}, "\n")))
			_ = s.store.Save(task)
			if stopped {
				for remaining := i + 1; remaining < len(task.Targets); remaining++ {
					task.Targets[remaining].Status, task.Targets[remaining].Phase, task.Targets[remaining].PhaseMessage = "skipped", "skipped", "任务已停止，未执行"
				}
				break
			}
			if failed && isConfigApplyAction(task.Action) {
				for remaining := i + 1; remaining < len(task.Targets); remaining++ {
					task.Targets[remaining].Status = "skipped"
					task.Targets[remaining].Phase = "skipped"
					task.Targets[remaining].PhaseMessage = "前序节点失败，未执行"
				}
				break
			}
		}
	}
	now := time.Now()
	task.Stdout = strings.TrimSpace(combinedStdout.String())
	task.Stderr = strings.TrimSpace(combinedStderr.String())
	task.ExitCode = &maxCode
	task.FinishedAt = &now
	if failed {
		task.Status = "failed"
		task.Phase = "failed"
		task.PhaseMessage = "任务执行失败"
	} else {
		task.Status = "succeeded"
		task.Phase = "complete"
		task.PhaseMessage = "任务执行成功"
	}
	task.StopRequested = stopped
	switch {
	case stopped:
		task.PhaseMessage = "任务已停止；已执行的节点可能处于部分部署状态，可重试失败节点"
	case task.Action == "zk_deploy":
		task.PhaseMessage = "节点安装执行完成；集群选举及读写状态尚未验收"
		if failed {
			task.PhaseMessage = "部分节点安装失败；成功节点保留，可重试失败节点；集群状态未验收"
		}
	case task.Action == "kafka_deploy":
		switch {
		case failed:
			task.PhaseMessage = "一个或多个节点安装或启动失败；Kafka 集群尚未验收"
		case task.Params.StartService:
			task.PhaseMessage = "节点安装并启动完成；Kafka 集群尚未验收"
		default:
			task.PhaseMessage = "节点安装完成，未启动；Kafka 集群尚未验收"
		}
	}
	task.ProgressPercent = 100
	task.CurrentTarget = ""
	task.Summary = renderTaskSummary(task)
	_ = s.store.Save(task)
	s.recordTaskAudit("task_finished", task)
}

func isConcurrentPreflightAction(action string) bool {
	switch action {
	case "cluster_preflight", "kafka_preflight", "nginx_preflight",
		"nginx_status", "nginx_config_test",
		"consul_status", "consul_inspect",
		"victoriametrics_status", "victoriametrics_inspect",
		"kafka_status", "kafka_inspect":
		return true
	default:
		return false
	}
}

func (s *Server) runConcurrentPreflightTargets(ctx context.Context, task *Task, combinedStdout, combinedStderr *strings.Builder) (stopped bool, failed bool, maxCode int) {
	const maxConcurrentPreflights = 5
	sem := make(chan struct{}, maxConcurrentPreflights)
	var mu sync.Mutex
	var wg sync.WaitGroup

	taskSnapshot := *task
	taskSnapshot.Targets = append([]Target(nil), task.Targets...)

	for i := range task.Targets {
		idx := i
		targetCopy := task.Targets[idx]
		if targetCopy.Phase == "preflight_reused" {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				mu.Lock()
				task.Targets[idx].Status = "skipped"
				task.Targets[idx].Phase = "skipped"
				task.Targets[idx].PhaseMessage = "任务已停止，未执行"
				stopped = true
				failed = true
				mu.Unlock()
				return
			}

			if ctx.Err() != nil {
				mu.Lock()
				task.Targets[idx].Status = "skipped"
				task.Targets[idx].Phase = "skipped"
				task.Targets[idx].PhaseMessage = "任务已停止，未执行"
				stopped = true
				failed = true
				mu.Unlock()
				return
			}

			startedAt := time.Now()
			mu.Lock()
			task.Targets[idx].Status = "running"
			task.Targets[idx].Phase = "connecting"
			task.Targets[idx].PhaseMessage = "并发预检：连接目标机器"
			task.Targets[idx].ProgressPercent = 5
			task.Targets[idx].StartedAt = &startedAt
			task.Phase = "connecting"
			task.PhaseMessage = fmt.Sprintf("并发预检中 (%d/%d)", task.CompletedTargets, task.TotalTargets)
			addTaskEvent(task, "info", "connecting", targetCopy.TargetIP, "并发预检：连接目标机器")
			_ = s.store.Save(*task)
			mu.Unlock()

			stdout, stderr, code, err := s.runTarget(ctx, taskSnapshot, targetCopy, nil)
			finishedAt := time.Now()

			mu.Lock()
			t := &task.Targets[idx]
			t.Stdout = sanitizeOutput(stdout)
			t.Stderr = sanitizeOutput(stderr)
			t.ExitCode = &code
			t.FinishedAt = &finishedAt
			if err != nil && ctx.Err() != nil {
				stopped = true
				failed = true
				t.Status, t.Phase, t.PhaseMessage = "failed", "stopped", "任务已停止"
				t.Error = "任务已被用户停止"
				t.ProgressPercent = 100
				addTaskEvent(task, "error", "stopped", t.TargetIP, t.PhaseMessage)
			} else if err != nil || code != 0 {
				failed = true
				t.Status = "failed"
				t.Phase = "failed"
				t.PhaseMessage = firstNonEmpty(errorText(err), "执行失败")
				t.ProgressPercent = 100
				if err != nil {
					t.Error = err.Error()
				}
				addTaskEvent(task, "error", "failed", t.TargetIP, t.PhaseMessage)
			} else {
				t.Status = "succeeded"
				t.Phase = "complete"
				t.PhaseMessage = "执行成功"
				t.ProgressPercent = 100
				addTaskEvent(task, "success", "complete", t.TargetIP, "执行成功")
			}
			task.CompletedTargets++
			task.ProgressPercent = aggregateProgress(task.CompletedTargets, 0, task.TotalTargets)
			task.PhaseMessage = fmt.Sprintf("并发预检进度 %d/%d", task.CompletedTargets, task.TotalTargets)
			if code > maxCode {
				maxCode = code
			}
			task.Stdout = renderTargetOutputs(task.Targets, false)
			task.Summary = renderTaskSummary(*task)
			_ = s.store.Save(*task)
			mu.Unlock()
		}()
	}
	wg.Wait()

	for i := range task.Targets {
		t := &task.Targets[i]
		writeTargetOutput(combinedStdout, t.TargetIP, t.Stdout)
		writeTargetOutput(combinedStderr, t.TargetIP, strings.TrimSpace(strings.Join([]string{t.Stderr, t.Error}, "\n")))
	}
	return stopped, failed, maxCode
}

func (s *Server) validateManagedExecutionSession() error {
	if s.webTerm == nil {
		return errors.New("server-managed execution requires an authenticated JumpServer Web session; call POST /api/jumpserver-login/local/start and then POST /api/jumpserver-login/local/sync from http://127.0.0.1:18081")
	}
	authenticated, err := s.webTerm.BackendSessionStatus()
	if err != nil {
		return errors.New("server-managed execution requires an authenticated JumpServer Web session; call POST /api/jumpserver-login/local/start and then POST /api/jumpserver-login/local/sync from http://127.0.0.1:18081")
	}
	if !authenticated {
		return errors.New("server-managed execution requires an authenticated JumpServer Web session; call POST /api/jumpserver-login/local/start and then POST /api/jumpserver-login/local/sync from http://127.0.0.1:18081")
	}
	return nil
}

func (s *Server) resolveTargets(targetIP string, targetIPs []string, explicit []Target, fallback Target) ([]Target, error) {
	if len(explicit) > 0 {
		targets := make([]Target, 0, len(explicit))
		for _, target := range explicit {
			resolved, err := s.resolveTarget(target)
			if err != nil {
				return nil, err
			}
			targets = append(targets, resolved)
		}
		return targets, nil
	}
	ips := normalizeIPs(targetIP, targetIPs)
	if len(ips) == 0 {
		return nil, errors.New("target_ip or target_ips is required")
	}
	targets := make([]Target, 0, len(ips))
	for _, ip := range ips {
		preference := Target{TargetIP: ip}
		if len(ips) == 1 {
			preference.AssetID = fallback.AssetID
			preference.AccountID = fallback.AccountID
		}
		target, err := s.resolveTarget(preference)
		if err != nil {
			return nil, err
		}
		targets = append(targets, target)
	}
	return targets, nil
}

func (s *Server) resolveExplicitTarget(target Target) (Target, error) {
	return s.resolveTarget(target)
}

func (s *Server) resolveTarget(target Target) (Target, error) {
	target.TargetIP = strings.TrimSpace(target.TargetIP)
	target.AssetID = strings.TrimSpace(target.AssetID)
	target.AccountID = strings.TrimSpace(target.AccountID)
	if net.ParseIP(target.TargetIP) == nil {
		return target, fmt.Errorf("target_ip is invalid: %s", target.TargetIP)
	}
	assets, err := s.jumpserver.SearchAssetsExact(target.TargetIP)
	if err != nil {
		return target, err
	}
	asset, ok := selectAssetForIP(assets, target.TargetIP)
	if !ok {
		return target, fmt.Errorf("target %s must match exactly one jumpserver asset; found %d", target.TargetIP, len(assets))
	}
	if target.AssetID != "" && target.AssetID != asset.ID {
		return target, fmt.Errorf("asset_id does not match target_ip in jumpserver: %s", target.TargetIP)
	}
	accounts, err := s.jumpserver.ListAccounts(asset.ID)
	if err != nil {
		return target, err
	}
	var account AccountSummary
	if target.AccountID != "" {
		account, ok = selectAccountByID(accounts, target.AccountID)
		if !ok {
			return target, fmt.Errorf("target %s account_id is not permitted in jumpserver", target.TargetIP)
		}
	} else {
		account, err = s.selectAutomaticAccount(asset.ID, accounts)
		if err != nil {
			return target, fmt.Errorf("target %s: %w", target.TargetIP, err)
		}
	}
	if strings.TrimSpace(account.Alias) == "" {
		return target, fmt.Errorf("target %s permitted account %s has no canonical JumpServer alias", target.TargetIP, account.ID)
	}
	target.AssetID = asset.ID
	target.AssetName = asset.Name
	target.AccountID = account.ID
	target.Account = account.Alias
	return target, nil
}

func (s *Server) resolveDefaultTarget(ip string) (Target, error) {
	return s.resolveTarget(Target{TargetIP: ip})
}

func (s *Server) selectAutomaticAccount(assetID string, permitted []AccountSummary) (AccountSummary, error) {
	accountIDs := make([]string, 0, len(permitted))
	for _, account := range permitted {
		accountIDs = append(accountIDs, account.ID)
	}
	metadata, available, err := s.jumpserver.ListAccountMetadata(accountIDs)
	if err != nil {
		return AccountSummary{}, fmt.Errorf("unable to inspect JumpServer account template metadata: %w", err)
	}
	if available {
		templateIDs := make(map[string]bool)
		for _, item := range metadata {
			if strings.EqualFold(strings.TrimSpace(item.Source), "template") || hasTemplateReference(item.Template) {
				templateIDs[item.ID] = true
			}
		}
		matches := make([]AccountSummary, 0, 1)
		for _, account := range permitted {
			if templateIDs[account.ID] {
				matches = append(matches, account)
			}
		}
		if len(matches) == 1 {
			return matches[0], nil
		}
		if len(matches) > 1 {
			return AccountSummary{}, errors.New("account configuration is ambiguous: multiple permitted template-created accounts are available; submit an explicit permitted account_id")
		}
	}
	if len(permitted) == 1 {
		return permitted[0], nil
	}
	if len(permitted) == 0 {
		return AccountSummary{}, errors.New("no permitted JumpServer account is available")
	}
	return AccountSummary{}, errors.New("account configuration is ambiguous: template provenance is unavailable or has no unique permitted match and multiple permitted accounts exist; submit an explicit permitted account_id")
}

func hasTemplateReference(value any) bool {
	switch typed := value.(type) {
	case string:
		return strings.TrimSpace(typed) != ""
	case map[string]any:
		return len(typed) > 0
	default:
		return false
	}
}

func assignTargetOrdinals(targets []Target) {
	for i := range targets {
		targets[i].Ordinal = i + 1
		targets[i].Status = "queued"
		targets[i].Phase = "queued"
		targets[i].PhaseMessage = "等待执行"
	}
}

func normalizeTaskParams(params TaskParams) TaskParams {
	params.NacosMySQLHost = strings.TrimSpace(params.NacosMySQLHost)
	params.NacosMySQLPort = strings.TrimSpace(params.NacosMySQLPort)
	params.NacosMySQLDB = strings.TrimSpace(params.NacosMySQLDB)
	params.NacosMySQLUser = strings.TrimSpace(params.NacosMySQLUser)
	params.VMWeComWebhookURL = strings.TrimSpace(params.VMWeComWebhookURL)
	params.VMAlertSite = strings.TrimSpace(params.VMAlertSite)
	if params.NacosMySQLPort == "" {
		params.NacosMySQLPort = "3306"
	}
	params.ESHosts = normalizeIPs("", params.ESHosts)
	if !params.StartServiceSet {
		params.StartService = true
	}
	return params
}

func validateActionParams(action string, params TaskParams) error {
	if requiresConfirmation(action) && !params.DeployConfirmed {
		return fmt.Errorf("%s requires deploy_confirmed=true", action)
	}
	switch action {
	case "nacos_deploy", "nacos_config_apply":
		missing := []string{}
		if params.NacosMySQLHost == "" {
			missing = append(missing, "nacos_mysql_host")
		}
		if params.NacosMySQLDB == "" {
			missing = append(missing, "nacos_mysql_db")
		}
		if params.NacosMySQLUser == "" {
			missing = append(missing, "nacos_mysql_user")
		}
		if params.NacosMySQLPassword == "" {
			missing = append(missing, "nacos_mysql_password")
		}
		if action == "nacos_config_apply" && params.NacosUpdateDBPass && params.NacosMySQLOldPass == "" {
			missing = append(missing, "nacos_mysql_old_password")
		}
		if len(missing) > 0 {
			return fmt.Errorf("%s is required for nacos_deploy", strings.Join(missing, ", "))
		}
		if net.ParseIP(params.NacosMySQLHost) == nil {
			return fmt.Errorf("nacos_mysql_host is invalid: %s", params.NacosMySQLHost)
		}
		if _, err := strconv.Atoi(params.NacosMySQLPort); err != nil {
			return fmt.Errorf("nacos_mysql_port is invalid: %s", params.NacosMySQLPort)
		}
	case "logstash_deploy", "logstash_config_apply", "kibana_deploy", "kibana_config_apply":
		if len(params.ESHosts) == 0 {
			return errors.New("es_hosts is required for logstash_deploy and kibana_deploy")
		}
		for _, host := range params.ESHosts {
			if net.ParseIP(host) == nil {
				return fmt.Errorf("es_hosts contains invalid ip: %s", host)
			}
		}
	case "victoriametrics_deploy", "victoriametrics_config_apply":
		if params.VMWeComWebhookURL == "" {
			return errors.New("vm_wecom_webhook_url is required for VictoriaMetrics alerting")
		}
		if err := validateWeComRobotWebhook(params.VMWeComWebhookURL); err != nil {
			return err
		}
		if !vmAlertSitePattern.MatchString(params.VMAlertSite) {
			return errors.New("vm_alert_site must contain 1 to 32 letters, numbers, dots, underscores, or hyphens")
		}
	}
	return nil
}

func validateWeComRobotWebhook(raw string) error {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || !strings.EqualFold(parsed.Hostname(), "qyapi.weixin.qq.com") || parsed.Path != "/cgi-bin/webhook/send" || strings.TrimSpace(parsed.Query().Get("key")) == "" {
		return errors.New("vm_wecom_webhook_url must be a valid Enterprise WeChat robot webhook")
	}
	if parsed.User != nil || parsed.Fragment != "" {
		return errors.New("vm_wecom_webhook_url must not contain user information or a fragment")
	}
	return nil
}

func validateActionTargets(action string, targets []Target) error {
	switch action {
	case "kibana_deploy", "kibana_config_apply":
		if len(targets) != 1 {
			return fmt.Errorf("%s requires exactly one Kibana host; Elasticsearch peers go in es_hosts", action)
		}
	case "kafka_plan", "kafka_preflight", "kafka_deploy", "kafka_config_apply":
		return validateKafkaTargets(targets)
	case "redis_plan", "redis_deploy", "redis_config_apply", "consul_plan", "consul_deploy", "consul_config_apply", "consul_start", "consul_stop", "consul_restart", "consul_status", "consul_inspect", "consul_register_middleware", "victoriametrics_plan", "victoriametrics_deploy", "victoriametrics_config_apply", "victoriametrics_status", "victoriametrics_inspect", "victoriametrics_test_alert", "victoriametrics_test_consul", "victoriametrics_test_port_alert":
		if len(targets) != 1 {
			return fmt.Errorf("%s requires exactly one target", action)
		}
	}
	return nil
}

func requiresConfirmation(action string) bool {
	return isDeployAction(action) || isConfigApplyAction(action) || isServiceImpactAction(action) || action == "nginx_dependencies_install" || action == "consul_register_middleware" || action == "victoriametrics_test_alert" || action == "victoriametrics_test_consul" || action == "victoriametrics_test_port_alert"
}

func isPlanAction(action string) bool {
	switch action {
	case "zk_plan", "kafka_plan", "nacos_plan", "elk_plan", "logstash_plan", "redis_plan", "consul_plan", "victoriametrics_plan":
		return true
	default:
		return false
	}
}

func isServiceImpactAction(action string) bool {
	switch action {
	case "nginx_start", "nginx_stop", "nginx_reload", "consul_start", "consul_stop", "consul_restart", "kafka_start", "kafka_stop", "kafka_restart":
		return true
	default:
		return false
	}
}

func isDeployAction(action string) bool {
	switch action {
	case "nginx_install_only", "zk_deploy", "kafka_deploy", "nacos_deploy", "es_deploy", "logstash_deploy", "redis_deploy", "consul_deploy", "kibana_deploy", "victoriametrics_deploy":
		return true
	default:
		return false
	}
}

func isConfigApplyAction(action string) bool {
	switch action {
	case "nginx_config_apply", "zk_config_apply", "kafka_config_apply", "nacos_config_apply", "es_config_apply", "logstash_config_apply", "redis_config_apply", "consul_config_apply", "kibana_config_apply", "victoriametrics_config_apply":
		return true
	default:
		return false
	}
}

func actionMiddleware(action string) string {
	switch {
	case strings.HasPrefix(action, "nginx_"):
		return "nginx"
	case strings.HasPrefix(action, "zk_"):
		return "zookeeper"
	case strings.HasPrefix(action, "kafka_"):
		return "kafka"
	case strings.HasPrefix(action, "nacos_"):
		return "nacos"
	case strings.HasPrefix(action, "es_"):
		return "elasticsearch"
	case strings.HasPrefix(action, "logstash_"):
		return "logstash"
	case strings.HasPrefix(action, "redis_"):
		return "redis"
	case strings.HasPrefix(action, "consul_"):
		return "consul"
	case strings.HasPrefix(action, "kibana_"):
		return "kibana"
	case strings.HasPrefix(action, "victoriametrics_"):
		return "victoriametrics"
	default:
		return ""
	}
}

func renderDeploymentPlan(task Task) string {
	var out strings.Builder
	fmt.Fprintf(&out, "任务: %s\n", task.Action)
	fmt.Fprintf(&out, "目标链路: 本机 -> JumpServer -> 目标机器\n")
	fmt.Fprintf(&out, "目标数量: %d\n", len(task.Targets))
	if isDeployAction(task.Action) {
		fmt.Fprintf(&out, "部署后启动服务: %s\n", yesNo(task.Params.StartService))
	}
	if len(task.Targets) > 0 {
		out.WriteString("目标列表:\n")
		for _, target := range task.Targets {
			fmt.Fprintf(&out, "  %d. %s asset=%s account=%s\n", target.Ordinal, target.TargetIP, firstNonEmpty(target.AssetName, target.AssetID), target.Account)
		}
	}
	out.WriteString("\n")

	if task.Action == "victoriametrics_plan" {
		out.WriteString("VictoriaMetrics 监控部署计划:\n")
		out.WriteString("  版本: VictoriaMetrics v1.146.0 community binaries\n")
		out.WriteString("  版本: blackbox_exporter 0.28.0, Alertmanager 0.33.1\n")
		out.WriteString("  模式: 单节点 VictoriaMetrics 存储 / 查询，配套 vmagent、vmalert、blackbox_exporter 和 Alertmanager\n")
		out.WriteString("  安装目录: /usr/local/victoria-metrics\n")
		out.WriteString("  数据目录: /data/victoria-metrics\n")
		out.WriteString("  采集配置: /usr/local/victoria-metrics/agent.yaml\n")
		out.WriteString("  告警规则: /usr/local/victoria-metrics/alert.rules\n")
		out.WriteString("  Alertmanager 配置: /usr/local/victoria-metrics/alertmanager.yml\n")
		out.WriteString("  blackbox_exporter 配置: /usr/local/victoria-metrics/blackbox.yml\n")
		fmt.Fprintf(&out, "  企业微信机器人: %s\n", redactedMark(task.Params.VMWeComWebhookURL))
		fmt.Fprintf(&out, "  告警环境标识: %s\n", task.Params.VMAlertSite)
		out.WriteString("  服务: victoria-metrics, vmagent, vmalert, blackbox-exporter, alertmanager\n")
		out.WriteString("  端口: VictoriaMetrics 8428, vmagent 8429, vmalert 8880, Alertmanager 9093, blackbox_exporter 9115, Consul 服务发现 8500\n")
		if len(task.Targets) == 1 {
			fmt.Fprintf(&out, "  Consul 服务发现地址: %s:8500\n", task.Targets[0].TargetIP)
		}
		out.WriteString("  保留周期: 默认 7 天；如需更长周期，部署前修改 victoria-metrics.service 模板\n")
		out.WriteString("\n需要确认:\n")
		out.WriteString("  - 目标必须是单台监控主机\n")
		out.WriteString("  - 8428 只能允许受控内网访问，或通过认证代理访问\n")
		writeMissing(&out, "vm_wecom_webhook_url", task.Params.VMWeComWebhookURL)
		writeMissing(&out, "vm_alert_site", task.Params.VMAlertSite)
		out.WriteString("  - 企业微信机器人地址只用于当前内存任务和目标机 0600 权限文件，任务记录及 API 返回不保存明文\n")
		out.WriteString("  - start_service=false 只安装文件和 systemd 单元，不启动服务\n")
		return strings.TrimSpace(out.String())
	}

	if task.Action == "consul_plan" {
		out.WriteString("Consul 单节点部署计划:\n")
		out.WriteString("  版本: Consul 1.22.7 community\n")
		out.WriteString("  模式: 单节点 Server，bootstrap_expect=1\n")
		out.WriteString("  二进制: /usr/local/bin/consul\n")
		out.WriteString("  配置目录: /etc/consul.d\n")
		out.WriteString("  数据目录: /data/consul\n")
		out.WriteString("  HTTP API / UI: 8500\n")
		out.WriteString("  DNS: 8600 TCP/UDP；Server RPC: 8300；LAN Gossip: 8301 TCP/UDP；WAN Gossip: 8302 TCP/UDP\n")
		out.WriteString("  业务端口注册标签: blackbox_tcp\n")
		out.WriteString("  VictoriaMetrics 链路: Consul 服务发现 -> vmagent -> blackbox_exporter TCP 探测 -> VictoriaMetrics -> vmalert -> Alertmanager -> 企业微信\n")
		out.WriteString("\n需要确认:\n")
		out.WriteString("  - 当前为单节点 Consul，不具备高可用能力\n")
		out.WriteString("  - Consul HTTP API 未启用 ACL，只允许受控内网访问 8500\n")
		out.WriteString("  - 业务注册必须显式填写业务 IP、端口，并添加 blackbox_tcp 标签\n")
		out.WriteString("  - start_service=false 只安装文件和 systemd 单元，不启动服务\n")
		return strings.TrimSpace(out.String())
	}

	switch task.Action {
	case "kafka_plan":
		fmt.Fprintf(&out, "发布系统 Kafka %s（ZooKeeper 模式）\n  ZooKeeper: %s\n  Broker: TCP 9092（PLAINTEXT，仅限受控网络）\n  数据目录: /data/kafka-logs\n  复制因子: 3；最小 ISR: 2\n  Java: 17+；broker.id 按输入顺序从 1 开始\n  部署后启动: %s\n", kafkaVersion, kafkaZooKeeperConnect(task.Targets), yesNo(task.Params.StartService))
	case "zk_plan":
		out.WriteString("Zookeeper 部署计划:\n")
		out.WriteString("  版本: 3.9.7\n")
		out.WriteString("  端口: 2181, 2888, 3888\n")
		out.WriteString("  安装目录: /usr/local/zookeeper\n")
		out.WriteString("  数据目录: /data/zookeeper\n")
		out.WriteString("  日志目录: /var/log/zookeeper\n")
		out.WriteString("  myid: 按目标 IP 输入顺序从 1 开始生成\n")
		out.WriteString("\n需要确认:\n")
		out.WriteString("  - 目标节点顺序是否正确\n")
		out.WriteString("  - 是否确认中间件服务使用 root 用户启动\n")
		out.WriteString("  - 是否允许安装 Java 和基础系统包\n")
		out.WriteString("  - 是否允许部署后自动启动 zookeeper；未确认时只安装不启动\n")
	case "nacos_plan":
		out.WriteString("Nacos 部署计划:\n")
		out.WriteString("  版本: 3.0.2\n")
		out.WriteString("  端口: 8848, 9848, 9849\n")
		out.WriteString("  安装目录: /usr/local/nacos-3.0.2\n")
		fmt.Fprintf(&out, "  MySQL: %s:%s/%s user=%s password=%s\n",
			emptyMark(task.Params.NacosMySQLHost),
			firstNonEmpty(task.Params.NacosMySQLPort, "3306"),
			emptyMark(task.Params.NacosMySQLDB),
			emptyMark(task.Params.NacosMySQLUser),
			redactedMark(task.Params.NacosMySQLPassword),
		)
		out.WriteString("\n需要确认:\n")
		out.WriteString("  - Nacos MySQL 表是否已初始化\n")
		out.WriteString("  - 是否接受 nacos.core.auth.enabled=false\n")
		out.WriteString("  - Nacos 3.0.2 将写入集群服务端 identity key/value 和 Base64 token secret，密钥由部署参数派生\n")
		out.WriteString("  - 是否允许部署后自动启动 nacos；未确认时只安装不启动\n")
		writeMissing(&out, "nacos_mysql_host", task.Params.NacosMySQLHost)
		writeMissing(&out, "nacos_mysql_db", task.Params.NacosMySQLDB)
		writeMissing(&out, "nacos_mysql_user", task.Params.NacosMySQLUser)
		writeMissing(&out, "nacos_mysql_password", task.Params.NacosMySQLPassword)
	case "elk_plan":
		out.WriteString("ELK 部署计划:\n")
		out.WriteString("  Elasticsearch: 8.2.3, 9200/9300, /usr/local/elasticsearch, /data/elasticsearch\n")
		out.WriteString("  Logstash: skip in this deployment scope; deploy it on separate machines later\n")
		out.WriteString("  Redis: skip in this deployment scope; deploy it on separate machines later\n")
		out.WriteString("  Kibana: 8.2.3, 5601, /usr/local/kibana\n")
		out.WriteString("  Elasticsearch 节点:\n")
		if len(task.Params.ESHosts) == 0 {
			for _, target := range task.Targets {
				fmt.Fprintf(&out, "    - %s\n", target.TargetIP)
			}
		} else {
			for _, host := range task.Params.ESHosts {
				fmt.Fprintf(&out, "    - %s\n", host)
			}
		}
		out.WriteString("\n需要确认:\n")
		out.WriteString("  - 是否允许设置 vm.max_map_count=262144\n")
		out.WriteString("  - 是否接受 xpack.security.enabled=false\n")
		out.WriteString("  - 是否允许部署后自动启动 elasticsearch/kibana；未确认时只安装不启动\n")
		out.WriteString("  - Kibana 是否使用上述 ES 节点\n")
	case "logstash_plan":
		out.WriteString("Logstash / Redis deployment plan:\n")
		out.WriteString("  Logstash: 8.2.3, /usr/local/logstash-8.2.3\n")
		out.WriteString("  Redis input: 192.0.2.12:6379 key=app_log_list data_type=list\n")
		out.WriteString("  Pipeline config: /usr/local/logstash-8.2.3/config/javalog.yaml\n")
		out.WriteString("  Elasticsearch output nodes:\n")
		for _, host := range task.Params.ESHosts {
			fmt.Fprintf(&out, "    - %s:9200\n", host)
		}
		out.WriteString("\nConfirm:\n")
		out.WriteString("  - Logstash and Redis are deployed on the same target machine\n")
		out.WriteString("  - Redis uses 192.0.2.12:6379 and app_log_list\n")
		out.WriteString("  - Logstash outputs to the Elasticsearch nodes above\n")
		writeMissing(&out, "es_hosts", strings.Join(task.Params.ESHosts, ","))
	case "redis_plan":
		out.WriteString("Redis 单点部署计划:\n")
		out.WriteString("  版本: 6.2.7\n")
		out.WriteString("  安装方式: 官方源码编译\n")
		out.WriteString("  安装目录: /usr/local/redis\n")
		out.WriteString("  配置文件: /data/redis/redis.conf\n")
		out.WriteString("  数据目录: /data/redis\n")
		out.WriteString("  日志目录: /var/log/redis\n")
		out.WriteString("  端口: 6379\n")
		if len(task.Targets) == 1 {
			fmt.Fprintf(&out, "  绑定 IPv4: %s\n", task.Targets[0].TargetIP)
		}
		out.WriteString("  持久化: RDB + AOF, appendfsync=everysec\n")
		out.WriteString("  运行用户: root\n")
		out.WriteString("  认证: 不配置密码，依赖内网访问控制\n")
		out.WriteString("\n需要确认:\n")
		out.WriteString("  - 目标机器必须只有一台\n")
		out.WriteString("  - 6379 只能向受控内网开放\n")
		out.WriteString("  - 是否允许部署后自动启动 redis；未确认时只安装不启动\n")
	}
	return strings.TrimSpace(out.String())
}

func writeMissing(out *strings.Builder, name, value string) {
	if strings.TrimSpace(value) == "" {
		fmt.Fprintf(out, "  - 缺失参数: %s\n", name)
	}
}

func emptyMark(value string) string {
	if strings.TrimSpace(value) == "" {
		return "<未填写>"
	}
	return value
}

func redactedMark(value string) string {
	if strings.TrimSpace(value) == "" {
		return "<未填写>"
	}
	return "<已填写>"
}

func yesNo(value bool) string {
	if value {
		return "是"
	}
	return "否"
}

func normalizeIPs(targetIP string, targetIPs []string) []string {
	seen := map[string]bool{}
	values := append([]string{}, targetIPs...)
	values = append(values, strings.FieldsFunc(targetIP, func(r rune) bool {
		return r == ',' || r == '\n' || r == '\r' || r == '\t' || r == ' '
	})...)
	ips := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		ips = append(ips, value)
	}
	return ips
}

func selectAssetForIP(assets []AssetSummary, ip string) (AssetSummary, bool) {
	var match AssetSummary
	count := 0
	for _, asset := range assets {
		if asset.Address == ip {
			match = asset
			count++
		}
	}
	return match, count == 1
}

func selectAccountByID(accounts []AccountSummary, accountID string) (AccountSummary, bool) {
	for _, account := range accounts {
		if account.ID == accountID {
			return account, true
		}
	}
	return AccountSummary{}, false
}

func selectSubmittedAccount(accounts []AccountSummary, accountID, accountName string) (AccountSummary, bool) {
	return selectAccountByID(accounts, accountID)
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

func writeTargetOutput(dst *strings.Builder, ip, output string) {
	output = strings.TrimSpace(output)
	if output == "" {
		return
	}
	if dst.Len() > 0 {
		dst.WriteString("\n\n")
	}
	dst.WriteString("===== ")
	dst.WriteString(ip)
	dst.WriteString(" =====\n")
	dst.WriteString(output)
}

func renderTargetOutputs(targets []Target, stderr bool) string {
	var out strings.Builder
	for _, target := range targets {
		value := target.Stdout
		if stderr {
			value = strings.TrimSpace(strings.Join([]string{target.Stderr, target.Error}, "\n"))
		}
		writeTargetOutput(&out, target.TargetIP, value)
	}
	return strings.TrimSpace(out.String())
}

var ansiEscapePattern = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]`)

func parseProgressOutput(value string) (cleaned, phase string, percent int, message string) {
	value = ansiEscapePattern.ReplaceAllString(value, "")
	lines := strings.Split(value, "\n")
	filtered := make([]string, 0, len(lines))
	lastLine := ""
	for _, line := range lines {
		line = strings.TrimRight(line, "\r")
		if strings.HasPrefix(line, "__AIOPS_PHASE__|") {
			parts := strings.SplitN(line, "|", 4)
			if len(parts) == 4 {
				phase = strings.TrimSpace(parts[1])
				percent, _ = strconv.Atoi(strings.TrimSpace(parts[2]))
				if percent < 0 {
					percent = 0
				}
				if percent > 100 {
					percent = 100
				}
				message = strings.TrimSpace(parts[3])
			}
			continue
		}
		if strings.TrimSpace(line) == "" && strings.TrimSpace(lastLine) == "" {
			continue
		}
		if line == lastLine && strings.Contains(line, "[info]") {
			continue
		}
		filtered = append(filtered, line)
		lastLine = line
	}
	return strings.TrimSpace(strings.Join(filtered, "\n")), phase, percent, message
}

func sanitizeOutput(value string) string {
	cleaned, _, _, _ := parseProgressOutput(value)
	return tailText(cleaned, 256*1024)
}

func aggregateProgress(completedTargets, currentPercent, totalTargets int) int {
	if totalTargets <= 0 {
		return 0
	}
	value := (completedTargets*100 + currentPercent) / totalTargets
	if value > 99 && completedTargets < totalTargets {
		return 99
	}
	if value > 100 {
		return 100
	}
	return value
}

func addTaskEvent(task *Task, level, phase, targetIP, message string) {
	message = strings.TrimSpace(message)
	if message == "" {
		return
	}
	event := TaskEvent{Time: time.Now(), Level: level, Phase: phase, TargetIP: targetIP, Message: message}
	if len(task.Events) > 0 {
		last := task.Events[len(task.Events)-1]
		if last.Level == event.Level && last.Phase == event.Phase && last.TargetIP == event.TargetIP && last.Message == event.Message {
			return
		}
	}
	task.Events = append(task.Events, event)
	if len(task.Events) > 100 {
		task.Events = append([]TaskEvent(nil), task.Events[len(task.Events)-100:]...)
	}
}

func renderTaskSummary(task Task) string {
	var out strings.Builder
	fmt.Fprintf(&out, "状态: %s\n", taskStatusLabel(task.Status))
	if task.PhaseMessage != "" {
		fmt.Fprintf(&out, "当前阶段: %s\n", task.PhaseMessage)
	}
	fmt.Fprintf(&out, "节点进度: %d/%d\n", task.CompletedTargets, task.TotalTargets)
	fmt.Fprintf(&out, "总体进度: %d%%\n", task.ProgressPercent)
	for _, target := range task.Targets {
		if target.Status == "" {
			continue
		}
		fmt.Fprintf(&out, "%s: %s", target.TargetIP, taskStatusLabel(target.Status))
		if target.PhaseMessage != "" {
			fmt.Fprintf(&out, "，%s", target.PhaseMessage)
		}
		out.WriteString("\n")
	}
	if task.Error != "" {
		fmt.Fprintf(&out, "错误: %s\n", task.Error)
	}
	return strings.TrimSpace(out.String())
}

func taskStatusLabel(status string) string {
	switch status {
	case "queued":
		return "等待中"
	case "running":
		return "执行中"
	case "succeeded":
		return "成功"
	case "failed":
		return "失败"
	case "skipped":
		return "已跳过"
	default:
		return status
	}
}

func errorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func tailText(value string, maxBytes int) string {
	if maxBytes <= 0 || len(value) <= maxBytes {
		return value
	}
	return "[output truncated to latest bytes]\n" + value[len(value)-maxBytes:]
}

func newTaskID() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return time.Now().Format("20060102150405") + "-" + hex.EncodeToString(b[:]), nil
}
