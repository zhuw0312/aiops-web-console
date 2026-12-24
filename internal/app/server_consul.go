package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

func (s *Server) handleConsulRegistrationCandidates(w http.ResponseWriter, r *http.Request, sourceID string) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	source, err := s.store.Get(sourceID)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeError(w, http.StatusNotFound, "source task not found")
		} else {
			writeError(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	if source.Action != "victoriametrics_deploy" || source.Status != "succeeded" || len(source.Targets) != 1 || !source.Params.StartService {
		writeError(w, http.StatusConflict, "only a successful started VictoriaMetrics deployment can load registration candidates")
		return
	}
	tasks, err := s.store.List()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, consulRegistrationCandidatesFromTasks(tasks, source.ID))
}

func (s *Server) handleConsulRegistrationPlan(w http.ResponseWriter, r *http.Request, sourceID string) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if s.taskLease != nil {
		if !s.taskLease.acquireTask() {
			writeError(w, http.StatusConflict, "another task is active in this session")
			return
		}
		defer s.taskLease.releaseTask()
	}
	var req struct {
		ConsulTarget Target                        `json:"consul_target"`
		Selections   []ConsulRegistrationSelection `json:"selections"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "registration plan request is invalid")
		return
	}
	if decoder.Decode(&struct{}{}) != io.EOF {
		writeError(w, http.StatusBadRequest, "registration plan request must contain one JSON object")
		return
	}
	var source Task
	var err error
	if sourceID != "" {
		source, err = s.store.Get(sourceID)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				writeError(w, http.StatusNotFound, "source task not found")
			} else {
				writeError(w, http.StatusInternalServerError, err.Error())
			}
			return
		}
		if source.Action != "victoriametrics_deploy" || !registrationSourceEligible(source) {
			writeError(w, http.StatusConflict, "victoriametrics_deploy must be successful, single-target, and have start_service=true")
			return
		}
	}
	if s.consulPlanRunner == nil {
		if err := s.validateManagedExecutionSession(); err != nil {
			writeError(w, http.StatusServiceUnavailable, err.Error())
			return
		}
	}
	consulTarget, err := s.resolveExplicitTarget(registrationTarget(req.ConsulTarget))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if sourceID != "" && !sameResolvedTarget(consulTarget, source.Targets[0]) {
		writeError(w, http.StatusBadRequest, "Consul target must match the successful VictoriaMetrics control-plane target")
		return
	}
	if sourceID == "" {
		id, idErr := newTaskID()
		if idErr != nil {
			writeError(w, http.StatusInternalServerError, idErr.Error())
			return
		}
		source = Task{ID: id, Action: "consul_registration_source", Status: "succeeded", Targets: []Target{consulTarget}, Params: TaskParams{StartService: true}, CreatedAt: time.Now()}
	}
	resolvedSelections := make([]ConsulRegistrationSelection, 0, len(req.Selections))
	for _, selection := range req.Selections {
		if sourceID == "" {
			for _, middleware := range selection.Middlewares {
				if !eligibleBatchMiddleware(middleware) {
					writeError(w, http.StatusBadRequest, "middleware is not supported by batch registration: "+middleware)
					return
				}
			}
		}
		var resolved Target
		var resolveErr error
		if selection.Target.AssetID == "" && selection.Target.AccountID == "" && selection.Target.Account == "" {
			resolved, resolveErr = s.resolveDefaultTarget(strings.TrimSpace(selection.Target.TargetIP))
		} else {
			resolved, resolveErr = s.resolveExplicitTarget(registrationTarget(selection.Target))
		}
		if resolveErr != nil {
			writeError(w, http.StatusBadRequest, resolveErr.Error())
			return
		}
		resolvedSelections = append(resolvedSelections, ConsulRegistrationSelection{Target: resolved, Middlewares: append([]string(nil), selection.Middlewares...)})
	}
	items, err := managedConsulRegistrations(resolvedSelections)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if !s.claimConsulRegistration(source.ID, "plan") {
		writeError(w, http.StatusConflict, "an active Consul registration plan or task already exists for this source task")
		return
	}
	defer s.releaseConsulRegistration(source.ID, "plan")
	ref, err := newConsulPlanReference(source.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	consulAPI, err := consulAPIAddress(consulTarget.TargetIP)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	planTargets := make([]Target, len(resolvedSelections))
	for i := range resolvedSelections {
		planTargets[i] = resolvedSelections[i].Target
	}
	assignTargetOrdinals(planTargets)
	plan := ConsulRegistrationPlan{Reference: ref, SourceTaskID: source.ID, ConsulTarget: consulTarget, ConsulAPI: consulAPI, Targets: planTargets, Selections: resolvedSelections, Items: items}
	planTask := Task{ID: "consul-plan-" + source.ID, Action: "consul_registration_plan", Targets: []Target{consulTarget}, ConsulTarget: consulTarget, RegistrationItems: items, Params: TaskParams{ConsulAPI: consulAPI}}
	var output string
	if s.consulPlanRunner != nil {
		output, err = s.consulPlanRunner(planTask, consulTarget, ref)
	} else if s.webTerm != nil {
		output, _, _, err = s.webTerm.RunWithProgress(planTask, consulTarget, nil)
	} else {
		err = errors.New("jumpserver web terminal executor is not configured")
	}
	if err != nil {
		writeError(w, http.StatusBadGateway, "unable to inspect Consul registration state: "+err.Error())
		return
	}
	plan.Counts, err = applyConsulPlanDecisions(plan.Items, output)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	plan.HasConflicts = plan.Counts.Conflict > 0
	source.RegistrationPlan = &plan
	if err := s.store.Save(source); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, plan)
}

func (s *Server) handleCreateConsulRegistrationTask(w http.ResponseWriter, planRef, retryTaskID string, params TaskParams) {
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
	if !params.DeployConfirmed {
		writeError(w, http.StatusBadRequest, "consul_register_middleware requires deploy_confirmed=true")
		return
	}
	parts := strings.SplitN(planRef, ".", 2)
	if len(parts) != 2 || parts[0] == "" {
		writeError(w, http.StatusBadRequest, "consul_plan_ref is required")
		return
	}
	source, err := s.store.Get(parts[0])
	if err != nil || source.RegistrationPlan == nil || source.RegistrationPlan.Reference != planRef {
		writeError(w, http.StatusBadRequest, "consul_plan_ref is invalid or expired")
		return
	}
	if source.RegistrationPlan.HasConflicts {
		writeError(w, http.StatusConflict, "registration plan contains conflicts")
		return
	}
	if !registrationSourceEligible(source) {
		writeError(w, http.StatusConflict, "source task is no longer eligible")
		return
	}
	if s.jumpserver != nil {
		resolvedConsul, resolveErr := s.resolveExplicitTarget(source.RegistrationPlan.ConsulTarget)
		if resolveErr != nil || !sameResolvedTarget(resolvedConsul, source.Targets[0]) {
			writeError(w, http.StatusBadRequest, "registration plan Consul target is no longer valid in JumpServer")
			return
		}
		for _, plannedTarget := range source.RegistrationPlan.Targets {
			resolved, resolveErr := s.resolveExplicitTarget(plannedTarget)
			if resolveErr != nil || !sameResolvedTarget(resolved, plannedTarget) {
				writeError(w, http.StatusBadRequest, "registration plan business target is no longer valid in JumpServer")
				return
			}
		}
	}
	expectedAPI, apiErr := consulAPIAddress(source.RegistrationPlan.ConsulTarget.TargetIP)
	if apiErr != nil || source.RegistrationPlan.ConsulAPI != expectedAPI {
		writeError(w, http.StatusBadRequest, "registration plan Consul API is invalid")
		return
	}
	if !sameResolvedTarget(source.RegistrationPlan.ConsulTarget, source.Targets[0]) {
		writeError(w, http.StatusBadRequest, "registration plan Consul target is invalid")
		return
	}
	expectedItems, expectedErr := managedConsulRegistrations(source.RegistrationPlan.Selections)
	if expectedErr != nil || len(expectedItems) != len(source.RegistrationPlan.Items) {
		writeError(w, http.StatusBadRequest, "registration plan selections are invalid")
		return
	}
	if source.Action == "consul_registration_source" {
		for _, item := range expectedItems {
			if !eligibleBatchMiddleware(item.Middleware) {
				writeError(w, http.StatusBadRequest, "registration plan contains unsupported batch middleware")
				return
			}
		}
	}
	for i := range expectedItems {
		actual := source.RegistrationPlan.Items[i]
		if actual.TargetOrdinal != expectedItems[i].TargetOrdinal || actual.Middleware != expectedItems[i].Middleware || actual.Role != expectedItems[i].Role || !equalConsulRegistration(actual.Payload, expectedItems[i].Payload) {
			writeError(w, http.StatusBadRequest, "registration plan item does not match its fixed selection")
			return
		}
	}
	if err := validateConsulRegistrationItems(source.RegistrationPlan.Targets, source.RegistrationPlan.Items, true); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	items := append([]ConsulRegistrationItem(nil), source.RegistrationPlan.Items...)
	if retryTaskID != "" {
		previous, getErr := s.store.Get(retryTaskID)
		if getErr != nil || previous.SourceTaskID != source.ID || previous.Action != "consul_register_middleware" || previous.Params.ConsulPlanRef != planRef {
			writeError(w, http.StatusBadRequest, "retry_task_id is invalid")
			return
		}
		if previous.Status != "succeeded" && previous.Status != "failed" {
			writeError(w, http.StatusConflict, "retry task is not terminal")
			return
		}
		items = nil
		for _, previousItem := range previous.RegistrationItems {
			planItem, ok := registrationItemByID(source.RegistrationPlan.Items, previousItem.Payload.ID)
			if !ok || !equalRegistrationPlanItem(previousItem, planItem) {
				writeError(w, http.StatusBadRequest, "retry task contains an item outside the approved plan")
				return
			}
			if previousItem.Status == "failed" || previousItem.Status == "skipped" {
				planItem.Status, planItem.Message = "queued", ""
				items = append(items, planItem)
			}
		}
		if len(items) == 0 {
			writeError(w, http.StatusConflict, "retry task has no retryable registration items")
			return
		}
	}
	targets := append([]Target(nil), source.RegistrationPlan.Targets...)
	if retryTaskID != "" {
		used := map[int]bool{}
		var retryTargets []Target
		for _, item := range items {
			if item.TargetOrdinal <= 0 || item.TargetOrdinal > len(targets) {
				writeError(w, http.StatusBadRequest, "retry task contains invalid registration target")
				return
			}
			if used[item.TargetOrdinal] {
				continue
			}
			used[item.TargetOrdinal] = true
			retryTargets = append(retryTargets, targets[item.TargetOrdinal-1])
		}
		// Preserve item-to-target association after target filtering.
		for i := range items {
			for j := range retryTargets {
				if retryTargets[j].TargetIP == items[i].Payload.Address {
					items[i].TargetOrdinal = j + 1
					break
				}
			}
		}
		targets = retryTargets
	}
	if len(targets) == 0 || len(items) == 0 || validateConsulRegistrationItems(targets, items, true) != nil {
		writeError(w, http.StatusBadRequest, "retry task registration targets are invalid")
		return
	}
	if err := s.validateManagedExecutionSession(); err != nil {
		writeError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	id, err := newTaskID()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !s.claimConsulRegistration(source.ID, id) {
		writeError(w, http.StatusConflict, "an active VictoriaMetrics component registration already exists for this source task")
		return
	}
	now := time.Now()
	params.ConsulAPI = expectedAPI
	params.ConsulPlanRef = planRef
	assignTargetOrdinals(targets)
	task := Task{ID: id, Action: "consul_register_middleware", TargetIP: targets[0].TargetIP, Targets: targets, ConsulTarget: source.RegistrationPlan.ConsulTarget, Params: params, Status: "queued", Phase: "queued", PhaseMessage: "等待注册", TotalTargets: len(targets), RegistrationItems: items, SourceTaskID: source.ID, RetryOfTaskID: retryTaskID, CreatedAt: now, UpdatedAt: now}
	if err := s.store.Save(task); err != nil {
		s.releaseConsulRegistration(source.ID, id)
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	go s.runTask(task)
	releaseLease = false
	writeJSON(w, http.StatusAccepted, task.Redacted())
}

func (s *Server) runConsulRegistrationTask(task Task) {
	defer s.releaseConsulRegistration(task.SourceTaskID, task.ID)
	now := time.Now()
	task.Status = "running"
	task.Phase = "registering"
	task.PhaseMessage = "按计划顺序注册 Consul 服务"
	task.TotalTargets = len(task.Targets)
	_ = s.store.Save(task)
	expectedAPI, apiErr := consulAPIAddress(task.ConsulTarget.TargetIP)
	if apiErr != nil || task.Params.ConsulAPI != expectedAPI || validateConsulRegistrationItems(task.Targets, task.RegistrationItems, true) != nil {
		code := 1
		task.Status, task.Phase, task.PhaseMessage = "failed", "failed", "Consul 注册计划校验失败"
		task.ExitCode = &code
		task.ProgressPercent = 100
		task.FinishedAt = &now
		_ = s.store.Save(task)
		return
	}
	for i := range task.RegistrationItems {
		item := &task.RegistrationItems[i]
		if item.TargetOrdinal < 1 || item.TargetOrdinal > len(task.Targets) {
			item.Status, item.Message = "failed", "registration target association is invalid"
			break
		}
		target := &task.Targets[item.TargetOrdinal-1]
		target.Status, target.Phase, target.PhaseMessage = "running", "registering", "检查并注册业务中间件"
		task.CurrentTarget = target.TargetIP
		item.Status = "running"
		addTaskEvent(&task, "info", "registering", target.TargetIP, item.Payload.ID)
		var stdout, stderr string
		var code int
		var err error
		if s.consulItemRunner != nil {
			stdout, stderr, code, err = s.consulItemRunner(task, *target, *item)
		} else if s.webTerm != nil {
			itemTask := task
			itemTask.RegistrationItems = []ConsulRegistrationItem{*item}
			stdout, stderr, code, err = s.webTerm.RunWithProgress(itemTask, *target, nil)
		} else {
			err = errors.New("jumpserver web terminal executor is not configured")
			code = 2
		}
		item.Status = "succeeded"
		item.Message = "Consul registration accepted and verified"
		if err != nil || code != 0 {
			item.Status = "failed"
			item.Message = firstNonEmpty(errorText(err), strings.TrimSpace(stderr), "registration failed")
			target.Status, target.Phase, target.PhaseMessage = "failed", "failed", item.Message
			addTaskEvent(&task, "error", "failed", target.TargetIP, item.Message)
			for j := i + 1; j < len(task.RegistrationItems); j++ {
				task.RegistrationItems[j].Status = "skipped"
				task.RegistrationItems[j].Message = "前序注册失败，未执行"
			}
			task.Stdout, task.Stderr = sanitizeOutput(stdout), sanitizeOutput(stderr)
			break
		}
		target.Status, target.Phase, target.PhaseMessage = "succeeded", "complete", "所选中间件已注册"
		if strings.Contains(stdout, "__AIOPS_CONSUL_RESULT__|already_matching") {
			item.Status, item.Message = "already_matching", "Consul already contains the matching managed registration"
		}
		if strings.Contains(stdout, "__AIOPS_CONSUL_RESULT__|updated") {
			item.Status, item.Message = "updated", "Managed Consul registration updated and verified"
		}
		_ = s.store.Save(task)
	}
	failed := false
	for _, item := range task.RegistrationItems {
		if item.Status == "failed" || item.Status == "skipped" || item.Status == "conflict" {
			failed = true
		}
	}
	code := 0
	if failed {
		code = 1
		task.Status = "failed"
		task.Phase = "failed"
		task.PhaseMessage = "部分 Consul 注册失败"
	} else {
		task.Status = "succeeded"
		task.Phase = "complete"
		task.PhaseMessage = "Consul 注册完成"
	}
	task.ExitCode = &code
	task.ProgressPercent = 100
	for i := range task.Targets {
		if task.Targets[i].Status == "succeeded" || task.Targets[i].Status == "failed" {
			task.CompletedTargets++
		}
	}
	task.FinishedAt = &now
	task.Summary = renderRegistrationSummary(task)
	addTaskEvent(&task, map[bool]string{true: "error", false: "success"}[failed], task.Phase, task.CurrentTarget, task.PhaseMessage)
	_ = s.store.Save(task)
}

func sameResolvedTarget(a, b Target) bool {
	return a.TargetIP == b.TargetIP && a.AssetID == b.AssetID && a.AccountID == b.AccountID && a.Account == b.Account
}

func registrationItemByID(items []ConsulRegistrationItem, id string) (ConsulRegistrationItem, bool) {
	for _, item := range items {
		if item.Payload.ID == id {
			return item, true
		}
	}
	return ConsulRegistrationItem{}, false
}

func equalRegistrationPlanItem(a, b ConsulRegistrationItem) bool {
	return a.Ordinal == b.Ordinal && a.TargetOrdinal == b.TargetOrdinal && a.Middleware == b.Middleware && a.Role == b.Role && a.Decision == b.Decision && a.Operation == b.Operation && a.Current == b.Current && equalConsulRegistration(a.Payload, b.Payload)
}

func (s *Server) claimConsulRegistration(sourceTaskID, taskID string) bool {
	s.consulRegistrationMu.Lock()
	defer s.consulRegistrationMu.Unlock()
	if s.activeConsulRegistrations == nil {
		s.activeConsulRegistrations = make(map[string]string)
	}
	if s.activeConsulRegistrations[sourceTaskID] != "" {
		return false
	}
	s.activeConsulRegistrations[sourceTaskID] = taskID
	return true
}

func (s *Server) releaseConsulRegistration(sourceTaskID, taskID string) {
	s.consulRegistrationMu.Lock()
	defer s.consulRegistrationMu.Unlock()
	if s.activeConsulRegistrations[sourceTaskID] == taskID {
		delete(s.activeConsulRegistrations, sourceTaskID)
	}
}

func renderRegistrationSummary(task Task) string {
	var b strings.Builder
	for _, item := range task.RegistrationItems {
		fmt.Fprintf(&b, "%s %s: %s\n", item.Status, item.Payload.ID, item.Message)
	}
	return strings.TrimSpace(b.String())
}
