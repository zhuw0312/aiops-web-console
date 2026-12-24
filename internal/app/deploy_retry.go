package app

import (
	"errors"
	"net/http"
	"time"
)

func deploymentPeers(task Task) []Target {
	if len(task.ClusterTargets) > 0 {
		return task.ClusterTargets
	}
	return task.Targets
}

// The retry execution set is distinct from the immutable original topology.
func (s *Server) createDeployRetry(w http.ResponseWriter, previousID, action string, supplied TaskParams) bool {
	s.store.retryMu.Lock()
	defer s.store.retryMu.Unlock()
	previous, err := s.store.Get(previousID)
	if err != nil || previous.Action != action || !isDeployAction(action) || previous.Status != "failed" {
		writeError(w, http.StatusBadRequest, "retry source must be a failed deployment task of the same action in this session")
		return false
	}
	history, err := s.store.List()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "unable to verify deployment retry history")
		return false
	}
	for _, child := range history {
		if child.RetryOfTaskID == previous.ID && child.Action == action {
			writeError(w, http.StatusConflict, "此任务已有后续重试，请从最新任务继续，避免重复执行已成功的节点")
			return false
		}
	}
	peers := deploymentPeers(previous)
	if len(peers) == 0 {
		writeError(w, http.StatusBadRequest, "original deployment topology is missing")
		return false
	}
	if action == "kibana_deploy" {
		if err := validateActionTargets(action, peers); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return false
		}
	}
	topology := make([]Target, len(peers))
	for i, peer := range peers {
		resolved, err := s.resolveExplicitTarget(registrationTarget(peer))
		if err != nil || !sameResolvedTarget(resolved, peer) {
			writeError(w, http.StatusBadRequest, "original target asset or account is no longer authorized: "+peer.TargetIP)
			return false
		}
		resolved.Ordinal = i + 1
		topology[i] = resolved
	}
	targets, err := deployRetryTargets(previous.Targets, topology)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return false
	}
	if len(targets) == 0 {
		writeError(w, http.StatusConflict, "no failed nodes to retry")
		return false
	}
	if err := s.validateManagedExecutionSession(); err != nil {
		writeError(w, http.StatusServiceUnavailable, err.Error())
		return false
	}
	templates, err := s.templates.Bundle(actionMiddleware(action))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return false
	}
	params, err := mergeRetryParams(previous, supplied)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return false
	}
	id, err := newTaskID()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return false
	}
	params.PackageURLs = mergePackageURLs(s.cfg.PackageURLs)
	now := time.Now()
	task := Task{ID: id, Action: action, TargetIP: targets[0].TargetIP, Targets: targets,
		ClusterTargets: topology, Params: params, Templates: templates, RetryOfTaskID: previousID,
		Status: "queued", Phase: "queued", TotalTargets: len(targets), CreatedAt: now, UpdatedAt: now}
	if err := s.store.Save(task); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return false
	}
	go s.runTask(task)
	writeJSON(w, http.StatusAccepted, task.Redacted())
	return true
}

func mergeRetryParams(previous Task, supplied TaskParams) (TaskParams, error) {
	params := previous.Params
	params.NacosMySQLHost = firstNonEmpty(supplied.NacosMySQLHost, params.NacosMySQLHost)
	params.NacosMySQLPort = firstNonEmpty(supplied.NacosMySQLPort, params.NacosMySQLPort, "3306")
	params.NacosMySQLDB = firstNonEmpty(supplied.NacosMySQLDB, params.NacosMySQLDB)
	params.NacosMySQLUser = firstNonEmpty(supplied.NacosMySQLUser, params.NacosMySQLUser)
	params.NacosMySQLPassword = supplied.NacosMySQLPassword
	params.NacosMySQLOldPass = supplied.NacosMySQLOldPass
	params.NacosUpdateDBPass = false
	params.VMWeComWebhookURL = supplied.VMWeComWebhookURL
	params.VMAlertSite = firstNonEmpty(supplied.VMAlertSite, params.VMAlertSite)
	if len(supplied.ESHosts) > 0 && previous.Action != "kibana_deploy" {
		params.ESHosts = supplied.ESHosts
	}
	params.DeployConfirmed = true
	if err := validateActionParams(previous.Action, params); err != nil {
		return TaskParams{}, err
	}
	return params, nil
}

func deployRetryTargets(previous, topology []Target) ([]Target, error) {
	var targets []Target
	seen := make(map[int]bool)
	for _, failed := range previous {
		if failed.Status != "failed" && failed.Status != "skipped" {
			continue
		}
		if failed.Ordinal < 1 || failed.Ordinal > len(topology) || seen[failed.Ordinal] || !sameResolvedTarget(failed, topology[failed.Ordinal-1]) {
			return nil, errors.New("target identity does not match the original deployment topology")
		}
		seen[failed.Ordinal] = true
		target := topology[failed.Ordinal-1]
		target.Status, target.Phase = "queued", "queued"
		targets = append(targets, target)
	}
	return targets, nil
}
