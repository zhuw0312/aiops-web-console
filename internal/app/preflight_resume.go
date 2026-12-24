package app

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"
)

// Only the explicitly read-only preflights are eligible. Service status,
// config validation and mutating operations always keep their original semantics.
const preflightEvidenceMaxAge = 15 * time.Minute

func preflightResumeKey(task Task, scope string) string {
	var script string
	switch task.Action {
	case "cluster_preflight":
		script = clusterPreflightScript()
	case "nginx_preflight":
		script = nginxPreflightScript()
	case "kafka_preflight":
		script = kafkaPreflightScript(task.Targets)
	default:
		return ""
	}
	type identity struct {
		IP, Asset, Account, Alias string
		Ordinal                   int
	}
	peers := make([]identity, 0, len(task.Targets))
	for _, t := range task.Targets {
		if t.AssetID == "" || t.AccountID == "" {
			return ""
		}
		peers = append(peers, identity{t.TargetIP, t.AssetID, t.AccountID, t.Account, t.Ordinal})
	}
	params := task.Redacted().Params
	// Confirmation is not an input to preflight. No secret values are persisted.
	params.DeployConfirmed = false
	data, err := json.Marshal(struct {
		Action, Mode, Scope, Code string
		Peers                     []identity
		Params                    TaskParams
	}{task.Action, task.ExecutionMode, scope, script, peers, params})
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func resumePreflight(task *Task, history []Task, now time.Time) {
	if task.PreflightResumeKey == "" {
		return
	}
	var previous *Task
	mutated := make(map[string]time.Time)
	for i := range history {
		prior := &history[i]
		if prior.Action == task.Action && prior.PreflightResumeKey == task.PreflightResumeKey &&
			(previous == nil || prior.CreatedAt.After(previous.CreatedAt)) {
			previous = prior
		}
		// A later install/configuration/service action on a matching host
		// invalidates the previous observation, even if the change failed.
		if isPlanAction(prior.Action) || isConcurrentPreflightAction(prior.Action) {
			continue
		}
		when := prior.UpdatedAt
		if when.IsZero() {
			when = prior.CreatedAt
		}
		if prior.Status == "queued" || prior.Status == "running" {
			when = now
		}
		for _, t := range prior.Targets {
			if when.After(mutated[t.TargetIP]) {
				mutated[t.TargetIP] = when
			}
		}
		if ip := prior.ConsulTarget.TargetIP; ip != "" && when.After(mutated[ip]) {
			mutated[ip] = when
		}
	}
	if previous == nil || (previous.Status != "succeeded" && previous.Status != "failed") || len(previous.Targets) != len(task.Targets) {
		return
	}
	minimum := now.Add(-preflightEvidenceMaxAge)
	for i := range task.Targets {
		before := previous.Targets[i]
		after := &task.Targets[i]
		if !sameResolvedTarget(before, *after) || before.Ordinal != after.Ordinal ||
			before.Status != "succeeded" || before.ExitCode == nil || *before.ExitCode != 0 ||
			before.FinishedAt == nil || before.FinishedAt.Before(minimum) || before.FinishedAt.After(now) ||
			!mutated[after.TargetIP].Before(*before.FinishedAt) {
			continue
		}
		// Some checks report missing packages or inputs without failing the command.
		// Such reports must not be treated as a passed checkpoint.
		out := strings.ToLower(before.Stdout + "\n" + before.Stderr)
		if strings.Contains(out, "[miss]") || strings.Contains(out, "[error]") || before.Error != "" {
			continue
		}
		after.Status = "succeeded"
		after.Phase = "preflight_reused"
		after.PhaseMessage = "已通过预检，复用结果，未重新连接目标机"
		after.ProgressPercent = 100
		after.StartedAt, after.FinishedAt = before.StartedAt, before.FinishedAt
		after.ExitCode, after.Stdout, after.Stderr = before.ExitCode, before.Stdout, before.Stderr
		task.CompletedTargets++
		task.ReusedPreflightTargets++
		addTaskEvent(task, "success", after.Phase, after.TargetIP, after.PhaseMessage)
	}
	if task.ReusedPreflightTargets == 0 {
		return
	}
	task.ProgressPercent = aggregateProgress(task.CompletedTargets, 0, len(task.Targets))
	if task.ReusedPreflightTargets == len(task.Targets) {
		code := 0
		task.Status, task.Phase = "succeeded", "complete"
		task.PhaseMessage = "复用已通过的预检，未重复执行"
		task.ExitCode, task.FinishedAt = &code, &now
		task.Stdout, task.Stderr = renderTargetOutputs(task.Targets, false), renderTargetOutputs(task.Targets, true)
		task.Summary = renderTaskSummary(*task)
	}
}
