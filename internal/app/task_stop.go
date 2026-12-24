package app

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

func (s *Server) handleTaskStop(w http.ResponseWriter, r *http.Request, taskID string) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	task, err := s.store.Get(taskID)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeError(w, http.StatusNotFound, "task not found")
		} else {
			writeError(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	if task.Status != "queued" && task.Status != "running" {
		writeError(w, http.StatusConflict, "only a queued or running task can be stopped")
		return
	}
	s.requestTaskStop(task.ID)
	s.recordTaskAudit("task_stopped", task)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusAccepted, map[string]bool{"stop_requested": true})
}

func (s *Server) registerTaskCancel(taskID string, cancel context.CancelFunc) {
	s.stopMu.Lock()
	defer s.stopMu.Unlock()
	if s.taskCancels == nil {
		s.taskCancels = make(map[string]context.CancelFunc)
	}
	s.taskCancels[taskID] = cancel
}

func (s *Server) unregisterTaskCancel(taskID string) {
	s.stopMu.Lock()
	defer s.stopMu.Unlock()
	delete(s.taskCancels, taskID)
}

func (s *Server) requestTaskStop(taskID string) {
	s.stopMu.Lock()
	if s.stoppedTasks == nil {
		s.stoppedTasks = make(map[string]bool)
	}
	s.stoppedTasks[taskID] = true
	cancel := s.taskCancels[taskID]
	s.stopMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (s *Server) taskStopRequested(taskID string) bool {
	s.stopMu.Lock()
	defer s.stopMu.Unlock()
	return s.stoppedTasks[taskID]
}

func (s *Server) clearTaskStop(taskID string) {
	s.stopMu.Lock()
	defer s.stopMu.Unlock()
	delete(s.stoppedTasks, taskID)
}

func (s *Server) runTarget(ctx context.Context, task Task, target Target, onProgress func(string)) (string, string, int, error) {
	if s.taskRunner != nil {
		return s.taskRunner(ctx, task, target, onProgress)
	}
	return s.webTerm.RunWithProgressContext(ctx, task, target, onProgress)
}

func (s *Server) stopRemoteManaged(task *Task, target *Target) {
	if s.remoteStopper != nil {
		s.recordRemoteStop(task, target, s.remoteStopper(*task, *target))
		return
	}
	if s.taskRunner != nil || s.webTerm == nil || s.webTerm.jumpserver == nil {
		return
	}
	spec, err := webTerminalAction(*task, *target, task.ID+"-"+target.TargetIP)
	if err != nil || !spec.Managed {
		return
	}
	s.recordRemoteStop(task, target, s.webTerm.StopManaged(*task, *target))
}

func (s *Server) recordRemoteStop(task *Task, target *Target, err error) {
	if err != nil {
		addTaskEvent(task, "error", "stopped", target.TargetIP, "未能确认终止目标机上的部署进程，请人工检查："+boundedBrowserDiagnostic(err.Error()))
		return
	}
	addTaskEvent(task, "info", "stopped", target.TargetIP, "已终止目标机上的部署进程")
}

// A console restart drops the in-memory execution state while managed remote
// processes keep running on their targets, so such records must not stay running.
func recoverInterruptedTasks(dataDir string) {
	taskDirs, _ := filepath.Glob(filepath.Join(dataDir, "bridge-sessions", "*", "tasks"))
	for _, dir := range append([]string{filepath.Join(dataDir, "tasks")}, taskDirs...) {
		store, err := NewTaskStore(filepath.Dir(dir))
		if err != nil {
			continue
		}
		tasks, err := store.List()
		if err != nil {
			continue
		}
		for _, task := range tasks {
			if task.Status != "running" && task.Status != "queued" {
				continue
			}
			now := time.Now()
			task.Status, task.Phase = "failed", "interrupted"
			task.Error = "控制台服务重启导致任务中断；目标机上的部署进程可能已在后台完成，请核对节点状态"
			task.PhaseMessage = task.Error
			task.FinishedAt, task.ProgressPercent = &now, 100
			for i := range task.Targets {
				switch task.Targets[i].Status {
				case "succeeded", "failed", "skipped":
				default:
					task.Targets[i].Status, task.Targets[i].Phase = "failed", "interrupted"
					task.Targets[i].PhaseMessage = "控制台重启时任务中断，节点最终状态未知"
					task.Targets[i].FinishedAt, task.Targets[i].ProgressPercent = &now, 100
				}
			}
			addTaskEvent(&task, "error", "interrupted", task.CurrentTarget, task.Error)
			task.Summary = renderTaskSummary(task)
			_ = store.Save(task)
		}
	}
}
