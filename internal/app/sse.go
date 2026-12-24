package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"
)

const (
	ssePollInterval      = 500 * time.Millisecond
	sseKeepaliveInterval = 15 * time.Second
)

func taskStreamFingerprint(t Task) string {
	return fmt.Sprintf("%s|%s|%d|%d|%d|%d|%d|%s",
		t.Status,
		t.Phase,
		t.ProgressPercent,
		t.CompletedTargets,
		len(t.Stdout),
		len(t.Stderr),
		len(t.Events),
		t.UpdatedAt.UTC().Format(time.RFC3339Nano),
	)
}

func isTerminalTaskStatus(status string) bool {
	return status == "succeeded" || status == "failed"
}

// handleTaskEvents streams redacted task snapshots over Server-Sent Events.
// Authentication stays in request headers (X-AIOPS-Token / X-AIOPS-Session);
// never accept credentials in the URL query string.
func (s *Server) handleTaskEvents(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if err := validateTaskID(id); err != nil {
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
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	writeSnapshot := func(t Task) bool {
		payload, marshalErr := json.Marshal(t.Redacted())
		if marshalErr != nil {
			return false
		}
		if _, writeErr := fmt.Fprintf(w, "event: task\ndata: %s\n\n", payload); writeErr != nil {
			return false
		}
		flusher.Flush()
		return true
	}

	if !writeSnapshot(task) {
		return
	}
	if isTerminalTaskStatus(task.Status) {
		return
	}

	lastFP := taskStreamFingerprint(task)
	pollTicker := time.NewTicker(ssePollInterval)
	defer pollTicker.Stop()
	keepaliveTicker := time.NewTicker(sseKeepaliveInterval)
	defer keepaliveTicker.Stop()

	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case <-keepaliveTicker.C:
			if _, writeErr := fmt.Fprint(w, ": keepalive\n\n"); writeErr != nil {
				return
			}
			flusher.Flush()
		case <-pollTicker.C:
			current, getErr := s.store.Get(id)
			if getErr != nil {
				return
			}
			fp := taskStreamFingerprint(current)
			if fp != lastFP {
				lastFP = fp
				if !writeSnapshot(current) {
					return
				}
			}
			if isTerminalTaskStatus(current.Status) {
				return
			}
		}
	}
}
