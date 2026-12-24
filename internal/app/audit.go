package app

import (
	"bufio"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const defaultAuditMaxLines = 500

// AuditEntry captures a redacted operational audit event persisted as JSONL.
// Secrets (passwords, webhooks, cookies, tokens) are never stored here.
type AuditEntry struct {
	Time       time.Time `json:"time"`
	Event      string    `json:"event"`
	Actor      string    `json:"actor,omitempty"`
	TaskID     string    `json:"task_id,omitempty"`
	Action     string    `json:"action,omitempty"`
	Targets    []string  `json:"targets,omitempty"`
	Middleware string    `json:"middleware,omitempty"`
	Template   string    `json:"template,omitempty"`
	Status     string    `json:"status,omitempty"`
	ExitCode   *int      `json:"exit_code,omitempty"`
	DurationMs int64     `json:"duration_ms,omitempty"`
	Error      string    `json:"error,omitempty"`
}

type AuditLogger struct {
	mu   sync.Mutex
	path string
}

func NewAuditLogger(dataDir string) (*AuditLogger, error) {
	if strings.TrimSpace(dataDir) == "" {
		return nil, nil
	}
	if err := os.MkdirAll(dataDir, 0755); err != nil {
		return nil, err
	}
	return &AuditLogger{path: filepath.Join(dataDir, "audit.jsonl")}, nil
}

func (l *AuditLogger) Record(entry AuditEntry) error {
	if l == nil || l.path == "" {
		return nil
	}
	if entry.Time.IsZero() {
		entry.Time = time.Now().UTC()
	}
	if len(entry.Error) > 512 {
		entry.Error = entry.Error[:512]
	}
	line, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	line = append(line, '\n')

	l.mu.Lock()
	defer l.mu.Unlock()
	file, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return err
	}
	_, writeErr := file.Write(line)
	closeErr := file.Close()
	if writeErr != nil {
		return writeErr
	}
	return closeErr
}

// Recent returns up to limit newest audit entries (newest first).
func (l *AuditLogger) Recent(limit int) ([]AuditEntry, error) {
	if l == nil || l.path == "" {
		return []AuditEntry{}, nil
	}
	if limit <= 0 {
		limit = 100
	}
	if limit > defaultAuditMaxLines {
		limit = defaultAuditMaxLines
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	file, err := os.Open(l.path)
	if err != nil {
		if os.IsNotExist(err) {
			return []AuditEntry{}, nil
		}
		return nil, err
	}
	defer file.Close()

	var all []AuditEntry
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 64*1024), 512*1024)
	for scanner.Scan() {
		raw := strings.TrimSpace(scanner.Text())
		if raw == "" {
			continue
		}
		var entry AuditEntry
		if err := json.Unmarshal([]byte(raw), &entry); err != nil {
			continue
		}
		all = append(all, entry)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if len(all) > limit {
		all = all[len(all)-limit:]
	}
	for i, j := 0, len(all)-1; i < j; i, j = i+1, j-1 {
		all[i], all[j] = all[j], all[i]
	}
	return all, nil
}

func (s *Server) auditActor() string {
	if s != nil && strings.TrimSpace(s.actor) != "" {
		return s.actor
	}
	return "local"
}

func (s *Server) recordTaskAudit(event string, task Task) {
	if s == nil || s.audit == nil {
		return
	}
	targets := targetIPs(task.Targets)
	if len(targets) == 0 && strings.TrimSpace(task.TargetIP) != "" {
		targets = []string{strings.TrimSpace(task.TargetIP)}
	}
	var durationMs int64
	if task.FinishedAt != nil && !task.CreatedAt.IsZero() && task.FinishedAt.After(task.CreatedAt) {
		durationMs = task.FinishedAt.Sub(task.CreatedAt).Milliseconds()
	}
	_ = s.audit.Record(AuditEntry{
		Event:      event,
		Actor:      s.auditActor(),
		TaskID:     task.ID,
		Action:     task.Action,
		Targets:    targets,
		Status:     task.Status,
		ExitCode:   task.ExitCode,
		DurationMs: durationMs,
		Error:      task.Error,
	})
}

func (s *Server) recordTemplateAudit(event, middleware, name string) {
	if s == nil || s.audit == nil {
		return
	}
	_ = s.audit.Record(AuditEntry{
		Event:      event,
		Actor:      s.auditActor(),
		Middleware: middleware,
		Template:   name,
		Status:     "succeeded",
	})
}

func (s *Server) handleAuditLog(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	limit := 100
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
			limit = parsed
		}
	}
	entries, err := s.audit.Recent(limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": entries})
}
