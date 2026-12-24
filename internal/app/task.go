package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
)

type Task struct {
	ID                     string                   `json:"id"`
	Action                 string                   `json:"action"`
	TargetIP               string                   `json:"target_ip"`
	Targets                []Target                 `json:"targets,omitempty"`
	ClusterTargets         []Target                 `json:"cluster_targets,omitempty"`
	AssetID                string                   `json:"asset_id"`
	AssetName              string                   `json:"asset_name,omitempty"`
	AccountID              string                   `json:"account_id"`
	Account                string                   `json:"account,omitempty"`
	JumpHost               string                   `json:"jump_host,omitempty"`
	Params                 TaskParams               `json:"params,omitempty"`
	Status                 string                   `json:"status"`
	Stdout                 string                   `json:"stdout"`
	Stderr                 string                   `json:"stderr"`
	ExitCode               *int                     `json:"exit_code,omitempty"`
	Error                  string                   `json:"error,omitempty"`
	Phase                  string                   `json:"phase,omitempty"`
	PhaseMessage           string                   `json:"phase_message,omitempty"`
	ProgressPercent        int                      `json:"progress_percent,omitempty"`
	CompletedTargets       int                      `json:"completed_targets,omitempty"`
	TotalTargets           int                      `json:"total_targets,omitempty"`
	CurrentTarget          string                   `json:"current_target,omitempty"`
	Summary                string                   `json:"summary,omitempty"`
	Events                 []TaskEvent              `json:"events,omitempty"`
	Templates              map[string]string        `json:"-"`
	ExecutionMode          string                   `json:"execution_mode,omitempty"`
	RegistrationPlan       *ConsulRegistrationPlan  `json:"consul_registration_plan,omitempty"`
	RegistrationItems      []ConsulRegistrationItem `json:"registration_items,omitempty"`
	ConsulTarget           Target                   `json:"consul_target,omitempty"`
	SourceTaskID           string                   `json:"source_task_id,omitempty"`
	RetryOfTaskID          string                   `json:"retry_of_task_id,omitempty"`
	PreflightResumeKey     string                   `json:"preflight_resume_key,omitempty"`
	ReusedPreflightTargets int                      `json:"reused_preflight_targets,omitempty"`
	StopRequested          bool                     `json:"stop_requested,omitempty"`
	CreatedAt              time.Time                `json:"created_at"`
	UpdatedAt              time.Time                `json:"updated_at"`
	FinishedAt             *time.Time               `json:"finished_at,omitempty"`
	BrowserClaimedAt       *time.Time               `json:"browser_claimed_at,omitempty"`
	BrowserDeadline        *time.Time               `json:"browser_deadline,omitempty"`
}

type Target struct {
	TargetIP        string     `json:"target_ip"`
	AssetID         string     `json:"asset_id"`
	AssetName       string     `json:"asset_name,omitempty"`
	AccountID       string     `json:"account_id"`
	Account         string     `json:"account,omitempty"`
	Ordinal         int        `json:"ordinal,omitempty"`
	Status          string     `json:"status"`
	Stdout          string     `json:"stdout,omitempty"`
	Stderr          string     `json:"stderr,omitempty"`
	ExitCode        *int       `json:"exit_code,omitempty"`
	Error           string     `json:"error,omitempty"`
	Phase           string     `json:"phase,omitempty"`
	PhaseMessage    string     `json:"phase_message,omitempty"`
	ProgressPercent int        `json:"progress_percent,omitempty"`
	StartedAt       *time.Time `json:"started_at,omitempty"`
	FinishedAt      *time.Time `json:"finished_at,omitempty"`
}

type TaskEvent struct {
	Time     time.Time `json:"time"`
	Level    string    `json:"level"`
	Phase    string    `json:"phase,omitempty"`
	TargetIP string    `json:"target_ip,omitempty"`
	Message  string    `json:"message"`
}

type TaskParams struct {
	PackageURLs        map[string][]string `json:"-"`
	NacosMySQLHost     string              `json:"nacos_mysql_host,omitempty"`
	NacosMySQLPort     string              `json:"nacos_mysql_port,omitempty"`
	NacosMySQLDB       string              `json:"nacos_mysql_db,omitempty"`
	NacosMySQLUser     string              `json:"nacos_mysql_user,omitempty"`
	NacosUpdateDBPass  bool                `json:"nacos_update_db_password,omitempty"`
	NacosMySQLOldPass  string              `json:"nacos_mysql_old_password,omitempty"`
	NacosMySQLPassword string              `json:"nacos_mysql_password,omitempty"`
	VMWeComWebhookURL  string              `json:"vm_wecom_webhook_url,omitempty"`
	VMAlertSite        string              `json:"vm_alert_site,omitempty"`
	ESHosts            []string            `json:"es_hosts,omitempty"`
	DeployConfirmed    bool                `json:"deploy_confirmed,omitempty"`
	StartService       bool                `json:"start_service"`
	StartServiceSet    bool                `json:"-"`
	ConsulPlanRef      string              `json:"consul_plan_ref,omitempty"`
	ConsulAPI          string              `json:"consul_api,omitempty"`
	RetryTaskID        string              `json:"retry_task_id,omitempty"`
}

func (p *TaskParams) UnmarshalJSON(data []byte) error {
	type alias TaskParams
	var decoded alias
	if err := json.Unmarshal(data, &decoded); err != nil {
		return err
	}
	*p = TaskParams(decoded)
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	if _, ok := fields["start_service"]; ok {
		p.StartServiceSet = true
	}
	return nil
}

const (
	defaultMaxRetainedTasks = 200
	defaultTaskMaxAge       = 30 * 24 * time.Hour
	taskPruneMinInterval    = time.Minute
)

type TaskStore struct {
	dir         string
	mu          sync.Mutex
	retryMu     sync.Mutex
	preflightMu sync.Mutex
	history     *deploymentHistory
	historyErr  error
	maxRetained int
	maxAge      time.Duration
	lastPrune   time.Time
}

func NewTaskStore(dataDir string) (*TaskStore, error) {
	dir := filepath.Join(dataDir, "tasks")
	if err := os.MkdirAll(dir, 0755); err != nil {
		return nil, err
	}
	return &TaskStore{
		dir:         dir,
		maxRetained: defaultMaxRetainedTasks,
		maxAge:      defaultTaskMaxAge,
	}, nil
}

func (s *TaskStore) Save(task Task) error {
	if err := validateTaskID(task.ID); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	task.UpdatedAt = time.Now()
	data, err := json.MarshalIndent(task.Redacted(), "", "  ")
	if err != nil {
		return err
	}
	path := s.path(task.ID)
	mode := os.FileMode(0644)
	if info, err := os.Stat(path); err == nil {
		mode = info.Mode().Perm()
	} else if !os.IsNotExist(err) {
		return err
	}
	tmp, err := os.CreateTemp(s.dir, "."+task.ID+".json-")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = tmp.Close(); _ = os.Remove(tmpName) }
	if err := tmp.Chmod(mode); err != nil {
		cleanup()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if s.history != nil {
		if err := s.history.save(task); err != nil {
			s.historyErr = err
			return fmt.Errorf("deployment discovery persistence failed: %w", err)
		}
	}
	if isTerminalTaskStatus(task.Status) && (s.lastPrune.IsZero() || time.Since(s.lastPrune) >= taskPruneMinInterval) {
		_, _ = s.pruneLocked(time.Now())
	}
	return nil
}

// Prune removes completed tasks older than maxAge or exceeding maxRetained.
// Running and queued tasks are never deleted.
func (s *TaskStore) Prune(now time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pruneLocked(now)
}

func (s *TaskStore) pruneLocked(now time.Time) (int, error) {
	s.lastPrune = now
	maxRetained := s.maxRetained
	if maxRetained <= 0 {
		maxRetained = defaultMaxRetainedTasks
	}
	maxAge := s.maxAge
	if maxAge <= 0 {
		maxAge = defaultTaskMaxAge
	}
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return 0, err
	}
	type taskEntry struct {
		name string
		ts   time.Time
	}
	var terminal []taskEntry
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".json" {
			continue
		}
		data, readErr := os.ReadFile(filepath.Join(s.dir, entry.Name()))
		if readErr != nil {
			continue
		}
		var t Task
		if json.Unmarshal(data, &t) != nil {
			continue
		}
		if !isTerminalTaskStatus(t.Status) {
			continue
		}
		ts := t.UpdatedAt
		if ts.IsZero() {
			ts = t.CreatedAt
		}
		terminal = append(terminal, taskEntry{name: entry.Name(), ts: ts})
	}
	sort.Slice(terminal, func(i, j int) bool {
		if terminal[i].ts.Equal(terminal[j].ts) {
			return terminal[i].name > terminal[j].name
		}
		return terminal[i].ts.After(terminal[j].ts)
	})
	removed := 0
	for i, item := range terminal {
		tooOld := !item.ts.IsZero() && now.Sub(item.ts) > maxAge
		overLimit := i >= maxRetained
		if tooOld || overLimit {
			if err := os.Remove(filepath.Join(s.dir, item.name)); err == nil {
				removed++
			}
		}
	}
	return removed, nil
}

func (s *TaskStore) Get(id string) (Task, error) {
	if err := validateTaskID(id); err != nil {
		return Task{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	data, err := os.ReadFile(s.path(id))
	if err != nil {
		return Task{}, err
	}
	var task Task
	if err := json.Unmarshal(data, &task); err != nil {
		return Task{}, err
	}
	return task, nil
}

func validateTaskID(id string) error {
	if id == "" || len(id) > 128 || strings.ContainsAny(id, ".\\/") {
		return errors.New("task id is invalid")
	}
	for _, r := range id {
		if r > unicode.MaxASCII || !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
			return errors.New("task id is invalid")
		}
	}
	return nil
}

func (s *TaskStore) List() ([]Task, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	result := make([]Task, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".json" {
			continue
		}
		data, err := os.ReadFile(filepath.Join(s.dir, entry.Name()))
		if err != nil {
			return nil, err
		}
		var task Task
		if err := json.Unmarshal(data, &task); err != nil {
			return nil, err
		}
		result = append(result, task)
	}
	return result, nil
}

func (s *TaskStore) path(id string) string {
	return filepath.Join(s.dir, id+".json")
}

func (t Task) Redacted() Task {
	t.Params.NacosMySQLOldPass = ""
	t.Params.NacosMySQLPassword = ""
	t.Params.VMWeComWebhookURL = ""
	return t
}
