package app

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

var errDeploymentOwner = errors.New("verified deployment owner is required")

// History is a discovery projection, never a task store or an execution source.
type deploymentHistory struct {
	dir    string
	userID string
}

type deploymentTarget struct {
	TargetIP  string `json:"target_ip"`
	AssetID   string `json:"asset_id"`
	AssetName string `json:"asset_name,omitempty"`
	AccountID string `json:"account_id"`
	Account   string `json:"account,omitempty"`
	Status    string `json:"status"`
}

type deploymentProjection struct {
	Action       string             `json:"action"`
	Status       string             `json:"status"`
	StartService bool               `json:"start_service"`
	Targets      []deploymentTarget `json:"targets"`
}

func newDeploymentHistory(dataDir, baseURL, userID string) (*deploymentHistory, error) {
	if strings.TrimSpace(userID) == "" || strings.TrimSpace(baseURL) == "" {
		return nil, errDeploymentOwner
	}
	owner := sha256.Sum256([]byte(strings.TrimRight(baseURL, "/") + "\x00" + userID))
	dir := filepath.Join(dataDir, "deployment-history", fmt.Sprintf("%x", owner))
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, fmt.Errorf("create deployment history: %w", err)
	}
	return &deploymentHistory{dir: dir, userID: userID}, nil
}

func (h *deploymentHistory) save(task Task) error {
	middleware, ok := consulMiddlewareByDeployAction[task.Action]
	partialZooKeeper := task.Action == "zk_deploy" && task.Status == "failed"
	if !ok || !eligibleBatchMiddleware(middleware) || (task.Status != "succeeded" && !partialZooKeeper) || !task.Params.StartService {
		return nil
	}
	targets := task.Targets
	if len(targets) == 0 {
		return nil
	}
	p := deploymentProjection{Action: task.Action, Status: "succeeded", StartService: true}
	for _, target := range targets {
		if target.Status != "succeeded" || target.TargetIP == "" || target.AssetID == "" || target.AccountID == "" {
			continue
		}
		p.Targets = append(p.Targets, deploymentTarget{TargetIP: target.TargetIP, AssetID: target.AssetID, AssetName: target.AssetName, AccountID: target.AccountID, Account: target.Account, Status: "succeeded"})
	}
	if len(p.Targets) == 0 {
		return nil
	}
	data, err := json.Marshal(p)
	if err != nil {
		return fmt.Errorf("encode deployment history: %w", err)
	}
	// Immutable content-addressed files allow concurrent sessions to publish
	// identical candidates without replacing an existing file.
	name := fmt.Sprintf("%x.json", sha256.Sum256(data))
	tmp, err := os.CreateTemp(h.dir, ".projection-")
	if err != nil {
		return fmt.Errorf("create deployment projection: %w", err)
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if _, err := tmp.Write(data); err != nil {
		return fmt.Errorf("write deployment projection: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("sync deployment projection: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close deployment projection: %w", err)
	}
	path := filepath.Join(h.dir, name)
	if err := os.Link(tmp.Name(), path); err != nil {
		// An existing identical immutable file is already published; all other
		// publication failures remain observable.
		existing, readErr := os.ReadFile(path)
		if readErr == nil && string(existing) == string(data) {
			return nil
		}
		return fmt.Errorf("publish deployment projection: %w", err)
	}
	return nil
}

func (s *TaskStore) deploymentCandidates() (ConsulRegistrationCandidates, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.history == nil {
		return ConsulRegistrationCandidates{}, errDeploymentOwner
	}
	if s.historyErr != nil {
		return ConsulRegistrationCandidates{}, s.historyErr
	}
	entries, err := os.ReadDir(s.history.dir)
	if err != nil {
		return ConsulRegistrationCandidates{}, fmt.Errorf("read deployment history: %w", err)
	}
	tasks := make([]Task, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".json" {
			continue
		}
		data, err := os.ReadFile(filepath.Join(s.history.dir, entry.Name()))
		if err != nil {
			return ConsulRegistrationCandidates{}, fmt.Errorf("read deployment projection: %w", err)
		}
		var p deploymentProjection
		if err := json.Unmarshal(data, &p); err != nil {
			return ConsulRegistrationCandidates{}, fmt.Errorf("decode deployment projection: %w", err)
		}
		task := Task{Action: p.Action, Status: p.Status, Params: TaskParams{StartService: p.StartService}}
		for _, target := range p.Targets {
			task.Targets = append(task.Targets, Target{TargetIP: target.TargetIP, AssetID: target.AssetID, AssetName: target.AssetName, AccountID: target.AccountID, Account: target.Account, Status: target.Status})
		}
		tasks = append(tasks, task)
	}
	result := consulRegistrationCandidatesFromTasks(tasks, "")
	if result.Selections == nil {
		result.Selections = []ConsulRegistrationSelection{}
	}
	return result, nil
}
