package app

import (
	"net/http"
	"strings"
)

type discoveryTarget struct {
	TargetIP  string `json:"target_ip"`
	AssetID   string `json:"asset_id"`
	AssetName string `json:"asset_name"`
	AccountID string `json:"account_id"`
	Account   string `json:"account"`
}

type discoverySelection struct {
	Target      discoveryTarget `json:"target"`
	Middlewares []string        `json:"middlewares"`
}

func (s *Server) verifiedDiscoverySession(w http.ResponseWriter) bool {
	if s.store.history == nil || s.jumpserver == nil {
		writeError(w, http.StatusUnauthorized, "verified JumpServer user session required")
		return false
	}
	profile, err := s.jumpserver.Profile()
	if err != nil || profile.ID != s.store.history.userID {
		writeError(w, http.StatusUnauthorized, "JumpServer session expired; log in again")
		return false
	}
	return true
}

func (s *Server) handleDeploymentCandidates(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !s.verifiedDiscoverySession(w) {
		return
	}
	candidates, err := s.store.deploymentCandidates()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	selections := make([]discoverySelection, 0, len(candidates.Selections))
	for _, selection := range candidates.Selections {
		middle := make([]string, 0, len(selection.Middlewares))
		for _, name := range selection.Middlewares {
			if eligibleBatchMiddleware(name) {
				middle = append(middle, name)
			}
		}
		if len(middle) == 0 {
			continue
		}
		t := selection.Target
		selections = append(selections, discoverySelection{Target: discoveryTarget{TargetIP: t.TargetIP, AssetID: t.AssetID, AssetName: t.AssetName, AccountID: t.AccountID, Account: t.Account}, Middlewares: middle})
	}
	writeJSON(w, http.StatusOK, struct {
		Selections []discoverySelection `json:"selections"`
	}{Selections: selections})
}

func (s *Server) handleIndependentConsulPlan(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !s.verifiedDiscoverySession(w) {
		return
	}
	s.handleConsulRegistrationPlan(w, r, "")
}

func eligibleBatchMiddleware(name string) bool {
	switch name {
	case "nginx", "zookeeper", "kafka", "nacos", "elasticsearch", "kibana", "redis":
		return true
	default:
		return false
	}
}

func registrationSourceEligible(source Task) bool {
	return (source.Action == "victoriametrics_deploy" || source.Action == "consul_registration_source") && source.Status == "succeeded" && len(source.Targets) == 1 && source.Params.StartService
}

func registrationTarget(target Target) Target {
	return Target{TargetIP: strings.TrimSpace(target.TargetIP), AssetID: target.AssetID, AssetName: target.AssetName, AccountID: target.AccountID, Account: target.Account}
}
