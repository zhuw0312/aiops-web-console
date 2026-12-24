package app

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
)

const consulRegistrationManagedBy = "aiops-web-console"

type managedConsulEndpoint struct {
	Middleware  string
	Role        string
	Port        int
	ServiceName string
}

type ConsulRegistrationSelection struct {
	Target      Target   `json:"target"`
	Middlewares []string `json:"middlewares"`
}

type consulRegistration struct {
	ID      string            `json:"id"`
	Name    string            `json:"name"`
	Address string            `json:"address"`
	Port    int               `json:"port"`
	Tags    []string          `json:"tags"`
	Meta    map[string]string `json:"meta"`
}

type consulAgentService struct {
	ID      string            `json:"ID"`
	Service string            `json:"Service"`
	Address string            `json:"Address"`
	Port    int               `json:"Port"`
	Tags    []string          `json:"Tags"`
	Meta    map[string]string `json:"Meta"`
}

func (s consulAgentService) registration() consulRegistration {
	return consulRegistration{ID: s.ID, Name: s.Service, Address: s.Address, Port: s.Port, Tags: s.Tags, Meta: s.Meta}
}

type ConsulRegistrationItem struct {
	Ordinal       int                `json:"ordinal"`
	TargetOrdinal int                `json:"target_ordinal"`
	Middleware    string             `json:"middleware"`
	Role          string             `json:"role"`
	Decision      string             `json:"decision"`
	Operation     string             `json:"operation"`
	Current       string             `json:"current_state"`
	Status        string             `json:"status"`
	Message       string             `json:"message,omitempty"`
	Payload       consulRegistration `json:"registration"`
}

type ConsulRegistrationCounts struct {
	Create          int `json:"create"`
	AlreadyMatching int `json:"already_matching"`
	Update          int `json:"update"`
	Conflict        int `json:"conflict"`
}

type ConsulRegistrationPlan struct {
	Reference    string                        `json:"plan_ref"`
	SourceTaskID string                        `json:"source_task_id"`
	ConsulTarget Target                        `json:"consul_target"`
	ConsulAPI    string                        `json:"consul_api"`
	Targets      []Target                      `json:"targets"`
	Selections   []ConsulRegistrationSelection `json:"selections"`
	Items        []ConsulRegistrationItem      `json:"items"`
	Counts       ConsulRegistrationCounts      `json:"counts"`
	HasConflicts bool                          `json:"has_conflicts"`
}

type ConsulRegistrationCandidates struct {
	SourceTaskID string                        `json:"source_task_id"`
	Selections   []ConsulRegistrationSelection `json:"selections"`
}

// This is the complete registration inventory. Ports, names, roles, tags and
// metadata are backend-owned; the browser can only select middleware names.
var managedConsulEndpoints = []managedConsulEndpoint{
	{Middleware: "nginx", Role: "http", Port: 80, ServiceName: "nginx"},
	{Middleware: "zookeeper", Role: "client", Port: 2181, ServiceName: "zookeeper"},
	{Middleware: "kafka", Role: "broker", Port: 9092, ServiceName: "kafka"},
	{Middleware: "nacos", Role: "http", Port: 8848, ServiceName: "nacos"},
	{Middleware: "elasticsearch", Role: "http", Port: 9200, ServiceName: "elasticsearch"},
	{Middleware: "redis", Role: "primary", Port: 6379, ServiceName: "redis"},
	{Middleware: "kibana", Role: "http", Port: 5601, ServiceName: "kibana"},
}

var consulMiddlewareByDeployAction = map[string]string{
	"nginx_install_only": "nginx",
	"zk_deploy":          "zookeeper",
	"kafka_deploy":       "kafka",
	"nacos_deploy":       "nacos",
	"es_deploy":          "elasticsearch",
	"redis_deploy":       "redis",
	"kibana_deploy":      "kibana",
}

// consulRegistrationCandidatesFromTasks closes the deployment workflow without
// guessing live inventory: only successful deploy tasks that requested service
// startup become candidates. The registration plan still re-resolves every
// target through the current JumpServer session and performs a live health check.
func consulRegistrationCandidatesFromTasks(tasks []Task, sourceTaskID string) ConsulRegistrationCandidates {
	type candidate struct {
		target      Target
		middlewares map[string]bool
	}
	byAddress := map[string]*candidate{}
	for _, task := range tasks {
		middleware, ok := consulMiddlewareByDeployAction[task.Action]
		if !ok || task.Status != "succeeded" || !task.Params.StartService {
			continue
		}
		targets := append([]Target(nil), task.Targets...)
		if len(targets) == 0 && net.ParseIP(strings.TrimSpace(task.TargetIP)) != nil {
			targets = []Target{{TargetIP: task.TargetIP, AssetID: task.AssetID, AssetName: task.AssetName, AccountID: task.AccountID, Account: task.Account}}
		}
		for _, target := range targets {
			address := strings.TrimSpace(target.TargetIP)
			ip := net.ParseIP(address)
			if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || (target.Status != "" && target.Status != "succeeded") {
				continue
			}
			entry := byAddress[address]
			if entry == nil {
				entry = &candidate{target: target, middlewares: map[string]bool{}}
				byAddress[address] = entry
			}
			entry.middlewares[middleware] = true
		}
	}
	addresses := make([]string, 0, len(byAddress))
	for address := range byAddress {
		addresses = append(addresses, address)
	}
	sort.Slice(addresses, func(i, j int) bool {
		return bytesCompareIP(net.ParseIP(addresses[i]), net.ParseIP(addresses[j])) < 0
	})
	result := ConsulRegistrationCandidates{SourceTaskID: sourceTaskID}
	for _, address := range addresses {
		entry := byAddress[address]
		selection := ConsulRegistrationSelection{Target: entry.target}
		for _, endpoint := range managedConsulEndpoints {
			if entry.middlewares[endpoint.Middleware] {
				selection.Middlewares = append(selection.Middlewares, endpoint.Middleware)
			}
		}
		result.Selections = append(result.Selections, selection)
	}
	return result
}

func bytesCompareIP(a, b net.IP) int {
	a16, b16 := a.To16(), b.To16()
	for i := 0; i < len(a16) && i < len(b16); i++ {
		if a16[i] < b16[i] {
			return -1
		}
		if a16[i] > b16[i] {
			return 1
		}
	}
	return 0
}

func managedConsulRegistrations(selections []ConsulRegistrationSelection) ([]ConsulRegistrationItem, error) {
	if len(selections) == 0 {
		return nil, errors.New("at least one business target selection is required")
	}
	var items []ConsulRegistrationItem
	seenTargets := map[string]bool{}
	seenIDs := map[string]bool{}
	for targetIndex, selection := range selections {
		address := strings.TrimSpace(selection.Target.TargetIP)
		ip := net.ParseIP(address)
		if ip == nil || ip.IsLoopback() || ip.IsUnspecified() {
			return nil, fmt.Errorf("registration target must be a non-loopback IP: %s", address)
		}
		if seenTargets[address] {
			return nil, fmt.Errorf("duplicate business target: %s", address)
		}
		seenTargets[address] = true
		if len(selection.Middlewares) == 0 {
			return nil, fmt.Errorf("target %s must select at least one middleware", address)
		}
		seenMiddleware := map[string]bool{}
		for _, selected := range selection.Middlewares {
			selected = strings.TrimSpace(selected)
			if selected == "logstash" {
				return nil, errors.New("logstash cannot be registered")
			}
			if seenMiddleware[selected] {
				return nil, fmt.Errorf("duplicate middleware %s for target %s", selected, address)
			}
			seenMiddleware[selected] = true
			endpoint, ok := managedConsulEndpointByName(selected)
			if !ok {
				return nil, fmt.Errorf("middleware is not in the fixed registration inventory: %s", selected)
			}
			id := stableConsulServiceID(endpoint.Middleware, endpoint.Role, address)
			if seenIDs[id] {
				return nil, fmt.Errorf("duplicate managed Consul service ID: %s", id)
			}
			seenIDs[id] = true
			items = append(items, ConsulRegistrationItem{
				Ordinal: len(items) + 1, TargetOrdinal: targetIndex + 1,
				Middleware: endpoint.Middleware, Role: endpoint.Role,
				Decision: "create", Operation: "register", Current: "absent", Status: "queued",
				Payload: consulRegistration{
					ID: id, Name: endpoint.ServiceName, Address: address, Port: endpoint.Port,
					Tags: []string{"blackbox_tcp", "middleware", endpoint.Middleware},
					Meta: map[string]string{"managed_by": consulRegistrationManagedBy, "middleware": endpoint.Middleware, "role": endpoint.Role},
				},
			})
		}
	}
	return items, nil
}

func managedConsulEndpointByName(name string) (managedConsulEndpoint, bool) {
	for _, endpoint := range managedConsulEndpoints {
		if endpoint.Middleware == name {
			return endpoint, true
		}
	}
	return managedConsulEndpoint{}, false
}

func consulAPIAddress(targetIP string) (string, error) {
	ip := net.ParseIP(strings.TrimSpace(targetIP))
	if ip == nil || ip.IsLoopback() || ip.IsUnspecified() {
		return "", errors.New("Consul target must be a non-loopback IP")
	}
	return "http://" + strings.TrimSpace(targetIP) + ":8500", nil
}

func selectionsForItems(targets []Target, items []ConsulRegistrationItem) []ConsulRegistrationSelection {
	selections := make([]ConsulRegistrationSelection, len(targets))
	for i := range targets {
		selections[i].Target = targets[i]
	}
	for _, item := range items {
		if item.TargetOrdinal > 0 && item.TargetOrdinal <= len(selections) {
			selections[item.TargetOrdinal-1].Middlewares = append(selections[item.TargetOrdinal-1].Middlewares, item.Middleware)
		}
	}
	return selections
}

func validateConsulRegistrationItems(targets []Target, items []ConsulRegistrationItem, requireExact bool) error {
	if len(items) == 0 {
		return errors.New("registration plan has no fixed inventory items")
	}
	expected, err := managedConsulRegistrations(selectionsForItems(targets, items))
	if err != nil {
		return err
	}
	if requireExact && len(expected) != len(items) {
		return errors.New("registration item count mismatch")
	}
	for i := range items {
		if i >= len(expected) || items[i].TargetOrdinal != expected[i].TargetOrdinal || items[i].Middleware != expected[i].Middleware || items[i].Role != expected[i].Role || !equalConsulRegistration(items[i].Payload, expected[i].Payload) {
			return fmt.Errorf("registration item is not fixed inventory: %s", items[i].Payload.ID)
		}
	}
	return nil
}

func stableConsulServiceID(middleware, role, address string) string {
	return "aiops-" + middleware + "-" + role + "-" + address
}

func classifyConsulRegistration(expected, current consulRegistration) string {
	if current.ID == "" {
		return "create"
	}
	if current.Meta["managed_by"] != consulRegistrationManagedBy {
		return "conflict"
	}
	if equalConsulRegistration(expected, current) {
		return "already_matching"
	}
	return "update"
}

func equalConsulRegistration(a, b consulRegistration) bool {
	if a.ID != b.ID || a.Name != b.Name || a.Address != b.Address || a.Port != b.Port || len(a.Tags) != len(b.Tags) || len(a.Meta) != len(b.Meta) {
		return false
	}
	at, bt := append([]string(nil), a.Tags...), append([]string(nil), b.Tags...)
	sort.Strings(at)
	sort.Strings(bt)
	for i := range at {
		if at[i] != bt[i] {
			return false
		}
	}
	for key, value := range a.Meta {
		if b.Meta[key] != value {
			return false
		}
	}
	return true
}

func newConsulPlanReference(sourceTaskID string) (string, error) {
	data := make([]byte, 16)
	if _, err := rand.Read(data); err != nil {
		return "", err
	}
	return sourceTaskID + "." + hex.EncodeToString(data), nil
}

func applyConsulPlanDecisions(items []ConsulRegistrationItem, output string) (ConsulRegistrationCounts, error) {
	decisions := map[string]string{}
	for _, line := range strings.Split(output, "\n") {
		parts := strings.Split(strings.TrimSpace(line), "|")
		if len(parts) == 3 && parts[0] == "__AIOPS_CONSUL_PLAN__" {
			decisions[parts[1]] = parts[2]
		}
		if len(parts) == 4 && parts[0] == "__AIOPS_CONSUL_PLAN__" && parts[2] == "current" {
			decoded, err := base64.StdEncoding.DecodeString(parts[3])
			if err != nil {
				return ConsulRegistrationCounts{}, err
			}
			var service consulAgentService
			if err := json.Unmarshal(decoded, &service); err != nil {
				return ConsulRegistrationCounts{}, err
			}
			for _, item := range items {
				if item.Payload.ID == parts[1] {
					decisions[parts[1]] = classifyConsulRegistration(item.Payload, service.registration())
					break
				}
			}
		}
		if len(parts) == 3 && parts[0] == "__AIOPS_CONSUL_PLAN__" && parts[2] == "lookup_error" {
			return ConsulRegistrationCounts{}, fmt.Errorf("Consul lookup error for %s", parts[1])
		}
	}
	var counts ConsulRegistrationCounts
	for i := range items {
		switch decision := decisions[items[i].Payload.ID]; decision {
		case "create":
			items[i].Decision, items[i].Operation, items[i].Current = decision, "register", "absent"
			counts.Create++
		case "already_matching":
			items[i].Decision, items[i].Operation, items[i].Current = decision, "no_write", "identical managed entry"
			counts.AlreadyMatching++
		case "update":
			items[i].Decision, items[i].Operation, items[i].Current = decision, "update", "managed entry differs"
			counts.Update++
		case "conflict":
			items[i].Decision, items[i].Operation, items[i].Current, items[i].Status = decision, "blocked", "unmanaged entry", "conflict"
			counts.Conflict++
		default:
			return counts, fmt.Errorf("Consul plan did not return a valid decision for %s", items[i].Payload.ID)
		}
	}
	return counts, nil
}
