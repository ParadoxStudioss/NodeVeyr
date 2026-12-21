package intelligence

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"sort"
	"strings"
)

const WorkflowVersion = 1
const MaxWorkflowNodes = 8

var workflowID = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
var workflowName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 _.-]{0,79}$`)
var resourceID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,79}$`)
var shaID = regexp.MustCompile(`^[a-f0-9]{64}$`)
var ErrWorkflow = errors.New("invalid_or_unsupported_workflow")

type Trigger struct {
	Kind            string `json:"kind"`
	IntervalMinutes int    `json:"intervalMinutes,omitempty"`
	Rule            string `json:"rule,omitempty"`
}
type Action struct {
	Kind           string `json:"kind"`
	ClusterTargets string `json:"clusterTargets,omitempty"`
	Scope          string `json:"scope,omitempty"`
	Environment    string `json:"environment,omitempty"`
	Resource       string `json:"resource,omitempty"`
	Candidate      string `json:"candidate,omitempty"`
	Plan           string `json:"plan,omitempty"`
	IncidentID     uint64 `json:"incidentId,omitempty"`
}
type Node struct {
	ID     string  `json:"id"`
	Kind   string  `json:"kind"`
	Rule   string  `json:"rule,omitempty"`
	Yes    string  `json:"yes,omitempty"`
	No     string  `json:"no,omitempty"`
	Next   string  `json:"next,omitempty"`
	Action *Action `json:"action,omitempty"`
}
type Workflow struct {
	Version         int     `json:"version"`
	Name            string  `json:"name"`
	Trigger         Trigger `json:"trigger"`
	CooldownSeconds int     `json:"cooldownSeconds"`
	DailyBudget     int     `json:"dailyBudget"`
	Entry           string  `json:"entry"`
	Nodes           []Node  `json:"nodes"`
}
type Condition struct {
	Node             string `json:"node"`
	Rule             string `json:"rule"`
	State            string `json:"state"`
	EvidenceRevision string `json:"evidenceRevision,omitempty"`
}
type Step struct {
	Node             string `json:"node"`
	Action           Action `json:"action"`
	ApprovalRequired bool   `json:"approvalRequired"`
	Available        bool   `json:"available"`
	Consequence      string `json:"consequence"`
	Reason           string `json:"reason,omitempty"`
}
type Preview struct {
	PlanDigest        string      `json:"planDigest"`
	GraphDigest       string      `json:"graphDigest"`
	ConditionRevision string      `json:"conditionRevision"`
	DryRun            bool        `json:"dryRun"`
	Scope             string      `json:"scope"`
	State             string      `json:"state"`
	Conditions        []Condition `json:"conditions"`
	Steps             []Step      `json:"steps"`
	Note              string      `json:"note"`
}

func digestJSON(v any) string {
	b, _ := json.Marshal(v)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
func (a Action) valid() bool {
	if a.Kind == "cluster.backup" || a.Kind == "cluster.update-check" {
		parts := strings.Split(a.ClusterTargets, ",")
		seen := map[string]bool{}
		if len(parts) < 1 || len(parts) > 8 {
			return false
		}
		for _, n := range parts {
			if len(n) != 32 || !regexp.MustCompile(`^[a-f0-9]{32}$`).MatchString(n) || seen[n] {
				return false
			}
			seen[n] = true
		}
		return a.Scope == "" && a.Environment == "" && a.Resource == "" && a.Candidate == "" && a.Plan == "" && a.IncidentID == 0
	}
	if a.ClusterTargets != "" {
		return false
	}
	switch a.Kind {
	case "alert.local":
		return a.Scope == "" && a.Environment == "" && a.Resource == "" && a.Candidate == "" && a.Plan == "" && a.IncidentID == 0
	case "vault.backup":
		return a.Scope == "app" && a.Environment == "" && a.Resource == "" && a.Candidate == "" && a.Plan == "" && a.IncidentID == 0
	case "studio.promote":
		return a.Scope == "" && (a.Environment == "development" || a.Environment == "staging" || a.Environment == "production") && resourceID.MatchString(a.Resource) && shaID.MatchString(a.Candidate) && shaID.MatchString(a.Plan) && a.IncidentID == 0
	case "incident.bookmark":
		return a.Scope == "" && a.Environment == "" && a.Resource == "" && a.Candidate == "" && a.Plan == "" && a.IncidentID > 0 && a.IncidentID < 1<<53
	}
	return false
}

// Compile validates the complete graph, including both conditional branches,
// before returning a canonical graph identity. Empty edges terminate a path.
// No loops, recursive workflow actions, arbitrary shell or network targets.
func Compile(w Workflow) (string, error) {
	if w.Version != WorkflowVersion || !workflowName.MatchString(w.Name) || !workflowID.MatchString(w.Entry) || len(w.Nodes) < 1 || len(w.Nodes) > MaxWorkflowNodes || w.CooldownSeconds < 300 || w.CooldownSeconds > 86400 || w.DailyBudget < 1 || w.DailyBudget > 24 {
		return "", ErrWorkflow
	}
	switch w.Trigger.Kind {
	case "interval":
		if w.Trigger.IntervalMinutes < 5 || w.Trigger.IntervalMinutes > 1440 || w.Trigger.Rule != "" {
			return "", ErrWorkflow
		}
	case "finding":
		if !allowedRules[w.Trigger.Rule] || w.Trigger.IntervalMinutes != 0 {
			return "", ErrWorkflow
		}
	default:
		return "", ErrWorkflow
	}
	nodes := map[string]Node{}
	for _, n := range w.Nodes {
		if !workflowID.MatchString(n.ID) || nodes[n.ID].ID != "" {
			return "", ErrWorkflow
		}
		switch n.Kind {
		case "condition":
			if !allowedRules[n.Rule] || n.Action != nil || n.Next != "" || (n.Yes == "" && n.No == "") {
				return "", ErrWorkflow
			}
		case "action":
			if n.Action == nil || !n.Action.valid() || n.Rule != "" || n.Yes != "" || n.No != "" {
				return "", ErrWorkflow
			}
		default:
			return "", ErrWorkflow
		}
		nodes[n.ID] = n
	}
	visiting, visited := map[string]bool{}, map[string]bool{}
	actions := 0
	var visit func(string) bool
	visit = func(id string) bool {
		if id == "" {
			return true
		}
		if visiting[id] {
			return false
		}
		if visited[id] {
			return true
		}
		n, ok := nodes[id]
		if !ok {
			return false
		}
		visiting[id] = true
		if n.Kind == "action" {
			actions++
			if !visit(n.Next) {
				return false
			}
		} else if !visit(n.Yes) || !visit(n.No) {
			return false
		}
		delete(visiting, id)
		visited[id] = true
		return true
	}
	if !visit(w.Entry) || len(visited) != len(nodes) || actions == 0 || actions > 4 {
		return "", ErrWorkflow
	}
	w.Nodes = append([]Node{}, w.Nodes...)
	sort.Slice(w.Nodes, func(i, j int) bool { return w.Nodes[i].ID < w.Nodes[j].ID })
	return digestJSON(w), nil
}
func defaultStep(n Node) Step {
	a := *n.Action
	s := Step{Node: n.ID, Action: a, ApprovalRequired: a.Kind != "alert.local", Available: false, Reason: "Domain adapter not available"}
	switch a.Kind {
	case "alert.local":
		s.Consequence = "Record a local operator alert only; no external message."
		s.Available = true
		s.Reason = ""
	case "vault.backup":
		s.Consequence = "Create an encrypted application database backup using Vault; no application keys, game files or off-site upload."
	case "studio.promote":
		s.Consequence = "Promote the pinned resource digest using the reviewed Studio plan and required Vault recovery safeguards."
	case "cluster.backup", "cluster.update-check":
		s.Consequence = "Queue a reviewed, bounded batch on explicit member IDs; member authorization and signed receipts required. Offline members are not queued."
	case "incident.bookmark":
		s.Consequence = "Request a bookmark of a retained Blackbox incident; not an incident resolution."
	}
	return s
}

// PreviewGraph never writes an approval, executes a step, or claims a runtime
// result. The supplied adapter can only inspect read models and existing plans.
func PreviewGraph(w Workflow, r Report, inspect func(Action) (bool, string)) (Preview, error) {
	digest, e := Compile(w)
	if e != nil {
		return Preview{}, e
	}
	p := Preview{GraphDigest: digest, DryRun: true, Scope: "this_installation_only", State: "preview_ready", Conditions: []Condition{}, Steps: []Step{}, Note: "Preview only. No actions, approvals, notifications or execution receipts are created. Execution requires a separate durable trigger and applicable owner approval."}
	nodes := map[string]Node{}
	for _, n := range w.Nodes {
		nodes[n.ID] = n
	}
	condition := func(node, rule string) Condition {
		c := Condition{Node: node, Rule: rule, State: "not_observed"}
		for _, f := range r.Findings {
			if f.Rule == rule {
				c.State = "observed"
				c.EvidenceRevision = f.Revision
				return c
			}
		}
		if r.State != "observed" {
			c.State = "unknown"
		}
		return c
	}
	if w.Trigger.Kind == "finding" {
		c := condition("trigger", w.Trigger.Rule)
		p.Conditions = append(p.Conditions, c)
		if c.State != "observed" {
			p.State = "trigger_not_observed"
			if c.State == "unknown" {
				p.State = "insufficient_evidence"
			}
			p.ConditionRevision = digestJSON(struct {
				Generation uint64
				Conditions []Condition
			}{r.Generation, p.Conditions})
			p.PlanDigest = digestJSON(p)
			return p, nil
		}
	}
	for id := w.Entry; id != ""; {
		n := nodes[id]
		if n.Kind == "condition" {
			c := condition(n.ID, n.Rule)
			p.Conditions = append(p.Conditions, c)
			if c.State == "unknown" {
				p.State = "insufficient_evidence"
				break
			}
			if c.State == "observed" {
				id = n.Yes
			} else {
				id = n.No
			}
			continue
		}
		s := defaultStep(n)
		if s.Action.Kind != "alert.local" && inspect != nil {
			s.Available, s.Reason = inspect(s.Action)
		}
		if s.Action.ClusterTargets != "" {
			p.Scope = "explicit_cluster_members"
		}
		p.Steps = append(p.Steps, s)
		if !s.Available {
			p.State = "domain_precondition_unavailable"
		}
		id = n.Next
	}
	if len(p.Steps) == 0 && p.State == "preview_ready" {
		p.State = "no_matching_actions"
	}
	p.ConditionRevision = digestJSON(struct {
		Generation uint64
		Conditions []Condition
	}{r.Generation, p.Conditions})
	p.PlanDigest = digestJSON(p)
	return p, nil
}
