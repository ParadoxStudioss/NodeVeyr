package intelligence

import (
	"strings"
	"testing"
)

func workflowFixture() Workflow {
	return Workflow{Version: 1, Name: "Evidence backup", Trigger: Trigger{Kind: "interval", IntervalMinutes: 30}, CooldownSeconds: 300, DailyBudget: 4, Entry: "check", Nodes: []Node{{ID: "check", Kind: "condition", Rule: "memory-growth", Yes: "alert", No: ""}, {ID: "alert", Kind: "action", Action: &Action{Kind: "alert.local"}, Next: "backup"}, {ID: "backup", Kind: "action", Action: &Action{Kind: "vault.backup", Scope: "app"}}}}
}
func TestWorkflowCompilerAndDeterministicPreview(t *testing.T) {
	w := workflowFixture()
	r := Evaluate(clock, fixture(), Defaults())
	p, e := PreviewGraph(w, r, func(a Action) (bool, string) {
		if a.Kind != "vault.backup" {
			t.Fatal(a)
		}
		return true, ""
	})
	if e != nil || p.State != "preview_ready" || !p.DryRun || len(p.Steps) != 2 || p.Steps[0].ApprovalRequired || !p.Steps[1].ApprovalRequired {
		t.Fatal(p, e)
	}
	w.Nodes[0], w.Nodes[2] = w.Nodes[2], w.Nodes[0]
	q, e := PreviewGraph(w, r, func(Action) (bool, string) { return true, "" })
	if e != nil || q.GraphDigest != p.GraphDigest || q.ConditionRevision != p.ConditionRevision {
		t.Fatal(q, e)
	}
}
func TestWorkflowRejectsCyclesOrphanAndUnscopedEffects(t *testing.T) {
	for _, kind := range []string{"cycle", "orphan", "unknown", "remote", "invalid-digest", "budget", "duplicate"} {
		t.Run(kind, func(t *testing.T) {
			w := workflowFixture()
			switch kind {
			case "cycle":
				w.Nodes[2].Next = "check"
			case "orphan":
				w.Nodes = append(w.Nodes, Node{ID: "orphan", Kind: "action", Action: &Action{Kind: "alert.local"}})
			case "unknown":
				w.Nodes[2].Action.Kind = "shell.exec"
			case "remote":
				w.Nodes[2].Action.Scope = "app_game"
			case "invalid-digest":
				w.Nodes[2].Action = &Action{Kind: "studio.promote", Environment: "production", Resource: "test", Candidate: strings.Repeat("a", 64), Plan: "bad"}
			case "budget":
				w.DailyBudget = 100
			case "duplicate":
				w.Nodes[2].ID = "alert"
			}
			if _, e := Compile(w); e == nil {
				t.Fatal("accepted", kind)
			}
		})
	}
}
func TestWorkflowMissingEvidenceAndUnavailableDomain(t *testing.T) {
	w := workflowFixture()
	r := Evaluate(clock, Input{}, Defaults())
	p, e := PreviewGraph(w, r, func(Action) (bool, string) { t.Fatal("inspected on missing condition"); return false, "" })
	if e != nil || p.State != "insufficient_evidence" || len(p.Steps) != 0 {
		t.Fatal(p, e)
	}
	r = Evaluate(clock, fixture(), Defaults())
	p, e = PreviewGraph(w, r, func(Action) (bool, string) { return false, "vault not configured" })
	if e != nil || p.State != "domain_precondition_unavailable" || p.Steps[1].Available {
		t.Fatal(p, e)
	}
}
