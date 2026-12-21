package intelligence

import (
	"nodeveyr.local/core/internal/vault"
	"testing"
	"time"
)

func autoStore(t *testing.T) *AutomationStore {
	t.Helper()
	s, e := OpenStore(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	a, e := OpenAutomationStore(s)
	if e != nil {
		t.Fatal(e)
	}
	return a
}
func allowAuto() bool                   { return true }
func inspectAuto(Action) (bool, string) { return true, "" }
func autoWorkflow(kind string) Workflow {
	a := Action{Kind: kind}
	if kind == "vault.backup" {
		a.Scope = "app"
	}
	return Workflow{Version: 1, Name: "Fixture", Trigger: Trigger{Kind: "interval", IntervalMinutes: 5}, CooldownSeconds: 300, DailyBudget: 2, Entry: "action", Nodes: []Node{{ID: "action", Kind: "action", Action: &a}}}
}
func setupAuto(t *testing.T, a *AutomationStore, kind string) (time.Time, Report) {
	t.Helper()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	r := Report{}
	v, e := a.Save(1, "", autoWorkflow(kind), true, now, r, allowAuto)
	if e != nil || !v.Paused {
		t.Fatal(v, e)
	}
	v, e = a.Resume(v.Revision, now, r, allowAuto)
	if e != nil || v.Paused {
		t.Fatal(v, e)
	}
	return now, r
}
func TestAutomationDurableLocalTrigger(t *testing.T) {
	a := autoStore(t)
	now, r := setupAuto(t, a, "alert.local")
	v, e := a.Tick(now.Add(5*time.Minute), r, inspectAuto)
	if e != nil || len(v.Runs) != 1 || v.Runs[0].State != "completed" {
		t.Fatal(v, e)
	}
	a = &AutomationStore{path: a.path}
	v, e = a.Tick(now.Add(5*time.Minute), r, inspectAuto)
	if e != nil || len(v.Runs) != 1 {
		t.Fatal(v, e)
	}
	v, e = a.Tick(now.Add(10*time.Minute), r, inspectAuto)
	if e != nil || len(v.Runs) != 2 {
		t.Fatal(v, e)
	}
	v, e = a.Tick(now.Add(15*time.Minute), r, inspectAuto)
	if e != nil || len(v.Runs) != 2 || v.Suppressed != 1 {
		t.Fatal(v, e)
	}
	v, e = a.Tick(now.Add(6*time.Minute), r, inspectAuto)
	if e != nil || len(v.Runs) != 2 {
		t.Fatal(v, e)
	}
}
func pendingAuto(t *testing.T, a *AutomationStore) (time.Time, Report, Run) {
	t.Helper()
	now, r := setupAuto(t, a, "vault.backup")
	now = now.Add(5 * time.Minute)
	v, e := a.Tick(now, r, inspectAuto)
	if e != nil || len(v.Runs) != 1 || v.Runs[0].State != "pending_approval" {
		t.Fatal(v, e)
	}
	return now, r, v.Runs[0]
}
func TestAutomationApprovalAndPauseFence(t *testing.T) {
	a := autoStore(t)
	now, r, run := pendingAuto(t, a)
	approved, e := a.Approve(run.ID, run.Revision, run.Preview, vault.NewID(), now, allowAuto)
	if e != nil || !a.Allowed(run.ID, now) {
		t.Fatal(approved, e)
	}
	v, e := a.Pause(now, allowAuto)
	if e != nil {
		t.Fatal(e)
	}
	_, e = a.Resume(v.Revision, now, r, allowAuto)
	if e != nil || a.Allowed(run.ID, now) {
		t.Fatal("old approval revived", e)
	}
	if _, e = a.Claim(run.ID, 0, now); e == nil {
		t.Fatal("revoked run claimed")
	}
}
func TestAutomationCrashRecoveryDoesNotReplay(t *testing.T) {
	a := autoStore(t)
	now, _, r := pendingAuto(t, a)
	_, e := a.Approve(r.ID, r.Revision, r.Preview, vault.NewID(), now, allowAuto)
	if e != nil {
		t.Fatal(e)
	}
	step, e := a.Claim(r.ID, 0, now)
	if e != nil {
		t.Fatal(e)
	}
	a = &AutomationStore{path: a.path}
	if e = a.Recover(now.Add(time.Second), nil); e != nil {
		t.Fatal(e)
	}
	v, e := a.Read()
	if e != nil || v.Runs[0].State != "needs_review" || v.Runs[0].Steps[0].State != "unknown" || v.Runs[0].Steps[0].OperationID != step.OperationID {
		t.Fatal(v, e)
	}
	if _, e = a.Claim(r.ID, 0, now.Add(time.Second)); e == nil {
		t.Fatal("replayed ambiguous effect")
	}
}
func TestAutomationSafeRetryBudget(t *testing.T) {
	a := autoStore(t)
	now, _, r := pendingAuto(t, a)
	_, e := a.Approve(r.ID, r.Revision, r.Preview, vault.NewID(), now, allowAuto)
	if e != nil {
		t.Fatal(e)
	}
	id := ""
	for i := 0; i < 3; i++ {
		s, e := a.Claim(r.ID, 0, now)
		if e != nil {
			t.Fatal(e)
		}
		if id != "" && id != s.OperationID {
			t.Fatal("retry changed identity")
		}
		id = s.OperationID
		v, e := a.Finish(r.ID, 0, id, Outcome{State: "retry_safe", Result: "before_domain_admission"}, now)
		if e != nil {
			t.Fatal(e)
		}
		if i == 2 {
			if v.State != "dead_letter" {
				t.Fatal(v)
			}
			break
		}
		now = v.Steps[0].NextAttempt
	}
}
