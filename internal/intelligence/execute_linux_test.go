package intelligence

import (
	"context"
	"nodeveyr.local/core/internal/vault"
	"testing"
	"time"
)

func liveApproval(t *testing.T, a *AutomationStore, actions []Action) (Run, Report) {
	t.Helper()
	now := time.Now().UTC()
	w := autoWorkflow("vault.backup")
	w.Nodes = nil
	w.Entry = "first"
	names := []string{"first", "second", "third", "fourth"}
	for i, v := range actions {
		v := v
		n := Node{ID: names[i], Kind: "action", Action: &v}
		if i+1 < len(actions) {
			n.Next = names[i+1]
		}
		w.Nodes = append(w.Nodes, n)
	}
	report := Report{State: "observed"}
	state, e := a.Save(1, "", w, true, now.Add(-6*time.Minute), report, allowAuto)
	if e != nil {
		t.Fatal(e)
	}
	state, e = a.Resume(state.Revision, now.Add(-6*time.Minute), report, allowAuto)
	if e != nil {
		t.Fatal(e)
	}
	state, e = a.Tick(now, report, inspectAuto)
	if e != nil || len(state.Runs) != 1 {
		t.Fatal(state, e)
	}
	r := state.Runs[0]
	r, e = a.Approve(r.ID, r.Revision, r.Preview, vault.NewID(), now, allowAuto)
	if e != nil {
		t.Fatal(e)
	}
	return r, report
}
func TestExecutePartialOnAuthorizationRevocation(t *testing.T) {
	a := autoStore(t)
	r, _ := liveApproval(t, a, []Action{{Kind: "vault.backup", Scope: "app"}, {Kind: "incident.bookmark", IncidentID: 17}})
	authorized := true
	calls := 0
	e := a.Execute(context.Background(), r.ID, func(Run, Policy) bool { return authorized }, func(_ context.Context, s StepReceipt, check func() bool) Outcome {
		calls++
		if !check() || !vault.ValidID(s.OperationID) {
			t.Fatal(s)
		}
		authorized = false
		return Outcome{State: "confirmed", Result: "fixture", Reference: s.OperationID}
	})
	v, _ := a.Read()
	if e != nil || calls != 1 || v.Runs[0].State != "partial" || v.Runs[0].Steps[0].State != "confirmed" || v.Runs[0].Steps[1].State != "skipped" {
		t.Fatal(v, e, calls)
	}
}
func TestExecutePauseWhileInFlightPreservesReceipt(t *testing.T) {
	a := autoStore(t)
	r, _ := liveApproval(t, a, []Action{{Kind: "vault.backup", Scope: "app"}, {Kind: "alert.local"}})
	calls := 0
	e := a.Execute(context.Background(), r.ID, func(Run, Policy) bool { return true }, func(_ context.Context, s StepReceipt, check func() bool) Outcome {
		calls++
		if _, e := a.Pause(time.Now(), allowAuto); e != nil {
			t.Fatal(e)
		}
		if check() {
			t.Fatal("pause did not fence")
		}
		return Outcome{State: "confirmed", Reference: s.OperationID}
	})
	v, _ := a.Read()
	if e != nil || calls != 1 || v.Runs[0].State != "partial" || !v.Paused {
		t.Fatal(v, e, calls)
	}
}
func TestExecuteUnknownDoesNotReplay(t *testing.T) {
	a := autoStore(t)
	r, _ := liveApproval(t, a, []Action{{Kind: "vault.backup", Scope: "app"}, {Kind: "alert.local"}})
	calls := 0
	dispatch := func(context.Context, StepReceipt, func() bool) Outcome {
		calls++
		return Outcome{State: "unknown", Result: "lost_receipt"}
	}
	for i := 0; i < 2; i++ {
		if e := a.Execute(context.Background(), r.ID, func(Run, Policy) bool { return true }, dispatch); e != nil {
			t.Fatal(e)
		}
	}
	v, _ := a.Read()
	if calls != 1 || v.Runs[0].State != "needs_review" || v.Runs[0].Steps[1].State != "skipped" {
		t.Fatal(v, calls)
	}
}
func TestExecutionOneActiveRun(t *testing.T) {
	a := autoStore(t)
	now := time.Now().UTC()
	r, report := liveApproval(t, a, []Action{{Kind: "vault.backup", Scope: "app"}})
	v, e := a.Tick(now.Add(6*time.Minute), report, inspectAuto)
	if e != nil || len(v.Runs) != 2 {
		t.Fatal(v, e)
	}
	other := v.Runs[1]
	if _, e = a.Approve(other.ID, other.Revision, other.Preview, vault.NewID(), now.Add(6*time.Minute), allowAuto); e == nil {
		t.Fatal("parallel approval accepted")
	}
	if !a.Allowed(r.ID, r.Created.Add(time.Second)) {
		t.Fatal("first approval lost")
	}
}
func TestTickDomainReadOutsideJournalLock(t *testing.T) {
	a := autoStore(t)
	now, r := setupAuto(t, a, "vault.backup")
	done := make(chan error, 1)
	go func() {
		_, e := a.Tick(now.Add(5*time.Minute), r, func(Action) (bool, string) { _, e := a.Read(); return e == nil, "" })
		done <- e
	}()
	select {
	case e := <-done:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(time.Second):
		t.Fatal("domain inspector called under journal lock")
	}
}

func TestApprovalClockFenceAndMatchingRecovery(t *testing.T) {
	a := autoStore(t)
	r, _ := liveApproval(t, a, []Action{{Kind: "vault.backup", Scope: "app"}})
	if a.Allowed(r.ID, r.ApprovalUntil) || a.Allowed(r.ID, r.ApprovalUntil.Add(-ApprovalLifetime-time.Second)) {
		t.Fatal("expired or backward-clock approval accepted")
	}
	step, e := a.Claim(r.ID, 0, r.ApprovalUntil.Add(-ApprovalLifetime+time.Second))
	if e != nil {
		t.Fatal(e)
	}
	if e = a.Recover(time.Now(), func(s StepReceipt) bool { return s.OperationID == step.OperationID }); e != nil {
		t.Fatal(e)
	}
	v, e := a.Read()
	if e != nil || v.Runs[0].State != "completed" || v.Runs[0].Steps[0].Result != "matching_receipt_recovered" {
		t.Fatal(v, e)
	}
}
