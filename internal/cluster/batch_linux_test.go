package cluster

import (
	"strings"
	"testing"
	"time"
)

func TestBatchOfflineRetryAndGeneration(t *testing.T) {
	now := time.Now()
	a, b := strings.Repeat("a", 32), strings.Repeat("b", 32)
	v := View{Role: "primary", Members: []Member{{Node: a, Generation: 1}, {Node: b, Generation: 1}}}
	c := Control{Observations: []NodeObservation{{Node: a, Generation: 1, Seen: now.Unix(), Snapshot: testSnap()}}}
	id := "00000000-0000-4000-8000-000000000022"
	if e := StartBatch(&c, v, id, "backup.application", []string{a, b}, "", 0, now); e != nil {
		t.Fatal(e)
	}
	if len(c.Commands) != 1 || c.Batches[0].Targets[1].State != "offline" {
		t.Fatal(c)
	}
	c.Commands[0].State = "confirmed"
	c.Observations = append(c.Observations, NodeObservation{Node: b, Generation: 1, Seen: now.Unix(), Snapshot: testSnap()})
	if e := RetryBatch(&c, v, id, now); e != nil || len(c.Commands) != 2 {
		t.Fatal(e, c)
	}
	if c.Batches[0].Targets[0].State != "confirmed" {
		t.Fatal(c.Batches)
	}
	if e := RetryBatch(&c, v, id, now); e != nil || len(c.Commands) != 2 {
		t.Fatal("duplicate retry")
	}
	if e := CancelBatch(&c, v, id, now); e != nil || c.Commands[0].State != "confirmed" || c.Commands[1].State != "cancelled" {
		t.Fatal(c)
	}
	fp := ReviewFingerprint(v, []string{a, b})
	v.Members[0].Generation++
	if fp == ReviewFingerprint(v, []string{a, b}) {
		t.Fatal("generation not bound")
	}
}
func TestRolloutCanaryAndFailure(t *testing.T) {
	now := time.Now()
	a, b := strings.Repeat("a", 32), strings.Repeat("b", 32)
	v := View{Role: "primary", Members: []Member{{Node: a, Generation: 1}, {Node: b, Generation: 1}}}
	c := Control{Observations: []NodeObservation{{Node: a, Generation: 1, Seen: now.Unix(), Snapshot: testSnap()}, {Node: b, Generation: 1, Seen: now.Unix(), Snapshot: testSnap()}}}
	id := "00000000-0000-4000-8000-000000000023"
	d := testSnap().Candidate
	c.Observations[1].Snapshot.UpdateMode = "scheduled"
	if StartRollout(&c, v, id, d, []string{a, b}, now) == nil {
		t.Fatal("nonmanual candidate accepted")
	}
	c.Observations[1].Snapshot.UpdateMode = "manual"
	if e := StartRollout(&c, v, id, d, []string{a, b}, now); e != nil || len(c.Commands) != 1 {
		t.Fatal(e, c)
	}
	c.Commands[0].State = "confirmed"
	advanceRollout(&c, v, now)
	if len(c.Commands) != 1 {
		t.Fatal("approval mistaken for activation")
	}
	c.Observations[0].Snapshot.Active = d
	advanceRollout(&c, v, now)
	if len(c.Commands) != 2 || c.Rollout.Index != 1 {
		t.Fatal(c)
	}
	c.Commands[1].State = "unknown"
	advanceRollout(&c, v, now)
	if c.Rollout.State != "paused" {
		t.Fatal(c.Rollout)
	}
	if e := PauseRollout(&c, v, now); e != nil || c.Rollout.State != "cancelled" {
		t.Fatal(e, c.Rollout)
	}
}
func TestAuditRejectsUnscopedPayload(t *testing.T) {
	c := Control{}
	e := AuditEvent{Cursor: 1, At: time.Now().Unix(), Kind: "secret", Ref: "unapproved", State: "unknown"}
	e.Digest = eventDigest(e)
	if mergeAudit(&c, strings.Repeat("a", 32), []AuditEvent{e}) == nil {
		t.Fatal("unscoped audit accepted")
	}
}
