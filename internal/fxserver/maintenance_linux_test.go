package fxserver

import (
	"testing"
	"time"
)

func TestDrainRequiresFreshAcknowledgementAndZeroPending(t *testing.T) {
	now := time.Now()
	zero := 0
	one := 1
	b := &runtimeBridge{capability: operationsCapability, generation: 7, observed: now, expires: now.Add(12 * time.Second), pendingAdmissions: &zero}
	token, gen, err := b.beginDrain()
	if err != nil {
		t.Fatal(err)
	}
	if b.drained(token, gen, now) {
		t.Fatal("unacknowledged drain allowed")
	}
	b.maintenanceAck = token
	if !b.drained(token, gen, now) {
		t.Fatal("fresh empty drain refused")
	}
	b.pendingAdmissions = &one
	if b.drained(token, gen, now) {
		t.Fatal("pending admission ignored")
	}
	b.pendingAdmissions = &zero
	b.players = 1
	if b.drained(token, gen, now) {
		t.Fatal("connected player ignored")
	}
	b.players = 0
	if b.drained(token, gen+1, now) {
		t.Fatal("replacement bridge accepted")
	}
	if b.drained(token, gen, now.Add(6*time.Second)) {
		t.Fatal("stale drain accepted")
	}
	b.endDrain(token)
	if b.drained(token, gen, now) {
		t.Fatal("released drain accepted")
	}
	b.pendingAdmissions = nil
	if _, _, err = b.beginDrain(); err == nil {
		t.Fatal("legacy bridge admitted")
	}
}
