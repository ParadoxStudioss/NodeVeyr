package fxserver

import (
	"context"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const fixtureOp = "aabbccdd-1111-2222-3333-aabbccddeeff"

func fixtureOperations(t *testing.T) (*runtimeBridge, bridgePoll) {
	t.Helper()
	b := &runtimeBridge{boot: "fixture-boot", personKey: make([]byte, 32), maxPlayers: 8, history: &historyStore{}}
	h, status := b.hello(context.Background(), bridgeHello{Version: bridgeVersion, Epoch: 1, Capability: operationsCapability})
	if status != 200 {
		t.Fatal(status)
	}
	count := 1
	p := bridgePoll{Version: bridgeVersion, Boot: h.Boot, Lease: h.Lease, Sequence: 1, Players: &count, Sessions: []bridgePlayer{{Source: 7, Serial: 1, JoinedMS: 12, Name: "Alpha", Identity: strings.Repeat("a", 40)}}, Resources: []Resource{{Name: "mapmanager", Serial: 1, State: "started"}, {Name: "example", Serial: 2, State: "started"}, {Name: "dependent", Serial: 3, State: "stopped", Dependencies: []string{"example"}}}}
	if _, status = b.poll(context.Background(), p); status != 200 {
		t.Fatal(status)
	}
	return b, p
}
func TestOperationFencesAndReceipts(t *testing.T) {
	b, p := fixtureOperations(t)
	ctx := context.Background()
	now := time.Now()
	oldID := b.roster[0].ID
	q := OperationRequest{ID: fixtureOp, Effect: "player.kick", Boot: b.boot, Generation: b.generation, Target: oldID}
	if err := b.enqueue(q, now); err != nil {
		t.Fatal(err)
	}
	if err := b.enqueue(q, now); err == nil {
		t.Fatal("accepted duplicate")
	}
	p.Sequence++
	r, status := b.poll(ctx, p)
	if status != 200 || r.Action == nil || r.Action.Source != 7 || r.Action.Serial != 1 {
		t.Fatalf("wrong action: %+v %d", r, status)
	}
	retry, status := b.poll(ctx, p)
	if status != 200 || retry.Action == nil || retry.Action.ID != r.Action.ID {
		t.Fatal("immutable retry lost action")
	}
	// Source is reused before the next observation. The old session, not the new player, is the target.
	p.Sequence++
	p.Sessions[0].Serial = 2
	p.Result = &actionResult{ID: q.ID, State: "rejected"}
	if _, status = b.poll(ctx, p); status != 200 {
		t.Fatal(status)
	}
	if b.history.snapshot().Operations[0].State != "rejected" {
		t.Fatal("missing result")
	}
	q.ID = "aabbccdd-1111-2222-3333-aabbccddee00"
	if err := b.enqueue(q, time.Now()); err == nil {
		t.Fatal("reused source accepted")
	}
	q.Target = b.roster[0].ID
	if err := b.enqueue(q, time.Now()); err != nil {
		t.Fatal(err)
	}
	p.Sequence++
	p.Result = nil
	if _, status = b.poll(ctx, p); status != 200 {
		t.Fatal(status)
	}
	p.Sequence++
	p.Result = &actionResult{ID: q.ID, State: "confirmed"}
	if _, status = b.poll(ctx, p); status != 200 {
		t.Fatal(status)
	}
	if got := b.history.snapshot().Operations[1].State; got != "unknown" {
		t.Fatal("confirmed active player", got)
	}
}
func TestResourceSafetyAndRuntimeConfirmation(t *testing.T) {
	b, p := fixtureOperations(t)
	ctx := context.Background()
	q := OperationRequest{ID: fixtureOp, Effect: "resource.stop", Boot: b.boot, Generation: b.generation, Target: "mapmanager", Serial: 1}
	if b.enqueue(q, time.Now()) == nil {
		t.Fatal("protected stop accepted")
	}
	q.Target = "example"
	q.Serial = 1
	if b.enqueue(q, time.Now()) == nil {
		t.Fatal("stale resource accepted")
	}
	q.Serial = 2
	p.Resources[2].State = "started"
	p.Sequence++
	if _, status := b.poll(ctx, p); status != 200 {
		t.Fatal(status)
	}
	if b.enqueue(q, time.Now()) == nil {
		t.Fatal("active dependency accepted")
	}
	p.Resources[2].State = "stopped"
	p.Sequence++
	if _, status := b.poll(ctx, p); status != 200 {
		t.Fatal(status)
	}
	if err := b.enqueue(q, time.Now()); err != nil {
		t.Fatal(err)
	}
	p.Sequence++
	r, status := b.poll(ctx, p)
	if status != 200 || r.Action == nil {
		t.Fatal("no action")
	}
	p.Resources[1].State = "stopped"
	p.Resources[1].Serial = 4
	p.Sequence++
	p.Result = &actionResult{ID: q.ID, State: "confirmed"}
	if _, status = b.poll(ctx, p); status != http.StatusOK {
		t.Fatal(status)
	}
	if b.history.snapshot().Operations[0].State != "confirmed" {
		t.Fatal("observed state not confirmed")
	}
	p.Sequence++
	p.Result = nil
	p.Resources = append(p.Resources, p.Resources[0])
	if _, status = b.poll(ctx, p); status != 400 {
		t.Fatal("duplicate resource accepted")
	}
}
func TestOperationExpiryAndDurableUnknown(t *testing.T) {
	b, _ := fixtureOperations(t)
	dir := t.TempDir()
	h, err := openHistory(dir)
	if err != nil {
		t.Fatal(err)
	}
	b.history = h
	q := OperationRequest{ID: fixtureOp, Effect: "resource.refresh", Boot: b.boot, Generation: b.generation}
	if err := b.enqueue(q, time.Now()); err != nil {
		t.Fatal(err)
	}
	reopened, err := openHistory(dir)
	if err != nil || reopened.snapshot().Operations[0].State != "unknown" {
		t.Fatal("interrupted accepted action not unknown", err)
	}
	b.mu.Lock()
	b.expireAction(time.Now().Add(actionTTL + time.Second))
	b.mu.Unlock()
	if h.snapshot().Operations[0].State != "unknown" || b.active != nil {
		t.Fatal("expired action still active")
	}
}

func TestSessionHistoryCapacityAndObservationGap(t *testing.T) {
	h, err := openHistory(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	players := make([]PlayerSession, 2048)
	for i := range players {
		players[i] = PlayerSession{ID: fmt.Sprintf("boot.1.%d", i), PersonID: "synthetic"}
	}
	if err := h.observe(nil, players, now); err != nil {
		t.Fatal(err)
	}
	if len(h.snapshot().Sessions) != len(players) {
		t.Fatal("active history truncated")
	}
	if err := h.interrupt(players); err != nil {
		t.Fatal(err)
	}
	for _, r := range h.snapshot().Sessions {
		if !r.Interrupted || r.Ended != nil {
			t.Fatal("gap incorrectly reported as disconnect")
		}
	}
	if err := h.observe(nil, players[:1], now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if h.snapshot().Sessions[0].Interrupted {
		t.Fatal("fresh observation failed to restore session")
	}
	if err := h.observe(players[:1], nil, now.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	if h.snapshot().Sessions[0].Ended == nil {
		t.Fatal("observed drop not recorded")
	}
	reopened, err := openHistory(filepath.Dir(h.file))
	if err != nil || len(reopened.snapshot().Sessions) != len(players) {
		t.Fatal("history did not survive reopen", err)
	}
}

func TestBridgeLeaseRenewalKeepsObservedSessionWithoutFalseDrop(t *testing.T) {
	b, p := fixtureOperations(t)
	old := b.roster[0].ID
	b.expires = time.Now().Add(-time.Second)
	h, code := b.hello(context.Background(), bridgeHello{Version: bridgeVersion, Epoch: b.epoch, Capability: operationsCapability})
	if code != 200 {
		t.Fatal(code)
	}
	if s := b.history.snapshot().Sessions[0]; !s.Interrupted || s.Ended != nil {
		t.Fatal("lease gap not represented", s)
	}
	p.Lease = h.Lease
	p.Sequence = 1
	if _, code = b.poll(context.Background(), p); code != 200 {
		t.Fatal(code)
	}
	if b.roster[0].ID != old || b.history.snapshot().Sessions[0].Interrupted {
		t.Fatal("same epoch did not restore existing session")
	}
}
