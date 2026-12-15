package fxserver

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestRosterSourceReuseKeepsPersonAndReplacesSession(t *testing.T) {
	dir := t.TempDir()
	key, err := loadPersonKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := loadPersonKey(dir)
	if err != nil || string(stored) != string(key) {
		t.Fatal("restart did not retain the installation key")
	}
	b := &runtimeBridge{boot: "fixture-boot", personKey: key, maxPlayers: 8}
	ctx := context.Background()
	hello, code := b.hello(ctx, bridgeHello{Version: bridgeVersion, Epoch: 7, Capability: rosterCapability})
	if code != http.StatusOK {
		t.Fatal("roster negotiation failed")
	}
	s := &Supervisor{current: &child{bridge: b}, snapshot: Snapshot{State: "running"}}
	count := 1
	identity := strings.Repeat("a", 40)
	first := bridgePlayer{Source: 81, Serial: 5, JoinedMS: 8, Name: " \rAlice\u202e ", Identity: identity}
	message := bridgePoll{Version: bridgeVersion, Boot: b.boot, Lease: hello.Lease, Sequence: 1, Players: &count,
		Sessions: []bridgePlayer{first}}
	if _, code := b.poll(ctx, message); code != http.StatusOK {
		t.Fatal("first snapshot was rejected")
	}
	roster := s.Roster()
	if roster.Bridge.State != "ready" || len(roster.Sessions) != 1 {
		t.Fatal("first snapshot unavailable")
	}
	player := roster.Sessions[0]
	if player.PersonID == "" || player.Name != "Alice" {
		t.Fatal("pseudonym or display-name sanitization failed")
	}
	body, _ := json.Marshal(roster)
	if strings.Contains(string(body), identity) || strings.Contains(string(body), hello.Lease) {
		t.Fatal("protected identifier or lease leaked in the roster")
	}
	count = 0
	message.Sequence++
	message.Sessions = nil
	if _, code := b.poll(ctx, message); code != http.StatusOK || len(s.Roster().Sessions) != 0 {
		t.Fatal("drop was not reconciled")
	}
	count = 1
	message.Sequence++
	first.Serial++
	message.Sessions = []bridgePlayer{first}
	if _, code := b.poll(ctx, message); code != http.StatusOK {
		t.Fatal("rejoined player was rejected")
	}
	rejoined := s.Roster().Sessions[0]
	if rejoined.ID == player.ID || rejoined.PersonID != player.PersonID || rejoined.Source != player.Source {
		t.Fatal("a reused source crossed its previous session")
	}
	message.Sessions[0].Name = "altered retry"
	if _, code := b.poll(ctx, message); code != http.StatusConflict {
		t.Fatal("the last snapshot could be changed through retry")
	}
	count = 2
	message.Sequence++
	message.Sessions = append(message.Sessions, message.Sessions[0])
	if _, code := b.poll(ctx, message); code != http.StatusBadRequest {
		t.Fatal("duplicate roster source was accepted")
	}
	b.mu.Lock()
	b.expires = time.Now().Add(-time.Second)
	b.mu.Unlock()
	if stale := s.Roster(); stale.Bridge.State != "stale" || stale.Sessions != nil {
		t.Fatal("a stale roster appeared current")
	}
}
