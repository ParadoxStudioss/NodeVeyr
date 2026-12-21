package fxserver

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func worldFixture(t *testing.T) (*runtimeBridge, bridgePoll) {
	t.Helper()
	b, p := fixtureOperations(t)
	p.Sequence++
	p.Resources = append(p.Resources, Resource{Name: "qb-core", Serial: 4, State: "started"})
	p.Framework = &FrameworkDiscovery{Schema: 1, Selection: "qbcore", Versions: map[string]string{"qbcore": "1.2.3"}}
	ping := 42
	bucket := 3
	p.World = &WorldObservation{Schema: 1, Total: 1, WorldEnabled: true, CharacterEnabled: true, InventoryEnabled: true, EconomyEnabled: true, VersionPinned: true, Rows: []WorldSample{{Source: 7, Serial: 1, Ping: &ping, Position: &WorldPosition{X: 120, Y: 240, Z: 20, Bucket: &bucket}, Vehicle: &WorldVehicle{Model: 42, NetworkID: 9}, Character: &WorldCharacter{Authority: "qbcore", Resource: "qb-core", ResourceSerial: 4, Character: "private-character-fixture", CharacterSerial: 1, Label: "private-label", Job: "police", Duty: "off", DutyWritable: true, Inventory: &WorldInventory{Total: 1, Items: []WorldItem{{Name: "water", Count: 2}}}, Balances: map[string]float64{"cash": 100}}}}}
	if _, status := b.poll(context.Background(), p); status != 200 || b.world == nil || len(b.world.rows) != 1 || b.world.rows[0].Character == nil {
		t.Fatalf("world observation rejected %d", status)
	}
	return b, p
}
func TestWorldProjectionScopes(t *testing.T) {
	b, p := worldFixture(t)
	s := &Supervisor{current: &child{bridge: b}, snapshot: Snapshot{State: "running"}}
	for _, view := range []string{"map", "characters", "inventory", "economy", "network"} {
		v := s.World(view)
		if v.State != "sampled" || len(v.Rows) != 1 {
			t.Fatalf("%s: %+v", view, v)
		}
		r := v.Rows[0]
		blob, _ := json.Marshal(v)
		if strings.Contains(string(blob), "private-character-fixture") || strings.Contains(string(blob), "private-label") {
			t.Fatal("raw identity leaked")
		}
		if (r.Position != nil) != (view == "map") || (r.Ping != nil) != (view == "network") {
			t.Fatalf("scope leak %s", view)
		}
		if r.Character != nil && ((r.Character.Inventory != nil) != (view == "inventory") || (r.Character.Balances != nil) != (view == "economy")) {
			t.Fatalf("character scope leak %s", view)
		}
	}
	p.Sequence++
	p.World.WorldEnabled = false
	p.World.CharacterEnabled = false
	p.World.InventoryEnabled = false
	p.World.EconomyEnabled = false
	if _, status := b.poll(context.Background(), p); status != 200 {
		t.Fatal(status)
	}
	if v := s.World("map"); v.State != "disabled" || len(v.Rows) != 0 {
		t.Fatal(v)
	}
	if v := s.World("economy"); v.State != "disabled" || len(v.Changes) != 0 {
		t.Fatal(v)
	}
	b.world.at = time.Now().Add(-6 * time.Second)
	if v := s.World("network"); v.State != "unavailable" {
		t.Fatal(v)
	}
}
func TestWorldMoneyEvidence(t *testing.T) {
	b, p := worldFixture(t)
	p.Sequence++
	p.World.Rows[0].Character.Balances["cash"] = 130
	p.World.Events = []WorldMoneyEvent{{Sequence: 1, Source: 7, Serial: 1, CharacterSerial: 1, ResourceSerial: 4, Authority: "qbcore", Account: "cash", Operation: "add", Amount: 30}}
	if _, status := b.poll(context.Background(), p); status != 200 {
		t.Fatal(status)
	}
	if len(b.world.changes) != 1 || len(b.world.events) != 1 || b.world.changes[0].After != 130 {
		t.Fatalf("changes/events %+v", b.world)
	}
	p.Sequence++
	if _, status := b.poll(context.Background(), p); status != 200 {
		t.Fatal(status)
	}
	if len(b.world.events) != 1 || len(b.world.changes) != 1 {
		t.Fatal("duplicate evidence")
	}
	p.Sequence++
	p.World.VersionPinned = false
	if _, status := b.poll(context.Background(), p); status != 200 {
		t.Fatal(status)
	}
	if len(b.world.events) != 0 || len(b.world.changes) != 0 || b.world.rows[0].Character != nil {
		t.Fatal("untrusted authority retained")
	}
}
func TestWorldDutyCommit(t *testing.T) {
	for _, allow := range []bool{true, false} {
		t.Run(map[bool]string{true: "allowed", false: "revoked"}[allow], func(t *testing.T) {
			b, p := worldFixture(t)
			c := b.world.rows[0].Character
			calls := 0
			q := OperationRequest{ID: fixtureOp, Effect: "framework.duty", Boot: b.boot, Generation: b.generation, Target: b.roster[0].ID, Character: c.Character, CharacterSerial: c.CharacterSerial, ResourceSerial: c.ResourceSerial, Job: c.Job, ExpectedDuty: "off", Duty: "on", Reason: "Fixture duty review"}
			if e := b.enqueueAuthorized(q, time.Now(), func(context.Context) (bool, error) { calls++; return calls == 1 || allow, nil }); e != nil {
				t.Fatal(e)
			}
			p.Sequence++
			r, status := b.poll(context.Background(), p)
			if status != 200 || r.Action == nil {
				t.Fatalf("no action %d %+v", status, r)
			}
			b.address = "127.0.0.1:32123"
			b.credential = "fixture-credential"
			body, _ := json.Marshal(map[string]string{"id": q.ID, "boot": b.boot, "lease": b.lease})
			commit := func() bool {
				req := httptest.NewRequest(http.MethodPost, "http://"+b.address+"/v1/bridge/world-commit", strings.NewReader(string(body)))
				req.RemoteAddr = "127.0.0.1:2222"
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Authorization", "Bearer "+b.credential)
				rec := httptest.NewRecorder()
				b.handle(rec, req)
				if rec.Code != 200 {
					t.Fatal(rec.Code)
				}
				var result struct {
					Allow bool `json:"allow"`
				}
				if json.Unmarshal(rec.Body.Bytes(), &result) != nil {
					t.Fatal(rec.Body.String())
				}
				return result.Allow
			}
			if commit() != allow {
				t.Fatal("authorization recheck incorrect")
			}
			if commit() {
				t.Fatal("duplicate/revoked commit accepted")
			}
			p.Sequence++
			p.World.Rows[0].Character.Duty = "on"
			p.Result = &actionResult{ID: q.ID, State: "confirmed"}
			if _, status = b.poll(context.Background(), p); status != 200 {
				t.Fatal(status)
			}
			got := b.history.snapshot().Operations[0].State
			want := "unknown"
			if allow {
				want = "confirmed"
			}
			if got != want {
				t.Fatalf("receipt %s != %s", got, want)
			}
		})
	}
}
func TestNetworkProbeLocalOnly(t *testing.T) {
	mode := "valid"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/info.json" {
			t.Error("unexpected probe path")
		}
		switch mode {
		case "redirect":
			http.Redirect(w, r, "https://example.invalid/", 302)
		case "bad":
			w.Write([]byte("not json"))
		default:
			w.Write([]byte(`{"vars":{}}`))
		}
	}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")
	a := Allocation{TCP: addr, UDP: addr}
	if p := probeLocalGame(context.Background(), a, 1); p.State != "responded" || p.HTTPStatus != 200 || p.ElapsedMS == nil {
		t.Fatal(p)
	}
	mode = "redirect"
	if p := probeLocalGame(context.Background(), a, 1); p.State != "http_error" || p.HTTPStatus != 302 {
		t.Fatal(p)
	}
	mode = "bad"
	if p := probeLocalGame(context.Background(), a, 1); p.State != "invalid_response" {
		t.Fatal(p)
	}
	if p := probeLocalGame(context.Background(), Allocation{TCP: "192.0.2.1:30120", UDP: "192.0.2.1:30120"}, 1); p.State != "unsupported_binding" {
		t.Fatal(p)
	}
}
func TestFrameworkConfigAllowlist(t *testing.T) {
	for _, p := range [][2]string{{"nodeveyr_framework", "qbcore"}, {"nodeveyr_adapter_version", "1.2.3"}, {"nodeveyr_world_read", "1"}} {
		if !validFrameworkSetting(p[0], p[1]) {
			t.Fatal(p)
		}
	}
	for _, p := range [][2]string{{"nodeveyr_bridge_credential", "fixture"}, {"nodeveyr_world_read", "true"}, {"nodeveyr_adapter_version", "1\nensure evil"}, {"nodeveyr_adapter_resource", "nodeveyr_bridge"}} {
		if validFrameworkSetting(p[0], p[1]) {
			t.Fatal(p)
		}
	}
}
