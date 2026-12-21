package fxserver

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAdminActorScopeAndResourceRevocation(t *testing.T) {
	b, p := fixtureOperations(t)
	revoked := false
	b.adminPolicy = func(_ context.Context, q map[string]any) (map[string]any, error) {
		if q["op"] == "resource_check" && revoked {
			return map[string]any{"status": "denied"}, nil
		}
		if q["op"] == "receipt" {
			return map[string]any{"status": "recorded"}, nil
		}
		return map[string]any{"status": "authorized", "id": fixtureOp, "capabilities": map[string]any{"profiles": true, "world": true}}, nil
	}
	q := adminRequest{Source: 7, Serial: 1, Epoch: b.epoch, Identity: strings.Repeat("a", 40), Op: "roster"}
	request := func(q adminRequest) *httptest.ResponseRecorder {
		data, _ := json.Marshal(q)
		w := httptest.NewRecorder()
		b.handleAdmin(w, httptest.NewRequest("POST", "/v1/bridge/admin", bytes.NewReader(data)))
		return w
	}
	w := request(q)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Alpha") || strings.Contains(w.Body.String(), "personId") || strings.Contains(w.Body.String(), q.Identity) {
		t.Fatal(w.Code, w.Body.String())
	}
	for _, bad := range []adminRequest{{Source: 8, Serial: 1, Epoch: b.epoch, Identity: q.Identity, Op: "roster"}, {Source: 7, Serial: 2, Epoch: b.epoch, Identity: q.Identity, Op: "roster"}, {Source: 7, Serial: 1, Epoch: b.epoch + 1, Identity: q.Identity, Op: "roster"}, {Source: 7, Serial: 1, Epoch: b.epoch, Identity: strings.Repeat("b", 40), Op: "roster"}} {
		if w := request(bad); w.Code != 403 {
			t.Fatal("wrong actor accepted", w.Code)
		}
	}
	q.Op = "resource.restart"
	q.Target = "example"
	q.Args = map[string]any{"serial": 2}
	w = request(q)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	revoked = true
	p.Sequence++
	r, status := b.poll(context.Background(), p)
	if status != 200 || r.Action != nil {
		t.Fatal("revoked action dispatched", status, r.Action)
	}
	if got := b.history.snapshot().Operations[0].State; got != "rejected" {
		t.Fatal(got)
	}
}

func TestAdminNearbyBoundedAndScoped(t *testing.T) {
	one, two := 1, 2
	origin := WorldRow{Session: "self", Position: &WorldPosition{Bucket: &one}}
	rows := []WorldRow{{Session: "far", Position: &WorldPosition{X: 101, Bucket: &one}}, {Session: "other-bucket", Position: &WorldPosition{X: 1, Bucket: &two}}, {Session: "near", Position: &WorldPosition{X: 3, Y: 4, Bucket: &one}}, {Session: "unsampled"}, origin}
	out := adminNearby(origin, rows)
	if len(out) != 1 || out[0]["session"] != "near" || out[0]["distance"] != float64(5) {
		t.Fatal(out)
	}
	for i := 0; i < 30; i++ {
		rows = append(rows, WorldRow{Session: "fixture", Position: &WorldPosition{X: 1, Bucket: &one}})
	}
	if len(adminNearby(origin, rows)) != 16 {
		t.Fatal("unbounded")
	}
}

func TestAdminRevivalTargetsAreServerDerived(t *testing.T) {
	b, _ := fixtureOperations(t)
	b.adminPolicy = func(_ context.Context, q map[string]any) (map[string]any, error) {
		return map[string]any{"status": "authorized", "id": fixtureOp}, nil
	}
	q := adminRequest{Source: 7, Serial: 1, Epoch: b.epoch, Identity: strings.Repeat("a", 40), Op: "revive_all", Args: map[string]any{"targets": []int{999}}}
	call := func(q adminRequest) *httptest.ResponseRecorder {
		data, _ := json.Marshal(q)
		w := httptest.NewRecorder()
		b.handleAdmin(w, httptest.NewRequest("POST", "/v1/bridge/admin", bytes.NewReader(data)))
		return w
	}
	w := call(q)
	if w.Code != 200 || strings.Contains(w.Body.String(), "999") || !strings.Contains(w.Body.String(), "\"source\":7") || !strings.Contains(w.Body.String(), "\"serial\":1") {
		t.Fatal(w.Code, w.Body.String())
	}
	q.Op = "revive"
	q.Target = "bogus"
	if w = call(q); w.Code != 409 {
		t.Fatal("stale target", w.Code)
	}
	q.Target = b.roster[0].ID
	if w = call(q); w.Code != 200 || !strings.Contains(w.Body.String(), "targetSerial") {
		t.Fatal(w.Code, w.Body.String())
	}
}
