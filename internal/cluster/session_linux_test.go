package cluster

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func connected(t *testing.T) (*Store, *Store, *httptest.Server) {
	t.Helper()
	p, m := fixture(t, "p"), fixture(t, "m")
	var origin string
	var h http.Handler
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.ServeHTTP(w, r) }))
	t.Cleanup(ts.Close)
	origin = ts.URL
	v, e := p.Create(1, origin, time.Now(), yes)
	if e != nil {
		t.Fatal(e)
	}
	_, i, e := p.Invite(v.Revision, time.Now(), yes)
	if e != nil {
		t.Fatal(e)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+EnrollmentPath, EnrollmentHandler(p, origin))
	mux.HandleFunc("GET "+SessionPath, SessionHandler(p, origin))
	h = mux
	if _, e = Join(context.Background(), m, ts.Client(), origin, 1, i, yes); e != nil {
		t.Fatal(e)
	}
	return p, m, ts
}
func testSnap() NodeSnapshot {
	n := 0
	return NodeSnapshot{Epoch: strings.Repeat("a", 32), Generation: 2, Runtime: "running", Ready: true, Players: &n, Active: "base", Candidate: strings.Repeat("b", 64), UpdateMode: "manual", UpdatePhase: "READY", Boot: "fixture", Resources: []ResourceView{{Name: "test", Serial: 1, State: "started"}}}
}
func syncFixture(t *testing.T, m *Store, ts *httptest.Server) {
	t.Helper()
	if e := m.Session(context.Background(), ts.Client(), ts.URL, testSnap, 1*time.Millisecond); e != nil {
		t.Fatal(e)
	}
}
func TestWSSControlAndPolicy(t *testing.T) {
	p, m, ts := connected(t)
	syncFixture(t, m, ts)
	pc, _ := p.ControlView()
	mv, _ := m.View(time.Now())
	if len(pc.Observations) != 1 || pc.Observations[0].Snapshot.Generation != 2 {
		t.Fatal(pc)
	}
	id := "00000000-0000-4000-8000-000000000001"
	q := Command{ID: id, Node: mv.Node, MemberGeneration: 1, Epoch: testSnap().Epoch, Generation: 2, Effect: "restart", Expires: time.Now().Add(time.Minute).Unix()}
	_, e := p.MutateControl(pc.Revision, time.Now(), yes, func(c *Control, v View) error { return Queue(c, v, q, time.Now()) })
	if e != nil {
		t.Fatal(e)
	}
	syncFixture(t, m, ts)
	if _, e = m.Begin(id, time.Now(), no); e == nil {
		t.Fatal("unauthorized begin")
	}
	if _, e = m.Begin(id, time.Now(), yes); e != nil {
		t.Fatal(e)
	}
	if _, e = m.Begin(id, time.Now(), yes); e == nil {
		t.Fatal("duplicate effect")
	}
	if e = m.Finish(id, "confirmed", time.Now()); e != nil {
		t.Fatal(e)
	}
	syncFixture(t, m, ts)
	pc, _ = p.ControlView()
	if pc.Commands[0].State != "confirmed" {
		t.Fatal(pc.Commands)
	}
	subject := strings.Repeat("a", 32)
	person := strings.Repeat("b", 43)
	_, e = p.MutateControl(pc.Revision, time.Now(), yes, func(c *Control, v View) error {
		return SetPolicy(c, v, []SharedPolicy{{ID: strings.Repeat("c", 32), Subject: subject, Kind: "ban", Expires: time.Now().Add(time.Hour).Unix()}}, time.Now())
	})
	if e != nil {
		t.Fatal(e)
	}
	mc, _ := m.ControlView()
	_, e = m.MutateControl(mc.Revision, time.Now(), yes, func(c *Control, v View) error {
		return SetMappings(c, v, []PolicyMapping{{Subject: subject, Person: person}})
	})
	if e != nil {
		t.Fatal(e)
	}
	syncFixture(t, m, ts)
	if ban, allow := m.SharedDecision(person, time.Now()); !ban || allow {
		t.Fatal("policy not applied")
	}
	if ban, _ := m.SharedDecision(person, time.Now().Add(31*time.Second)); ban {
		t.Fatal("lease did not expire")
	}
}
func TestRotationLostAck(t *testing.T) {
	p, m, ts := connected(t)
	before, _ := m.View(time.Now())
	if _, e := m.Rotate(before.Revision, time.Now(), yes); e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	nonce := strings.Repeat("a", 32)
	f, _, _, e := m.memberFrame(nonce, testSnap(), now)
	if e != nil {
		t.Fatal(e)
	}
	if _, _, e = p.primaryFrame(f, nonce, now); e != nil {
		t.Fatal(e)
	} // drop the signed rotation response
	syncFixture(t, m, ts)
	after, _ := m.View(time.Now())
	pv, _ := p.View(time.Now())
	if after.PublicKey == before.PublicKey || after.Node != before.Node || after.RotationPending || pv.Members[0].Generation != 2 {
		t.Fatal(after, pv)
	}
	if _, _, e = p.primaryFrame(f, nonce, now); e != nil { /* same old proof is only a rotation replay, no normal effect */
	}
	if _, e = p.Revoke(pv.Revision, after.Node, time.Now(), yes); e != nil {
		t.Fatal(e)
	}
	if e = m.Session(context.Background(), ts.Client(), ts.URL, testSnap, time.Millisecond); e == nil {
		t.Fatal("revoked session")
	}
}

func TestTwoMemberBatchReconnect(t *testing.T) {
	p, a, ts := connected(t)
	b := fixture(t, "b")
	pv, _ := p.View(time.Now())
	_, inv, e := p.Invite(pv.Revision, time.Now(), yes)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = Join(context.Background(), b, ts.Client(), ts.URL, 1, inv, yes); e != nil {
		t.Fatal(e)
	}
	av, _ := a.View(time.Now())
	bv, _ := b.View(time.Now())
	syncFixture(t, a, ts)
	c, _ := p.ControlView()
	id := "00000000-0000-4000-8000-000000000033"
	_, e = p.MutateControl(c.Revision, time.Now(), yes, func(c *Control, v View) error {
		return StartBatch(c, v, id, "backup.application", []string{av.Node, bv.Node}, "", 0, time.Now())
	})
	if e != nil {
		t.Fatal(e)
	}
	syncFixture(t, a, ts)
	ac, _ := a.ControlView()
	if len(ac.Commands) != 1 {
		t.Fatal(ac.Commands)
	}
	q := ac.Commands[0]
	if _, e = a.Begin(q.ID, time.Now(), yes); e != nil {
		t.Fatal(e)
	}
	if e = a.Finish(q.ID, "confirmed", time.Now()); e != nil {
		t.Fatal(e)
	}
	syncFixture(t, a, ts)
	syncFixture(t, b, ts)
	c, _ = p.ControlView()
	_, e = p.MutateControl(c.Revision, time.Now(), yes, func(c *Control, v View) error { return RetryBatch(c, v, id, time.Now()) })
	if e != nil {
		t.Fatal(e)
	}
	syncFixture(t, b, ts)
	bc, _ := b.ControlView()
	if len(bc.Commands) != 1 || bc.Commands[0].ID == q.ID {
		t.Fatal(bc.Commands)
	}
	if _, e = b.Begin(bc.Commands[0].ID, time.Now(), yes); e != nil {
		t.Fatal(e)
	}
	if e = b.Finish(bc.Commands[0].ID, "confirmed", time.Now()); e != nil {
		t.Fatal(e)
	}
	syncFixture(t, b, ts)
	syncFixture(t, a, ts)
	c, _ = p.ControlView()
	if len(c.Commands) != 2 || len(c.Batches) != 1 || c.Batches[0].Targets[0].State != "confirmed" || c.Batches[0].Targets[1].State != "confirmed" {
		t.Fatal(c.Batches, c.Commands)
	}
	ac, _ = a.ControlView()
	if len(ac.Commands) != 1 {
		t.Fatal("first member replayed")
	}
}
