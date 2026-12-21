package cluster

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func yes() bool { return true }
func no() bool  { return false }
func fixture(t *testing.T, id string) *Store {
	t.Helper()
	s, e := Open(t.TempDir(), id)
	if e != nil {
		t.Fatal(e)
	}
	return s
}
func start(t *testing.T, s *Store, now time.Time) (View, Invitation) {
	t.Helper()
	v, e := s.Create(1, "https://primary.example", now, yes)
	if e != nil {
		t.Fatal(e)
	}
	v, i, e := s.Invite(v.Revision, now, yes)
	if e != nil {
		t.Fatal(e)
	}
	return v, i
}
func TestMembershipLifecycle(t *testing.T) {
	p, m := fixture(t, "primary"), fixture(t, "member")
	now := time.Now()
	v, i := start(t, p, now)
	q, e := m.Prepare(1, i, now, yes)
	if e != nil {
		t.Fatal(e)
	}
	token, e := p.Enroll(q, i.Origin, now)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = p.Enroll(q, i.Origin, now); e == nil {
		t.Fatal("replay accepted")
	}
	joined, e := m.Accept(1, i, q, token, now, yes)
	if e != nil || joined.Role != "member" || joined.MembershipExpires == 0 {
		t.Fatal(joined, e)
	}
	if _, e = p.ValidateMembership(token, now); e != nil {
		t.Fatal(e)
	}
	if _, e = p.Leave(v.Revision+1, now, yes); e == nil {
		t.Fatal("primary retired with active members")
	}
	if _, e = p.Revoke(v.Revision+1, joined.Node, now, yes); e != nil {
		t.Fatal(e)
	}
	if _, e = p.ValidateMembership(token, now); e == nil {
		t.Fatal("revoked membership accepted")
	}
	left, e := m.Leave(joined.Revision, now, yes)
	if e != nil || left.Node == joined.Node || left.Role != "standalone" {
		t.Fatal(left, e)
	}
	if _, e = p.Leave(v.Revision+2, now, yes); e != nil {
		t.Fatal(e)
	}
}
func TestConcurrentSingleUse(t *testing.T) {
	p := fixture(t, "primary")
	now := time.Now()
	_, i := start(t, p, now)
	var accepted atomic.Int32
	var wg sync.WaitGroup
	for n := 0; n < 16; n++ {
		m := fixture(t, "member")
		q, e := m.Prepare(1, i, now, yes)
		if e != nil {
			t.Fatal(e)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, e := p.Enroll(q, i.Origin, now); e == nil {
				accepted.Add(1)
			}
		}()
	}
	wg.Wait()
	if accepted.Load() != 1 {
		t.Fatal(accepted.Load())
	}
}
func TestProofAndTokenBinding(t *testing.T) {
	p, m := fixture(t, "p"), fixture(t, "m")
	now := time.Now()
	v, i := start(t, p, now)
	q, _ := m.Prepare(1, i, now, yes)
	_, i2, e := p.Invite(v.Revision, now, yes)
	if e != nil {
		t.Fatal(e)
	}
	bad := q
	bad.Token = i2.Token
	if _, e = p.Enroll(bad, i.Origin, now); e == nil {
		t.Fatal("token substitution")
	}
	bad = q
	bad.Proof = q.Proof[:len(q.Proof)-8] + "AAAAAAAA"
	if _, e = p.Enroll(bad, i.Origin, now); e == nil {
		t.Fatal("tampering")
	}
	if _, e = p.Enroll(q, "https://wrong.example", now); e == nil {
		t.Fatal("wrong host")
	}
	if _, e = p.Enroll(q, i.Origin, now.Add(61*time.Second)); e == nil {
		t.Fatal("expired proof")
	}
	other := i
	other.Origin = "https://wrong.example"
	bad, _ = m.Prepare(1, other, now, yes)
	if _, e = p.Enroll(bad, i.Origin, now); e == nil {
		t.Fatal("wrong signed audience")
	}
	k, _ := m.load()
	priv, _ := privateKey(k.Private)
	c, _ := Verify(q.Proof, q.Key, now)
	c.Version = 2
	bad = q
	bad.Proof, _ = sign(priv, c)
	if _, e = p.Enroll(bad, i.Origin, now); e == nil {
		t.Fatal("version accepted")
	}
	c.Version = 1
	c.Cluster = strings.Repeat("a", 32)
	bad.Proof, _ = sign(priv, c)
	if _, e = p.Enroll(bad, i.Origin, now); e == nil {
		t.Fatal("wrong cluster")
	}
	token, e := p.Enroll(q, i.Origin, now)
	if e != nil {
		t.Fatal(e)
	}
	badI := i
	badI.PrimaryKey = q.Key
	if _, e = m.Accept(1, badI, q, token, now, yes); e == nil {
		t.Fatal("wrong primary key")
	}
}
func TestExpiryCancellationAndOwner(t *testing.T) {
	p, m := fixture(t, "p"), fixture(t, "m")
	now := time.Now()
	if _, e := p.Create(1, "https://primary.example", now, no); e == nil {
		t.Fatal("no owner")
	}
	v, i := start(t, p, now)
	if _, e := m.Prepare(1, i, now.Add(11*time.Minute), yes); e == nil {
		t.Fatal("expired token")
	}
	q, _ := m.Prepare(1, i, now, yes)
	if _, e := p.CancelInvites(v.Revision, now, yes); e != nil {
		t.Fatal(e)
	}
	if _, e := p.Enroll(q, i.Origin, now); e == nil {
		t.Fatal("cancelled token")
	}
	if _, _, e := p.Invite(v.Revision, now, yes); e == nil {
		t.Fatal("stale revision")
	}
	if _, _, e := p.Invite(v.Revision+1, now.Add(-time.Second), yes); e == nil {
		t.Fatal("backward clock")
	}
}
func TestPersistenceAndPrivateState(t *testing.T) {
	root := t.TempDir()
	p, e := Open(root, "installation-1")
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	v, i := start(t, p, now)
	b, e := os.ReadFile(p.path)
	if e != nil || strings.Contains(string(b), i.Token) {
		t.Fatal("plaintext token persisted")
	}
	if fi, e := os.Stat(p.path); e != nil || fi.Mode().Perm() != 0600 {
		t.Fatal(fi, e)
	}
	reopened, e := Open(root, "installation-1")
	if e != nil {
		t.Fatal(e)
	}
	vv, e := reopened.View(now)
	if e != nil || vv.Node != v.Node || vv.PendingInvites != 1 {
		t.Fatal(vv, e)
	}
	j, _ := json.Marshal(vv)
	if strings.Contains(string(j), "private") || strings.Contains(string(j), i.Token) {
		t.Fatal("secret exposed")
	}
	if _, e = Open(root, "installation-2"); e == nil {
		t.Fatal("foreign installation accepted")
	}
	if e = os.Chmod(p.path, 0644); e != nil {
		t.Fatal(e)
	}
	if _, e = Open(root, "installation-1"); e == nil {
		t.Fatal("public keyfile accepted")
	}
}
func TestNoDuplicateNodeAndReset(t *testing.T) {
	p, m := fixture(t, "p"), fixture(t, "m")
	now := time.Now()
	v, i := start(t, p, now)
	q, _ := m.Prepare(1, i, now, yes)
	_, e := p.Enroll(q, i.Origin, now)
	if e != nil {
		t.Fatal(e)
	}
	v, i2, e := p.Invite(v.Revision+1, now, yes)
	if e != nil {
		t.Fatal(e)
	}
	q2, _ := m.Prepare(1, i2, now, yes)
	if _, e = p.Enroll(q2, i2.Origin, now); e == nil {
		t.Fatal("duplicate node")
	}
	if _, e = m.ResetStandalone(1, now, no); e == nil {
		t.Fatal("unauthorized reset")
	}
	reset, e := m.ResetStandalone(1, now, yes)
	if e != nil {
		t.Fatal(e)
	}
	q2, e = m.Prepare(reset.Revision, i2, now, yes)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = p.Enroll(q2, i2.Origin, now); e != nil {
		t.Fatal(e)
	}
}
func TestTLSJoin(t *testing.T) {
	p, m := fixture(t, "p"), fixture(t, "m")
	var origin string
	sv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { EnrollmentHandler(p, origin)(w, r) }))
	defer sv.Close()
	origin = sv.URL
	now := time.Now()
	v, e := p.Create(1, origin, now, yes)
	if e != nil {
		t.Fatal(e)
	}
	_, i, e := p.Invite(v.Revision, now, yes)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = Join(context.Background(), m, Client(), origin, 1, i, yes); e == nil {
		t.Fatal("untrusted TLS accepted")
	}
	if _, e = Join(context.Background(), m, sv.Client(), "https://other.example", 1, i, yes); e == nil {
		t.Fatal("unapproved origin accepted")
	}
	joined, e := Join(context.Background(), m, sv.Client(), origin, 1, i, yes)
	if e != nil || joined.Role != "member" {
		t.Fatal(joined, e)
	}
}
func TestTLSRedirectRefused(t *testing.T) {
	c := Client()
	if e := c.CheckRedirect(&http.Request{}, nil); e == nil {
		t.Fatal("redirect accepted")
	}
	for _, bad := range []string{"http://host", "https://host/path", "https://u@host", "https://host?x=1", "https://host#x", "https://HOST", "https://host/"} {
		if Origin(bad) {
			t.Fatal("invalid origin", bad)
		}
	}
}
func TestStateSymlinkRefused(t *testing.T) {
	root := t.TempDir()
	if e := os.MkdirAll(filepath.Join(root, "state"), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(t.TempDir(), filepath.Join(root, "state", "cluster")); e != nil {
		t.Fatal(e)
	}
	if _, e := Open(root, "p"); e == nil {
		t.Fatal("symlink accepted")
	}
}

func TestEnrollmentBudget(t *testing.T) {
	p := fixture(t, "p")
	h := EnrollmentHandler(p, "https://primary.example")
	for i := 0; i < 65; i++ {
		r := httptest.NewRequest("POST", "https://primary.example"+EnrollmentPath, strings.NewReader("{}"))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h(w, r)
		if i < 64 && w.Code != 403 {
			t.Fatal(i, w.Code)
		}
		if i == 64 && w.Code != 429 {
			t.Fatal(w.Code)
		}
	}
}
