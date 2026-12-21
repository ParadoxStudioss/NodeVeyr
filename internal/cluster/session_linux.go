package cluster

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const SessionPath = "/cluster/v1/session"
const frameLimit = 512 << 10

// The private wire protocol deliberately accepts only final binary frames, no
// extensions, fragmentation or browser origins. Each exchange is challenge-bound.
type wire struct {
	r      io.Reader
	w      io.Writer
	client bool
}

func (w wire) send(v any) error {
	b, e := json.Marshal(v)
	if e != nil || len(b) > frameLimit {
		return ErrDenied
	}
	h := []byte{0x82, 0}
	n := len(b)
	switch {
	case n < 126:
		h[1] = byte(n)
	case n <= 65535:
		h[1] = 126
		h = append(h, byte(n>>8), byte(n))
	default:
		h[1] = 127
		h = binary.BigEndian.AppendUint64(h, uint64(n))
	}
	if w.client {
		h[1] |= 128
		var key [4]byte
		if _, e = rand.Read(key[:]); e != nil {
			return e
		}
		h = append(h, key[:]...)
		for i := range b {
			b[i] ^= key[i%4]
		}
	}
	h = append(h, b...)
	n, e = w.w.Write(h)
	if e == nil && n != len(h) {
		e = io.ErrShortWrite
	}
	return e
}
func (w wire) receive(v any) error {
	var h [2]byte
	if _, e := io.ReadFull(w.r, h[:]); e != nil {
		return e
	}
	if h[0] != 0x82 || (h[1]&128 != 0) == w.client {
		return ErrDenied
	}
	n := uint64(h[1] & 127)
	if n == 126 {
		var x [2]byte
		if _, e := io.ReadFull(w.r, x[:]); e != nil {
			return e
		}
		n = uint64(binary.BigEndian.Uint16(x[:]))
		if n < 126 {
			return ErrDenied
		}
	} else if n == 127 {
		var x [8]byte
		if _, e := io.ReadFull(w.r, x[:]); e != nil {
			return e
		}
		n = binary.BigEndian.Uint64(x[:])
		if n <= 65535 {
			return ErrDenied
		}
	}
	if n > frameLimit {
		return ErrDenied
	}
	var key [4]byte
	if !w.client {
		if _, e := io.ReadFull(w.r, key[:]); e != nil {
			return e
		}
	}
	b := make([]byte, n)
	if _, e := io.ReadFull(w.r, b); e != nil {
		return e
	}
	if !w.client {
		for i := range b {
			b[i] ^= key[i%4]
		}
	}
	return strict(b, v)
}
func acceptKey(k string) string {
	h := sha1.Sum([]byte(k + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	return base64.StdEncoding.EncodeToString(h[:])
}

type signedFrame struct {
	Proof string          `json:"proof"`
	Body  json.RawMessage `json:"body"`
}
type hello struct {
	Audit         []AuditEvent `json:"audit,omitempty"`
	RotationKey   string       `json:"rotationKey,omitempty"`
	RotationProof string       `json:"rotationProof,omitempty"`
	Token         string       `json:"token"`
	Snapshot      NodeSnapshot `json:"snapshot"`
	Receipts      []Command    `json:"receipts"`
}
type response struct {
	Rotated    bool           `json:"rotated,omitempty"`
	Permit     string         `json:"permit,omitempty"`
	Next       string         `json:"next"`
	Membership string         `json:"membership,omitempty"`
	Commands   []Command      `json:"commands"`
	Policy     PolicyDocument `json:"policy"`
}

func makeFrame(v state, kind, nonce, node, key string, g uint64, body any, now time.Time) (signedFrame, error) {
	b, e := json.Marshal(body)
	if e != nil {
		return signedFrame{}, e
	}
	k, e := privateKey(v.Private)
	if e != nil {
		return signedFrame{}, e
	}
	p, e := sign(k, Claims{Kind: kind, Cluster: v.Cluster, Audience: v.Origin, Node: node, Key: key, Nonce: nonce, TokenDigest: digest(string(b)), Generation: g, Version: Protocol, Issued: now.Unix(), Expires: now.Add(20 * time.Second).Unix()})
	return signedFrame{p, b}, e
}
func checkFrame(f signedFrame, v state, kind, nonce, node, key, signer string, g uint64, now time.Time) bool {
	c, e := Verify(f.Proof, signer, now)
	return e == nil && c.Kind == kind && c.Cluster == v.Cluster && c.Audience == v.Origin && c.Node == node && c.Key == key && c.Generation == g && c.Nonce == nonce && c.TokenDigest == digest(string(f.Body)) && c.Expires-c.Issued <= 20
}
func (s *Store) memberFrame(nonce string, snap NodeSnapshot, now time.Time) (signedFrame, state, Claims, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, e := s.load()
	if e != nil || v.Role != "member" || !validHex(nonce, 16) || !validSnapshot(snap) {
		return signedFrame{}, v, Claims{}, ErrDenied
	}
	c, e := Verify(v.Membership, v.PrimaryKey, now)
	if e != nil || c.Kind != "membership" || c.Node != v.Node || c.Key != pub(v) || c.Cluster != v.Cluster || c.Audience != v.Origin {
		return signedFrame{}, v, c, ErrDenied
	}
	control, e := s.control(v)
	if e != nil {
		return signedFrame{}, v, c, e
	}
	if !control.ShareConsole {
		snap.Console = nil
		snap.ConsoleCursor = 0
		snap.ConsoleGap = false
	}
	events := control.Audit
	if len(events) > 64 {
		events = events[len(events)-64:]
	}
	h := hello{Token: v.Membership, Snapshot: snap, Receipts: control.Commands, Audit: events}
	if v.PendingPrivate != "" {
		pending := v
		pending.Private = v.PendingPrivate
		h.RotationKey = pub(pending)
		k, _ := privateKey(pending.Private)
		h.RotationProof, e = sign(k, Claims{Kind: "rotate", Cluster: v.Cluster, Audience: v.Origin, Node: v.Node, Key: h.RotationKey, Nonce: nonce, TokenDigest: digest(v.Membership), Generation: c.Generation + 1, Version: Protocol, Issued: now.Unix(), Expires: now.Add(20 * time.Second).Unix()})
		if e != nil {
			return signedFrame{}, v, c, e
		}
	}
	f, e := makeFrame(v, "member-sync", nonce, v.Node, pub(v), c.Generation, h, now)
	return f, v, c, e
}
func (s *Store) primaryFrame(f signedFrame, nonce string, now time.Time) (signedFrame, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, e := s.load()
	if e != nil || v.Role != "primary" || now.Unix() < v.LastTime {
		return signedFrame{}, "", ErrDenied
	}
	var h hello
	if strict(f.Body, &h) != nil || !validSnapshot(h.Snapshot) || len(h.Receipts) > maxCommands {
		return signedFrame{}, "", ErrDenied
	}
	c, e := Verify(h.Token, pub(v), now)
	if e != nil || c.Kind != "membership" || c.Cluster != v.Cluster || c.Audience != v.Origin || !checkFrame(f, v, "member-sync", nonce, c.Node, c.Key, c.Key, c.Generation, now) {
		return signedFrame{}, "", ErrDenied
	}
	if h.RotationKey != "" || h.RotationProof != "" {
		return s.rotateFrame(v, c, h, nonce, now)
	}
	if !activeMember(v, c.Node, c.Generation) {
		return signedFrame{}, "", ErrDenied
	}
	for _, m := range v.Members {
		if m.Node == c.Node && m.Key != c.Key {
			return signedFrame{}, "", ErrDenied
		}
	}
	ctl, e := s.control(v)
	if e != nil {
		return signedFrame{}, "", e
	}
	before := cloneControl(ctl)
	if e = mergeAudit(&ctl, c.Node, h.Audit); e != nil {
		return signedFrame{}, "", e
	}
	o := observation(ctl, c.Node)
	if o == nil {
		ctl.Observations = append(ctl.Observations, NodeObservation{c.Node, c.Generation, now.Unix(), h.Snapshot})
	} else {
		*o = NodeObservation{c.Node, c.Generation, now.Unix(), h.Snapshot}
	}
	for _, r := range h.Receipts {
		q := findCommand(&ctl, r.ID)
		if q == nil || q.Node != c.Node || q.MemberGeneration != c.Generation || terminal(q.State) || q.State == "cancelled" {
			continue
		}
		if !sameCommand(*q, r) {
			continue
		}
		if (q.State == "offered" || q.State == "queued") && r.State == "accepted" || q.State != "executing" && r.State == "executing" || terminal(r.State) {
			q.State = r.State
			q.Updated = now.Unix()
		}
	}
	for i := range ctl.Commands {
		q := &ctl.Commands[i]
		if !terminal(q.State) && q.Expires <= now.Unix() {
			if q.State != "queued" {
				q.State = "unknown"
			} else {
				q.State = "expired"
			}
			q.Updated = now.Unix()
		}
	}
	advanceRollout(&ctl, view(v, now), now)
	next, e := randomID(16)
	if e != nil {
		return signedFrame{}, "", e
	}
	out := response{Next: next, Policy: ctl.Policy, Commands: []Command{}}
	if ctl.Rollout != nil && ctl.Rollout.State == "running" && ctl.Rollout.Index < len(ctl.Rollout.Nodes) && ctl.Rollout.Nodes[ctl.Rollout.Index] == c.Node {
		out.Permit = ctl.Rollout.Command
	}
	for i := range ctl.Commands {
		q := &ctl.Commands[i]
		if q.Node == c.Node && q.MemberGeneration == c.Generation {
			if q.State == "queued" {
				q.State = "offered"
				q.Updated = now.Unix()
			}
			out.Commands = append(out.Commands, *q)
		}
	}
	if c.Expires-now.Unix() < 7*86400 {
		k, _ := privateKey(v.Private)
		c.Issued = now.Unix()
		c.Expires = now.Add(30 * 24 * time.Hour).Unix()
		c.Nonce = nonce
		out.Membership, e = sign(k, c)
		if e != nil {
			return signedFrame{}, "", e
		}
	}
	auditChanges(&ctl, before, now)
	if ctl.AuditCursor != before.AuditCursor {
		ctl.Revision++
	}
	if e = s.saveControl(ctl); e != nil {
		return signedFrame{}, "", e
	}
	r, e := makeFrame(v, "primary-sync", nonce, c.Node, c.Key, c.Generation, out, now)
	return r, next, e
}
func (s *Store) acceptFrame(f signedFrame, nonce string, old state, c Claims, now time.Time) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, e := s.load()
	if e != nil || v.Role != "member" || v.Node != old.Node || v.Cluster != old.Cluster || v.PrimaryKey != old.PrimaryKey || !checkFrame(f, v, "primary-sync", nonce, v.Node, pub(v), v.PrimaryKey, c.Generation, now) {
		return "", ErrDenied
	}
	var r response
	if strict(f.Body, &r) != nil || !validHex(r.Next, 16) || len(r.Commands) > maxCommands || len(r.Policy.Rules) > 256 {
		return "", ErrDenied
	}
	if r.Rotated {
		if v.PendingPrivate == "" {
			return "", ErrDenied
		}
		pending := v
		pending.Private = v.PendingPrivate
		n, e := Verify(r.Membership, v.PrimaryKey, now)
		if e != nil || n.Kind != "membership" || n.Node != v.Node || n.Cluster != v.Cluster || n.Audience != v.Origin || n.Key != pub(pending) || n.Generation != c.Generation+1 || n.Nonce != nonce || n.Expires-n.Issued > 30*86400 {
			return "", ErrDenied
		}
		v.Private = v.PendingPrivate
		v.PendingPrivate = ""
		v.Membership = r.Membership
		v.Revision++
		v.LastTime = now.Unix()
		if e = s.save(v); e != nil {
			return "", e
		}
		return r.Next, nil
	}
	if v.PendingPrivate != "" {
		return "", ErrDenied
	}
	ctl, e := s.control(v)
	if e != nil {
		return "", e
	}
	if now.Unix() < ctl.LastSync || r.Policy.Revision < ctl.Policy.Revision {
		return "", ErrDenied
	}
	before := cloneControl(ctl)
	ctl.LastSync = now.Unix()
	ctl.Policy = r.Policy
	ctl.Permit = r.Permit
	ctl.PolicyUntil = now.Add(30 * time.Second).Unix()
	for _, q := range r.Commands {
		if !validCommand(q) || q.Node != v.Node || q.MemberGeneration != c.Generation {
			return "", ErrDenied
		}
		local := findCommand(&ctl, q.ID)
		if local != nil {
			if !sameCommand(*local, q) {
				return "", ErrDenied
			}
			if (q.State == "cancel_requested" || q.State == "cancelled" || q.State == "expired" || q.State == "unknown") && local.State == "accepted" {
				local.State = "cancelled"
				local.Updated = now.Unix()
			}
			continue
		}
		if q.State == "cancel_requested" {
			if len(ctl.Commands) >= maxCommands {
				return "", ErrDenied
			}
			q.State = "cancelled"
			ctl.Commands = append(ctl.Commands, q)
			continue
		}
		if q.State != "offered" && q.State != "queued" || q.Expires <= now.Unix() {
			continue
		}
		if len(ctl.Commands) >= maxCommands {
			return "", ErrDenied
		}
		q.State = "accepted"
		q.Updated = now.Unix()
		ctl.Commands = append(ctl.Commands, q)
	}
	auditChanges(&ctl, before, now)
	if ctl.AuditCursor != before.AuditCursor {
		ctl.Revision++
	}
	if e = s.saveControl(ctl); e != nil {
		return "", e
	}
	if r.Membership != "" {
		n, e := Verify(r.Membership, v.PrimaryKey, now)
		if e != nil || n.Kind != "membership" || n.Node != v.Node || n.Cluster != v.Cluster || n.Audience != v.Origin || n.Key != pub(v) || n.Generation != c.Generation || n.Nonce != nonce || n.Expires-n.Issued > 30*86400 {
			return "", ErrDenied
		}
		v.Membership = r.Membership
		v.Revision++
		if e = s.save(v); e != nil {
			return "", e
		}
	}
	return r.Next, nil
}
func (s *Store) bindSession(f signedFrame, nonce string, now time.Time, expected string) (string, bool) {
	s.mu.Lock()
	v, e := s.load()
	s.mu.Unlock()
	if e != nil || v.Role != "primary" {
		return "", false
	}
	var h hello
	if strict(f.Body, &h) != nil {
		return "", false
	}
	c, e := Verify(h.Token, pub(v), now)
	if e != nil || c.Kind != "membership" || c.Cluster != v.Cluster || c.Audience != v.Origin || !checkFrame(f, v, "member-sync", nonce, c.Node, c.Key, c.Key, c.Generation, now) {
		return "", false
	}
	if expected != "" {
		return c.Node, c.Node == expected
	}
	s.sessionMu.Lock()
	defer s.sessionMu.Unlock()
	if s.sessions == nil {
		s.sessions = map[string]bool{}
	}
	if s.sessions[c.Node] {
		return "", false
	}
	s.sessions[c.Node] = true
	return c.Node, true
}
func (s *Store) unbindSession(node string) {
	s.sessionMu.Lock()
	defer s.sessionMu.Unlock()
	delete(s.sessions, node)
}
func SessionHandler(s *Store, origin string) http.HandlerFunc {
	slots := make(chan struct{}, 32)
	return func(w http.ResponseWriter, r *http.Request) {
		k := r.Header.Get("Sec-WebSocket-Key")
		kb, e := base64.StdEncoding.DecodeString(k)
		if s == nil || r.TLS == nil || r.Method != "GET" || r.URL.Path != SessionPath || r.URL.RawQuery != "" || "https://"+r.Host != origin || r.Header.Get("Origin") != "" || r.Header.Get("Sec-WebSocket-Version") != "13" || !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") || !strings.EqualFold(r.Header.Get("Connection"), "Upgrade") || len(kb) != 16 || e != nil || r.Header.Get("Sec-WebSocket-Extensions") != "" || r.ContentLength != 0 {
			http.Error(w, "refused", 403)
			return
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			http.Error(w, "busy", 503)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "upgrade unavailable", 503)
			return
		}
		conn, rw, e := hj.Hijack()
		if e != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(45 * time.Second))
		fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", acceptKey(k))
		if rw.Flush() != nil {
			return
		}
		wire := wire{rw.Reader, conn, false}
		nonce, e := randomID(16)
		if e != nil || wire.send(nonce) != nil {
			return
		}
		bound := ""
		defer func() {
			if bound != "" {
				s.unbindSession(bound)
			}
		}()
		for i := 0; i < 12; i++ {
			var f signedFrame
			if wire.receive(&f) != nil {
				return
			}
			node, ok := s.bindSession(f, nonce, time.Now(), bound)
			if !ok {
				return
			}
			bound = node
			out, next, e := s.primaryFrame(f, nonce, time.Now())
			if e != nil || wire.send(out) != nil {
				return
			}
			nonce = next
		}
	}
}
func (s *Store) Session(ctx context.Context, client *http.Client, approved string, snapshot func() NodeSnapshot, interval time.Duration) error {
	v, e := s.View(time.Now())
	if e != nil || v.Role != "member" || v.Origin != approved || !Origin(approved) {
		return ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	var key [16]byte
	if _, e = rand.Read(key[:]); e != nil {
		return e
	}
	k := base64.StdEncoding.EncodeToString(key[:])
	req, e := http.NewRequestWithContext(ctx, "GET", approved+SessionPath, nil)
	if e != nil {
		return e
	}
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", k)
	res, e := client.Do(req)
	if e != nil {
		return e
	}
	defer res.Body.Close()
	rw, ok := res.Body.(io.ReadWriteCloser)
	if !ok || res.StatusCode != 101 || res.Header.Get("Sec-WebSocket-Accept") != acceptKey(k) || !strings.EqualFold(res.Header.Get("Upgrade"), "websocket") || res.Request.URL.String() != approved+SessionPath {
		return ErrDenied
	}
	w := wire{bufio.NewReader(rw), rw, true}
	var nonce string
	if w.receive(&nonce) != nil {
		return ErrDenied
	}
	for i := 0; i < 12; i++ {
		f, old, claims, e := s.memberFrame(nonce, snapshot(), time.Now())
		if e != nil {
			return e
		}
		if e = w.send(f); e != nil {
			return e
		}
		var out signedFrame
		if e = w.receive(&out); e != nil {
			return e
		}
		nonce, e = s.acceptFrame(out, nonce, old, claims, time.Now())
		if e != nil {
			return e
		}
		if i == 11 {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(interval):
		}
	}
	return nil
}

// Called under the membership lock after the old-key challenge has been verified.
func (s *Store) rotateFrame(v state, c Claims, h hello, nonce string, now time.Time) (signedFrame, string, error) {
	proof, e := Verify(h.RotationProof, h.RotationKey, now)
	if e != nil || proof.Kind != "rotate" || proof.Cluster != v.Cluster || proof.Audience != v.Origin || proof.Node != c.Node || proof.Key != h.RotationKey || proof.Nonce != nonce || proof.Generation != c.Generation+1 || proof.TokenDigest != digest(h.Token) || proof.Expires-proof.Issued > 20 || h.RotationKey == c.Key {
		return signedFrame{}, "", ErrDenied
	}
	idx := -1
	for i, m := range v.Members {
		if m.Node == c.Node && !m.Revoked {
			idx = i
		} else if m.Key == h.RotationKey || m.PreviousKey == h.RotationKey {
			return signedFrame{}, "", ErrDenied
		}
	}
	if idx < 0 || h.RotationKey == pub(v) {
		return signedFrame{}, "", ErrDenied
	}
	m := &v.Members[idx]
	retry := m.Generation == c.Generation+1 && m.Key == h.RotationKey && m.PreviousKey == c.Key && m.RotationUntil > now.Unix()
	if !retry {
		if m.Generation != c.Generation || m.Key != c.Key {
			return signedFrame{}, "", ErrDenied
		}
		ctl, e := s.control(v)
		if e != nil {
			return signedFrame{}, "", e
		}
		for _, q := range ctl.Commands {
			if q.Node == c.Node && !terminal(q.State) {
				return signedFrame{}, "", ErrDenied
			}
		}
		m.PreviousKey = m.Key
		m.Key = h.RotationKey
		m.Generation++
		m.RotationUntil = now.Add(24 * time.Hour).Unix()
		v.Revision++
		v.LastTime = now.Unix()
		if e = s.save(v); e != nil {
			return signedFrame{}, "", e
		}
	}
	k, _ := privateKey(v.Private)
	n := c
	n.Key = h.RotationKey
	n.Generation = c.Generation + 1
	n.Nonce = nonce
	n.Issued = now.Unix()
	n.Expires = now.Add(30 * 24 * time.Hour).Unix()
	token, e := sign(k, n)
	if e != nil {
		return signedFrame{}, "", e
	}
	next, e := randomID(16)
	if e != nil {
		return signedFrame{}, "", e
	}
	out, e := makeFrame(v, "primary-sync", nonce, c.Node, c.Key, c.Generation, response{Next: next, Membership: token, Rotated: true}, now)
	return out, next, e
}
