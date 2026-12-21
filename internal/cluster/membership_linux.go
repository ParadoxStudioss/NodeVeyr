// Package cluster implements the local membership authority. It does not grant
// remote game or administrative permissions; those are separate domain gates.
package cluster

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"nodeveyr.local/core/internal/vault"
)

const Protocol = 1
const maxMembers = 128
const maxInvites = 32
const maxState = 512 << 10

var ErrDenied = errors.New("cluster_request_refused")
var ErrRevision = errors.New("cluster_revision_conflict")
var enc = base64.RawURLEncoding

const header = `{"alg":"EdDSA","typ":"JWT"}`

type Claims struct {
	Kind        string `json:"kind"`
	Cluster     string `json:"cluster"`
	Audience    string `json:"aud"`
	Node        string `json:"sub"`
	Key         string `json:"key"`
	Nonce       string `json:"nonce"`
	TokenDigest string `json:"tokenDigest,omitempty"`
	Generation  uint64 `json:"generation"`
	Version     int    `json:"version"`
	Issued      int64  `json:"iat"`
	Expires     int64  `json:"exp"`
}
type Invitation struct {
	Origin     string `json:"origin"`
	Cluster    string `json:"cluster"`
	PrimaryKey string `json:"primaryKey"`
	Token      string `json:"token"`
	Expires    int64  `json:"expires"`
}
type inviteRecord struct {
	Digest  string `json:"digest"`
	Expires int64  `json:"expires"`
}
type Member struct {
	Node          string `json:"node"`
	Key           string `json:"key"`
	Generation    uint64 `json:"generation"`
	Enrolled      int64  `json:"enrolled"`
	Revoked       bool   `json:"revoked"`
	PreviousKey   string `json:"previousKey,omitempty"`
	RotationUntil int64  `json:"rotationUntil,omitempty"`
}
type View struct {
	Revision          uint64   `json:"revision"`
	Role              string   `json:"role"`
	Node              string   `json:"node"`
	PublicKey         string   `json:"publicKey"`
	Cluster           string   `json:"cluster,omitempty"`
	Origin            string   `json:"origin,omitempty"`
	Members           []Member `json:"members"`
	PendingInvites    int      `json:"pendingInvites"`
	MembershipExpires int64    `json:"membershipExpires,omitempty"`
	RotationPending   bool     `json:"rotationPending,omitempty"`
}
type state struct {
	Revision       uint64         `json:"revision"`
	Installation   string         `json:"installation"`
	Role           string         `json:"role"`
	Node           string         `json:"node"`
	Private        string         `json:"private"`
	PendingPrivate string         `json:"pendingPrivate,omitempty"`
	Cluster        string         `json:"cluster,omitempty"`
	Origin         string         `json:"origin,omitempty"`
	PrimaryKey     string         `json:"primaryKey,omitempty"`
	Membership     string         `json:"membership,omitempty"`
	Invites        []inviteRecord `json:"invites"`
	Members        []Member       `json:"members"`
	LastTime       int64          `json:"lastTime"`
}
type Store struct {
	mu                 sync.Mutex
	path, installation string
	sessionMu          sync.Mutex
	sessions           map[string]bool
}

func randomID(n int) (string, error) {
	b := make([]byte, n)
	if _, e := rand.Read(b); e != nil {
		return "", e
	}
	return hex.EncodeToString(b), nil
}
func validHex(s string, n int) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == n && s == strings.ToLower(s)
}
func publicKey(s string) (ed25519.PublicKey, error) {
	b, e := enc.DecodeString(s)
	if e != nil || len(b) != ed25519.PublicKeySize || enc.EncodeToString(b) != s {
		return nil, ErrDenied
	}
	return ed25519.PublicKey(b), nil
}
func privateKey(s string) (ed25519.PrivateKey, error) {
	b, e := enc.DecodeString(s)
	if e != nil || len(b) != ed25519.PrivateKeySize {
		return nil, ErrDenied
	}
	k := ed25519.NewKeyFromSeed(b[:ed25519.SeedSize])
	if !bytes.Equal(k, b) {
		return nil, ErrDenied
	}
	return k, nil
}
func pub(s state) string {
	k, e := privateKey(s.Private)
	if e != nil {
		return ""
	}
	return enc.EncodeToString(k.Public().(ed25519.PublicKey))
}

// Canonical exact origin: no path, userinfo, query, fragment, or HTTP downgrade.
func Origin(raw string) bool {
	u, e := url.Parse(raw)
	return e == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Path == "" && u.RawPath == "" && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && u.Opaque == "" && len(raw) <= 256 && raw == "https://"+u.Host && strings.ToLower(u.Host) == u.Host && !strings.ContainsAny(u.Host, "%\\ \r\n\t")
}
func strict(raw []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	var extra any
	if d.Decode(v) != nil || d.Decode(&extra) != io.EOF {
		return ErrDenied
	}
	return nil
}
func digest(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
func sign(k ed25519.PrivateKey, c Claims) (string, error) {
	b, e := json.Marshal(c)
	if e != nil {
		return "", e
	}
	p := enc.EncodeToString([]byte(header)) + "." + enc.EncodeToString(b)
	return p + "." + enc.EncodeToString(ed25519.Sign(k, []byte(p))), nil
}
func Verify(token, key string, now time.Time) (Claims, error) {
	var c Claims
	if len(token) > 4096 {
		return c, ErrDenied
	}
	p := strings.Split(token, ".")
	if len(p) != 3 || p[0] != enc.EncodeToString([]byte(header)) {
		return c, ErrDenied
	}
	k, e := publicKey(key)
	if e != nil {
		return c, e
	}
	sig, e := enc.DecodeString(p[2])
	if e != nil || !ed25519.Verify(k, []byte(p[0]+"."+p[1]), sig) {
		return c, ErrDenied
	}
	raw, e := enc.DecodeString(p[1])
	if e != nil || strict(raw, &c) != nil || c.Version != Protocol || !validHex(c.Node, 16) || !validHex(c.Cluster, 16) || !validHex(c.Nonce, 16) || !Origin(c.Audience) || c.Generation == 0 || c.Issued > now.Unix()+5 || c.Expires <= now.Unix() || c.Expires <= c.Issued {
		return Claims{}, ErrDenied
	}
	if _, e = publicKey(c.Key); e != nil {
		return Claims{}, ErrDenied
	}
	return c, nil
}
func newIdentity(s *state) error {
	_, k, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		return e
	}
	id, e := randomID(16)
	if e != nil {
		return e
	}
	s.Node = id
	s.Private = enc.EncodeToString(k)
	return nil
}
func Open(root, installation string) (*Store, error) {
	if installation == "" || len(installation) > 128 {
		return nil, ErrDenied
	}
	dir := filepath.Join(root, "state", "cluster")
	if e := os.MkdirAll(dir, 0700); e != nil {
		return nil, e
	}
	canonical, e := filepath.EvalSymlinks(dir)
	if e != nil || canonical != dir {
		return nil, ErrDenied
	}
	i, e := os.Lstat(dir)
	if e != nil || !i.IsDir() || i.Mode().Perm()&077 != 0 || int(i.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return nil, ErrDenied
	}
	s := &Store{path: filepath.Join(dir, "membership.json"), installation: installation}
	v, e := s.load()
	if errors.Is(e, os.ErrNotExist) {
		v = state{Revision: 1, Installation: installation, Role: "standalone", Invites: []inviteRecord{}, Members: []Member{}}
		if e = newIdentity(&v); e == nil {
			e = s.save(v)
		}
	}
	if e != nil {
		return nil, e
	}
	return s, nil
}
func (s *Store) load() (state, error) {
	var v state
	fd, e := syscall.Open(s.path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if e != nil {
		return v, e
	}
	f := os.NewFile(uintptr(fd), s.path)
	defer f.Close()
	i, e := f.Stat()
	if e != nil || !i.Mode().IsRegular() || i.Mode().Perm()&077 != 0 || i.Size() > maxState || i.Sys().(*syscall.Stat_t).Nlink != 1 || int(i.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return v, ErrDenied
	}
	b, e := io.ReadAll(io.LimitReader(f, maxState+1))
	if e != nil || len(b) > maxState || strict(b, &v) != nil || v.Installation != s.installation || v.Revision < 1 || v.Revision >= 1<<53-1 || !validHex(v.Node, 16) || pub(v) == "" || len(v.Members) > maxMembers || len(v.Invites) > maxInvites {
		return state{}, ErrDenied
	}
	if v.PendingPrivate != "" {
		if v.Role != "member" {
			return state{}, ErrDenied
		}
		if _, e = privateKey(v.PendingPrivate); e != nil {
			return state{}, ErrDenied
		}
	}
	switch v.Role {
	case "standalone":
		if v.Cluster != "" || v.Origin != "" || v.Membership != "" || v.PrimaryKey != "" || len(v.Members)+len(v.Invites) != 0 {
			return state{}, ErrDenied
		}
	case "primary", "member":
		if !validHex(v.Cluster, 16) || !Origin(v.Origin) {
			return state{}, ErrDenied
		}
		if v.Role == "member" {
			if _, e = publicKey(v.PrimaryKey); e != nil || v.Membership == "" || len(v.Members)+len(v.Invites) != 0 {
				return state{}, ErrDenied
			}
		} else if v.Membership != "" || v.PrimaryKey != "" {
			return state{}, ErrDenied
		}
	default:
		return state{}, ErrDenied
	}
	seenNodes := map[string]bool{v.Node: true}
	seenKeys := map[string]bool{pub(v): true}
	seenInvites := map[string]bool{}
	for _, m := range v.Members {
		if !validHex(m.Node, 16) || m.Generation == 0 || m.Enrolled <= 0 || seenNodes[m.Node] || seenKeys[m.Key] {
			return state{}, ErrDenied
		}
		if _, e := publicKey(m.Key); e != nil {
			return state{}, ErrDenied
		}
		if m.PreviousKey != "" {
			if _, e = publicKey(m.PreviousKey); e != nil || m.RotationUntil <= 0 || m.PreviousKey == m.Key {
				return state{}, ErrDenied
			}
		}
		seenNodes[m.Node] = true
		seenKeys[m.Key] = true
	}
	for _, i := range v.Invites {
		if !validHex(i.Digest, 32) || i.Expires <= 0 || seenInvites[i.Digest] {
			return state{}, ErrDenied
		}
		seenInvites[i.Digest] = true
	}
	return v, nil
}
func (s *Store) save(v state) error { return vault.WriteJSON(s.path, v) }
func view(v state, now time.Time) View {
	out := View{RotationPending: v.PendingPrivate != "", Revision: v.Revision, Role: v.Role, Node: v.Node, PublicKey: pub(v), Cluster: v.Cluster, Origin: v.Origin, Members: append([]Member{}, v.Members...)}
	for _, i := range v.Invites {
		if i.Expires > now.Unix() {
			out.PendingInvites++
		}
	}
	if v.Role == "member" {
		if c, e := Verify(v.Membership, v.PrimaryKey, now); e == nil && c.Kind == "membership" && c.Node == v.Node && c.Key == pub(v) && c.Cluster == v.Cluster && c.Audience == v.Origin {
			out.MembershipExpires = c.Expires
		}
	}
	return out
}
func (s *Store) View(now time.Time) (View, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, e := s.load()
	if e != nil {
		return View{}, e
	}
	return view(v, now), nil
}
func (s *Store) change(rev uint64, now time.Time, allow func() bool, fn func(*state) error) (View, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, e := s.load()
	if e != nil {
		return View{}, e
	}
	if rev != v.Revision {
		return View{}, ErrRevision
	}
	if now.Unix() < v.LastTime || allow == nil || !allow() {
		return View{}, ErrDenied
	}
	if e = fn(&v); e != nil {
		return View{}, e
	}
	v.Revision++
	v.LastTime = now.Unix()
	if e = s.save(v); e != nil {
		return View{}, e
	}
	return view(v, now), nil
}
func (s *Store) Create(rev uint64, origin string, now time.Time, allow func() bool) (View, error) {
	return s.change(rev, now, allow, func(v *state) error {
		if v.Role != "standalone" || !Origin(origin) {
			return ErrDenied
		}
		id, e := randomID(16)
		if e != nil {
			return e
		}
		v.Role = "primary"
		v.Cluster = id
		v.Origin = origin
		return nil
	})
}
func (s *Store) Invite(rev uint64, now time.Time, allow func() bool) (View, Invitation, error) {
	var out Invitation
	v, e := s.change(rev, now, allow, func(v *state) error {
		if v.Role != "primary" {
			return ErrDenied
		}
		active := v.Invites[:0]
		for _, i := range v.Invites {
			if i.Expires > now.Unix() {
				active = append(active, i)
			}
		}
		v.Invites = active
		if len(active) >= maxInvites || len(v.Members) >= maxMembers {
			return ErrDenied
		}
		token, e := randomID(32)
		if e != nil {
			return e
		}
		out = Invitation{v.Origin, v.Cluster, pub(*v), token, now.Add(10 * time.Minute).Unix()}
		v.Invites = append(v.Invites, inviteRecord{digest(token), out.Expires})
		return nil
	})
	if e != nil {
		out = Invitation{}
	}
	return v, out, e
}
func (s *Store) Revoke(rev uint64, node string, now time.Time, allow func() bool) (View, error) {
	return s.change(rev, now, allow, func(v *state) error {
		if v.Role != "primary" {
			return ErrDenied
		}
		for i := range v.Members {
			if v.Members[i].Node == node && !v.Members[i].Revoked {
				v.Members[i].Revoked = true
				return nil
			}
		}
		return ErrDenied
	})
}

// CancelInvites invalidates all outstanding enrollment credentials, without touching enrolled nodes.
func (s *Store) CancelInvites(rev uint64, now time.Time, allow func() bool) (View, error) {
	return s.change(rev, now, allow, func(v *state) error {
		if v.Role != "primary" {
			return ErrDenied
		}
		v.Invites = []inviteRecord{}
		return nil
	})
}

// ResetStandalone is an explicit recovery after a lost enrollment response.
// A primary owner must separately revoke any orphaned remote membership.
func (s *Store) ResetStandalone(rev uint64, now time.Time, allow func() bool) (View, error) {
	return s.change(rev, now, allow, func(v *state) error {
		if v.Role != "standalone" {
			return ErrDenied
		}
		return newIdentity(v)
	})
}
func (s *Store) Leave(rev uint64, now time.Time, allow func() bool) (View, error) {
	return s.change(rev, now, allow, func(v *state) error {
		if v.Role == "standalone" {
			return ErrDenied
		}
		for _, m := range v.Members {
			if !m.Revoked {
				return ErrDenied
			}
		}
		v.Role = "standalone"
		v.PendingPrivate = ""
		v.Cluster = ""
		v.Origin = ""
		v.PrimaryKey = ""
		v.Membership = ""
		v.Invites = []inviteRecord{}
		v.Members = []Member{}
		return newIdentity(v)
	})
}
func validInvite(i Invitation, now time.Time) bool {
	_, e := publicKey(i.PrimaryKey)
	return e == nil && Origin(i.Origin) && validHex(i.Cluster, 16) && validHex(i.Token, 32) && i.Expires > now.Unix() && i.Expires <= now.Add(10*time.Minute+5*time.Second).Unix()
}

type Enrollment struct {
	Token string `json:"token"`
	Proof string `json:"proof"`
	Key   string `json:"key"`
}

func (s *Store) Prepare(rev uint64, i Invitation, now time.Time, allow func() bool) (Enrollment, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, e := s.load()
	if e != nil || rev != v.Revision || v.Role != "standalone" || !validInvite(i, now) || now.Unix() < v.LastTime || allow == nil || !allow() {
		return Enrollment{}, ErrDenied
	}
	nonce, e := randomID(16)
	if e != nil {
		return Enrollment{}, e
	}
	k, _ := privateKey(v.Private)
	c := Claims{Kind: "enroll", Cluster: i.Cluster, Audience: i.Origin, Node: v.Node, Key: pub(v), Nonce: nonce, TokenDigest: digest(i.Token), Generation: 1, Version: Protocol, Issued: now.Unix(), Expires: now.Add(time.Minute).Unix()}
	proof, e := sign(k, c)
	return Enrollment{i.Token, proof, c.Key}, e
}
func (s *Store) Enroll(q Enrollment, origin string, now time.Time) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, e := s.load()
	if e != nil || v.Role != "primary" || v.Origin != origin || now.Unix() < v.LastTime || !validHex(q.Token, 32) || len(v.Members) >= maxMembers {
		return "", ErrDenied
	}
	c, e := Verify(q.Proof, q.Key, now)
	if e != nil || c.Kind != "enroll" || c.TokenDigest != digest(q.Token) || c.Key != q.Key || c.Cluster != v.Cluster || c.Audience != v.Origin || c.Generation != 1 || c.Expires-c.Issued > 60 || c.Node == v.Node || c.Key == pub(v) {
		return "", ErrDenied
	}
	idx := -1
	h := digest(q.Token)
	for j, i := range v.Invites {
		if subtle.ConstantTimeCompare([]byte(h), []byte(i.Digest)) == 1 && i.Expires > now.Unix() {
			idx = j
		}
	}
	if idx < 0 {
		return "", ErrDenied
	}
	for _, m := range v.Members {
		if m.Node == c.Node || m.Key == c.Key {
			return "", ErrDenied
		}
	}
	k, _ := privateKey(v.Private)
	claim := c
	claim.Kind = "membership"
	claim.TokenDigest = ""
	claim.Issued = now.Unix()
	claim.Expires = now.Add(30 * 24 * time.Hour).Unix()
	signed, e := sign(k, claim)
	if e != nil {
		return "", e
	}
	v.Invites = append(v.Invites[:idx], v.Invites[idx+1:]...)
	v.Members = append(v.Members, Member{Node: c.Node, Key: c.Key, Generation: 1, Enrolled: now.Unix()})
	v.Revision++
	v.LastTime = now.Unix()
	if e = s.save(v); e != nil {
		return "", e
	}
	return signed, nil
}
func (s *Store) Accept(rev uint64, i Invitation, q Enrollment, token string, now time.Time, allow func() bool) (View, error) {
	return s.change(rev, now, allow, func(v *state) error {
		if v.Role != "standalone" || !validInvite(i, now) || q.Token != i.Token {
			return ErrDenied
		}
		proof, e := Verify(q.Proof, pub(*v), now)
		if e != nil || proof.Kind != "enroll" || proof.TokenDigest != digest(i.Token) || proof.Node != v.Node || proof.Cluster != i.Cluster || proof.Audience != i.Origin || proof.Key != pub(*v) {
			return ErrDenied
		}
		c, e := Verify(token, i.PrimaryKey, now)
		if e != nil || c.Kind != "membership" || c.Cluster != i.Cluster || c.Audience != i.Origin || c.Node != v.Node || c.Key != pub(*v) || c.Nonce != proof.Nonce || c.Generation != 1 || c.Expires-c.Issued > 30*86400 {
			return ErrDenied
		}
		v.Role = "member"
		v.Cluster = i.Cluster
		v.Origin = i.Origin
		v.PrimaryKey = i.PrimaryKey
		v.Membership = token
		return nil
	})
}

// ValidateMembership checks the current primary registry. This is NOT a
// transport authentication check: callers must separately require proof of
// possession of the registered private key before admitting any request.
func (s *Store) ValidateMembership(token string, now time.Time) (Member, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, e := s.load()
	if e != nil || v.Role != "primary" || now.Unix() < v.LastTime {
		return Member{}, ErrDenied
	}
	c, e := Verify(token, pub(v), now)
	if e != nil || c.Kind != "membership" || c.Cluster != v.Cluster || c.Audience != v.Origin {
		return Member{}, ErrDenied
	}
	for _, m := range v.Members {
		if m.Node == c.Node && m.Key == c.Key && m.Generation == c.Generation && !m.Revoked {
			return m, nil
		}
	}
	return Member{}, ErrDenied
}

// Rotate requests a new key while preserving the original private key until a
// signed acknowledgement has been durably accepted. A lost acknowledgement
// can only retry the same rotation, never authenticate a normal command.
func (s *Store) Rotate(rev uint64, now time.Time, allow func() bool) (View, error) {
	return s.change(rev, now, allow, func(v *state) error {
		if v.Role != "member" || v.PendingPrivate != "" {
			return ErrDenied
		}
		c, e := s.control(*v)
		if e != nil {
			return e
		}
		for _, q := range c.Commands {
			if !terminal(q.State) {
				return ErrDenied
			}
		}
		_, k, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			return e
		}
		v.PendingPrivate = enc.EncodeToString(k)
		return nil
	})
}
