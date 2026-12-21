// Package connect implements installation-local integration authority. No remote
// command or browser session credentials are accepted by the public API.
package connect

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"syscall"
	"time"
)

var ErrDenied = errors.New("connect_request_refused")
var nameRE = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)
var scopes = map[string]bool{"health:read": true, "events:read": true, "incidents:read": true, "peer:read": true}

const maxState = 16 << 20
const maxEvents = 256
const eventTTL = 24 * time.Hour

type Token struct {
	ID         string   `json:"id"`
	Label      string   `json:"label"`
	Scope      []string `json:"scopes"`
	Expires    int64    `json:"expires"`
	Revoked    bool     `json:"revoked"`
	LastUsed   int64    `json:"lastUsed"`
	Uses       uint64   `json:"uses"`
	Digest     string   `json:"digest,omitempty"`
	Minute     int64    `json:"minute,omitempty"`
	MinuteUses int      `json:"minuteUses,omitempty"`
	Issued     int64    `json:"issued"`
}
type Facts struct {
	Health          string `json:"health"`
	Ready           bool   `json:"ready"`
	Players         *int   `json:"players"`
	Product         string `json:"productVersion"`
	Runtime         int    `json:"runtimeBuild"`
	Generation      uint64 `json:"generation"`
	Maintenance     string `json:"maintenance"`
	UpdateAvailable bool   `json:"updateAvailable"`
}
type Incident struct {
	ID           uint64 `json:"id"`
	At           int64  `json:"at"`
	Generation   uint64 `json:"generation"`
	Severity     string `json:"severity"`
	Acknowledged bool   `json:"acknowledged"`
}
type Event struct {
	Version int    `json:"version"`
	Server  string `json:"server"`
	ID      uint64 `json:"id"`
	At      int64  `json:"at"`
	Type    string `json:"type"`
	Facts   Facts  `json:"facts"`
}
type Audit struct {
	At      int64  `json:"at"`
	Action  string `json:"action"`
	Subject string `json:"subject"`
}
type State struct {
	Server        string           `json:"server"`
	Tokens        []Token          `json:"tokens"`
	Events        []Event          `json:"events"`
	Cursor        uint64           `json:"cursor"`
	Audit         []Audit          `json:"audit"`
	Hooks         []Hook           `json:"hooks"`
	Deliveries    []Delivery       `json:"deliveries"`
	Plugins       []Plugin         `json:"plugins"`
	Catalog       *Catalog         `json:"catalog,omitempty"`
	CatalogDigest string           `json:"catalogDigest,omitempty"`
	Nonces        map[string]int64 `json:"nonces,omitempty"`
	LastTime      int64            `json:"lastTime,omitempty"`
}
type Store struct {
	mu           sync.Mutex
	path, server string
	state        State
	running      map[string]bool
}

func random(n int) (string, error) {
	b := make([]byte, n)
	_, e := rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b), e
}
func digest(s string) string { b := sha256.Sum256([]byte(s)); return hex.EncodeToString(b[:]) }
func privateRead(path string) ([]byte, error) {
	fd, e := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	i, e := f.Stat()
	if e != nil || !i.Mode().IsRegular() || i.Mode().Perm()&0077 != 0 || i.Size() > maxState {
		return nil, ErrDenied
	}
	st, ok := i.Sys().(*syscall.Stat_t)
	if !ok || st.Nlink != 1 || st.Uid != uint32(os.Geteuid()) {
		return nil, ErrDenied
	}
	b, e := io.ReadAll(io.LimitReader(f, maxState+1))
	if len(b) > maxState {
		return nil, ErrDenied
	}
	return b, e
}
func Open(root, server string) (*Store, error) {
	if !nameRE.MatchString(server) {
		return nil, ErrDenied
	}
	dir := filepath.Join(root, "state", "connect")
	if e := os.MkdirAll(dir, 0700); e != nil {
		return nil, e
	}
	i, e := os.Lstat(dir)
	if e != nil || !i.IsDir() || i.Mode().Perm()&0077 != 0 || i.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return nil, ErrDenied
	}
	s := &Store{path: filepath.Join(dir, "store.json"), server: server, state: State{Server: server}, running: map[string]bool{}}
	b, e := privateRead(s.path)
	if e == nil {
		if json.Unmarshal(b, &s.state) != nil || s.state.Server != server {
			return nil, ErrDenied
		}
	} else if !os.IsNotExist(e) {
		return nil, e
	}
	for i := range s.state.Deliveries {
		if s.state.Deliveries[i].Status == "sending" {
			s.state.Deliveries[i].Status = "unknown"
		}
	}
	if e = s.save(s.state); e != nil {
		return nil, e
	}
	return s, nil
}
func (s *Store) save(v State) error {
	b, e := json.Marshal(v)
	if e != nil || len(b) > maxState {
		return ErrDenied
	}
	f, e := os.CreateTemp(filepath.Dir(s.path), ".connect-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if _, e = f.Write(b); e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		return e
	}
	if e = os.Rename(f.Name(), s.path); e != nil {
		return e
	}
	s.state = v
	d, e := os.Open(filepath.Dir(s.path))
	if e == nil {
		e = d.Sync()
		d.Close()
	}
	return e
}
func (s *Store) copy() State {
	b, _ := json.Marshal(s.state)
	var v State
	_ = json.Unmarshal(b, &v)
	return v
}
func audit(v *State, a, id string, now time.Time) {
	v.Audit = append(v.Audit, Audit{now.Unix(), a, id})
	if len(v.Audit) > 256 {
		v.Audit = v.Audit[len(v.Audit)-256:]
	}
}
func (s *Store) Issue(label string, scope []string, ttl int64, now time.Time, allow func() bool) (Token, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !nameRE.MatchString(label) || ttl < 60 || ttl > 86400*30 || len(scope) == 0 || len(scope) > len(scopes) || now.Unix() < s.state.LastTime || !allow() {
		return Token{}, "", ErrDenied
	}
	seen := map[string]bool{}
	for _, p := range scope {
		if !scopes[p] || seen[p] {
			return Token{}, "", ErrDenied
		}
		seen[p] = true
	}
	id, e := random(12)
	if e != nil {
		return Token{}, "", e
	}
	secret, e := random(32)
	if e != nil {
		return Token{}, "", e
	}
	raw := "nv1_" + id + "." + secret
	t := Token{ID: id, Label: label, Scope: scope, Expires: now.Unix() + ttl, Digest: digest(raw), Issued: now.Unix()}
	v := s.copy()
	kept := v.Tokens[:0]
	for _, old := range v.Tokens {
		if old.Expires > now.Unix() {
			kept = append(kept, old)
		}
	}
	v.Tokens = kept
	if len(v.Tokens) >= 128 {
		return Token{}, "", ErrDenied
	}
	v.LastTime = now.Unix()
	v.Tokens = append(v.Tokens, t)
	audit(&v, "token.issue", id, now)
	if e = s.save(v); e != nil {
		return Token{}, "", e
	}
	t.Digest = ""
	return t, raw, nil
}
func (s *Store) Revoke(id string, now time.Time, allow func() bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !allow() {
		return ErrDenied
	}
	v := s.copy()
	for i := range v.Tokens {
		if v.Tokens[i].ID == id {
			v.Tokens[i].Revoked = true
			audit(&v, "token.revoke", id, now)
			return s.save(v)
		}
	}
	return ErrDenied
}
func (s *Store) auth(raw, server, scope string, now time.Time, record bool) (Token, error) {
	if len(raw) > 128 || server != s.server || now.Unix() < s.state.LastTime {
		return Token{}, ErrDenied
	}
	hash := digest(raw)
	for i, t := range s.state.Tokens {
		if subtle.ConstantTimeCompare([]byte(hash), []byte(t.Digest)) != 1 || t.Revoked || now.Unix() >= t.Expires || now.Unix() < t.Issued {
			continue
		}
		for _, p := range t.Scope {
			if p == scope || scope == "discover" {
				if record {
					minute := now.Unix() / 60
					v := s.copy()
					rec := &v.Tokens[i]
					if rec.Minute != minute {
						rec.Minute = minute
						rec.MinuteUses = 0
					}
					if rec.MinuteUses >= 60 {
						return Token{}, ErrDenied
					}
					rec.MinuteUses++
					rec.Uses++
					rec.LastUsed = now.Unix()
					v.LastTime = now.Unix()
					audit(&v, "token.use."+scope, t.ID, now)
					if e := s.save(v); e != nil {
						return Token{}, e
					}
				}
				t.Digest = ""
				return t, nil
			}
		}
	}
	return Token{}, ErrDenied
}
func (s *Store) Auth(raw, server, scope string, now time.Time, record bool) (Token, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.auth(raw, server, scope, now, record)
}
func (s *Store) Nonce(id, nonce string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !nameRE.MatchString(nonce) || len(nonce) < 24 {
		return false
	}
	if now.Unix() < s.state.LastTime {
		return false
	}
	v := s.copy()
	if v.Nonces == nil {
		v.Nonces = map[string]int64{}
	}
	for k, expiry := range v.Nonces {
		if expiry <= now.Unix() {
			delete(v.Nonces, k)
		}
	}
	k := digest(id + ":" + nonce)
	if v.Nonces[k] != 0 || len(v.Nonces) >= 4096 {
		return false
	}
	v.Nonces[k] = now.Unix() + 60
	v.LastTime = now.Unix()
	return s.save(v) == nil
}
func (s *Store) View() State {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.copy()
	v.Nonces = nil
	for i := range v.Tokens {
		v.Tokens[i].Digest = ""
	}
	for i := range v.Hooks {
		v.Hooks[i].Secret = ""
	}
	for i := range v.Plugins {
		v.Plugins[i].Current.Module = ""
		if v.Plugins[i].Previous != nil {
			v.Plugins[i].Previous.Module = ""
		}
	}
	return v
}
func (s *Store) Observe(f Facts, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.copy()
	if len(v.Events) > 0 {
		last := v.Events[len(v.Events)-1]
		a, _ := json.Marshal(last.Facts)
		b, _ := json.Marshal(f)
		if string(a) == string(b) && now.Unix()-last.At < 60 {
			return nil
		}
	}
	v.Cursor++
	e := Event{1, s.server, v.Cursor, now.Unix(), "health.changed", f}
	v.Events = append(v.Events, e)
	for len(v.Events) > maxEvents || (len(v.Events) > 0 && now.Unix()-v.Events[0].At > int64(eventTTL.Seconds())) {
		v.Events = v.Events[1:]
	}
	enqueue(&v, e)
	return s.save(v)
}
func (s *Store) Events(after uint64, limit int, now time.Time) ([]Event, uint64, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []Event{}
	cursor := after
	first := s.state.Cursor + 1
	for _, e := range s.state.Events {
		if now.Unix()-e.At > int64(eventTTL.Seconds()) {
			continue
		}
		if first == s.state.Cursor+1 {
			first = e.ID
		}
		if e.ID > after && len(out) < limit {
			out = append(out, e)
			cursor = e.ID
		}
	}
	gap := after > s.state.Cursor || (first > 0 && after < first-1)
	if len(out) == 0 && gap {
		cursor = s.state.Cursor
	}
	return out, cursor, gap
}
