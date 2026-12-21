package intelligence

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"nodeveyr.local/core/internal/vault"
)

var ErrRevision = errors.New("intelligence_revision_conflict")
var ErrState = errors.New("intelligence_state_unavailable")

const maxFeedback = 128

type Feedback struct {
	Rule             string    `json:"rule"`
	Verdict          string    `json:"verdict"`
	At               time.Time `json:"at"`
	EvidenceRevision string    `json:"evidenceRevision"`
}
type ConsentRecord struct {
	Action      string    `json:"action"`
	Destination string    `json:"destination"`
	Model       string    `json:"model"`
	Fingerprint string    `json:"fingerprint"`
	At          time.Time `json:"at"`
}
type Settings struct {
	ConsentHistory       []ConsentRecord `json:"consentHistory,omitempty"`
	AIConsentDestination string          `json:"aiConsentDestination,omitempty"`
	AIConsentModel       string          `json:"aiConsentModel,omitempty"`
	AIUsageDay           string          `json:"aiUsageDay,omitempty"`
	AIRequests           int             `json:"aiRequests,omitempty"`
	Revision             uint64          `json:"revision"`
	Thresholds           Thresholds      `json:"thresholds"`
	Feedback             []Feedback      `json:"feedback"`
	AIConsent            string          `json:"aiConsent,omitempty"`
	ConsentAt            time.Time       `json:"consentAt,omitempty"`
}
type Store struct {
	mu   sync.Mutex
	path string
}

func OpenStore(root string) (*Store, error) {
	dir := filepath.Join(root, "state", "intelligence")
	if e := os.MkdirAll(dir, 0700); e != nil {
		return nil, e
	}
	canonical, e := filepath.EvalSymlinks(dir)
	if e != nil || canonical != dir {
		return nil, ErrState
	}
	fi, e := os.Lstat(dir)
	if e != nil || !fi.IsDir() || fi.Mode().Perm()&077 != 0 || int(fi.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return nil, ErrState
	}
	s := &Store{path: filepath.Join(dir, "settings.json")}
	if _, e = s.load(); e != nil {
		return nil, e
	}
	return s, nil
}
func (s *Store) load() (Settings, error) {
	v := Settings{Revision: 1, Thresholds: Defaults(), Feedback: []Feedback{}}
	fd, e := syscall.Open(s.path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if errors.Is(e, os.ErrNotExist) {
		return v, nil
	}
	if e != nil {
		return Settings{}, ErrState
	}
	f := os.NewFile(uintptr(fd), s.path)
	defer f.Close()
	i, e := f.Stat()
	if e != nil || !i.Mode().IsRegular() || i.Mode().Perm()&077 != 0 || i.Size() > 128<<10 || i.Sys().(*syscall.Stat_t).Nlink != 1 || int(i.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return Settings{}, ErrState
	}
	dec := json.NewDecoder(io.LimitReader(f, 128<<10))
	dec.DisallowUnknownFields()
	var extra any
	if dec.Decode(&v) != nil || dec.Decode(&extra) != io.EOF || v.Revision < 1 || v.Revision > 1<<53-2 || !v.Thresholds.Valid() || len(v.Feedback) > maxFeedback || len(v.ConsentHistory) > 32 || v.AIRequests < 0 || v.AIRequests > AIDailyLimit {
		return Settings{}, ErrState
	}
	return v, nil
}
func (s *Store) Read() (Settings, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.load() }

// Change uses compare-and-swap and never creates an executed game operation.
func (s *Store) Change(revision uint64, change func(*Settings) error) (Settings, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, e := s.load()
	if e != nil {
		return v, e
	}
	if revision != 0 && v.Revision != revision {
		return v, ErrRevision
	}
	if e = change(&v); e != nil {
		return v, e
	}
	v.Revision++
	if !v.Thresholds.Valid() || len(v.Feedback) > maxFeedback || len(v.ConsentHistory) > 32 || v.AIRequests < 0 || v.AIRequests > AIDailyLimit {
		return Settings{}, ErrState
	}
	if e = vault.WriteJSON(s.path, v); e != nil {
		return Settings{}, e
	}
	return v, nil
}
func AddFeedback(v *Settings, f Feedback) {
	v.Feedback = append(v.Feedback, f)
	if len(v.Feedback) > maxFeedback {
		v.Feedback = v.Feedback[len(v.Feedback)-maxFeedback:]
	}
}

// Consent records only provider destination and model; credentials are never
// persisted. Emergency revocation uses revision 0 in the guarded route.
func SetConsent(s *Settings, p ProviderInfo, now time.Time) {
	s.AIConsent = p.Fingerprint
	s.AIConsentDestination = p.Destination
	s.AIConsentModel = p.Model
	s.ConsentAt = now.UTC()
	recordConsent(s, ConsentRecord{Action: "granted", Destination: p.Destination, Model: p.Model, Fingerprint: p.Fingerprint, At: now.UTC()})
}
func RevokeConsent(s *Settings, now time.Time) {
	if s.AIConsent != "" {
		recordConsent(s, ConsentRecord{Action: "revoked", Destination: s.AIConsentDestination, Model: s.AIConsentModel, Fingerprint: s.AIConsent, At: now.UTC()})
	}
	s.AIConsent = ""
	s.AIConsentDestination = ""
	s.AIConsentModel = ""
	s.ConsentAt = time.Time{}
}
func recordConsent(s *Settings, r ConsentRecord) {
	s.ConsentHistory = append(s.ConsentHistory, r)
	if len(s.ConsentHistory) > 32 {
		s.ConsentHistory = s.ConsentHistory[len(s.ConsentHistory)-32:]
	}
}
