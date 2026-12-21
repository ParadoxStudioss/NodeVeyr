package vault

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"time"
)

type Policy struct {
	Enabled       bool      `json:"enabled"`
	Scope         string    `json:"scope"`
	BeforeUpdates bool      `json:"beforeUpdates"`
	IntervalHours int       `json:"intervalHours"`
	Retain        int       `json:"retain"`
	VerifyHours   int       `json:"verifyHours"`
	IncludeKey    bool      `json:"includeKey"`
	Remote        bool      `json:"remote"`
	LastAttempt   time.Time `json:"lastAttempt"`
	LastVerify    time.Time `json:"lastVerify"`
}

func NewID() string {
	var b [16]byte
	if _, e := rand.Read(b[:]); e != nil {
		panic(e)
	}
	b[6] = (b[6] & 15) | 64
	b[8] = (b[8] & 63) | 128
	s := hex.EncodeToString(b[:])
	return s[:8] + "-" + s[8:12] + "-" + s[12:16] + "-" + s[16:20] + "-" + s[20:]
}
func (p Policy) Valid() bool {
	return (p.Scope == "app" || p.Scope == "app_game") && p.IntervalHours >= 6 && p.IntervalHours <= 720 && p.Retain >= 1 && p.Retain <= 30 && p.VerifyHours >= 6 && p.VerifyHours <= 720
}
func ReadPolicy(dir string) (Policy, error) {
	p := Policy{Scope: "app", IntervalHours: 24, Retain: 7, VerifyHours: 24}
	e := readJSON(filepath.Join(dir, "policy.json"), &p)
	if os.IsNotExist(e) {
		return p, nil
	}
	if e != nil || !p.Valid() {
		return p, errors.New("invalid vault policy")
	}
	return p, nil
}
func SavePolicy(dir string, p Policy) error {
	if !p.Valid() {
		return errors.New("invalid vault policy")
	}
	return WriteJSON(filepath.Join(dir, "policy.json"), p)
}

// Protect keeps a backup out of automatic retention. Only verified copies count
// toward the safety floor. Pruning never unlinks the last verified local copy.
func Protect(dir, id string, hold bool) error {
	r, e := ReadReceipt(dir, id)
	if e != nil {
		return e
	}
	if r.State != "verified" {
		return errors.New("backup not verified")
	}
	r.Protected = hold
	return SaveReceipt(dir, r)
}
func ReadReceipt(dir, id string) (Receipt, error) {
	var r Receipt
	if !ValidID(id) {
		return r, errors.New("invalid backup ID")
	}
	e := readJSON(filepath.Join(dir, id+".json"), &r)
	if e != nil || r.ID != id {
		return r, errors.New("backup receipt unavailable")
	}
	return r, nil
}
func VerifyReceipt(ctx context.Context, dir, id string, key []byte) (Manifest, error) {
	r, e := ReadReceipt(dir, id)
	if e != nil {
		return Manifest{}, e
	}
	if r.State != "verified" && r.State != "degraded" {
		return Manifest{}, errors.New("backup not retained")
	}
	p, _ := Archive(dir, id)
	m, e := Verify(ctx, p, key, "")
	if e != nil || m.ID != id {
		r.State = "degraded"
		r.Reason = "verification_failed"
		_ = SaveReceipt(dir, r)
		return m, errors.New("backup verification failed")
	}
	r.State = "verified"
	r.Reason = ""
	r.VerifiedAt = time.Now().UTC()
	return m, SaveReceipt(dir, r)
}

// Recover records interrupted jobs without claiming their outcome. A published
// authenticated file is recoverable even if Core died before receipt commit.
func Recover(ctx context.Context, dir string, key []byte) error {
	ents, e := os.ReadDir(dir)
	if e != nil {
		return e
	}
	for _, f := range ents {
		n := f.Name()
		if len(n) > 1 && (hasPrefix(n, ".archive-") || hasPrefix(n, ".snapshot-") || hasPrefix(n, ".verify-") || hasPrefix(n, ".external-")) {
			if e = os.RemoveAll(filepath.Join(dir, n)); e != nil {
				return e
			}
		}
	}
	rows, e := Receipts(dir)
	if e != nil {
		return e
	}
	for _, r := range rows {
		p, _ := Archive(dir, r.ID)
		// Reconcile power loss between reversible move and receipt commit.
		if r.State == "verified" && !exists(p) && exists(p+".trash") {
			if e = os.Rename(p+".trash", p); e != nil {
				return e
			}
			if e = syncDir(dir); e != nil {
				return e
			}
		}
		if r.State == "pruned" && exists(p) && !exists(p+".trash") {
			if e = os.Rename(p, p+".trash"); e != nil {
				return e
			}
			if e = syncDir(dir); e != nil {
				return e
			}
		}
		if r.State != "running" && r.State != "queued" {
			continue
		}
		if m, e := Verify(ctx, p, key, ""); e == nil && m.ID == r.ID {
			r.State = "verified"
			r.VerifiedAt = time.Now().UTC()
			if s, e := os.Stat(p); e == nil {
				r.Bytes = s.Size()
			}
		} else {
			r.State = "interrupted"
			r.Reason = "job_interrupted"
		}
		r.Finished = time.Now().UTC()
		if e = SaveReceipt(dir, r); e != nil {
			return e
		}
	}

	return nil
}
func hasPrefix(s, p string) bool { return len(s) >= len(p) && s[:len(p)] == p }
func Prune(ctx context.Context, dir string, key []byte, retain int) error {
	if retain < 1 || retain > 30 {
		return errors.New("invalid retention")
	}
	rows, e := Receipts(dir)
	if e != nil {
		return e
	}
	count := 0
	for _, r := range rows {
		if r.State == "verified" {
			count++
		}
	}
	if count <= retain {
		return nil
	} // Reverify newest before deleting anything.
	safe := false
	newest := ""
	for _, r := range rows {
		if r.State == "verified" {
			if _, e = VerifyReceipt(ctx, dir, r.ID, key); e != nil {
				return e
			}
			safe = true
			newest = r.ID
			break
		}
	}
	if !safe {
		return errors.New("no verified backup to preserve")
	}
	for i := len(rows) - 1; i >= 0 && count > retain; i-- {
		r := rows[i]
		if r.State != "verified" || r.Protected || r.ID == newest {
			continue
		}
		p, _ := Archive(dir, r.ID) // reversible trash, never overwrite a prior trash path
		trash := p + ".trash"
		if _, e = os.Lstat(trash); !os.IsNotExist(e) {
			return errors.New("vault trash already exists")
		}
		if e = os.Rename(p, trash); e != nil {
			return e
		}
		r.State = "pruned"
		r.Reason = "retention_trash"
		if e = SaveReceipt(dir, r); e != nil {
			_ = os.Rename(trash, p)
			return e
		}
		count--
	}
	return syncDir(dir)
}

// Explicit purge after a separate operator approval; reverify at least one
// remaining backup first. No remote object is silently deleted.
func Purge(ctx context.Context, dir, id string, key []byte) error {
	r, e := ReadReceipt(dir, id)
	if e != nil || r.State != "pruned" || r.Protected {
		return errors.New("not eligible for purge")
	}
	rows, e := Receipts(dir)
	if e != nil {
		return e
	}
	safe := false
	for _, v := range rows {
		if v.State == "verified" {
			if _, e = VerifyReceipt(ctx, dir, v.ID, key); e == nil {
				safe = true
				break
			}
		}
	}
	if !safe {
		return errors.New("no remaining verified backup")
	}
	p, _ := Archive(dir, id)
	if e = os.Remove(p + ".trash"); e != nil {
		return e
	}
	r.State = "purged"
	r.Reason = "operator_purge"
	return SaveReceipt(dir, r)
}

// Restore the reversible retention move after authenticating the trash object.
func Untrash(ctx context.Context, dir, id string, key []byte) error {
	r, e := ReadReceipt(dir, id)
	if e != nil || r.State != "pruned" {
		return errors.New("backup is not retained trash")
	}
	p, _ := Archive(dir, id)
	if _, e = os.Lstat(p); !os.IsNotExist(e) {
		return errors.New("archive already exists")
	}
	m, e := Verify(ctx, p+".trash", key, "")
	if e != nil || m.ID != id {
		return errors.New("trash verification failed")
	}
	if e = os.Rename(p+".trash", p); e != nil {
		return e
	}
	r.State = "verified"
	r.Protected = true
	r.Reason = "retention_restored"
	r.VerifiedAt = time.Now().UTC()
	if e = SaveReceipt(dir, r); e != nil {
		_ = os.Rename(p, p+".trash")
		return e
	}
	return nil
}
