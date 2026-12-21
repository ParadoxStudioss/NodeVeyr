package intelligence

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSettingsPersistAndCompareAndSwap(t *testing.T) {
	root := t.TempDir()
	s, e := OpenStore(root)
	if e != nil {
		t.Fatal(e)
	}
	v, e := s.Read()
	if e != nil || v.Revision != 1 || v.Thresholds != Defaults() {
		t.Fatal(v, e)
	}
	v, e = s.Change(v.Revision, func(s *Settings) error {
		s.Thresholds.HitchMS = 450
		AddFeedback(s, Feedback{Rule: "hitch-burst", Verdict: "useful", At: time.Now()})
		return nil
	})
	if e != nil || v.Revision != 2 {
		t.Fatal(v, e)
	}
	_, e = s.Change(1, func(s *Settings) error { t.Fatal("stale mutation"); return nil })
	if !errors.Is(e, ErrRevision) {
		t.Fatal(e)
	}
	s, e = OpenStore(root)
	if e != nil {
		t.Fatal(e)
	}
	v, e = s.Read()
	if e != nil || v.Thresholds.HitchMS != 450 || len(v.Feedback) != 1 {
		t.Fatal(v, e)
	}
}
func TestUnsafeSettingsRejected(t *testing.T) {
	root := t.TempDir()
	s, e := OpenStore(root)
	if e != nil {
		t.Fatal(e)
	}
	other := filepath.Join(root, "other")
	if e = os.WriteFile(other, []byte("{}"), 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.Symlink(other, s.path); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Read(); e == nil {
		t.Fatal("symlink accepted")
	}
}
