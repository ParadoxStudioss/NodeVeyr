package updater

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestInitialSeedTransaction(t *testing.T) {
	s, _ := fixtureStore(t)
	m, p := payload(t, s, "0.1.0", "")
	base := filepath.Join(t.TempDir(), "tree")
	if e := os.Mkdir(base, 0700); e != nil {
		t.Fatal(e)
	}
	if e := extractPanel(context.Background(), p, base); e != nil {
		t.Fatal(e)
	}
	s.Base = base
	root := filepath.Join(t.TempDir(), "root.json")
	b := []byte("synthetic independently supplied root fixture")
	if e := os.WriteFile(root, b, 0600); e != nil {
		t.Fatal(e)
	}
	anchor := Anchor{root, hashBytes(b)}
	c := Settings{Repo: "fixture/releases", Channel: "beta", Zone: "UTC", Mode: "scheduled"}
	calls := 0
	fetch := func(_ context.Context, st *State, settings Settings, _ Anchor, pending bool, expected string) (*Manifest, string, func(), error) {
		calls++
		if st.Floor != "0.0.0" || expected != "0.1.0" || pending || settings.Channel != "stable" {
			t.Fatal("wrong seed request")
		}
		return &m, p, nil, nil
	}
	bad := anchor
	bad.SHA256 = hashBytes([]byte("wrong"))
	if e := s.verifyInitialSeed(context.Background(), c, bad, fetch); e == nil || calls != 0 {
		t.Fatal("bad trust anchor accepted")
	}
	failed := func(context.Context, *State, Settings, Anchor, bool, string) (*Manifest, string, func(), error) {
		return nil, "", nil, errors.New("fixture transport interrupted")
	}
	if e := s.verifyInitialSeed(context.Background(), c, anchor, failed); e == nil {
		t.Fatal("interrupted seed succeeded")
	}
	if _, e := os.Stat(filepath.Join(s.Root, "provider-seed.json")); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("interrupted seed committed")
	}
	if e := s.verifyInitialSeed(context.Background(), c, anchor, fetch); e != nil {
		t.Fatal(e)
	}
	if e := s.verifyInitialSeed(context.Background(), c, anchor, failed); e != nil || calls != 1 {
		t.Fatal("offline seed not reused", e)
	}
	if e := os.Chmod(filepath.Join(base, "panel.cjs"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(base, "panel.cjs"), []byte("changed"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := s.verifyInitialSeed(context.Background(), c, anchor, fetch); e == nil {
		t.Fatal("changed image accepted")
	}
}
func TestInitialSeedRejectsDifferentSignedTree(t *testing.T) {
	s, _ := fixtureStore(t)
	m, p := payload(t, s, "0.1.0", "")
	base := filepath.Join(t.TempDir(), "tree")
	os.Mkdir(base, 0700)
	if e := extractPanel(context.Background(), p, base); e != nil {
		t.Fatal(e)
	}
	s.Base = base
	os.Chmod(filepath.Join(base, "panel.cjs"), 0600)
	os.WriteFile(filepath.Join(base, "panel.cjs"), []byte("different provider package"), 0600)
	root := filepath.Join(t.TempDir(), "root.json")
	b := []byte("root fixture")
	os.WriteFile(root, b, 0600)
	c := Settings{Repo: "fixture/releases", Channel: "stable", Zone: "UTC", Mode: "scheduled"}
	fetch := func(context.Context, *State, Settings, Anchor, bool, string) (*Manifest, string, func(), error) {
		return &m, p, nil, nil
	}
	if e := s.verifyInitialSeed(context.Background(), c, Anchor{root, hashBytes(b)}, fetch); e == nil {
		t.Fatal("signed tree mismatch accepted")
	}
}
