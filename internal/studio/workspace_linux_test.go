package studio

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestCRUDHistory(t *testing.T) {
	root := t.TempDir()
	w, e := Open(root)
	if e != nil {
		t.Fatal(e)
	}
	defer w.Close()
	a, e := w.Write("demo/main.lua", "new", "print('hello')", false)
	if e != nil {
		t.Fatal(e)
	}
	b, e := w.Read(a.Path)
	if e != nil || a != b {
		t.Fatal(b, e)
	}
	if _, e = w.Write(a.Path, "new", "bad", false); !errors.Is(e, ErrConflict) {
		t.Fatal(e)
	}
	c, e := w.Write(a.Path, a.Revision, "print('changed')", false)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = w.Write(a.Path, a.Revision, "stale", false); !errors.Is(e, ErrConflict) {
		t.Fatal(e)
	}
	old, e := w.Revision(a.Path, a.Revision)
	if e != nil || old != a {
		t.Fatal(old, e)
	}
	h, e := w.History(a.Path)
	if e != nil || len(h) != 1 || h[0] != a.Revision {
		t.Fatal(h, e)
	}
	rows, e := w.List()
	if e != nil || len(rows) != 1 {
		t.Fatal(rows, e)
	}
	if _, e = w.Write(a.Path, c.Revision, "", true); e != nil {
		t.Fatal(e)
	}
	if _, e = w.Read(a.Path); !errors.Is(e, ErrMissing) {
		t.Fatal(e)
	}
	if _, e = w.Revision(a.Path, c.Revision); e != nil {
		t.Fatal(e)
	}
}
func TestDeniedPaths(t *testing.T) {
	root := t.TempDir()
	w, e := Open(root)
	if e != nil {
		t.Fatal(e)
	}
	defer w.Close()
	out := filepath.Join(root, "outside.lua")
	if e = os.WriteFile(out, []byte("untouched"), 0600); e != nil {
		t.Fatal(e)
	}
	for _, p := range []string{"../outside.lua", "/outside.lua", "foo/../../outside.lua", ".git/config", "foo.exe", "secret.txt", "a\\b.lua", "nodeveyr_bridge/main.lua"} {
		if _, e = w.Write(p, "new", "bad", false); e == nil {
			t.Fatal(p)
		}
	}
	base := filepath.Join(root, "studio", "workspace")
	if e = os.Symlink(out, filepath.Join(base, "link.lua")); e != nil {
		t.Fatal(e)
	}
	if _, e = w.Read("link.lua"); e == nil {
		t.Fatal("symlink read")
	}
	if _, e = w.Write("link.lua", "new", "bad", false); e == nil {
		t.Fatal("symlink write")
	}
	if e = os.Link(out, filepath.Join(base, "hard.lua")); e != nil {
		t.Fatal(e)
	}
	if _, e = w.Read("hard.lua"); e == nil {
		t.Fatal("hardlink read")
	}
	if e = os.Symlink(root, filepath.Join(base, "escape")); e != nil {
		t.Fatal(e)
	}
	if _, e = w.Write("escape/outside.lua", "new", "bad", false); e == nil {
		t.Fatal("directory symlink")
	}
	b, e := os.ReadFile(out)
	if e != nil || string(b) != "untouched" {
		t.Fatal(b, e)
	}
	if _, e = w.Write("large.lua", "new", strings.Repeat("a", MaxFile+1), false); !errors.Is(e, ErrLimit) {
		t.Fatal(e)
	}
	if _, e = w.Write("server.cfg", "new", "set sv_licenseKey fixture", false); !errors.Is(e, ErrPath) {
		t.Fatal(e)
	}
}
func TestConcurrentRevision(t *testing.T) {
	w, e := Open(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer w.Close()
	a, e := w.Write("x.lua", "new", "base", false)
	if e != nil {
		t.Fatal(e)
	}
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for _, v := range []string{"one", "two"} {
		wg.Add(1)
		go func(v string) { defer wg.Done(); _, e := w.Write(a.Path, a.Revision, v, false); results <- e }(v)
	}
	wg.Wait()
	close(results)
	pass, conflicts := 0, 0
	for e := range results {
		if e == nil {
			pass++
		} else if errors.Is(e, ErrConflict) {
			conflicts++
		} else {
			t.Fatal(e)
		}
	}
	if pass != 1 || conflicts != 1 {
		t.Fatal(pass, conflicts)
	}
}
func TestPersistentHistoryAndPrivateRoot(t *testing.T) {
	root := t.TempDir()
	w, e := Open(root)
	if e != nil {
		t.Fatal(e)
	}
	a, e := w.Write("a.json", "new", "{}", false)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = w.Write(a.Path, a.Revision, "[]", false); e != nil {
		t.Fatal(e)
	}
	w.Close()
	w, e = Open(root)
	if e != nil {
		t.Fatal(e)
	}
	defer w.Close()
	old, e := w.Revision(a.Path, a.Revision)
	if e != nil || old.Content != "{}" {
		t.Fatal(old, e)
	}
	if len(Validate("a.json", "{")) != 1 {
		t.Fatal("JSON validation")
	}
	if len(Validate("fxmanifest.lua", "")) < 3 {
		t.Fatal("manifest hints")
	}
	if e = os.Chmod(filepath.Join(root, "studio", "workspace"), 0777); e != nil {
		t.Fatal(e)
	}
	if v, e := Open(root); e == nil {
		v.Close()
		t.Fatal("unsafe root")
	}
}
