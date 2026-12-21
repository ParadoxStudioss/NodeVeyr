package studio

import (
	"archive/tar"
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func archive(t *testing.T, files map[string]string, link bool) []byte {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for n, v := range files {
		if e := tw.WriteHeader(&tar.Header{Name: n, Mode: 0600, Size: int64(len(v)), Typeflag: tar.TypeReg}); e != nil {
			t.Fatal(e)
		}
		if _, e := tw.Write([]byte(v)); e != nil {
			t.Fatal(e)
		}
	}
	if link {
		if e := tw.WriteHeader(&tar.Header{Name: "link.lua", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd", Mode: 0600}); e != nil {
			t.Fatal(e)
		}
	}
	if e := tw.Close(); e != nil {
		t.Fatal(e)
	}
	return b.Bytes()
}

const fixtureManifest = "fx_version 'cerulean'\ngame 'gta5'\ndependency 'base'\n"

func TestImmutableIntake(t *testing.T) {
	root := t.TempDir()
	w, e := Open(root)
	if e != nil {
		t.Fatal(e)
	}
	defer w.Close()
	a := archive(t, map[string]string{"fxmanifest.lua": fixtureManifest, "server.lua": "print('fixture')"}, false)
	x, e := w.Intake("sample", "", a)
	if e != nil || len(x.Files) != 2 || len(x.Dependencies) != 1 {
		t.Fatal(x, e)
	}
	y, e := w.Intake("sample", "", a)
	if e != nil || x.Digest != y.Digest {
		t.Fatal(y, e)
	}
	if v, e := w.Package(x.Digest); e != nil || v.Digest != x.Digest {
		t.Fatal(v, e)
	}
	if list, e := w.List(); e != nil || len(list) != 0 {
		t.Fatal(list, e)
	}
	for _, bad := range [][]byte{archive(t, map[string]string{"fxmanifest.lua": fixtureManifest, "../outside.lua": "bad"}, false), archive(t, map[string]string{"fxmanifest.lua": fixtureManifest}, true), archive(t, map[string]string{"fxmanifest.lua": fixtureManifest, "A.lua": "a", "a.lua": "b"}, false), archive(t, map[string]string{"fxmanifest.lua": fixtureManifest, "bad.json": "{"}, false), archive(t, map[string]string{"fxmanifest.lua": fixtureManifest, "large.lua": strings.Repeat("a", MaxFile+1)}, false)} {
		if _, e = w.Intake("sample", "", bad); e == nil {
			t.Fatal("bad archive accepted")
		}
	}
	ids, e := w.Packages()
	if e != nil || len(ids) != 1 {
		t.Fatal(ids, e)
	}
}
func TestRealPinnedGitArchive(t *testing.T) {
	if _, e := os.Stat("/usr/bin/git"); e != nil {
		t.Skip("git unavailable")
	}
	root := t.TempDir()
	src := filepath.Join(root, "src")
	repo := filepath.Join(root, "mirror.git")
	if e := os.Mkdir(src, 0700); e != nil {
		t.Fatal(e)
	}
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("/usr/bin/git", args...)
		cmd.Dir = src
		cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null")
		b, e := cmd.CombinedOutput()
		if e != nil {
			t.Fatal(e, string(b))
		}
		return strings.TrimSpace(string(b))
	}
	git("init", "-q")
	if e := os.WriteFile(filepath.Join(src, "fxmanifest.lua"), []byte(fixtureManifest), 0600); e != nil {
		t.Fatal(e)
	}
	git("add", "fxmanifest.lua")
	git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "fixture")
	commit := git("rev-parse", "HEAD")
	git("clone", "--bare", "-q", src, repo)
	review, re := ReviewGit(context.Background(), repo, commit)
	if re != nil || len(review.Refs) == 0 || len(review.History) != 1 || review.History[0] != commit {
		t.Fatal(review, re)
	}
	raw, e := GitArchive(context.Background(), repo, commit)
	if e != nil {
		t.Fatal(e)
	}
	p, e := parsePackage("sample", commit, raw)
	if e != nil || p.Commit != commit || len(p.Files) != 1 {
		t.Fatal(p, e)
	}
	for _, c := range []string{"HEAD", "--help", strings.Repeat("a", 40)} {
		if _, e = GitArchive(context.Background(), repo, c); e == nil {
			t.Fatal(c)
		}
	}
}

func TestArchiveOutputCap(t *testing.T) {
	v := &cappedOutput{limit: 3}
	if n, e := v.Write([]byte("ab")); n != 2 || e != nil {
		t.Fatal(n, e)
	}
	if n, e := v.Write([]byte("cd")); n != 0 || e == nil {
		t.Fatal(n, e)
	}
	if v.buf.String() != "ab" {
		t.Fatal("limit bypass")
	}
}

func TestMaterialComparison(t *testing.T) {
	w, e := Open(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer w.Close()
	for p, c := range map[string]string{"sample/fxmanifest.lua": fixtureManifest, "sample/main.lua": "old", "sample/extra.lua": "extra"} {
		if _, e = w.Write(p, "new", c, false); e != nil {
			t.Fatal(e)
		}
	}
	p, e := w.Intake("sample", "", archive(t, map[string]string{"fxmanifest.lua": fixtureManifest, "main.lua": "new", "added.lua": "added"}, false))
	if e != nil {
		t.Fatal(e)
	}
	states := map[string]string{}
	for _, c := range p.Comparison {
		states[c.Path] = c.State
	}
	for k, v := range map[string]string{"fxmanifest.lua": "unchanged", "main.lua": "modified", "added.lua": "added", "extra.lua": "workspace_only"} {
		if states[k] != v {
			t.Fatal(states)
		}
	}
}
