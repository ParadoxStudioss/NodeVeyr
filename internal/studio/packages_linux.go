package studio

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

const MaxPackage = 2 << 20
const MaxTar = 4 << 20
const maxPackages = 32

var commitRE = regexp.MustCompile(`^(?:[a-f0-9]{40}|[a-f0-9]{64})$`)
var dependencyRE = regexp.MustCompile(`(?m)^\s*dependency\s*\(?\s*['"]([A-Za-z0-9_-]{1,80})['"]`)

type PackageFile struct {
	Path     string `json:"path"`
	Content  string `json:"content"`
	Revision string `json:"revision"`
}
type Package struct {
	Resource     string        `json:"resource"`
	Commit       string        `json:"commit,omitempty"`
	Files        []PackageFile `json:"files"`
	Dependencies []string      `json:"dependencies"`
	Warnings     []string      `json:"warnings"`
}
type PackageComparison struct {
	Path      string `json:"path"`
	State     string `json:"state"`
	Candidate string `json:"candidate,omitempty"`
	Workspace string `json:"workspace,omitempty"`
}
type PackageView struct {
	Digest       string              `json:"digest"`
	Resource     string              `json:"resource"`
	Commit       string              `json:"commit,omitempty"`
	Files        []Entry             `json:"files"`
	Dependencies []string            `json:"dependencies"`
	Warnings     []string            `json:"warnings"`
	Comparison   []PackageComparison `json:"comparison"`
}

func (w *Workspace) packageView(id string, p Package) PackageView {
	v := PackageView{Digest: id, Resource: p.Resource, Commit: p.Commit, Files: []Entry{}, Dependencies: p.Dependencies, Warnings: p.Warnings}
	v.Comparison = []PackageComparison{}
	seen := map[string]bool{}
	for _, f := range p.Files {
		v.Files = append(v.Files, Entry{f.Path, int64(len(f.Content))})
		path := p.Resource + "/" + f.Path
		seen[path] = true
		cmp := PackageComparison{Path: f.Path, State: "unknown", Candidate: f.Revision}
		if parts, e := parts(path); e == nil {
			if d, e := w.parent(parts, false); e == nil {
				b, e := readAt(d, parts[len(parts)-1])
				d.Close()
				if e == nil {
					cmp.Workspace = digest(b)
					cmp.State = "modified"
					if cmp.Workspace == cmp.Candidate {
						cmp.State = "unchanged"
					}
				} else if errors.Is(e, ErrMissing) {
					cmp.State = "added"
				}
			} else if errors.Is(e, syscall.ENOENT) {
				cmp.State = "added"
			}
		}
		v.Comparison = append(v.Comparison, cmp)
	}
	if rows, e := w.list(); e == nil {
		for _, f := range rows {
			if strings.HasPrefix(f.Path, p.Resource+"/") && !seen[f.Path] {
				v.Comparison = append(v.Comparison, PackageComparison{Path: strings.TrimPrefix(f.Path, p.Resource+"/"), State: "workspace_only"})
			}
		}
	} else {
		v.Warnings = append(append([]string{}, v.Warnings...), "Workspace comparison incomplete")
	}
	return v
}
func parsePackage(resource, commit string, raw []byte) (Package, error) {
	p := Package{Resource: resource, Commit: commit, Files: []PackageFile{}, Dependencies: []string{}, Warnings: []string{"Static dependency observations only; dynamic/plural declarations are not resolved. No Lua or other resource code was executed."}}
	if !segment.MatchString(resource) || strings.Contains(resource, ".") || strings.HasPrefix(strings.ToLower(resource), "nodeveyr") || len(raw) > MaxTar {
		return p, ErrPath
	}
	if commit != "" && !commitRE.MatchString(commit) {
		return p, ErrPath
	}
	tr := tar.NewReader(bytes.NewReader(raw))
	seen := map[string]bool{}
	total := 0
	count := 0
	manifest := ""
	for {
		h, e := tr.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			return p, e
		}
		count++
		if count > 256 {
			return p, ErrLimit
		}
		name := h.Name
		if h.Typeflag == tar.TypeXGlobalHeader {
			// git archive emits a single global PAX comment carrying the exact commit.
			if count != 1 || commit == "" || len(h.PAXRecords) != 1 || h.PAXRecords["comment"] != commit {
				return p, ErrPath
			}
			continue
		}
		if h.Typeflag == tar.TypeDir {
			n := strings.TrimSuffix(name, "/")
			if _, e := parts(n + "/x.txt"); e != nil {
				return p, e
			}
			continue
		}
		if h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeRegA {
			return p, ErrPath
		}
		if _, e := parts(name); e != nil {
			return p, e
		}
		key := strings.ToLower(name)
		if seen[key] {
			return p, ErrConflict
		}
		seen[key] = true
		if h.Size < 0 || h.Size > MaxFile || h.Size > int64(MaxPackage-total) {
			return p, ErrLimit
		}
		b, e := io.ReadAll(io.LimitReader(tr, MaxFile+1))
		if e != nil || int64(len(b)) != h.Size {
			return p, ErrPath
		}
		if !utf8.Valid(b) || strings.ContainsRune(string(b), 0) || secret.Match(b) {
			return p, ErrPath
		}
		if strings.EqualFold(filepath.Ext(name), ".json") && !json.Valid(b) {
			return p, ErrPath
		}
		total += len(b)
		p.Files = append(p.Files, PackageFile{name, string(b), digest(b)})
		if name == "fxmanifest.lua" {
			manifest = string(b)
		}
	}
	if manifest == "" || !strings.Contains(manifest, "fx_version") || !strings.Contains(manifest, "game") {
		return p, errors.New("manifest_required")
	}
	for _, f := range p.Files {
		for prefix := filepath.Dir(f.Path); prefix != "."; prefix = filepath.Dir(prefix) {
			if seen[strings.ToLower(prefix)] {
				return p, ErrConflict
			}
		}
	}
	deps := map[string]bool{}
	for _, match := range dependencyRE.FindAllStringSubmatch(manifest, -1) {
		deps[match[1]] = true
	}
	for d := range deps {
		p.Dependencies = append(p.Dependencies, d)
	}
	sort.Strings(p.Dependencies)
	sort.Slice(p.Files, func(i, j int) bool { return p.Files[i].Path < p.Files[j].Path })
	return p, nil
}
func readPackageAt(dir *os.File, name string) ([]byte, error) {
	fd, e := syscall.Openat(int(dir.Fd()), name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if errors.Is(e, syscall.ENOENT) {
		return nil, ErrMissing
	}
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink != 1 || st.Uid != uint32(os.Geteuid()) || st.Mode&0077 != 0 {
		return nil, ErrPath
	}
	if st.Size > MaxTar {
		return nil, ErrLimit
	}
	b, e := io.ReadAll(io.LimitReader(f, MaxTar+1))
	if len(b) > MaxTar {
		return nil, ErrLimit
	}
	return b, e
}
func (w *Workspace) Intake(resource, commit string, raw []byte) (PackageView, error) {
	p, e := parsePackage(resource, commit, raw)
	if e != nil {
		return PackageView{}, e
	}
	b, e := json.Marshal(p)
	if e != nil || len(b) > MaxTar {
		return PackageView{}, ErrLimit
	}
	id := digest(b)
	w.mu.Lock()
	defer w.mu.Unlock()
	if old, e := readPackageAt(w.packages, id); e == nil {
		if digest(old) != id {
			return PackageView{}, ErrConflict
		}
		return w.packageView(id, p), nil
	} else if !errors.Is(e, ErrMissing) {
		return PackageView{}, e
	}
	rows, e := entries(w.packages)
	if e != nil {
		return PackageView{}, e
	}
	if len(rows) >= maxPackages {
		return PackageView{}, ErrLimit
	}
	if e = atomicAt(w.packages, id, b); e != nil {
		return PackageView{}, e
	}
	return w.packageView(id, p), nil
}
func (w *Workspace) Package(id string) (PackageView, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !revisionRE.MatchString(id) {
		return PackageView{}, ErrPath
	}
	b, e := readPackageAt(w.packages, id)
	if e != nil {
		return PackageView{}, e
	}
	if digest(b) != id {
		return PackageView{}, ErrConflict
	}
	var p Package
	if e = json.Unmarshal(b, &p); e != nil {
		return PackageView{}, e
	}
	return w.packageView(id, p), nil
}
func (w *Workspace) Packages() ([]string, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	rows, e := entries(w.packages)
	if e != nil {
		return nil, e
	}
	ids := []string{}
	for _, r := range rows {
		if revisionRE.MatchString(r.Name()) {
			ids = append(ids, r.Name())
		}
	}
	sort.Strings(ids)
	return ids, nil
}

type cappedOutput struct {
	buf   bytes.Buffer
	limit int
}

func (c *cappedOutput) Write(b []byte) (int, error) {
	if len(b) > c.limit-c.buf.Len() {
		return 0, ErrLimit
	}
	return c.buf.Write(b)
}

// GitArchive reads one exact commit from a provider-approved local bare mirror.
// There is no browser-supplied repository path, shell, network or credential.
func GitArchive(ctx context.Context, repo, commit string) ([]byte, error) {
	if !filepath.IsAbs(repo) || filepath.Clean(repo) != repo || !commitRE.MatchString(commit) {
		return nil, ErrPath
	}
	resolvedPath, re := filepath.EvalSymlinks(repo)
	if re != nil || resolvedPath != repo {
		return nil, ErrPath
	}
	st, e := os.Lstat(repo)
	if e != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		return nil, ErrPath
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	git := func(limit int, args ...string) ([]byte, error) {
		args = append([]string{"--git-dir=" + repo, "-c", "core.hooksPath=/dev/null"}, args...)
		cmd := exec.CommandContext(ctx, "/usr/bin/git", args...)
		cmd.Dir = "/"
		cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=/nonexistent", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_COUNT=0", "GIT_TERMINAL_PROMPT=0", "GIT_NO_REPLACE_OBJECTS=1", "GIT_OPTIONAL_LOCKS=0", "GIT_ALLOW_PROTOCOL="}
		out := &cappedOutput{limit: limit}
		cmd.Stdout = out
		cmd.Stderr = io.Discard
		if e := cmd.Run(); e != nil {
			return nil, errors.New("git_intake_failed")
		}
		return out.buf.Bytes(), nil
	}
	bare, e := git(128, "rev-parse", "--is-bare-repository")
	if e != nil || strings.TrimSpace(string(bare)) != "true" {
		return nil, ErrPath
	}
	resolved, e := git(128, "rev-parse", "--verify", commit+"^{commit}")
	if e != nil || strings.TrimSpace(string(resolved)) != commit {
		return nil, ErrPath
	}
	return git(MaxTar, "archive", "--format=tar", commit)
}
