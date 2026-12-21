// Package studio provides an isolated, owner-only resource editing workspace.
package studio

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"unicode/utf8"
)

const MaxFile = 256 << 10
const maxEntries = 256
const maxHistory = 512

var ErrConflict = errors.New("revision_conflict")
var ErrPath = errors.New("invalid_workspace_path")
var ErrLimit = errors.New("workspace_limit")
var ErrMissing = errors.New("file_missing")
var segment = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$`)
var revisionRE = regexp.MustCompile(`^[a-f0-9]{64}$`)
var secret = regexp.MustCompile(`(?i)(sv_licensekey|mysql_connection_string|-----BEGIN [A-Z ]*PRIVATE KEY-----|(?:password|api[_-]?key|secret|token)\s*[:=]\s*["']?[^\s"']+)`)
var types = map[string]bool{".lua": true, ".js": true, ".ts": true, ".cs": true, ".json": true, ".sql": true, ".cfg": true, ".md": true, ".txt": true, ".css": true, ".html": true}

type Workspace struct {
	mu                                              sync.Mutex
	root, history, packages, deployments, artifacts *os.File
}
type File struct {
	Path     string `json:"path"`
	Revision string `json:"revision"`
	Content  string `json:"content"`
	Bytes    int    `json:"bytes"`
}
type Entry struct {
	Path  string `json:"path"`
	Bytes int64  `json:"bytes"`
}

func digest(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func privateDir(parent int, name string, create bool) (*os.File, error) {
	if create {
		if err := syscall.Mkdirat(parent, name, 0700); err != nil && !errors.Is(err, syscall.EEXIST) {
			return nil, err
		}
	}
	fd, err := syscall.Openat(parent, name, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || st.Uid != uint32(os.Geteuid()) || st.Mode&0077 != 0 {
		f.Close()
		return nil, ErrPath
	}
	return f, nil
}
func Open(data string) (*Workspace, error) {
	// The installation directory is already validated by Bootstrap. Pin the Studio
	// directory and its children; all browser-selected paths are relative to fds.
	d, err := os.Open(data)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	base, err := privateDir(int(d.Fd()), "studio", true)
	if err != nil {
		return nil, err
	}
	defer base.Close()
	root, err := privateDir(int(base.Fd()), "workspace", true)
	if err != nil {
		return nil, err
	}
	hist, err := privateDir(int(base.Fd()), "history", true)
	if err != nil {
		root.Close()
		return nil, err
	}
	pkg, err := privateDir(int(base.Fd()), "packages", true)
	if err != nil {
		root.Close()
		hist.Close()
		return nil, err
	}
	deploy, err := privateDir(int(base.Fd()), "deployments", true)
	if err != nil {
		root.Close()
		hist.Close()
		pkg.Close()
		return nil, err
	}
	artifacts, err := privateDir(int(base.Fd()), "artifacts", true)
	if err != nil {
		root.Close()
		hist.Close()
		pkg.Close()
		deploy.Close()
		return nil, err
	}
	return &Workspace{root: root, history: hist, packages: pkg, deployments: deploy, artifacts: artifacts}, nil
}
func (w *Workspace) Close() {
	w.root.Close()
	w.history.Close()
	w.packages.Close()
	w.deployments.Close()
	w.artifacts.Close()
}
func parts(path string) ([]string, error) {
	p := strings.Split(path, "/")
	if len(path) > 512 || len(p) > 8 {
		return nil, ErrPath
	}
	for _, s := range p {
		l := strings.ToLower(s)
		if !segment.MatchString(s) || strings.Contains(l, "..") || strings.Contains(l, "secret") || strings.Contains(l, "credential") || strings.Contains(l, "password") || strings.Contains(l, "token") || strings.HasPrefix(l, "nodeveyr") || l == "node_modules" {
			return nil, ErrPath
		}
	}
	if !types[strings.ToLower(filepath.Ext(p[len(p)-1]))] {
		return nil, ErrPath
	}
	return p, nil
}
func (w *Workspace) parent(p []string, create bool) (*os.File, error) {
	fd, err := syscall.Openat(int(w.root.Fd()), ".", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	d := os.NewFile(uintptr(fd), "workspace")
	for _, s := range p[:len(p)-1] {
		n, e := privateDir(int(d.Fd()), s, create)
		d.Close()
		if e != nil {
			return nil, e
		}
		d = n
	}
	return d, nil
}
func readAt(dir *os.File, name string) ([]byte, error) {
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
	if st.Size > MaxFile {
		return nil, ErrLimit
	}
	b, e := io.ReadAll(io.LimitReader(f, MaxFile+1))
	if e != nil {
		return nil, e
	}
	if len(b) > MaxFile {
		return nil, ErrLimit
	}
	if !utf8.Valid(b) || strings.ContainsRune(string(b), 0) || secret.Match(b) {
		return nil, ErrPath
	}
	return b, nil
}
func (w *Workspace) Read(path string) (File, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	p, e := parts(path)
	if e != nil {
		return File{}, e
	}
	d, e := w.parent(p, false)
	if e != nil {
		return File{}, e
	}
	defer d.Close()
	b, e := readAt(d, p[len(p)-1])
	if e != nil {
		return File{}, e
	}
	return File{path, digest(b), string(b), len(b)}, nil
}
func atomicAt(dir *os.File, name string, b []byte) error {
	var nonce [16]byte
	if _, e := rand.Read(nonce[:]); e != nil {
		return e
	}
	tmp := ".tmp-" + hex.EncodeToString(nonce[:])
	fd, e := syscall.Openat(int(dir.Fd()), tmp, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if e != nil {
		return e
	}
	f := os.NewFile(uintptr(fd), tmp)
	defer syscall.Unlinkat(int(dir.Fd()), tmp)
	_, e = f.Write(b)
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e != nil {
		return e
	}
	if ce != nil {
		return ce
	}
	if e = syscall.Renameat(int(dir.Fd()), tmp, int(dir.Fd()), name); e != nil {
		return e
	}
	return dir.Sync()
}
func entries(dir *os.File) ([]os.DirEntry, error) {
	fd, e := syscall.Openat(int(dir.Fd()), ".", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), "list")
	defer f.Close()
	v, e := f.ReadDir(maxHistory + 1)
	if e != nil && !errors.Is(e, io.EOF) {
		return nil, e
	}
	if len(v) > maxHistory {
		return nil, ErrLimit
	}
	return v, nil
}
func walk(dir *os.File, prefix string, depth int, out *[]Entry, count *int) error {
	if depth > 8 {
		return ErrLimit
	}
	rows, e := entries(dir)
	if e != nil {
		return e
	}
	for _, r := range rows {
		*count++
		if *count > maxEntries {
			return ErrLimit
		}
		n := r.Name()
		path := prefix + n
		if strings.HasPrefix(n, ".") {
			continue
		}
		if r.IsDir() {
			if !segment.MatchString(n) {
				continue
			}
			d, e := privateDir(int(dir.Fd()), n, false)
			if e != nil {
				return e
			}
			e = walk(d, path+"/", depth+1, out, count)
			d.Close()
			if e != nil {
				return e
			}
		} else {
			if _, e := parts(path); e != nil {
				continue
			}
			b, e := readAt(dir, n)
			if e != nil {
				continue
			}
			*out = append(*out, Entry{path, int64(len(b))})
		}
	}
	return nil
}
func (w *Workspace) List() ([]Entry, error) { w.mu.Lock(); defer w.mu.Unlock(); return w.list() }
func (w *Workspace) list() ([]Entry, error) {
	out := []Entry{}
	count := 0
	e := walk(w.root, "", 0, &out, &count)
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, e
}
func historyName(path, rev string) string { return digest([]byte(path)) + "-" + rev }
func (w *Workspace) saveHistory(path string, b []byte) error {
	n := historyName(path, digest(b))
	if prev, e := readAt(w.history, n); e == nil {
		if digest(prev) != digest(b) {
			return ErrConflict
		}
		return nil
	} else if !errors.Is(e, ErrMissing) {
		return e
	}
	v, e := entries(w.history)
	if e != nil {
		return e
	}
	if len(v) >= maxHistory {
		return ErrLimit
	}
	return atomicAt(w.history, n, b)
}
func (w *Workspace) History(path string) ([]string, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, e := parts(path); e != nil {
		return nil, e
	}
	v, e := entries(w.history)
	if e != nil {
		return nil, e
	}
	out := []string{}
	prefix := digest([]byte(path)) + "-"
	for _, r := range v {
		if strings.HasPrefix(r.Name(), prefix) {
			rev := strings.TrimPrefix(r.Name(), prefix)
			if revisionRE.MatchString(rev) {
				out = append(out, rev)
			}
		}
	}
	sort.Strings(out)
	return out, nil
}
func (w *Workspace) Revision(path, rev string) (File, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, e := parts(path); e != nil || !revisionRE.MatchString(rev) {
		return File{}, ErrPath
	}
	b, e := readAt(w.history, historyName(path, rev))
	if e != nil {
		return File{}, e
	}
	if digest(b) != rev {
		return File{}, ErrConflict
	}
	return File{path, rev, string(b), len(b)}, nil
}
func (w *Workspace) Write(path, base, content string, remove bool) (File, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	p, e := parts(path)
	if e != nil {
		return File{}, e
	}
	if len(content) > MaxFile {
		return File{}, ErrLimit
	}
	if !utf8.ValidString(content) || strings.ContainsRune(content, 0) || secret.MatchString(content) {
		return File{}, ErrPath
	}
	if base != "new" && !revisionRE.MatchString(base) {
		return File{}, ErrConflict
	}
	rows := []Entry{}
	count := 0
	e = walk(w.root, "", 0, &rows, &count)
	if e != nil {
		return File{}, e
	}
	if base == "new" && (count+len(p) > maxEntries || remove) {
		return File{}, ErrLimit
	}
	d, e := w.parent(p, base == "new")
	if e != nil {
		return File{}, e
	}
	defer d.Close()
	n := p[len(p)-1]
	old, e := readAt(d, n)
	if errors.Is(e, ErrMissing) {
		if base != "new" {
			return File{}, ErrConflict
		}
	} else if e != nil {
		return File{}, e
	} else {
		if base != digest(old) {
			return File{}, ErrConflict
		}
		if e = w.saveHistory(path, old); e != nil {
			return File{}, e
		}
	}
	if remove {
		if e = syscall.Unlinkat(int(d.Fd()), n); e != nil {
			return File{}, e
		}
		return File{}, d.Sync()
	}
	b := []byte(content)
	if e = atomicAt(d, n, b); e != nil {
		return File{}, e
	}
	return File{path, digest(b), content, len(b)}, nil
}
func Validate(path, content string) []string {
	out := []string{}
	if _, e := parts(path); e != nil {
		return []string{"Unsupported path"}
	}
	if strings.EqualFold(filepath.Base(path), "fxmanifest.lua") {
		if !strings.Contains(content, "fx_version") {
			out = append(out, "fx_version declaration not observed")
		}
		if !strings.Contains(content, "game") {
			out = append(out, "game declaration not observed")
		}
		out = append(out, "Static hints only; Lua was not executed")
	}
	if strings.HasSuffix(strings.ToLower(path), ".json") && !json.Valid([]byte(content)) {
		out = append(out, "Invalid JSON")
	}
	if strings.HasSuffix(path, ".cfg") {
		out = append(out, "Workspace preview only; not applied to Core")
	}
	if secret.MatchString(content) {
		out = append(out, "Potential secret: saving is refused")
	}
	if len(content) > MaxFile {
		out = append(out, fmt.Sprintf("File exceeds %d bytes", MaxFile))
	}
	return out
}
