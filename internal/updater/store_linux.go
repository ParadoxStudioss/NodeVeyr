package updater

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"syscall"
	"time"
)

const BaseRelease = "base"
const BaseSchema = 15

var assetPattern = regexp.MustCompile(`^public/assets/[a-zA-Z0-9._-]+\.(js|css|svg|ico)$`)
var requiredFiles = []string{"nodeveyr", "panel.cjs", "public/index.html", "public/asset-manifest.json", "sbom.json", "THIRD_PARTY_NOTICES.txt"}

type Settings struct {
	Repo    string `json:"repo"`
	Channel string `json:"channel"`
	Zone    string `json:"zone"`
	Mode    string `json:"mode"`
	Hour    int    `json:"hour"`
	Minute  int    `json:"minute"`
}

var repoPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}$`)

func (s Settings) Validate() error {
	if !repoPattern.MatchString(s.Repo) || strings.HasSuffix(s.Repo, "/.") || strings.HasSuffix(s.Repo, "/..") {
		return errors.New("invalid GitHub repository")
	}
	if s.Channel != "stable" && s.Channel != "beta" && s.Channel != "nightly" {
		return errors.New("invalid channel")
	}
	if s.Mode != "scheduled" && s.Mode != "manual" && s.Mode != "empty" && s.Mode != "disabled" {
		return errors.New("invalid policy")
	}
	_, err := NextWindow(time.Now(), s.Zone, s.Hour, s.Minute)
	return err
}

type State struct {
	Phase            string    `json:"phase"`
	ActiveSchema     int       `json:"activeSchema,omitempty"`
	PreviousSchema   int       `json:"previousSchema,omitempty"`
	Active           string    `json:"active"`
	Previous         string    `json:"previous,omitempty"`
	Floor            string    `json:"floor"`
	Candidate        *Manifest `json:"candidate,omitempty"`
	Window           Window    `json:"window"`
	NoticeOccurrence string    `json:"noticeOccurrence,omitempty"`
	LastOccurrence   string    `json:"lastOccurrence,omitempty"`
	Approved         bool      `json:"approved"`
	NotBefore        time.Time `json:"notBefore,omitempty"`
	Reason           string    `json:"reason,omitempty"`
	Updated          time.Time `json:"updated"`
	Transaction      string    `json:"transaction,omitempty"`
	History          []Event   `json:"history,omitempty"`
}
type Event struct {
	At      time.Time `json:"at"`
	Phase   string    `json:"phase"`
	Version string    `json:"version,omitempty"`
	Reason  string    `json:"reason,omitempty"`
}
type Store struct{ Root, Base, Installed string }

func NewStore(data, base, version string) (*Store, error) {
	if parseVersion(version) == nil {
		return nil, errors.New("invalid installed version")
	}
	r := filepath.Join(data, "state", "updates")
	for _, p := range []string{r, filepath.Join(r, "releases"), filepath.Join(r, "transactions"), filepath.Join(r, "trust")} {
		if err := os.Mkdir(p, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		i, err := os.Lstat(p)
		if err != nil || !i.IsDir() || i.Mode().Perm()&0077 != 0 || int(i.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
			return nil, errors.New("unsafe update directory")
		}
		if err := syncDir(filepath.Dir(p)); err != nil {
			return nil, err
		}
	}
	return &Store{r, base, version}, nil
}
func syncDir(p string) error {
	f, e := os.Open(p)
	if e != nil {
		return e
	}
	defer f.Close()
	return f.Sync()
}
func atomicJSON(p string, v any) error {
	b, e := json.MarshalIndent(v, "", "  ")
	if e != nil {
		return e
	}
	f, e := os.CreateTemp(filepath.Dir(p), ".state-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	_, e = f.Write(append(b, '\n'))
	if e == nil {
		e = f.Sync()
	}
	e = errors.Join(e, f.Close())
	if e != nil {
		return e
	}
	if e = os.Rename(f.Name(), p); e != nil {
		return e
	}
	return syncDir(filepath.Dir(p))
}
func readJSON(p string, v any) error {
	f, e := os.Open(p)
	if e != nil {
		return e
	}
	defer f.Close()
	i, e := f.Stat()
	if e != nil || !i.Mode().IsRegular() || i.Size() > 1<<20 {
		return errors.New("invalid state file")
	}
	d := json.NewDecoder(f)
	d.DisallowUnknownFields()
	if e = d.Decode(v); e != nil {
		return e
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("invalid trailing state")
	}
	return nil
}
func validRelease(x string) bool { return x == BaseRelease || digestPattern.MatchString(x) }
func (s *Store) Load() (State, error) {
	var st State
	e := readJSON(filepath.Join(s.Root, "state.json"), &st)
	if errors.Is(e, os.ErrNotExist) {
		return State{Phase: "IDLE", Active: BaseRelease, Floor: s.Installed, ActiveSchema: BaseSchema}, nil
	}
	if e != nil {
		return st, e
	}
	if !validRelease(st.Active) || (st.Previous != "" && !validRelease(st.Previous)) || parseVersion(st.Floor) == nil || (st.Transaction != "" && !digestPattern.MatchString(st.Transaction)) {
		return st, errors.New("invalid update journal")
	}
	if st.ActiveSchema == 0 {
		st.ActiveSchema = 12
	}
	if st.ActiveSchema < 1 || st.PreviousSchema < 0 {
		return st, errors.New("invalid schema journal")
	}
	if st.Candidate != nil {
		if e = st.Candidate.Validate(); e != nil {
			return st, e
		}
	}
	switch st.Phase {
	case "IDLE", "DISCOVERED", "READY", "WINDOW_WAIT", "PREPARED", "SWITCHED", "HEALTHY", "COMMITTED", "ROLLED_BACK", "QUARANTINED":
	default:
		return st, errors.New("unknown update state")
	}
	return st, nil
}
func (s *Store) Save(st *State, phase, reason string) error {
	st.Phase = phase
	st.Reason = reason
	st.Updated = time.Now().UTC()
	v := ""
	if st.Candidate != nil {
		v = st.Candidate.Version
	}
	st.History = append(st.History, Event{st.Updated, phase, v, reason})
	if len(st.History) > 100 {
		st.History = st.History[len(st.History)-100:]
	}
	return atomicJSON(filepath.Join(s.Root, "state.json"), st)
}
func (s *Store) Settings() (Settings, error) {
	var c Settings
	e := readJSON(filepath.Join(s.Root, "settings.json"), &c)
	if e != nil {
		return c, e
	}
	return c, c.Validate()
}
func (s *Store) Configure(c Settings) error {
	if e := c.Validate(); e != nil {
		return e
	}
	return atomicJSON(filepath.Join(s.Root, "settings.json"), c)
}
func (s *Store) ReleasePath(id string) (string, error) {
	if id == BaseRelease {
		return s.Base, nil
	}
	if !digestPattern.MatchString(id) {
		return "", errors.New("invalid release identifier")
	}
	return filepath.Join(s.Root, "releases", id, "tree"), nil
}
func fileDigest(p string) (string, error) {
	f, e := os.Open(p)
	if e != nil {
		return "", e
	}
	defer f.Close()
	h := sha256.New()
	_, e = io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil)), e
}
func checkPayload(p string, m Manifest) error {
	f, e := os.Lstat(p)
	if e != nil || !f.Mode().IsRegular() || f.Size() != m.Size {
		return errors.New("release payload length or type mismatch")
	}
	d, e := fileDigest(p)
	if e != nil || d != m.SHA256 {
		return errors.New("release payload digest mismatch")
	}
	return nil
}
func (s *Store) stageVerified(ctx context.Context, st *State, m Manifest, payload string) error {
	if e := m.Validate(); e != nil {
		return e
	}
	cmp, e := CompareVersion(m.Version, st.Floor)
	if e != nil || cmp <= 0 {
		return errors.New("release rollback or replay rejected")
	}
	if e = checkPayload(payload, m); e != nil {
		return e
	}
	if _, e = m.TargetSchema(st.ActiveSchema); e != nil {
		st.Candidate = &m
		st.Approved = false
		st.Window = Window{}
		st.NotBefore = time.Time{}
		return s.Save(st, "IDLE", "provider_maintenance_required")
	}
	var fs syscall.Statfs_t
	if e = syscall.Statfs(s.Root, &fs); e != nil {
		return e
	}
	if fs.Bavail*uint64(fs.Bsize) < uint64(m.Size)*3+(64<<20) {
		return errors.New("insufficient update storage")
	}
	st.Candidate = &m
	st.Approved = false
	st.Window = Window{}
	st.NotBefore = time.Time{}
	if e = s.Save(st, "DISCOVERED", ""); e != nil {
		return e
	}
	dir := filepath.Join(s.Root, "releases", m.SHA256)
	if _, err := os.Lstat(dir); err == nil {
		var previous Manifest
		if err = readJSON(filepath.Join(dir, "manifest.json"), &previous); err != nil || !reflect.DeepEqual(previous, m) {
			return errors.New("staged target identity differs")
		}
		if err = s.VerifyRelease(m.SHA256); err != nil {
			return err
		}
		return s.Save(st, "READY", "")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	tmp, e := os.MkdirTemp(filepath.Dir(dir), ".staging-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(tmp)
	tree := filepath.Join(tmp, "tree")
	if e = os.Mkdir(tree, 0700); e != nil {
		return e
	}
	if e = extractPanel(ctx, payload, tree); e != nil {
		return e
	}
	// The running Core (including its embedded Bridge) is immutable during all autonomous releases. The signed
	// package must include the same binary as the provider-installed bootstrap.
	a, e := fileDigest(filepath.Join(s.Base, "nodeveyr"))
	if e != nil {
		return e
	}
	b, e := fileDigest(filepath.Join(tree, "nodeveyr"))
	if e != nil || a != b {
		return s.Save(st, "IDLE", "provider_core_maintenance_required")
	}
	if e = copyDurable(payload, filepath.Join(tmp, "payload.tar")); e != nil {
		return e
	}
	if e = atomicJSON(filepath.Join(tmp, "manifest.json"), m); e != nil {
		return e
	}
	if e = syncDir(tmp); e != nil {
		return e
	}
	if e = os.Rename(tmp, dir); e != nil {
		return e
	}
	if e = syncDir(filepath.Dir(dir)); e != nil {
		return e
	}
	return s.Save(st, "READY", "")
}
func copyDurable(src, dst string) error {
	f, e := os.Open(src)
	if e != nil {
		return e
	}
	defer f.Close()
	g, e := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	_, e = io.Copy(g, f)
	if e == nil {
		e = g.Sync()
	}
	return errors.Join(e, g.Close())
}
func extractPanel(ctx context.Context, archive, dest string) error {
	f, e := os.Open(archive)
	if e != nil {
		return e
	}
	defer f.Close()
	tr := tar.NewReader(f)
	seen := map[string]bool{}
	var total int64
	for {
		if e = ctx.Err(); e != nil {
			return e
		}
		h, e := tr.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			return e
		}
		n := strings.TrimPrefix(strings.TrimSuffix(h.Name, "/"), "./")
		if n == "." && h.Typeflag == tar.TypeDir {
			continue
		}
		if n == "" || n != path.Clean(n) || path.IsAbs(n) || (n == ".." || strings.HasPrefix(n, "../")) || strings.ContainsAny(n, "\\:\x00\r\n") || seen[n] || len(seen) >= 8192 {
			return errors.New("unsafe release archive path")
		}
		seen[n] = true
		p := filepath.Join(dest, filepath.FromSlash(n))
		if h.Typeflag == tar.TypeDir {
			if n != "public" && n != "public/assets" {
				return errors.New("unexpected release directory")
			}
			if e = os.MkdirAll(p, 0700); e != nil {
				return e
			}
			continue
		}
		if h.Typeflag != tar.TypeReg || h.Size < 0 || h.Size > 512<<20 || total+h.Size > MaxPayload {
			return errors.New("unsupported archive member")
		}
		total += h.Size
		allowed := assetPattern.MatchString(n)
		for _, v := range requiredFiles {
			allowed = allowed || v == n
		}
		if !allowed {
			return errors.New("unexpected release file")
		}
		if e = os.MkdirAll(filepath.Dir(p), 0700); e != nil {
			return e
		}
		g, e := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			return e
		}
		_, e = io.CopyN(g, tr, h.Size)
		if e == nil {
			mode := os.FileMode(0400)
			if n == "nodeveyr" {
				mode = 0500
			}
			e = g.Chmod(mode)
		}
		if e == nil {
			e = g.Sync()
		}
		e = errors.Join(e, g.Close())
		if e != nil {
			return e
		}
	}
	for _, n := range requiredFiles {
		if !seen[n] {
			return fmt.Errorf("missing release file %s", n)
		}
	}
	if e = verifyWeb(dest); e != nil {
		return e
	}
	for _, n := range []string{"public/assets", "public", "."} {
		if e = syncDir(filepath.Join(dest, n)); e != nil {
			return e
		}
	}
	return nil
}
func verifyWeb(tree string) error {
	var assets map[string]string
	if e := readJSON(filepath.Join(tree, "public", "asset-manifest.json"), &assets); e != nil {
		return e
	}
	if assets["index.html"] == "" {
		return errors.New("missing HTML")
	}
	for n, h := range assets {
		if (n != "index.html" && !assetPattern.MatchString("public/"+n)) || !digestPattern.MatchString(h) {
			return errors.New("invalid web asset manifest")
		}
		a, e := fileDigest(filepath.Join(tree, "public", n))
		if e != nil || a != h {
			return errors.New("web asset digest mismatch")
		}
	}
	return filepath.WalkDir(filepath.Join(tree, "public"), func(p string, d os.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if d.IsDir() {
			return nil
		}
		rel, e := filepath.Rel(filepath.Join(tree, "public"), p)
		if e != nil {
			return e
		}
		if rel != "asset-manifest.json" && assets[rel] == "" {
			return errors.New("unlisted web asset")
		}
		return nil
	})
}

// Confirm an on-disk staged tree against the verified archive before use.
func (s *Store) VerifyRelease(id string) error {
	if id == BaseRelease {
		return nil
	}
	tree, e := s.ReleasePath(id)
	if e != nil {
		return e
	}
	dir := filepath.Dir(tree)
	var m Manifest
	if e = readJSON(filepath.Join(dir, "manifest.json"), &m); e != nil {
		return e
	}
	if e = m.Validate(); e != nil || m.SHA256 != id {
		return errors.New("invalid staged release manifest")
	}
	if e = checkPayload(filepath.Join(dir, "payload.tar"), m); e != nil {
		return e
	}
	f, e := os.Open(filepath.Join(dir, "payload.tar"))
	if e != nil {
		return e
	}
	defer f.Close()
	tr := tar.NewReader(f)
	for {
		h, e := tr.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			return e
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		n := strings.TrimPrefix(h.Name, "./")
		p := filepath.Join(tree, n)
		i, e := os.Lstat(p)
		if e != nil || !i.Mode().IsRegular() || i.Size() != h.Size {
			return errors.New("staged file missing or changed")
		}
		hash := sha256.New()
		if _, e = io.Copy(hash, tr); e != nil {
			return e
		}
		a, e := fileDigest(p)
		if e != nil || a != hex.EncodeToString(hash.Sum(nil)) {
			return errors.New("staged file digest mismatch")
		}
	}
	return verifyWeb(tree)
}
