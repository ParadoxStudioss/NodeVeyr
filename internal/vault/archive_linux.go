package vault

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
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"
)

var idPattern = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
var hashPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)

const DBPath = "data/app/app.sqlite"
const manifestPath = "manifest.json"

type Entry struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}
type Manifest struct {
	Format        int       `json:"format"`
	ID            string    `json:"id"`
	Instance      string    `json:"instance"`
	Release       string    `json:"release"`
	RuntimeDigest string    `json:"runtimeDigest,omitempty"`
	Schema        []string  `json:"schema"`
	Created       time.Time `json:"created"`
	Scope         string    `json:"scope"`
	Consistency   string    `json:"consistency"`
	Files         []Entry   `json:"files"`
}
type Source struct{ Path, File string }
type Receipt struct {
	ID         string    `json:"id"`
	Created    time.Time `json:"created"`
	Finished   time.Time `json:"finished"`
	Scope      string    `json:"scope"`
	State      string    `json:"state"`
	Bytes      int64     `json:"bytes"`
	Protected  bool      `json:"protected"`
	Remote     string    `json:"remote,omitempty"`
	Reason     string    `json:"reason,omitempty"`
	VerifiedAt time.Time `json:"verifiedAt,omitempty"`
}

func ValidID(id string) bool { return idPattern.MatchString(id) }
func safeName(p string) bool {
	return len(p) > 0 && len(p) <= 512 && !strings.ContainsAny(p, "\\\x00\r\n") && filepath.IsLocal(p) && filepath.ToSlash(filepath.Clean(p)) == p && p != "." && (p == DBPath || p == "state/provider-app.key" || p == "external/game.sql" || strings.HasPrefix(p, "server-data/"))
}
func openPrivate(p string) (*os.File, error) {
	fd, e := syscall.Open(p, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), p)
	s, e := f.Stat()
	if e != nil || !s.Mode().IsRegular() || s.Sys().(*syscall.Stat_t).Nlink != 1 || int(s.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		f.Close()
		return nil, errors.New("unsafe source file")
	}
	return f, nil
}
func canonical(p string) bool {
	v, e := filepath.EvalSymlinks(p)
	return e == nil && filepath.IsAbs(p) && filepath.Clean(p) == p && v == p
}
func ReadKey(path, data string) ([]byte, error) {
	if !canonical(path) || path == data || strings.HasPrefix(path, data+string(os.PathSeparator)) {
		return nil, errors.New("vault key must be canonical and outside data volume")
	}
	f, e := openPrivate(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	s, e := f.Stat()
	if e != nil || s.Mode().Perm()&077 != 0 || s.Size() != 32 {
		return nil, errors.New("vault key must be private 32-byte file")
	}
	k, e := io.ReadAll(io.LimitReader(f, 33))
	if e != nil || len(k) != 32 {
		return nil, errors.New("invalid vault key")
	}
	return k, nil
}
func privateDir(path string) error {
	if e := os.MkdirAll(path, 0700); e != nil {
		return e
	}
	s, e := os.Lstat(path)
	if e != nil || !canonical(path) || !s.IsDir() || s.Mode().Perm()&077 != 0 || int(s.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return errors.New("unsafe vault directory")
	}
	return nil
}
func syncDir(p string) error {
	f, e := os.Open(p)
	if e != nil {
		return e
	}
	defer f.Close()
	return f.Sync()
}
func freeSpace(p string, need int64) error {
	var s syscall.Statfs_t
	if e := syscall.Statfs(p, &s); e != nil {
		return e
	}
	if s.Bavail*uint64(s.Bsize) < uint64(need+(64<<20)) {
		return errors.New("vault storage reserve would be exceeded")
	}
	return nil
}
func WriteJSON(path string, v any) error {
	d, e := json.Marshal(v)
	if e != nil {
		return e
	}
	f, e := os.CreateTemp(filepath.Dir(path), ".record-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, e = f.Write(d); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	if e = os.Rename(f.Name(), path); e != nil {
		return e
	}
	return syncDir(filepath.Dir(path))
}
func readJSON(path string, v any) error {
	f, e := openPrivate(path)
	if e != nil {
		return e
	}
	defer f.Close()
	d := json.NewDecoder(io.LimitReader(f, 2<<20))
	d.DisallowUnknownFields()
	if e = d.Decode(v); e != nil {
		return e
	}
	var x any
	if d.Decode(&x) != io.EOF {
		return errors.New("invalid record")
	}
	return nil
}
func sqlite(ctx context.Context, source, target string) ([]string, error) {
	if !canonical(source) {
		return nil, errors.New("unsafe SQLite source")
	}
	f, e := openPrivate(source)
	if e != nil {
		return nil, e
	}
	f.Close()
	const script = `const {DatabaseSync,backup}=require('node:sqlite');(async()=>{const src=process.argv[1],dst=process.argv[2];if(dst){const a=new DatabaseSync(src,{readOnly:true});try{await backup(a,dst)}finally{a.close()}}const d=new DatabaseSync(dst||src,{readOnly:true});try{if(d.prepare('PRAGMA quick_check').get().quick_check!=='ok'||d.prepare('PRAGMA foreign_key_check').get())throw Error('integrity');const rows=d.prepare('SELECT version,digest FROM app_migrations ORDER BY version').all();if(!rows.length||rows.length>10000||rows.some((r,i)=>r.version!==i+1||!(/^[a-f0-9]{64}$/).test(r.digest)))throw Error('schema');process.stdout.write(JSON.stringify(rows.map(r=>r.version+'.'+r.digest)))}finally{d.close()}})().catch(()=>process.exitCode=1)`
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "-e", script, source, target)
	cmd.Env = []string{"NODE_ENV=production", "TZ=UTC"}
	out, e := cmd.Output()
	if e != nil {
		return nil, errors.New("SQLite snapshot or integrity check failed")
	}
	var h []string
	if e = json.Unmarshal(out, &h); e != nil || len(h) == 0 {
		return nil, errors.New("invalid schema history")
	}
	if target != "" {
		if e = os.Chmod(target, 0600); e != nil {
			return nil, e
		}
	}
	return h, nil
}
func DBHistory(ctx context.Context, path string) ([]string, error) { return sqlite(ctx, path, "") }
func CollectGame(data string) ([]Source, error) {
	root := filepath.Join(data, "server-data")
	if !canonical(root) {
		return nil, errors.New("invalid game data directory")
	}
	var out []Source
	var bytes int64
	e := filepath.WalkDir(root, func(p string, d os.DirEntry, e error) error {
		if e != nil {
			return e
		}
		rel, e := filepath.Rel(root, p)
		if e != nil {
			return e
		}
		if rel == "." {
			return nil
		}
		if isTransientGamePath(rel) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			switch d.Name() {
			case "cache", "logs", ".git":
				return filepath.SkipDir
			}
			return nil
		}
		name := "server-data/" + filepath.ToSlash(rel)
		if !safeName(name) || !d.Type().IsRegular() {
			return errors.New("unsupported game file type or path")
		}
		s, e := d.Info()
		if e != nil {
			return e
		}
		bytes += s.Size()
		if len(out) >= MaxFiles || bytes > MaxBytes {
			return errors.New("game scope exceeds vault limits")
		}
		out = append(out, Source{name, p})
		return nil
	})
	return out, e
}
func validManifest(m Manifest) bool {
	if m.Format != 1 || !ValidID(m.ID) || !ValidID(m.Instance) || (m.Release != "base" && !hashPattern.MatchString(m.Release)) || m.Created.IsZero() || len(m.Schema) == 0 || len(m.Files) == 0 || len(m.Files) > MaxFiles {
		return false
	}
	if m.Scope != "app" && m.Scope != "app_game" {
		return false
	}
	if m.Consistency != "sqlite_online" && m.Consistency != "offline_quiesced" {
		return false
	}
	if m.Scope == "app_game" && m.Consistency != "offline_quiesced" {
		return false
	}
	return true
}
func Create(ctx context.Context, dir, data string, key []byte, m Manifest, sources []Source) (Receipt, error) {
	start := time.Now().UTC()
	r := Receipt{ID: m.ID, Created: start, Scope: m.Scope, State: "failed"}
	if e := privateDir(dir); e != nil {
		return r, e
	}
	if !validManifest(Manifest{Format: 1, ID: m.ID, Instance: m.Instance, Release: m.Release, Created: start, Scope: m.Scope, Consistency: m.Consistency, Schema: []string{"pending"}, Files: []Entry{{Path: DBPath}}}) {
		return r, errors.New("invalid backup policy")
	}
	if len(sources) >= MaxFiles {
		return r, errors.New("too many files")
	}
	if e := freeSpace(dir, 16<<20); e != nil {
		return r, e
	}
	target := filepath.Join(dir, m.ID+".nvb")
	if _, e := os.Lstat(target); !os.IsNotExist(e) {
		return r, errors.New("backup already exists")
	}
	scratch, e := os.MkdirTemp(dir, ".snapshot-")
	if e != nil {
		return r, e
	}
	defer os.RemoveAll(scratch)
	snapshot := filepath.Join(scratch, "app.sqlite")
	m.Schema, e = sqlite(ctx, filepath.Join(data, DBPath), snapshot)
	if e != nil {
		return r, e
	}
	if m.Scope == "app_game" {
		m.RuntimeDigest, e = RuntimeDigest(data)
		if e != nil {
			return r, e
		}
	}
	m.Format = 1
	m.Created = start
	m.Files = nil
	sources = append([]Source{{DBPath, snapshot}}, sources...)
	sort.Slice(sources, func(i, j int) bool { return sources[i].Path < sources[j].Path })
	var total int64
	seen := map[string]bool{}
	for _, s := range sources {
		if !safeName(s.Path) || seen[s.Path] || !canonical(s.File) {
			return r, errors.New("invalid or duplicate source")
		}
		if m.Scope == "app" && strings.HasPrefix(s.Path, "server-data/") {
			return r, errors.New("scope mismatch")
		}
		seen[s.Path] = true
		f, e := openPrivate(s.File)
		if e != nil {
			return r, e
		}
		info, e := f.Stat()
		f.Close()
		if e != nil {
			return r, e
		}
		if s.Path == "state/provider-app.key" && (info.Size() != 32 || info.Mode().Perm()&077 != 0) {
			return r, errors.New("unsafe application key")
		}
		total += info.Size()
		if total > MaxBytes {
			return r, errors.New("backup size limit")
		}
	}
	if e = checkQuota(dir, total); e != nil {
		return r, e
	}
	if e = freeSpace(dir, 2*total+(4<<20)); e != nil {
		return r, e
	}
	f, e := os.CreateTemp(dir, ".archive-")
	if e != nil {
		return r, e
	}
	defer os.Remove(f.Name())
	defer f.Close()
	enc, e := encrypt(f, key)
	if e != nil {
		return r, e
	}
	tw := tar.NewWriter(enc)
	for _, s := range sources {
		if e = ctx.Err(); e != nil {
			return r, e
		}
		src, e := openPrivate(s.File)
		if e != nil {
			return r, e
		}
		info, e := src.Stat()
		if e != nil {
			src.Close()
			return r, e
		}
		if e = tw.WriteHeader(&tar.Header{Name: s.Path, Mode: 0600, Size: info.Size(), Typeflag: tar.TypeReg, Format: tar.FormatPAX}); e != nil {
			src.Close()
			return r, e
		}
		h := sha256.New()
		n, e := io.CopyN(io.MultiWriter(tw, h), contextReader{ctx, src}, info.Size())
		after, se := src.Stat()
		src.Close()
		if e != nil || se != nil || n != info.Size() || after.Size() != info.Size() || !after.ModTime().Equal(info.ModTime()) {
			return r, errors.New("source changed while capturing")
		}
		m.Files = append(m.Files, Entry{s.Path, n, hex.EncodeToString(h.Sum(nil))})
	}
	raw, e := json.Marshal(m)
	if e != nil || len(raw) > 2<<20 {
		return r, errors.New("manifest limit")
	}
	if e = tw.WriteHeader(&tar.Header{Name: manifestPath, Mode: 0600, Size: int64(len(raw)), Typeflag: tar.TypeReg}); e != nil {
		return r, e
	}
	if _, e = tw.Write(raw); e != nil {
		return r, e
	}
	if e = tw.Close(); e != nil {
		return r, e
	}
	if e = enc.Close(); e != nil {
		return r, e
	}
	if e = f.Sync(); e != nil {
		return r, e
	}
	if e = f.Close(); e != nil {
		return r, e
	}
	if _, e = Verify(ctx, f.Name(), key, ""); e != nil {
		return r, e
	}
	if e = os.Link(f.Name(), target); e != nil {
		return r, e
	}
	if e = syncDir(dir); e != nil {
		return r, e
	}
	s, e := os.Stat(target)
	if e != nil {
		return r, e
	}
	r.State = "verified"
	r.Bytes = s.Size()
	r.Finished = time.Now().UTC()
	r.VerifiedAt = r.Finished
	return r, nil
}

// Verify authenticates every byte, validates the manifest and SQLite integrity.
// A nonempty destination must be a NEW canonical directory path; publish only
// after verification, never overwrite a target or extract into a live tree.
func Verify(ctx context.Context, archive string, key []byte, destination string) (Manifest, error) {
	var m Manifest
	f, e := openPrivate(archive)
	if e != nil {
		return m, e
	}
	defer f.Close()
	dec, e := decrypt(f, key)
	if e != nil {
		return m, e
	}
	parent := filepath.Dir(archive)
	if destination != "" {
		parent = filepath.Dir(destination)
		if !canonical(parent) || !filepath.IsAbs(destination) || filepath.Clean(destination) != destination {
			return m, errors.New("unsafe restore destination")
		}
		if _, e = os.Lstat(destination); !os.IsNotExist(e) {
			return m, errors.New("restore target must not exist")
		}
	}
	if info, err := f.Stat(); err != nil || info.Size() > MaxBytes+(40<<20) {
		return m, errors.New("archive size limit")
	} else if e = freeSpace(parent, info.Size()); e != nil {
		return m, e
	}
	tmp, e := os.MkdirTemp(parent, ".verify-")
	if e != nil {
		return m, e
	}
	defer os.RemoveAll(tmp)
	tr := tar.NewReader(dec)
	entries := []Entry{}
	seen := map[string]bool{}
	var total int64
	gotManifest := false
	for {
		if e = ctx.Err(); e != nil {
			return m, e
		}
		h, e := tr.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			return m, e
		}
		if gotManifest || h.Typeflag != tar.TypeReg || h.Size < 0 || seen[h.Name] {
			return m, errors.New("unsafe archive member")
		}
		seen[h.Name] = true
		if h.Name == manifestPath {
			if h.Size > 2<<20 {
				return m, errors.New("manifest too large")
			}
			raw, e := io.ReadAll(tr)
			if e != nil {
				return m, e
			}
			if e = json.Unmarshal(raw, &m); e != nil {
				return m, e
			}
			gotManifest = true
			continue
		}
		if !safeName(h.Name) || len(entries) >= MaxFiles || h.Size > MaxBytes-total {
			return m, errors.New("invalid archive member scope")
		}
		total += h.Size
		hash := sha256.New()
		var dest io.Writer = hash
		var file *os.File
		if destination != "" || h.Name == DBPath {
			p := filepath.Join(tmp, h.Name)
			if e = os.MkdirAll(filepath.Dir(p), 0700); e != nil {
				return m, e
			}
			file, e = os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
			if e != nil {
				return m, e
			}
			dest = io.MultiWriter(hash, file)
		}
		n, e := io.Copy(dest, contextReader{ctx, tr})
		if file != nil {
			se := file.Sync()
			ce := file.Close()
			if e == nil {
				e = se
			}
			if e == nil {
				e = ce
			}
		}
		if e != nil || n != h.Size {
			return m, errors.New("archive member incomplete")
		}
		entries = append(entries, Entry{h.Name, n, hex.EncodeToString(hash.Sum(nil))})
	}
	// tar EOF is not the authenticated archive EOF. Force terminal frame check.
	if n, e := io.Copy(io.Discard, dec); e != nil || n != 0 || !dec.ended {
		return m, errors.New("archive missing final authentication")
	}
	if (m.Scope == "app_game" && !hashPattern.MatchString(m.RuntimeDigest)) || !gotManifest || !validManifest(m) || !reflect.DeepEqual(entries, m.Files) || !seen[DBPath] {
		return m, errors.New("manifest does not match archive")
	}
	if m.Scope == "app" {
		for _, v := range entries {
			if strings.HasPrefix(v.Path, "server-data/") {
				return m, errors.New("manifest scope mismatch")
			}
		}
	}
	history, e := sqlite(ctx, filepath.Join(tmp, DBPath), "")
	if e != nil || !reflect.DeepEqual(history, m.Schema) {
		return m, errors.New("database history mismatch")
	}
	if destination != "" {
		if e = WriteJSON(filepath.Join(tmp, manifestPath), m); e != nil {
			return m, e
		}
		if _, e = os.Lstat(destination); !os.IsNotExist(e) {
			return m, errors.New("restore target exists")
		}
		if e = os.Rename(tmp, destination); e != nil {
			return m, e
		}
		if e = syncDir(parent); e != nil {
			return m, e
		}
	}
	return m, nil
}
func OpenStore(data string) (string, error) {
	dir := filepath.Join(data, "state", "vault")
	return dir, privateDir(dir)
}
func Archive(dir, id string) (string, error) {
	if !ValidID(id) {
		return "", errors.New("invalid backup ID")
	}
	return filepath.Join(dir, id+".nvb"), nil
}
func SaveReceipt(dir string, r Receipt) error {
	if !ValidID(r.ID) {
		return errors.New("invalid receipt ID")
	}
	return WriteJSON(filepath.Join(dir, r.ID+".json"), r)
}
func Receipts(dir string) ([]Receipt, error) {
	ents, e := os.ReadDir(dir)
	if e != nil {
		return nil, e
	}
	var out []Receipt
	for _, f := range ents {
		if !strings.HasSuffix(f.Name(), ".json") {
			continue
		}
		id := strings.TrimSuffix(f.Name(), ".json")
		if !ValidID(id) {
			continue
		}
		var r Receipt
		if e = readJSON(filepath.Join(dir, f.Name()), &r); e != nil || r.ID != id {
			return nil, fmt.Errorf("invalid vault receipt")
		}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.After(out[j].Created) })
	return out, nil
}

// Include reversible trash and all encrypted objects in the hard 4 GiB quota.
func checkQuota(dir string, next int64) error {
	rows, e := os.ReadDir(dir)
	if e != nil {
		return e
	}
	var total int64
	for _, r := range rows {
		if strings.HasSuffix(r.Name(), ".nvb") || strings.HasSuffix(r.Name(), ".nvb.trash") {
			s, e := r.Info()
			if e != nil || !s.Mode().IsRegular() {
				return errors.New("unsafe vault object")
			}
			total += s.Size()
		}
	}
	if total+next+(32<<20) > 4<<30 {
		return errors.New("vault quota exceeded; purge eligible trash")
	}
	return nil
}

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (c contextReader) Read(p []byte) (int, error) {
	if e := c.ctx.Err(); e != nil {
		return 0, e
	}
	return c.r.Read(p)
}
