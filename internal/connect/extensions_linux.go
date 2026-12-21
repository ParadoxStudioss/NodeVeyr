package connect

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

//go:embed worker.js
var worker string
var uuidRE = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
var versionRE = regexp.MustCompile(`^[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}$`)
var hashRE = regexp.MustCompile(`^[a-f0-9]{64}$`)

type Manifest struct {
	ID          string   `json:"id"`
	Version     string   `json:"version"`
	Publisher   string   `json:"publisher"`
	ABI         int      `json:"abi"`
	Permissions []string `json:"permissions"`
	SHA256      string   `json:"sha256"`
}
type Package struct {
	Manifest  Manifest `json:"manifest"`
	Module    string   `json:"module"`
	Signature string   `json:"signature"`
}
type CatalogEntry struct {
	Manifest Manifest `json:"manifest"`
	Revoked  bool     `json:"revoked"`
}
type Catalog struct {
	Version           int            `json:"version"`
	Sequence          uint64         `json:"sequence"`
	Expires           int64          `json:"expires"`
	Entries           []CatalogEntry `json:"entries"`
	RevokedPublishers []string       `json:"revokedPublishers"`
	Signature         string         `json:"signature"`
}
type Plugin struct {
	Current       Package  `json:"current"`
	Previous      *Package `json:"previous,omitempty"`
	Enabled       bool     `json:"enabled"`
	Quarantined   bool     `json:"quarantined"`
	State         int32    `json:"state"`
	PreviousState int32    `json:"previousState"`
	Runs          uint64   `json:"runs"`
	LastResult    string   `json:"lastResult"`
	LastRun       int64    `json:"lastRun"`
}

func rootKey(root string) ed25519.PublicKey {
	b, e := base64.RawURLEncoding.DecodeString(root)
	if e != nil || len(b) != ed25519.PublicKeySize {
		return nil
	}
	return b
}
func verifyRoot(root string, b []byte, sig string) bool {
	k := rootKey(root)
	x, e := base64.RawURLEncoding.DecodeString(sig)
	return k != nil && e == nil && ed25519.Verify(k, b, x)
}
func validManifest(m Manifest) bool {
	if !uuidRE.MatchString(m.ID) || !versionRE.MatchString(m.Version) || !nameRE.MatchString(m.Publisher) || m.ABI != 1 || !hashRE.MatchString(m.SHA256) || len(m.Permissions) > 1 {
		return false
	}
	return len(m.Permissions) == 0 || m.Permissions[0] == "health.player_count"
}
func ValidatePackage(p Package, root string) error {
	m := p.Manifest
	if !validManifest(m) || len(p.Module) > 350000 {
		return ErrDenied
	}
	b, e := base64.StdEncoding.DecodeString(p.Module)
	if e != nil || len(b) > 256<<10 || len(b) < 8 {
		return ErrDenied
	}
	h := sha256.Sum256(b)
	if hex.EncodeToString(h[:]) != m.SHA256 {
		return ErrDenied
	}
	v, _ := json.Marshal(m)
	if !verifyRoot(root, v, p.Signature) {
		return ErrDenied
	}
	return nil
}
func catalogBytes(c Catalog) []byte { c.Signature = ""; b, _ := json.Marshal(c); return b }
func (s *Store) Catalog(c Catalog, root string, now time.Time, allow func() bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c.Version != 1 || c.Sequence == 0 || c.Expires <= now.Unix() || c.Expires > now.Unix()+86400*7 || len(c.Entries) > 128 || len(c.RevokedPublishers) > 128 || !verifyRoot(root, catalogBytes(c), c.Signature) || !allow() {
		return ErrDenied
	}
	v := s.copy()
	if v.Catalog != nil && c.Sequence <= v.Catalog.Sequence {
		return ErrDenied
	}
	seen := map[string]bool{}
	for _, publisher := range c.RevokedPublishers {
		if !nameRE.MatchString(publisher) || seen[publisher] {
			return ErrDenied
		}
		seen[publisher] = true
	}
	seen = map[string]bool{}
	for _, e := range c.Entries {
		k := e.Manifest.ID + ":" + e.Manifest.Version
		if !validManifest(e.Manifest) || seen[k] {
			return ErrDenied
		}
		seen[k] = true
	}
	v.Catalog = &c
	v.CatalogDigest = digest(string(catalogBytes(c)))
	for i := range v.Plugins {
		if !catalogAllows(v.Catalog, v.Plugins[i].Current.Manifest, root, now) {
			v.Plugins[i].Enabled = false
			v.Plugins[i].Quarantined = true
			v.Plugins[i].LastResult = "catalog_revoked_or_missing"
		}
	}
	audit(&v, "catalog.refresh", v.CatalogDigest, now)
	return s.save(v)
}
func catalogAllows(c *Catalog, m Manifest, root string, now time.Time) bool {
	if c == nil || now.Unix() >= c.Expires || !verifyRoot(root, catalogBytes(*c), c.Signature) {
		return false
	}
	for _, publisher := range c.RevokedPublishers {
		if publisher == m.Publisher {
			return false
		}
	}
	for _, e := range c.Entries {
		a, _ := json.Marshal(e.Manifest)
		b, _ := json.Marshal(m)
		if bytes.Equal(a, b) && !e.Revoked {
			return true
		}
	}
	return false
}
func (s *Store) Install(ctx context.Context, p Package, root string, approved []string, now time.Time, allow func() bool) error {
	if ValidatePackage(p, root) != nil || strings.Join(p.Manifest.Permissions, ",") != strings.Join(approved, ",") || !allow() {
		return ErrDenied
	}
	if _, e := runWorker(ctx, p, 0, nil, true); e != nil {
		return e
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !allow() || !catalogAllows(s.state.Catalog, p.Manifest, root, now) || s.running[p.Manifest.ID] {
		return ErrDenied
	}
	v := s.copy()
	for i := range v.Plugins {
		old := &v.Plugins[i]
		if old.Current.Manifest.ID == p.Manifest.ID {
			if old.Current.Manifest.SHA256 == p.Manifest.SHA256 || old.Current.Manifest.Version == p.Manifest.Version {
				return ErrDenied
			}
			prev := old.Current
			old.Previous = &prev
			old.PreviousState = old.State
			old.Current = p
			old.Enabled = false
			old.Quarantined = false
			old.LastResult = "update_reviewed"
			audit(&v, "extension.update", p.Manifest.ID, now)
			return s.save(v)
		}
	}
	if len(v.Plugins) >= 8 {
		return ErrDenied
	}
	v.Plugins = append(v.Plugins, Plugin{Current: p, LastResult: "installed_disabled"})
	audit(&v, "extension.install", p.Manifest.ID, now)
	return s.save(v)
}
func (s *Store) PluginAction(id, action, root string, now time.Time, allow func() bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !allow() || s.running[id] && action != "disable" {
		return ErrDenied
	}
	v := s.copy()
	for i := range v.Plugins {
		p := &v.Plugins[i]
		if p.Current.Manifest.ID != id {
			continue
		}
		switch action {
		case "enable":
			if p.Quarantined || ValidatePackage(p.Current, root) != nil || !catalogAllows(v.Catalog, p.Current.Manifest, root, now) {
				return ErrDenied
			}
			p.Enabled = true
		case "disable":
			p.Enabled = false
		case "rollback":
			if p.Previous == nil || ValidatePackage(*p.Previous, root) != nil || !catalogAllows(v.Catalog, p.Previous.Manifest, root, now) {
				return ErrDenied
			}
			p.Current = *p.Previous
			p.State = p.PreviousState
			p.Previous = nil
			p.Enabled = false
			p.Quarantined = false
		case "remove":
			v.Plugins = append(v.Plugins[:i], v.Plugins[i+1:]...)
		default:
			return ErrDenied
		}
		audit(&v, "extension."+action, id, now)
		return s.save(v)
	}
	return ErrDenied
}
func (s *Store) Run(ctx context.Context, id, root string, players *int, now time.Time, allow func() bool) (int32, error) {
	s.mu.Lock()
	var p Plugin
	found := false
	for _, x := range s.state.Plugins {
		if x.Current.Manifest.ID == id {
			p = x
			found = true
			break
		}
	}
	if !found || !allow() || !p.Enabled || p.Quarantined || s.running[id] || len(s.running) >= 2 || now.Unix()-p.LastRun < 5 || ValidatePackage(p.Current, root) != nil || !catalogAllows(s.state.Catalog, p.Current.Manifest, root, now) {
		s.mu.Unlock()
		return 0, ErrDenied
	}
	s.running[id] = true
	s.mu.Unlock()
	result, e := runWorker(ctx, p.Current, p.State, players, false)
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.running, id)
	v := s.copy()
	for i := range v.Plugins {
		x := &v.Plugins[i]
		if x.Current.Manifest.ID != id || x.Current.Manifest.SHA256 != p.Current.Manifest.SHA256 {
			continue
		}
		x.Runs++
		x.LastRun = now.Unix()
		if e != nil {
			x.Enabled = false
			x.Quarantined = true
			x.LastResult = "worker_failed"
		} else if !allow() || !x.Enabled || !catalogAllows(v.Catalog, x.Current.Manifest, root, time.Now()) {
			x.LastResult = "revoked_during_run"
			e = ErrDenied
		} else {
			x.State = result
			x.LastResult = "completed"
		}
		audit(&v, "extension.run", id, now)
		if se := s.save(v); se != nil {
			return 0, se
		}
		return result, e
	}
	return 0, ErrDenied
}

type workerInput struct {
	Module      string   `json:"module"`
	State       int32    `json:"state"`
	Players     *int     `json:"players"`
	Permissions []string `json:"permissions"`
	Validate    bool     `json:"validate"`
}

var workerSlots = make(chan struct{}, 2)

func runWorker(parent context.Context, p Package, state int32, players *int, validate bool) (int32, error) {
	select {
	case workerSlots <- struct{}{}:
		defer func() { <-workerSlots }()
	default:
		return 0, ErrDenied
	}
	ctx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()
	b, _ := json.Marshal(workerInput{p.Module, state, players, p.Manifest.Permissions, validate})
	cmd := exec.CommandContext(ctx, "node", "--max-old-space-size=32", "--wasm-max-mem-pages=64", "--wasm-max-table-size=1024", "--wasm-max-module-size=262144", "--wasm-max-code-space-size-mb=16", "--wasm-num-compilation-tasks=1", "--no-warnings", "-e", worker)
	cmd.Env = []string{"PATH=" + osPath(), "LANG=C", "TZ=UTC"}
	cmd.Stdin = bytes.NewReader(b)
	out := &limitedBuffer{}
	cmd.Stdout = out
	cmd.Stderr = io.Discard
	if e := cmd.Run(); e != nil {
		return 0, fmt.Errorf("extension worker refused or timed out")
	}
	var v struct {
		Result int32 `json:"result"`
	}
	if json.Unmarshal(out.Bytes(), &v) != nil {
		return 0, ErrDenied
	}
	return v.Result, nil
}
func osPath() string { return os.Getenv("PATH") }

type limitedBuffer struct{ bytes.Buffer }

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.Len()+len(p) > 1024 {
		return 0, ErrDenied
	}
	return b.Buffer.Write(p)
}

// A separately approved self-hosted catalog endpoint is optional. Its signature
// is still checked against the independently configured root at import.
func FetchCatalog(ctx context.Context, client *http.Client, approved string) (Catalog, error) {
	if !ApprovedURL(approved) {
		return Catalog{}, ErrDenied
	}
	r, e := http.NewRequestWithContext(ctx, "GET", approved, nil)
	if e != nil {
		return Catalog{}, ErrDenied
	}
	res, e := client.Do(r)
	if e != nil {
		return Catalog{}, ErrDenied
	}
	defer res.Body.Close()
	b, e := io.ReadAll(io.LimitReader(res.Body, 512<<10+1))
	var c Catalog
	if e != nil || len(b) > 512<<10 || res.StatusCode != 200 || json.Unmarshal(b, &c) != nil {
		return Catalog{}, ErrDenied
	}
	return c, nil
}

// A catalog entry can be retrieved by its exact signed digest from the approved
// package origin. No arbitrary URL or browser-supplied destination is accepted.
func (s *Store) FetchInstall(ctx context.Context, client *http.Client, origin, id, version, hash, root string, permissions []string, now time.Time, allow func() bool) error {
	if !ApprovedOrigin(origin) || !uuidRE.MatchString(id) || !versionRE.MatchString(version) || !hashRE.MatchString(hash) || !allow() {
		return ErrDenied
	}
	s.mu.Lock()
	var m Manifest
	found := false
	if s.state.Catalog != nil {
		for _, entry := range s.state.Catalog.Entries {
			v := entry.Manifest
			if v.ID == id && v.Version == version && v.SHA256 == hash && catalogAllows(s.state.Catalog, v, root, now) {
				m = v
				found = true
				break
			}
		}
	}
	s.mu.Unlock()
	if !found || strings.Join(m.Permissions, ",") != strings.Join(permissions, ",") {
		return ErrDenied
	}
	url := strings.TrimSuffix(origin, "/") + "/packages/" + hash + ".json"
	r, e := http.NewRequestWithContext(ctx, "GET", url, nil)
	if e != nil {
		return ErrDenied
	}
	res, e := client.Do(r)
	if e != nil {
		return ErrDenied
	}
	defer res.Body.Close()
	b, e := io.ReadAll(io.LimitReader(res.Body, (512<<10)+1))
	var p Package
	if e != nil || len(b) > 512<<10 || res.StatusCode != 200 || json.Unmarshal(b, &p) != nil {
		return ErrDenied
	}
	a, _ := json.Marshal(m)
	b, _ = json.Marshal(p.Manifest)
	if !bytes.Equal(a, b) {
		return ErrDenied
	}
	return s.Install(ctx, p, root, permissions, now, allow)
}
