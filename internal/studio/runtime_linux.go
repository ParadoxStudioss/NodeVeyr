package studio

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const runtimeGroup = "[nodeveyr-studio]"
const runtimeMarker = ".nodeveyr-studio-managed"
const runtimeRetired = ".nodeveyr-studio-retired"
const runtimeManifest = ".nodeveyr-managed.json"

type runtimeFileIndex struct {
	Resource string            `json:"resource"`
	Files    map[string]string `json:"files"`
}

func ManagedResource(name string) bool {
	return segment.MatchString(name) && strings.HasPrefix(name, "studio_") && len(name) > len("studio_") && !strings.Contains(name, ".")
}
func (w *Workspace) ProductionPackage(name string) (Package, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	s, e := w.deploymentState()
	if e != nil {
		return Package{}, e
	}
	id := s.Targets["production"][name]
	if id == "" {
		return Package{}, nil
	}
	return w.loadPackage(id)
}

// A provider explicitly opts in to a single reserved resource. The runtime
// directory is derived from the installation root, not from a browser path.
// Core invokes this only while the game is stopped. On restart after a crash,
// the committed production pointer is the sole source of truth.
func MaterializeRuntime(data, name string, p Package) error {
	if !ManagedResource(name) || (p.Resource != "" && (p.Resource != name || len(p.Dependencies) != 0 || deployable(p) != nil)) {
		return ErrPath
	}
	game := filepath.Join(data, "server-data")
	resolved, e := filepath.EvalSymlinks(game)
	if e != nil || resolved != game {
		return ErrPath
	}
	base, e := os.Open(game)
	if e != nil {
		return e
	}
	defer base.Close()
	var st syscall.Stat_t
	if syscall.Fstat(int(base.Fd()), &st) != nil || st.Uid != uint32(os.Geteuid()) || st.Mode&0077 != 0 {
		return ErrPath
	}
	resources, e := privateDir(int(base.Fd()), "resources", false)
	if e != nil {
		return e
	}
	defer resources.Close()
	// Never shadow a resource outside our reserved group, including nested groups.
	var check func(*os.File, int) error
	check = func(d *os.File, depth int) error {
		if depth > 8 {
			return ErrLimit
		}
		rows, e := entries(d)
		if e != nil {
			return e
		}
		for _, r := range rows {
			n := r.Name()
			if depth == 0 && n == runtimeGroup {
				continue
			}
			if strings.EqualFold(n, name) {
				return errors.New("studio_resource_name_collision")
			}
			if strings.HasPrefix(n, "[") {
				if !r.IsDir() {
					return ErrPath
				}
				sub, e := privateDir(int(d.Fd()), n, false)
				if e != nil {
					return e
				}
				e = check(sub, depth+1)
				sub.Close()
				if e != nil {
					return e
				}
			}
		}
		return nil
	}
	if e = check(resources, 0); e != nil {
		return e
	}
	marker, e := readAt(base, runtimeMarker)
	if errors.Is(e, ErrMissing) {
		if _, e = os.Lstat(filepath.Join(game, "resources", runtimeGroup)); !os.IsNotExist(e) {
			return ErrConflict
		}
		if _, e = os.Lstat(filepath.Join(game, runtimeRetired)); !os.IsNotExist(e) {
			return ErrConflict
		}
		if e = atomicAt(base, runtimeMarker, []byte(name)); e != nil {
			return e
		}
	} else if e != nil || string(marker) != name {
		return ErrConflict
	}
	// Never discard out-of-band resource changes or resource-local data.
	// A sidecar moves atomically with the group and permits restart recovery.
	validate := func(parent *os.File, dir string) error {
		d, e := privateDir(int(parent.Fd()), dir, false)
		if errors.Is(e, syscall.ENOENT) {
			return nil
		}
		if e != nil {
			return e
		}
		defer d.Close()
		b, e := readPackageAt(d, runtimeManifest)
		if e != nil {
			return e
		}
		var idx runtimeFileIndex
		if e = json.Unmarshal(b, &idx); e != nil || idx.Resource != name || len(idx.Files) > 256 {
			return ErrConflict
		}
		rows, e := entries(d)
		if e != nil {
			return e
		}
		for _, r := range rows {
			if r.Name() == runtimeManifest && !r.IsDir() {
				continue
			}
			if r.Name() != name || !r.IsDir() || len(idx.Files) == 0 {
				return ErrConflict
			}
		}
		if len(idx.Files) == 0 {
			return nil
		}
		sub, e := privateDir(int(d.Fd()), name, false)
		if e != nil {
			return e
		}
		defer sub.Close()
		expected := map[string]string{}
		for k, v := range idx.Files {
			if _, e := parts(k); e != nil || !revisionRE.MatchString(v) {
				return ErrConflict
			}
			expected[k] = v
		}
		var walk func(*os.File, string, int) error
		walk = func(root *os.File, prefix string, depth int) error {
			if depth > 8 {
				return ErrLimit
			}
			rows, e := entries(root)
			if e != nil {
				return e
			}
			for _, r := range rows {
				path := prefix + r.Name()
				if r.IsDir() {
					known := false
					for k := range expected {
						if strings.HasPrefix(k, path+"/") {
							known = true
							break
						}
					}
					if !known {
						return ErrConflict
					}
					child, e := privateDir(int(root.Fd()), r.Name(), false)
					if e != nil {
						return e
					}
					e = walk(child, path+"/", depth+1)
					child.Close()
					if e != nil {
						return e
					}
				} else {
					want, ok := expected[path]
					if !ok {
						return ErrConflict
					}
					b, e := readAt(root, r.Name())
					if e != nil || digest(b) != want {
						return ErrConflict
					}
					delete(expected, path)
				}
			}
			return nil
		}
		if e = walk(sub, "", 0); e != nil {
			return e
		}
		if len(expected) > 0 {
			return ErrConflict
		}
		return nil
	}

	if e = validate(resources, runtimeGroup); e != nil {
		return e
	}
	if e = validate(base, runtimeRetired); e != nil {
		return e
	}
	// A previously retired group is safe to remove: committed package data is
	// retained independently, and no game child is executing during preparation.
	if e = os.RemoveAll(filepath.Join(game, runtimeRetired)); e != nil {
		return e
	}
	temp, e := os.MkdirTemp(game, ".nodeveyr-studio-new-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(temp)
	d, e := os.Open(temp)
	if e != nil {
		return e
	}
	if p.Resource != "" {
		sub, e := privateDir(int(d.Fd()), name, true)
		if e != nil {
			d.Close()
			return e
		}
		e = materialize(sub, p)
		sub.Close()
		if e != nil {
			d.Close()
			return e
		}
	}
	idx := runtimeFileIndex{Resource: name, Files: map[string]string{}}
	for _, f := range p.Files {
		idx.Files[f.Path] = f.Revision
	}
	record, e := json.Marshal(idx)
	if e == nil {
		e = atomicAt(d, runtimeManifest, record)
	}
	if e != nil {
		d.Close()
		return e
	}
	e = d.Sync()
	d.Close()
	if e != nil {
		return e
	}
	if e = syscall.Renameat(int(resources.Fd()), runtimeGroup, int(base.Fd()), runtimeRetired); e != nil && !errors.Is(e, syscall.ENOENT) {
		return e
	}
	if e = syscall.Renameat(int(base.Fd()), filepath.Base(temp), int(resources.Fd()), runtimeGroup); e != nil {
		_ = syscall.Renameat(int(base.Fd()), runtimeRetired, int(resources.Fd()), runtimeGroup)
		return e
	}
	if e = resources.Sync(); e != nil {
		return e
	}
	if e = base.Sync(); e != nil {
		return e
	}
	if e = os.RemoveAll(filepath.Join(game, runtimeRetired)); e != nil {
		return e
	}
	return base.Sync()
}
