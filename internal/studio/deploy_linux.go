package studio

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

// Each environment points to immutable, materialized resource content. The
// whole pointer set and receipt history commit in one durable rename. No live
// game files or third-party scripts are touched by this isolated pipeline.
var environments = []string{"development", "staging", "production"}

const maxDeploymentHistory = 128

type DeploymentReceipt struct {
	OperationID string    `json:"operationId,omitempty"`
	Environment string    `json:"environment"`
	Resource    string    `json:"resource"`
	Before      string    `json:"before"`
	After       string    `json:"after"`
	Plan        string    `json:"plan"`
	Backup      string    `json:"backup,omitempty"`
	State       string    `json:"state"`
	Live        bool      `json:"live"`
	At          time.Time `json:"at"`
}
type DeploymentState struct {
	Revision uint64                       `json:"revision"`
	Targets  map[string]map[string]string `json:"targets"`
	History  []DeploymentReceipt          `json:"history"`
}
type DeploymentPlan struct {
	Environment  string   `json:"environment"`
	Resource     string   `json:"resource"`
	Candidate    string   `json:"candidate"`
	Base         string   `json:"base"`
	Revision     uint64   `json:"revision"`
	Rollback     bool     `json:"rollback"`
	Dependencies []string `json:"dependencies"`
	RestartOrder []string `json:"restartOrder"`
	Notice       string   `json:"notice"`
	Checks       []string `json:"checks"`
	ID           string   `json:"id"`
}

func (w *Workspace) loadPackage(id string) (Package, error) {
	var p Package
	if !revisionRE.MatchString(id) {
		return p, ErrPath
	}
	b, e := readPackageAt(w.packages, id)
	if e != nil {
		return p, e
	}
	if digest(b) != id {
		return p, ErrConflict
	}
	e = json.Unmarshal(b, &p)
	return p, e
}
func (w *Workspace) deploymentState() (DeploymentState, error) {
	s := DeploymentState{Targets: map[string]map[string]string{}, History: []DeploymentReceipt{}}
	for _, v := range environments {
		s.Targets[v] = map[string]string{}
	}
	b, e := readPackageAt(w.deployments, "state.json")
	if errors.Is(e, ErrMissing) {
		return s, nil
	}
	if e != nil {
		return s, e
	}
	if e = json.Unmarshal(b, &s); e != nil {
		return s, e
	}
	if len(s.Targets) != 3 || len(s.History) > maxDeploymentHistory {
		return s, ErrPath
	}
	for _, v := range environments {
		if s.Targets[v] == nil || len(s.Targets[v]) > maxPackages {
			return s, ErrPath
		}
		for name, id := range s.Targets[v] {
			if !segment.MatchString(name) || !revisionRE.MatchString(id) {
				return s, ErrPath
			}
		}
	}
	return s, nil
}
func (w *Workspace) DeploymentState() (DeploymentState, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.deploymentState()
}
func environmentIndex(name string) int {
	for i, v := range environments {
		if v == name {
			return i
		}
	}
	return -1
}
func deployable(p Package) error {
	// This first pipeline cannot safely reverse external schema mutations. Refuse
	// SQL and manifest constructs which the static validator cannot resolve.
	for _, f := range p.Files {
		if strings.HasSuffix(strings.ToLower(f.Path), ".sql") {
			return errors.New("database_migration_requires_separate_review")
		}
		if f.Path == "fxmanifest.lua" && (strings.Contains(f.Content, "dependencies") || strings.Contains(f.Content, "dependency(") || strings.Contains(f.Content, "dependency (") || strings.Contains(f.Content, "@")) {
			return errors.New("unresolved_manifest_dependencies")
		}
	}
	return nil
}
func (w *Workspace) deploymentPlan(s DeploymentState, env, resource, candidate string, rollback bool, live ...bool) (DeploymentPlan, error) {
	p := DeploymentPlan{Environment: env, Resource: resource, Candidate: candidate, Rollback: rollback, Revision: s.Revision, Dependencies: []string{}, RestartOrder: []string{}, Checks: []string{"immutable digest", "static dependencies", "isolated materialization", "base revision"}, Notice: "Isolated target only. Live FXServer is not restarted."}
	if len(live) == 1 && live[0] {
		p.Notice = "Provider-managed live resource: empty-server drain, game restart, Bridge readiness, and Vault backup required."
		p.Checks = append(p.Checks, "fresh Bridge resource readiness", "confirmed empty admission drain")
	}
	idx := environmentIndex(env)
	if idx < 0 || !segment.MatchString(resource) || strings.Contains(resource, ".") {
		return p, ErrPath
	}
	target := s.Targets[env]
	p.Base = target[resource]
	if candidate == p.Base {
		return p, ErrConflict
	}
	if rollback {
		found := false
		for i := len(s.History) - 1; i >= 0; i-- {
			r := s.History[i]
			if r.Environment == env && r.Resource == resource && r.State == "committed" {
				found = r.After == p.Base && r.Before == candidate
				break
			}
		}
		if !found {
			return p, ErrConflict
		}
	} else if idx > 0 && s.Targets[environments[idx-1]][resource] != candidate {
		return p, errors.New("previous_environment_not_approved")
	}
	if candidate != "" {
		pkg, e := w.loadPackage(candidate)
		if e != nil {
			return p, e
		}
		if pkg.Resource != resource {
			return p, ErrConflict
		}
		if e = deployable(pkg); e != nil {
			return p, e
		}
		if len(live) == 1 && live[0] && (!ManagedResource(resource) || len(pkg.Dependencies) > 0) {
			return p, errors.New("live_target_requires_independent_managed_resource")
		}
		p.Dependencies = append(p.Dependencies, pkg.Dependencies...)
		for _, dep := range pkg.Dependencies {
			if dep == resource || target[dep] == "" {
				return p, fmt.Errorf("unresolved_dependency")
			}
			dp, e := w.loadPackage(target[dep])
			if e != nil || dp.Resource != dep {
				return p, ErrConflict
			}
		}
	} else if !rollback {
		return p, ErrPath
	}
	// Do not remove or change a dependency while dependent resources are installed;
	// their compatibility cannot be established from a Lua declaration alone.
	for name, id := range target {
		if name == resource {
			continue
		}
		other, e := w.loadPackage(id)
		if e != nil {
			return p, e
		}
		for _, dep := range other.Dependencies {
			if dep == resource {
				return p, errors.New("dependent_resource_requires_coordinated_plan")
			}
		}
	}
	p.RestartOrder = append(p.RestartOrder, resource)
	b, _ := json.Marshal(p)
	p.ID = digest(b)
	return p, nil
}
func (w *Workspace) Plan(env, resource, candidate string, rollback bool, live ...bool) (DeploymentPlan, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	s, e := w.deploymentState()
	if e != nil {
		return DeploymentPlan{}, e
	}
	return w.deploymentPlan(s, env, resource, candidate, rollback, live...)
}
func materialize(dir *os.File, p Package) error {
	for _, f := range p.Files {
		parts, e := parts(f.Path)
		if e != nil {
			return e
		}
		parent, e := privateDir(int(dir.Fd()), ".", false)
		if e != nil {
			return e
		}
		for _, n := range parts[:len(parts)-1] {
			next, err := privateDir(int(parent.Fd()), n, true)
			parent.Close()
			if err != nil {
				return err
			}
			parent = next
		}
		name := parts[len(parts)-1]
		b := []byte(f.Content)
		if digest(b) != f.Revision {
			parent.Close()
			return ErrConflict
		}
		old, e := readAt(parent, name)
		if errors.Is(e, ErrMissing) {
			e = atomicAt(parent, name, b)
		} else if e == nil && digest(old) != f.Revision {
			e = ErrConflict
		}
		if e == nil {
			old, e = readAt(parent, name)
			if e == nil && digest(old) != f.Revision {
				e = ErrConflict
			}
		}
		parent.Close()
		if e != nil {
			return e
		}
	}
	// Reject additional files or symlinks in a reused immutable directory.
	expected := map[string]bool{}
	for _, f := range p.Files {
		expected[f.Path] = true
	}
	var walk func(*os.File, string) error
	walk = func(d *os.File, prefix string) error {
		rows, e := entries(d)
		if e != nil {
			return e
		}
		for _, r := range rows {
			n := prefix + r.Name()
			if r.IsDir() {
				sub, e := privateDir(int(d.Fd()), r.Name(), false)
				if e != nil {
					return e
				}
				e = walk(sub, n+"/")
				sub.Close()
				if e != nil {
					return e
				}
			} else {
				if !expected[n] {
					return ErrConflict
				}
				delete(expected, n)
			}
		}
		return nil
	}
	if e := walk(dir, ""); e != nil {
		return e
	}
	if len(expected) > 0 {
		return ErrConflict
	}
	return dir.Sync()
}

// Apply checks the exact preview again under the workspace lock. A health or
// backup failure never switches the installed pointer. Backup and health hooks
// are trusted internal callbacks, not request-supplied scripts.
func (w *Workspace) Apply(ctx context.Context, env, resource, candidate, planID string, rollback bool, backup func(context.Context) (string, error), health func(context.Context, Package) error, activate ...func(context.Context, Package, func() error) error) (DeploymentReceipt, error) {
	return w.ApplyWithOperation(ctx, env, resource, candidate, planID, rollback, "", backup, health, activate...)
}

// ApplyWithOperation binds the automation receipt to the exact admitted operation.
func (w *Workspace) ApplyWithOperation(ctx context.Context, env, resource, candidate, planID string, rollback bool, operationID string, backup func(context.Context) (string, error), health func(context.Context, Package) error, activate ...func(context.Context, Package, func() error) error) (DeploymentReceipt, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	s, e := w.deploymentState()
	if e != nil {
		return DeploymentReceipt{}, e
	}
	p, e := w.deploymentPlan(s, env, resource, candidate, rollback, len(activate) == 1)
	if e != nil || p.ID != planID {
		if e == nil {
			e = ErrConflict
		}
		return DeploymentReceipt{}, e
	}
	r := DeploymentReceipt{OperationID: operationID, Environment: env, Resource: resource, Before: p.Base, After: candidate, Plan: p.ID, State: "failed", At: time.Now().UTC()}
	save := func() error {
		s.Revision++
		s.History = append(s.History, r)
		if len(s.History) > maxDeploymentHistory {
			s.History = s.History[len(s.History)-maxDeploymentHistory:]
		}
		b, e := json.Marshal(s)
		if e != nil {
			return e
		}
		return atomicAt(w.deployments, "state.json", b)
	}
	fail := func(err error) (DeploymentReceipt, error) {
		if se := save(); se != nil {
			return r, errors.Join(err, se)
		}
		return r, err
	}
	if ctx.Err() != nil {
		return fail(ctx.Err())
	}
	if env == "production" {
		if backup == nil {
			return fail(errors.New("vault_backup_required"))
		}
		r.Backup, e = backup(ctx)
		if e != nil || r.Backup == "" {
			return fail(errors.New("vault_backup_failed"))
		}
	}
	var pkg Package
	if candidate != "" {
		pkg, e = w.loadPackage(candidate)
		if e != nil {
			return fail(e)
		}
		d, e := privateDir(int(w.artifacts.Fd()), candidate, true)
		if e != nil {
			return fail(e)
		}
		e = materialize(d, pkg)
		d.Close()
		if e != nil {
			return fail(e)
		}
	}
	if health != nil {
		if e = health(ctx, pkg); e != nil {
			return fail(e)
		}
	}
	if ctx.Err() != nil {
		return fail(ctx.Err())
	}
	committed := false
	commit := func() error {
		if committed {
			return ErrConflict
		}
		if candidate == "" {
			delete(s.Targets[env], resource)
		} else {
			s.Targets[env][resource] = candidate
		}
		r.State = "committed"
		r.Live = len(activate) == 1
		if e := save(); e != nil {
			return e
		}
		committed = true
		return nil
	}
	if len(activate) == 1 {
		if e = activate[0](ctx, pkg, commit); e != nil {
			if committed {
				return r, e
			}
			disk, de := w.deploymentState()
			if de != nil {
				return r, errors.Join(e, de)
			}
			// Never claim a rollback if a filesystem commit is ambiguous.
			if disk.Targets[env][resource] != p.Base {
				return r, errors.Join(e, errors.New("deployment_commit_outcome_unknown"))
			}
			s = disk
			r.State = "failed"
			r.Live = false
			return fail(e)
		}
		if !committed {
			return r, errors.New("activation_did_not_commit")
		}
		return r, nil
	}
	if e = commit(); e != nil {
		return r, e
	}
	return r, nil
}
