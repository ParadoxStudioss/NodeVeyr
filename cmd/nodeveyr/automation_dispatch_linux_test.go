package main

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"nodeveyr.local/core/internal/intelligence"
	"nodeveyr.local/core/internal/studio"
	"nodeveyr.local/core/internal/updater"
	"nodeveyr.local/core/internal/vault"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

type automationGuardFixture struct {
	allow bool
	calls []map[string]any
}

func (g *automationGuardFixture) CanCommitIntelligence(context.Context, string, bool) (bool, error) {
	return g.allow, nil
}
func (g *automationGuardFixture) CanCommitVault(context.Context, string) (bool, error) {
	return g.allow, nil
}
func (g *automationGuardFixture) CanCommitStudio(context.Context, string) (bool, error) {
	return g.allow, nil
}
func (g *automationGuardFixture) CanCommitObservability(context.Context, string) (bool, error) {
	return g.allow, nil
}
func (g *automationGuardFixture) GameLicense(context.Context) ([]byte, error) { return nil, nil }
func (g *automationGuardFixture) admit(_ context.Context, _ string, r io.Reader) (int, string, error) {
	var b map[string]any
	if e := json.NewDecoder(r).Decode(&b); e != nil {
		return 400, "invalid", e
	}
	g.calls = append(g.calls, b)
	if !g.allow {
		return 403, "denied", nil
	}
	return 204, "", nil
}
func (g *automationGuardFixture) AdmitVault(c context.Context, s string, r io.Reader) (int, string, error) {
	return g.admit(c, s, r)
}
func (g *automationGuardFixture) AdmitStudio(c context.Context, s string, r io.Reader) (int, string, error) {
	return g.admit(c, s, r)
}
func (g *automationGuardFixture) AdmitRuntimeEffect(c context.Context, s string, r io.Reader) (int, string, error) {
	return g.admit(c, s, r)
}
func approvedDispatchFixture(t *testing.T, m *updateManager, action intelligence.Action) intelligence.Run {
	t.Helper()
	root := t.TempDir()
	s, e := intelligence.OpenStore(root)
	if e != nil {
		t.Fatal(e)
	}
	m.automation, e = intelligence.OpenAutomationStore(s)
	if e != nil {
		t.Fatal(e)
	}
	w := intelligence.Workflow{Version: 1, Name: "Domain fixture", Trigger: intelligence.Trigger{Kind: "interval", IntervalMinutes: 5}, CooldownSeconds: 300, DailyBudget: 2, Entry: "action", Nodes: []intelligence.Node{{ID: "action", Kind: "action", Action: &action}}}
	now := time.Now()
	r := intelligence.Report{State: "observed"}
	yes := func() bool { return true }
	v, e := m.automation.Save(1, "", w, true, now.Add(-6*time.Minute), r, yes)
	if e != nil {
		t.Fatal(e)
	}
	_, e = m.automation.Resume(v.Revision, now.Add(-6*time.Minute), r, yes)
	if e != nil {
		t.Fatal(e)
	}
	v, e = m.automation.Tick(now, r, func(intelligence.Action) (bool, string) { return true, "" })
	if e != nil || len(v.Runs) != 1 {
		t.Fatal(v, e)
	}
	run := v.Runs[0]
	run, e = m.automation.Approve(run.ID, run.Revision, run.Preview, vault.NewID(), now, yes)
	if e != nil {
		t.Fatal(e)
	}
	return run
}
func executeDomainFixture(t *testing.T, m *updateManager, r intelligence.Run, g *automationGuardFixture) intelligence.Run {
	t.Helper()
	e := m.automation.Execute(context.Background(), r.ID, func(intelligence.Run, intelligence.Policy) bool { return true }, func(c context.Context, s intelligence.StepReceipt, f func() bool) intelligence.Outcome {
		return m.automationDispatch(c, g, nil, "fixture", r.ID, s, f)
	})
	if e != nil {
		t.Fatal(e)
	}
	v, e := m.automation.Read()
	if e != nil {
		t.Fatal(e)
	}
	return v.Runs[0]
}
func TestAutomationActualStudioDispatch(t *testing.T) {
	w, e := studio.Open(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer w.Close()
	var b bytes.Buffer
	z := tar.NewWriter(&b)
	for n, s := range map[string]string{"fxmanifest.lua": "fx_version 'cerulean'\ngame 'gta5'\nserver_script 'main.lua'\n", "main.lua": "print('fixture')"} {
		if e := z.WriteHeader(&tar.Header{Name: n, Mode: 0600, Size: int64(len(s)), Typeflag: tar.TypeReg}); e != nil {
			t.Fatal(e)
		}
		if _, e := io.WriteString(z, s); e != nil {
			t.Fatal(e)
		}
	}
	if e = z.Close(); e != nil {
		t.Fatal(e)
	}
	pkg, e := w.Intake("sample", "", b.Bytes())
	if e != nil {
		t.Fatal(e)
	}
	plan, e := w.Plan("development", "sample", pkg.Digest, false)
	if e != nil {
		t.Fatal(e)
	}
	m := &updateManager{studio: w}
	run := approvedDispatchFixture(t, m, intelligence.Action{Kind: "studio.promote", Environment: "development", Resource: "sample", Candidate: pkg.Digest, Plan: plan.ID})
	g := &automationGuardFixture{allow: true}
	run = executeDomainFixture(t, m, run, g)
	if run.State != "completed" || len(g.calls) != 1 || g.calls[0]["action"] != "deployment-apply" || !m.automationReceipt(nil, run.Steps[0]) {
		t.Fatal(run, g.calls)
	}
	st, e := w.DeploymentState()
	if e != nil || st.Targets["development"]["sample"] != pkg.Digest {
		t.Fatal(st, e)
	}
}
func TestAutomationActualVaultDispatch(t *testing.T) {
	root := t.TempDir()
	db := filepath.Join(root, vault.DBPath)
	if e := os.MkdirAll(filepath.Dir(db), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.MkdirAll(filepath.Join(root, "state"), 0700); e != nil {
		t.Fatal(e)
	}
	script := `const {DatabaseSync}=require('node:sqlite');const d=new DatabaseSync(process.argv[1]);d.exec("CREATE TABLE app_migrations(version INTEGER,digest TEXT);INSERT INTO app_migrations VALUES(1,'"+'a'.repeat(64)+"');CREATE TABLE fixture(id INTEGER);INSERT INTO fixture VALUES(1)");d.close()`
	if b, e := exec.Command("node", "-e", script, db).CombinedOutput(); e != nil {
		t.Fatal(string(b), e)
	}
	if e := os.Chmod(db, 0600); e != nil {
		t.Fatal(e)
	}
	dir, e := vault.OpenStore(root)
	if e != nil {
		t.Fatal(e)
	}
	keyFile := filepath.Join(t.TempDir(), "fixture.key")
	key := bytes.Repeat([]byte{7}, 32)
	if e = os.WriteFile(keyFile, key, 0600); e != nil {
		t.Fatal(e)
	}
	st, e := updater.NewStore(root, root, "1.0.0")
	if e != nil {
		t.Fatal(e)
	}
	m := &updateManager{store: st}
	m.vault = &vaultManager{updates: m, data: root, dir: dir, instance: vault.NewID(), keyPath: keyFile, ready: true}
	r := approvedDispatchFixture(t, m, intelligence.Action{Kind: "vault.backup", Scope: "app"})
	g := &automationGuardFixture{allow: true}
	r = executeDomainFixture(t, m, r, g)
	if r.State != "completed" || len(g.calls) != 1 || g.calls[0]["action"] != "create" || !m.automationReceipt(nil, r.Steps[0]) {
		t.Fatal(r, g.calls)
	}
	manifest, e := vault.VerifyReceipt(context.Background(), dir, r.Steps[0].OperationID, key)
	if e != nil || manifest.Scope != "app" || len(manifest.Files) != 1 {
		t.Fatal(manifest, e)
	}
}
