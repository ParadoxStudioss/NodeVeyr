package studio

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const simpleManifest = "fx_version 'cerulean'\ngame 'gta5'\nserver_script 'main.lua'\n"

func packageFixture(t *testing.T, w *Workspace, name, content string) PackageView {
	t.Helper()
	v, e := w.Intake(name, "", archive(t, map[string]string{"fxmanifest.lua": simpleManifest, "main.lua": content}, false))
	if e != nil {
		t.Fatal(e)
	}
	return v
}
func TestDeploymentPipeline(t *testing.T) {
	root := t.TempDir()
	w, e := Open(root)
	if e != nil {
		t.Fatal(e)
	}
	defer w.Close()
	a := packageFixture(t, w, "sample", "print('a')")
	b := packageFixture(t, w, "sample", "print('b')")
	ctx := context.Background()
	backup := func(context.Context) (string, error) { return "fixture-backup", nil }
	apply := func(env, id string, rollback bool, health func(context.Context, Package) error) {
		t.Helper()
		p, e := w.Plan(env, "sample", id, rollback)
		if e != nil {
			t.Fatal(e)
		}
		r, e := w.Apply(ctx, env, "sample", id, p.ID, rollback, backup, health)
		if e != nil || r.State != "committed" {
			t.Fatal(r, e)
		}
	}
	if _, e = w.Plan("production", "sample", a.Digest, false); e == nil {
		t.Fatal("skip accepted")
	}
	apply("development", a.Digest, false, nil)
	apply("staging", a.Digest, false, nil)
	apply("production", a.Digest, false, nil)
	if got, e := os.ReadFile(filepath.Join(root, "studio/artifacts", a.Digest, "main.lua")); e != nil || string(got) != "print('a')" {
		t.Fatal(string(got), e)
	}
	stale, _ := w.Plan("development", "sample", b.Digest, false)
	apply("development", b.Digest, false, nil)
	if _, e = w.Apply(ctx, "development", "sample", b.Digest, stale.ID, false, backup, nil); e == nil {
		t.Fatal("stale plan accepted")
	}
	apply("staging", b.Digest, false, nil)
	p, e := w.Plan("production", "sample", b.Digest, false)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = w.Apply(ctx, "production", "sample", b.Digest, p.ID, false, backup, func(context.Context, Package) error { return errors.New("fixture unhealthy") }); e == nil {
		t.Fatal("bad health accepted")
	}
	state, _ := w.DeploymentState()
	if state.Targets["production"]["sample"] != a.Digest {
		t.Fatal(state)
	}
	apply("production", b.Digest, false, nil)
	apply("production", a.Digest, true, nil)
	state, _ = w.DeploymentState()
	if state.Targets["production"]["sample"] != a.Digest || len(state.History) != 8 {
		t.Fatal(state)
	}
	w2, e := Open(root)
	if e != nil {
		t.Fatal(e)
	}
	defer w2.Close()
	persisted, e := w2.DeploymentState()
	if e != nil || persisted.Revision != state.Revision {
		t.Fatal(persisted, e)
	}
}
func TestPromotionRefusesUnresolvedDependenciesAndSQL(t *testing.T) {
	w, e := Open(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer w.Close()
	for _, files := range []map[string]string{{"fxmanifest.lua": fixtureManifest}, {"fxmanifest.lua": simpleManifest, "migration.sql": "DROP TABLE fixture"}} {
		p, e := w.Intake("sample", "", archive(t, files, false))
		if e != nil {
			t.Fatal(e)
		}
		if _, e = w.Plan("development", "sample", p.Digest, false); e == nil {
			t.Fatal("unsafe plan accepted")
		}
	}
}
func TestManagedRuntimeMaterialization(t *testing.T) {
	root := t.TempDir()
	if e := os.MkdirAll(filepath.Join(root, "server-data/resources"), 0700); e != nil {
		t.Fatal(e)
	}
	w, e := Open(root)
	if e != nil {
		t.Fatal(e)
	}
	defer w.Close()
	v := packageFixture(t, w, "studio_fixture", "print('a')")
	p, e := w.loadPackage(v.Digest)
	if e != nil {
		t.Fatal(e)
	}
	if e = MaterializeRuntime(root, "studio_fixture", p); e != nil {
		t.Fatal(e)
	}
	file := filepath.Join(root, "server-data/resources", runtimeGroup, "studio_fixture/main.lua")
	if b, e := os.ReadFile(file); e != nil || string(b) != "print('a')" {
		t.Fatal(string(b), e)
	}
	v = packageFixture(t, w, "studio_fixture", "print('b')")
	p, _ = w.loadPackage(v.Digest)
	if e = MaterializeRuntime(root, "studio_fixture", p); e != nil {
		t.Fatal(e)
	}
	if b, e := os.ReadFile(file); e != nil || string(b) != "print('b')" {
		t.Fatal(string(b), e)
	}
	if e = os.WriteFile(file, []byte("out-of-band user data"), 0600); e != nil {
		t.Fatal(e)
	}
	if e = MaterializeRuntime(root, "studio_fixture", p); e == nil {
		t.Fatal("drift overwritten")
	}
	if b, e := os.ReadFile(file); e != nil || string(b) != "out-of-band user data" {
		t.Fatal(string(b), e)
	}
	if e = os.WriteFile(file, []byte("print('b')"), 0600); e != nil {
		t.Fatal(e)
	}
	if e = MaterializeRuntime(root, "studio_fixture", Package{}); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(file); !os.IsNotExist(e) {
		t.Fatal(e)
	}
	if e = os.Mkdir(filepath.Join(root, "server-data/resources/studio_fixture"), 0700); e != nil {
		t.Fatal(e)
	}
	if e = MaterializeRuntime(root, "studio_fixture", p); e == nil {
		t.Fatal("duplicate resource accepted")
	}
}
func TestLivePlanBindingAndActivation(t *testing.T) {
	w, e := Open(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer w.Close()
	v := packageFixture(t, w, "studio_fixture", "print('a')")
	ctx := context.Background()
	for _, env := range []string{"development", "staging"} {
		p, _ := w.Plan(env, v.Resource, v.Digest, false)
		if _, e = w.Apply(ctx, env, v.Resource, v.Digest, p.ID, false, nil, nil); e != nil {
			t.Fatal(e)
		}
	}
	p, _ := w.Plan("production", v.Resource, v.Digest, false, true)
	ordinary, _ := w.Plan("production", v.Resource, v.Digest, false)
	if p.ID == ordinary.ID {
		t.Fatal("live plan not bound")
	}
	backup := func(context.Context) (string, error) { return "fixture-backup", nil }
	activation := func(_ context.Context, _ Package, commit func() error) error { return commit() }
	if _, e = w.Apply(ctx, "production", v.Resource, v.Digest, ordinary.ID, false, backup, nil, activation); e == nil {
		t.Fatal("wrong mode accepted")
	}
	r, e := w.Apply(ctx, "production", v.Resource, v.Digest, p.ID, false, backup, nil, activation)
	if e != nil || !r.Live {
		t.Fatal(r, e)
	}
}
func TestDatabaseQueryBuilder(t *testing.T) {
	c := DatabaseConfig{Driver: "mariadb", Database: "fixture", Table: "players", Key: "id", Columns: []string{"display_name"}, WriteDefaults: "/private/write.cnf"}
	q := RowChange{Column: "display_name", Key: "42", Before: "old", After: "x'; DROP TABLE players; --"}
	sql, e := c.ChangeSQL(q)
	if e != nil || strings.Contains(sql, q.After) || !strings.Contains(sql, "WHERE `id`=42 AND BINARY") || !strings.Contains(sql, "COMMIT") {
		t.Fatal(sql, e)
	}
	for _, bad := range []RowChange{{Column: "id", Key: "42", Before: "a", After: "b"}, {Column: "display_name", Key: "42 OR 1=1", Before: "a", After: "b"}, {Column: "display_name", Key: "42", Before: "a", After: "a"}} {
		if _, e = c.ChangeSQL(bad); e == nil {
			t.Fatal(bad)
		}
	}
	if _, e = c.ReadSQL(101); e == nil {
		t.Fatal("unbounded query")
	}
	sql, e = c.ReadSQL(100)
	if e != nil || !strings.Contains(sql, "READ ONLY") || !strings.Contains(sql, "LIMIT 100") {
		t.Fatal(sql, e)
	}
	if _, e = rows([]byte("a\tb\nc\td\n"), 2, 1); e == nil {
		t.Fatal("row cap")
	}
}
func TestRealSQLiteProjection(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.sqlite")
	cmd := exec.Command("node", "-e", `const {DatabaseSync}=require('node:sqlite');const d=new DatabaseSync(process.argv[1]);d.exec("CREATE TABLE fixture(secret TEXT); INSERT INTO fixture VALUES ('not exposed')");d.close()`, path)
	if e := cmd.Run(); e != nil {
		t.Skip("node sqlite unavailable")
	}
	r, e := AppSchema(context.Background(), path)
	if e != nil || len(r.Rows) != 1 || r.Rows[0][1] != "fixture" || len(r.Rows[0]) != 2 {
		t.Fatal(r, e)
	}
}

func TestRedactedDBHistory(t *testing.T) {
	root := t.TempDir()
	w, e := Open(root)
	if e != nil {
		t.Fatal(e)
	}
	if e = w.RecordDatabase(DatabaseEvent{Operation: "fixture", Action: "database-apply", State: "backup_verified", Backup: "fixture-backup"}); e != nil {
		t.Fatal(e)
	}
	w.Close()
	w, e = Open(root)
	if e != nil {
		t.Fatal(e)
	}
	defer w.Close()
	h, e := w.DatabaseHistory()
	if e != nil || len(h) != 1 || h[0].Backup != "fixture-backup" {
		t.Fatal(h, e)
	}
}

func TestAutomationPromotionReceiptCorrelation(t *testing.T) {
	root := t.TempDir()
	w, e := Open(root)
	if e != nil {
		t.Fatal(e)
	}
	defer w.Close()
	p := packageFixture(t, w, "sample", "print('x')")
	plan, e := w.Plan("development", "sample", p.Digest, false)
	if e != nil {
		t.Fatal(e)
	}
	op := "12345678-1234-4234-8234-123456789abc"
	r, e := w.ApplyWithOperation(context.Background(), "development", "sample", p.Digest, plan.ID, false, op, nil, nil)
	if e != nil || r.OperationID != op || r.State != "committed" {
		t.Fatal(r, e)
	}
	other, e := Open(root)
	if e != nil {
		t.Fatal(e)
	}
	defer other.Close()
	st, e := other.DeploymentState()
	if e != nil || len(st.History) != 1 || st.History[0].OperationID != op || st.History[0].Plan != plan.ID {
		t.Fatal(st, e)
	}
	if _, e = w.ApplyWithOperation(context.Background(), "development", "sample", p.Digest, plan.ID, false, op, nil, nil); e == nil {
		t.Fatal("stale plan replay accepted")
	}
}
