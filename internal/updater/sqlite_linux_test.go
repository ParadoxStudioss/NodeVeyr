package updater

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// Exercise the real SQLite file and exactly the trusted schema reader used by
// production. Panel process health and pinned Node remain integration gates.
type sqliteHost struct {
	s      *Store
	fail   bool
	digest string
}

func (h *sqliteHost) StopPanel() error { return nil }
func (h *sqliteHost) StartPanel(ctx context.Context, dir string) error {
	if dir == h.s.Base {
		return nil
	}
	return sqlExec(ctx, h.s.database(), `d.exec('BEGIN; CREATE TABLE feature13 (value TEXT); INSERT INTO feature13 VALUES (\'candidate\'); INSERT INTO app_migrations VALUES (13,\'`+h.digest+`\'); COMMIT;')`)
}
func (h *sqliteHost) CheckPanel(context.Context, string) error {
	if h.fail {
		return errors.New("synthetic unhealthy migrated candidate")
	}
	return nil
}
func (h *sqliteHost) MigrationHistory(ctx context.Context) ([]string, error) {
	return ReadMigrationHistory(ctx, h.s.database())
}
func sqlExec(ctx context.Context, path, body string) error {
	cmd := exec.CommandContext(ctx, "node", "-e", `const {DatabaseSync}=require('node:sqlite');const d=new DatabaseSync(process.argv[1]);try{`+body+`}finally{d.close()}`, path)
	if out, err := cmd.CombinedOutput(); err != nil {
		return errors.New(string(out))
	}
	return nil
}
func TestSQLiteMigrationSnapshotAndRecovery(t *testing.T) {
	if err := exec.Command("node", "-e", `require('node:sqlite')`).Run(); err != nil {
		t.Skip("Node SQLite unavailable; mandatory pinned integration still required")
	}
	for _, kind := range []string{"commit", "wrong-digest", "unhealthy"} {
		t.Run(kind, func(t *testing.T) {
			ctx := context.Background()
			s, st := fixtureStore(t)
			if err := os.Remove(s.database()); err != nil {
				t.Fatal(err)
			}
			if err := sqlExec(ctx, s.database(), `d.exec('PRAGMA journal_mode=DELETE; CREATE TABLE app_migrations(version INTEGER PRIMARY KEY,digest TEXT); CREATE TABLE preserved(value TEXT); INSERT INTO preserved VALUES (\'original\')');for(let i=1;i<=12;i++)d.prepare('INSERT INTO app_migrations VALUES (?,?)').run(i,'a'.repeat(64));`); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(s.database(), 0600); err != nil {
				t.Fatal(err)
			}
			m, p := payload(t, s, "0.2.0", "")
			m.Compatibility.SchemaMax = 13
			m.Migrations = []string{"13." + strings.Repeat("b", 64)}
			stage(t, s, &st, m, p)
			h := &sqliteHost{s: s, digest: strings.Repeat("b", 64), fail: kind == "unhealthy"}
			if kind == "wrong-digest" {
				h.digest = strings.Repeat("c", 64)
			}
			err := s.Activate(ctx, &st, h)
			expected := 12
			if kind == "commit" {
				expected = 13
				if err != nil || st.Phase != "COMMITTED" {
					t.Fatal(st.Phase, err)
				}
			} else {
				if err == nil || st.Phase != "ROLLED_BACK" {
					t.Fatal(st.Phase, err)
				}
			}
			history, err := ReadMigrationHistory(ctx, s.database())
			if err != nil || len(history) != expected {
				t.Fatal(history, err)
			}
			if err := sqlExec(ctx, s.database(), `if(d.prepare('SELECT value FROM preserved').get().value!=='original')throw Error('lost original data');if(d.prepare("SELECT count(*) AS n FROM sqlite_master WHERE name='feature13'").get().n!==`+map[bool]string{true: "1", false: "0"}[expected == 13]+`)throw Error('incorrect migrated table')`); err != nil {
				t.Fatal(err)
			}
		})
	}
}
