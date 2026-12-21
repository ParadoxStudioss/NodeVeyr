package updater

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fixtureStore(t *testing.T) (*Store, State) {
	t.Helper()
	r := t.TempDir()
	base := filepath.Join(r, "base")
	data := filepath.Join(r, "data")
	for _, p := range []string{base, filepath.Join(data, "state"), filepath.Join(data, "data", "app")} {
		if e := os.MkdirAll(p, 0700); e != nil {
			t.Fatal(e)
		}
	}
	if e := os.WriteFile(filepath.Join(base, "nodeveyr"), []byte("immutable core fixture"), 0500); e != nil {
		t.Fatal(e)
	}
	s, e := NewStore(data, base, "0.1.0")
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(s.database(), []byte("old database"), 0600); e != nil {
		t.Fatal(e)
	}
	st, e := s.Load()
	if e != nil {
		t.Fatal(e)
	}
	st.ActiveSchema = 12 // fixture explicitly represents the pre-Stage-7 schema
	if e = s.Save(&st, "IDLE", "fixture schema 12"); e != nil {
		t.Fatal(e)
	}
	return s, st
}
func payload(t *testing.T, s *Store, version, extra string) (Manifest, string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "nodeveyr-linux-amd64.tar")
	f, e := os.Create(p)
	if e != nil {
		t.Fatal(e)
	}
	w := tar.NewWriter(f)
	html := []byte("html fixture")
	asset := []byte("js fixture")
	meta, _ := json.Marshal(map[string]string{"index.html": hashBytes(html), "assets/a.js": hashBytes(asset)})
	files := map[string][]byte{"nodeveyr": []byte("immutable core fixture"), "panel.cjs": []byte("candidate"), "sbom.json": []byte("{}"), "THIRD_PARTY_NOTICES.txt": []byte("fixture"), "public/index.html": html, "public/asset-manifest.json": meta, "public/assets/a.js": asset}
	if extra != "" {
		files[extra] = []byte("bad")
	}
	for n, b := range files {
		if e = w.WriteHeader(&tar.Header{Name: "./" + n, Mode: 0400, Size: int64(len(b)), Typeflag: tar.TypeReg}); e != nil {
			t.Fatal(e)
		}
		if _, e = w.Write(b); e != nil {
			t.Fatal(e)
		}
	}
	w.Close()
	f.Close()
	i, _ := os.Stat(p)
	d, _ := fileDigest(p)
	m := Manifest{Format: 1, Version: version, Channel: "stable", Platform: "linux/amd64", Target: "nodeveyr-linux-amd64.tar", Size: i.Size(), SHA256: d, Impact: PanelOnly, Compatibility: Compatibility{1, 1, 1, 12, 12}, Migrations: []string{}}
	m.Provenance.SourceRevision = strings.Repeat("a", 40)
	return m, p
}
func hashBytes(b []byte) string { p := sha256.Sum256(b); return hex.EncodeToString(p[:]) }

type testHost struct {
	s              *Store
	fail           bool
	stopped        int
	started        []string
	gameGeneration int
	migration      []string
	badMigration   bool
	current        []string
	gameFail       bool
	gameCalls      int
}

func (h *testHost) MigrationHistory(context.Context) ([]string, error) {
	if h.current == nil {
		for i := 1; i <= 12; i++ {
			h.current = append(h.current, fmt.Sprintf("%d.%s", i, strings.Repeat("a", 64)))
		}
	}
	return append([]string(nil), h.current...), nil
}
func (h *testHost) WithGameMaintenance(_ context.Context, fn func(func() error) error) error {
	h.gameCalls++
	return fn(func() error {
		if h.gameFail {
			return errors.New("game readiness failed")
		}
		h.gameGeneration++
		return nil
	})
}
func (h *testHost) StopPanel() error { h.stopped++; return nil }
func (h *testHost) StartPanel(_ context.Context, p string) error {
	h.started = append(h.started, p)
	if p != h.s.Base {
		if len(h.migration) > 0 {
			h.current = append(h.current, h.migration...)
			if h.badMigration {
				h.current[len(h.current)-1] = "wrong"
			}
		}
		if e := os.WriteFile(h.s.database(), []byte("candidate mutation"), 0600); e != nil {
			return e
		}
	}
	return nil
}
func (h *testHost) CheckPanel(context.Context, string) error {
	if h.fail {
		return errors.New("synthetic candidate unhealthy")
	}
	return nil
}
func stage(t *testing.T, s *Store, st *State, m Manifest, p string) {
	t.Helper()
	if e := s.stageVerified(context.Background(), st, m, p); e != nil {
		t.Fatal(e)
	}
}
func TestActivationAndRollback(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(fmt.Sprint(fail), func(t *testing.T) {
			s, st := fixtureStore(t)
			m, p := payload(t, s, "0.2.0", "")
			stage(t, s, &st, m, p)
			st.Window = Window{ID: "Europe/Prague/2026-12-15/00:00", Zone: "Europe/Prague", DueAt: time.Now()}
			h := &testHost{s: s, fail: fail, gameGeneration: 42}
			e := s.Activate(context.Background(), &st, h)
			if fail {
				if e == nil || st.Phase != "ROLLED_BACK" || st.Active != BaseRelease {
					t.Fatalf("rollback: %+v %v", st, e)
				}
				b, _ := os.ReadFile(s.database())
				if string(b) != "old database" {
					t.Fatal("database restore failed")
				}
			} else {
				if e != nil || st.Phase != "COMMITTED" || st.Active != m.SHA256 {
					t.Fatalf("commit: %+v %v", st, e)
				}
			}
			if st.Floor != "0.2.0" || h.gameGeneration != 42 {
				t.Fatal("floor or game generation changed")
			}
			disk, e := s.Load()
			if e != nil || disk.Phase != st.Phase {
				t.Fatal("journal not durable")
			}
			if e = s.Recover(&disk); e != nil {
				t.Fatal(e)
			}
			if e = s.Prune(disk); e != nil {
				t.Fatal(e)
			}
		})
	}
}
func TestInterruptedJournal(t *testing.T) {
	for _, phase := range []string{"PREPARED", "SWITCHED", "HEALTHY"} {
		t.Run(phase, func(t *testing.T) {
			s, st := fixtureStore(t)
			m, p := payload(t, s, "0.2.0", "")
			stage(t, s, &st, m, p)
			st.Previous = BaseRelease
			st.Transaction = m.SHA256
			if e := s.snapshot(&st); e != nil {
				t.Fatal(e)
			}
			if phase != "PREPARED" {
				st.Active = m.SHA256
				st.Floor = m.Version
				os.WriteFile(s.database(), []byte("interrupted"), 0600)
			}
			if e := s.Save(&st, phase, ""); e != nil {
				t.Fatal(e)
			}
			st, e := s.Load()
			if e != nil {
				t.Fatal(e)
			}
			if e = s.Recover(&st); e != nil {
				t.Fatal(e)
			}
			b, _ := os.ReadFile(s.database())
			if st.Active != BaseRelease || st.Phase != "ROLLED_BACK" || string(b) != "old database" {
				t.Fatal("recovery failed")
			}
		})
	}
}
func TestRejectArchiveAndFloor(t *testing.T) {
	s, st := fixtureStore(t)
	m, p := payload(t, s, "0.2.0", "../escape")
	if e := s.stageVerified(context.Background(), &st, m, p); e == nil {
		t.Fatal("traversal accepted")
	}
	m, p = payload(t, s, "0.0.9", "")
	if e := s.stageVerified(context.Background(), &st, m, p); e == nil {
		t.Fatal("rollback accepted")
	}
	m, p = payload(t, s, "0.3.0", "")
	m.SHA256 = strings.Repeat("0", 64)
	if e := s.stageVerified(context.Background(), &st, m, p); e == nil {
		t.Fatal("wrong digest accepted")
	}
}
func TestStagedTamperAndSchedule(t *testing.T) {
	s, st := fixtureStore(t)
	m, p := payload(t, s, "0.2.0", "")
	stage(t, s, &st, m, p)
	c := Settings{"test/releases", "stable", "Europe/Prague", "scheduled", 0, 0}
	if e := s.Configure(c); e != nil {
		t.Fatal(e)
	}
	c, e := s.Settings()
	if e != nil {
		t.Fatal(e)
	}
	now := at("2026-12-15T21:00:00Z")
	d, e := s.Evaluate(&st, c, now, Observation{})
	if e != nil || d != "waiting_window" {
		t.Fatal(d, e)
	}
	st, e = s.Load()
	if e != nil || st.Window.ID == "" {
		t.Fatal("schedule not persisted")
	}
	d, e = s.Evaluate(&st, c, st.Window.DueAt, Observation{})
	if e != nil || d != "eligible" {
		t.Fatal(d, e)
	}
	dir, _ := s.ReleasePath(m.SHA256)
	file := filepath.Join(dir, "panel.cjs")
	os.Chmod(file, 0600)
	os.WriteFile(file, []byte("tampered!"), 0600)
	if e = s.VerifyRelease(m.SHA256); e == nil {
		t.Fatal("tampered staged panel accepted")
	}
}
func TestSemver(t *testing.T) {
	for _, c := range [][2]string{{"0.10.0", "0.9.9"}, {"1.0.0", "1.0.0-beta.2"}, {"1.0.0-beta.10", "1.0.0-beta.2"}} {
		if x, e := CompareVersion(c[0], c[1]); e != nil || x <= 0 {
			t.Fatal(c, x, e)
		}
	}
	if _, e := CompareVersion("1.0.0-beta.01", "1.0.0"); e == nil {
		t.Fatal("invalid semver accepted")
	}
}

func TestPostponedEmptyPolicyDoesNotImmediatelyActivate(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	st := State{Phase: "WINDOW_WAIT", Candidate: &Manifest{Channel: "stable", Impact: PanelOnly}, NotBefore: now.Add(time.Hour), Window: Window{ID: "UTC/2026-12-16/00:00", Zone: "UTC", DueAt: now.Add(12 * time.Hour)}}
	store := &Store{}
	n := 0
	got, err := store.Evaluate(&st, Settings{Channel: "stable", Zone: "UTC", Mode: "empty"}, now, Observation{Ready: true, PlayerCount: &n, At: now})
	if err != nil || got != "postponed" {
		t.Fatalf("postponed update: %s %v", got, err)
	}
}

func TestSignedMigrationAndGameImpact(t *testing.T) {
	for _, tc := range []struct {
		name                            string
		impact                          Impact
		migrate, badMigration, gameFail bool
	}{
		{"migration", PanelOnly, true, false, false}, {"wrong-digest", PanelOnly, true, true, false},
		{"game-restart", GameRestart, false, false, false}, {"bridge-reload", BridgeReload, false, false, false},
		{"game-readiness-failure", GameRestart, true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, st := fixtureStore(t)
			m, p := payload(t, s, "0.2.0", "")
			m.Impact = tc.impact
			if tc.migrate {
				m.Compatibility.SchemaMax = 13
				m.Migrations = []string{"13." + strings.Repeat("b", 64)}
			}
			stage(t, s, &st, m, p)
			if st.Phase != "READY" {
				t.Fatal(st.Phase, st.Reason)
			}
			h := &testHost{s: s, migration: m.Migrations, badMigration: tc.badMigration, gameFail: tc.gameFail, gameGeneration: 42}
			err := s.Activate(context.Background(), &st, h)
			if tc.badMigration || tc.gameFail {
				if err == nil || st.Phase != "ROLLED_BACK" || st.ActiveSchema != 12 {
					t.Fatalf("rollback: %+v %v", st, err)
				}
				b, _ := os.ReadFile(s.database())
				if string(b) != "old database" {
					t.Fatal("database was not restored")
				}
			} else {
				if err != nil || st.Phase != "COMMITTED" {
					t.Fatal(st.Phase, err)
				}
				if tc.migrate {
					if st.ActiveSchema != 13 {
						t.Fatal(st.ActiveSchema)
					}
					if s.RollbackCommitted(&st, m.SHA256) == nil {
						t.Fatal("destructive post-commit rollback accepted")
					}
				}
				if tc.impact != PanelOnly && h.gameGeneration != 43 {
					t.Fatal("game restart not verified")
				}
			}
			if tc.impact == PanelOnly && h.gameCalls != 0 {
				t.Fatal("panel-only update touched game")
			}
		})
	}
}
func TestMigrationContract(t *testing.T) {
	s, _ := fixtureStore(t)
	m, _ := payload(t, s, "0.2.0", "")
	m.Compatibility.SchemaMax = 14
	for _, ids := range [][]string{{"14." + strings.Repeat("b", 64)}, {"13"}, {"13." + strings.Repeat("b", 64), "13." + strings.Repeat("c", 64)}} {
		m.Migrations = ids
		if _, err := m.TargetSchema(12); err == nil {
			t.Fatal("invalid migration list accepted", ids)
		}
	}
	m.Migrations = []string{"13." + strings.Repeat("b", 64)}
	if _, err := m.TargetSchema(12); err != nil {
		t.Fatal(err)
	}
	m.Impact = ProviderMaintenance
	if _, err := m.TargetSchema(12); err == nil {
		t.Fatal("provider update permitted")
	}
}

func TestQuarantineRecoveryRejectsWrongTargetAndCorruptSnapshot(t *testing.T) {
	s, st := fixtureStore(t)
	m, p := payload(t, s, "0.2.0", "")
	stage(t, s, &st, m, p)
	st.Previous = BaseRelease
	st.PreviousSchema = 12
	st.Transaction = m.SHA256
	if err := s.snapshot(&st); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.database(), []byte("candidate data"), 0600); err != nil {
		t.Fatal(err)
	}
	st.Active = m.SHA256
	st.ActiveSchema = 13
	if err := s.Save(&st, "QUARANTINED", "fixture"); err != nil {
		t.Fatal(err)
	}
	if s.RecoverQuarantine(&st, strings.Repeat("0", 64)) == nil {
		t.Fatal("wrong digest accepted")
	}
	snapshot := filepath.Join(s.Root, "transactions", st.Transaction, "app.sqlite")
	if err := os.WriteFile(snapshot, []byte("corrupt data"), 0600); err != nil {
		t.Fatal(err)
	}
	if s.RecoverQuarantine(&st, st.Transaction) == nil {
		t.Fatal("corrupt snapshot accepted")
	}
	b, _ := os.ReadFile(s.database())
	if string(b) != "candidate data" {
		t.Fatal("bad snapshot modified current data")
	}
	if err := os.WriteFile(snapshot, []byte("old database"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.RecoverQuarantine(&st, st.Transaction); err != nil {
		t.Fatal(err)
	}
	b, _ = os.ReadFile(s.database())
	if string(b) != "old database" || st.ActiveSchema != 12 || st.Phase != "ROLLED_BACK" {
		t.Fatal("recovery failed")
	}
}
