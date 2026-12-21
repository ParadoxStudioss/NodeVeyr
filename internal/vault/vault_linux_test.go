package vault

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func key(t *testing.T) []byte {
	t.Helper()
	k := make([]byte, 32)
	if _, e := rand.Read(k); e != nil {
		t.Fatal(e)
	}
	return k
}
func TestEnvelopeTamperAndTruncation(t *testing.T) {
	k := key(t)
	input := bytes.Repeat([]byte("vault-secret-"), 70000)
	var out bytes.Buffer
	w, e := encrypt(&out, k)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = w.Write(input); e != nil {
		t.Fatal(e)
	}
	if e = w.Close(); e != nil {
		t.Fatal(e)
	}
	b := out.Bytes()
	if bytes.Contains(b, []byte("vault-secret")) {
		t.Fatal("plaintext leak")
	}
	r, e := decrypt(bytes.NewReader(b), k)
	if e != nil {
		t.Fatal(e)
	}
	p, e := io.ReadAll(r)
	if e != nil || !bytes.Equal(p, input) {
		t.Fatal("roundtrip", e)
	}
	for _, pos := range []int{9, 39, 85, len(b) - 1} {
		bad := bytes.Clone(b)
		bad[pos] ^= 1
		r, e := decrypt(bytes.NewReader(bad), k)
		if e == nil {
			_, e = io.ReadAll(r)
		}
		if e == nil {
			t.Fatal("tampering accepted", pos)
		}
	}
	for _, bad := range [][]byte{b[:len(b)-1], append(bytes.Clone(b), 1)} {
		r, e := decrypt(bytes.NewReader(bad), k)
		if e == nil {
			_, e = io.ReadAll(r)
		}
		if e == nil {
			t.Fatal("truncation or trailing bytes accepted")
		}
	}
	if _, e = decrypt(bytes.NewReader(b), key(t)); e == nil {
		t.Fatal("wrong key accepted")
	}
}
func setupDB(t *testing.T, root string) {
	t.Helper()
	p := filepath.Join(root, DBPath)
	if e := os.MkdirAll(filepath.Dir(p), 0700); e != nil {
		t.Fatal(e)
	}
	script := `const {DatabaseSync}=require('node:sqlite');const d=new DatabaseSync(process.argv[1]);d.exec("PRAGMA journal_mode=WAL;CREATE TABLE app_migrations(version INTEGER,digest TEXT);INSERT INTO app_migrations VALUES(1,'"+'a'.repeat(64)+"');CREATE TABLE parent(id INTEGER PRIMARY KEY);CREATE TABLE child(id INTEGER REFERENCES parent(id));INSERT INTO parent VALUES(1);INSERT INTO child VALUES(1);");d.close()`
	if out, e := exec.Command("node", "-e", script, p).CombinedOutput(); e != nil {
		t.Fatalf("sqlite fixture: %s %v", out, e)
	}
	os.Chmod(p, 0600)
}
func TestArchiveSQLiteRestoreAndRetention(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	setupDB(t, root)
	dir, e := OpenStore(root)
	if e != nil {
		t.Fatal(e)
	}
	k := key(t)
	inst := NewID()
	os.MkdirAll(filepath.Join(root, "runtime/fxserver"), 0700)
	os.WriteFile(filepath.Join(root, "runtime/fxserver/active.json"), []byte("fixture-artifact"), 0600)
	gameDir := filepath.Join(root, "server-data", "resources", "example")
	os.MkdirAll(gameDir, 0700)
	os.WriteFile(filepath.Join(gameDir, "fxmanifest.lua"), []byte("fx_version 'cerulean'"), 0600)
	sources, e := CollectGame(root)
	if e != nil {
		t.Fatal(e)
	}
	m := Manifest{ID: NewID(), Instance: inst, Release: "base", Scope: "app_game", Consistency: "offline_quiesced"}
	r, e := Create(ctx, dir, root, k, m, sources)
	if e != nil {
		t.Fatal(e)
	}
	if r.State != "verified" || r.Bytes == 0 {
		t.Fatal(r)
	}
	if e = SaveReceipt(dir, r); e != nil {
		t.Fatal(e)
	}
	p, _ := Archive(dir, m.ID)
	dest := filepath.Join(root, "scratch")
	v, e := Verify(ctx, p, k, dest)
	if e != nil {
		t.Fatal(e)
	}
	if v.Instance != inst || len(v.Files) != 2 {
		t.Fatal(v)
	}
	b, e := os.ReadFile(filepath.Join(dest, "server-data/resources/example/fxmanifest.lua"))
	if e != nil || string(b) != "fx_version 'cerulean'" {
		t.Fatal("game restore mismatch", e)
	}
	clone := filepath.Join(root, "clone")
	if cid, e := CloneResources(ctx, p, clone, k); e != nil || !ValidID(cid) || exists(filepath.Join(clone, DBPath)) || !exists(filepath.Join(clone, "resources/example/fxmanifest.lua")) {
		t.Fatal("clone isolation", cid, e)
	}
	if _, e = Verify(ctx, p, k, dest); e == nil {
		t.Fatal("existing target overwritten")
	}
	if _, e = Verify(ctx, p, key(t), ""); e == nil {
		t.Fatal("wrong key accepted")
	}
	m2 := Manifest{ID: NewID(), Instance: inst, Release: "base", Scope: "app", Consistency: "sqlite_online"}
	r2, e := Create(ctx, dir, root, k, m2, nil)
	if e != nil {
		t.Fatal(e)
	}
	if e = SaveReceipt(dir, r2); e != nil {
		t.Fatal(e)
	}
	if e = Protect(dir, r.ID, true); e != nil {
		t.Fatal(e)
	}
	if e = Prune(ctx, dir, k, 1); e != nil {
		t.Fatal(e)
	}
	old, e := ReadReceipt(dir, r.ID)
	if e != nil || old.State != "verified" {
		t.Fatal("protected pruned", old, e)
	}
	if e = Protect(dir, r.ID, false); e != nil {
		t.Fatal(e)
	}
	if e = Prune(ctx, dir, k, 1); e != nil {
		t.Fatal(e)
	}
	rows, e := Receipts(dir)
	if e != nil {
		t.Fatal(e)
	}
	count := 0
	for _, x := range rows {
		if x.State == "verified" {
			count++
		}
	}
	if count != 1 {
		t.Fatal(rows)
	}
	for _, x := range rows {
		if x.State == "pruned" {
			if e = Untrash(ctx, dir, x.ID, k); e != nil {
				t.Fatal(e)
			}
			if e = Protect(dir, x.ID, false); e != nil {
				t.Fatal(e)
			}
			if e = Prune(ctx, dir, k, 1); e != nil {
				t.Fatal(e)
			}
			if e = Purge(ctx, dir, x.ID, k); e != nil {
				t.Fatal(e)
			}
		}
	}
	if e = Purge(ctx, dir, r2.ID, k); e == nil {
		t.Fatal("purged verified copy")
	}
}
func TestUnsafeSourcesAndKey(t *testing.T) {
	root := t.TempDir()
	setupDB(t, root)
	dir, _ := OpenStore(root)
	k := key(t)
	kp := filepath.Join(root, "key")
	os.WriteFile(kp, k, 0600)
	if _, e := ReadKey(kp, root); e == nil {
		t.Fatal("in-volume key accepted")
	}
	other := t.TempDir()
	kp = filepath.Join(other, "key")
	os.WriteFile(kp, k, 0600)
	if b, e := ReadKey(kp, root); e != nil || !bytes.Equal(b, k) {
		t.Fatal(e)
	}
	os.Chmod(kp, 0644)
	if _, e := ReadKey(kp, root); e == nil {
		t.Fatal("public key accepted")
	}
	os.Mkdir(filepath.Join(root, "server-data"), 0700)
	os.Symlink(filepath.Join(root, DBPath), filepath.Join(root, "server-data", "link"))
	if _, e := CollectGame(root); e == nil {
		t.Fatal("symlink accepted")
	}
	m := Manifest{ID: NewID(), Instance: NewID(), Release: "base", Scope: "app_game", Consistency: "offline_quiesced"}
	if _, e := Create(context.Background(), dir, root, k, m, []Source{{Path: "server-data/../../escape", File: kp}}); e == nil {
		t.Fatal("traversal accepted")
	}
}
func TestS3SignedScope(t *testing.T) {
	c := S3Config{Endpoint: "https://example.invalid", Region: "us-east-1", Bucket: "test-bucket", Prefix: "nodeveyr/fixture", AccessKey: "TEST", SecretKey: "fixture-only"}
	id := NewID()
	r, e := c.request(context.Background(), "PUT", id, shaHex(nil), 0, nil, time.Unix(1700000000, 0))
	if e != nil || r.URL.Path != "/test-bucket/nodeveyr/fixture/"+id+".nvb" || !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=TEST/20231114/us-east-1/s3/aws4_request") {
		t.Fatal(r, e)
	}
	if _, e = c.request(context.Background(), "DELETE", id, shaHex(nil), 0, nil, time.Now()); e == nil {
		t.Fatal("unexpected delete scope")
	}
	c.Endpoint = "http://example.invalid"
	if _, e = c.request(context.Background(), "PUT", id, shaHex(nil), 0, nil, time.Now()); e == nil {
		t.Fatal("plaintext endpoint accepted")
	}
}
func TestInterruptedReceiptRecovery(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	setupDB(t, root)
	dir, _ := OpenStore(root)
	k := key(t)
	id := NewID()
	m := Manifest{ID: id, Instance: NewID(), Release: "base", Scope: "app", Consistency: "sqlite_online"}
	if e := SaveReceipt(dir, Receipt{ID: id, Scope: "app", Created: time.Now(), State: "running"}); e != nil {
		t.Fatal(e)
	}
	if _, e := Create(ctx, dir, root, k, m, nil); e != nil {
		t.Fatal(e)
	}
	missing := NewID()
	SaveReceipt(dir, Receipt{ID: missing, State: "running", Created: time.Now(), Scope: "app"})
	if e := Recover(ctx, dir, k); e != nil {
		t.Fatal(e)
	}
	a, _ := ReadReceipt(dir, id)
	b, _ := ReadReceipt(dir, missing)
	if a.State != "verified" || b.State != "interrupted" {
		t.Fatal(a, b)
	}
}

// Exercise the real application schema rather than a hand-written migration stand-in.
func TestReactivationRealSchema(t *testing.T) {
	ctx := context.Background()
	source := os.Getenv("NODEVEYR_VAULT_TEST_ROOT")
	if source == "" {
		source, _ = filepath.Abs("../..")
	}
	module := filepath.Join(source, "apps/panel-api/src/setup-store.ts")
	if _, e := os.Stat(module); e != nil {
		t.Fatal("real SetupStore source required", e)
	}
	root := t.TempDir()
	dir, _ := OpenStore(root)
	db := filepath.Join(root, DBPath)
	os.MkdirAll(filepath.Dir(db), 0700)
	appKey := filepath.Join(root, "app-key")
	os.WriteFile(appKey, key(t), 0600)
	inst := NewID()
	script := `import {SetupStore} from 'file://` + module + `';import {createSecretKey} from 'node:crypto';import {readFileSync} from 'node:fs';const [db,k,instance]=process.argv.slice(1);const s=new SetupStore(db,()=>1760000000000,instance,createSecretKey(readFileSync(k)));const session=s.claimOwner(s.issueClaim().token,{username:'fixture',timezone:'UTC',passwordVerifier:'fixture'});s.enrollmentSecret(session,()=>Buffer.from('fixture'));s.confirmEnrollment(session,()=>10);s.close()`
	cmd := exec.Command("node", "--experimental-transform-types", "--input-type=module", "-e", script, db, appKey, inst)
	if out, e := cmd.CombinedOutput(); e != nil {
		t.Fatalf("actual setup fixture: %v %s", e, out)
	}
	os.Chmod(db, 0600)
	k := key(t)
	id := NewID()
	m := Manifest{ID: id, Instance: inst, Release: "base", Scope: "app", Consistency: "offline_quiesced"}
	r, e := Create(ctx, dir, root, k, m, nil)
	if e != nil {
		t.Fatal(e)
	}
	SaveReceipt(dir, r)
	if _, e = Reactivate(ctx, root, dir, NewID(), "base", id, appKey, k, false, nil); e == nil {
		t.Fatal("foreign identity accepted")
	}
	if _, e = Reactivate(ctx, root, dir, inst, strings.Repeat("a", 64), id, appKey, k, false, nil); e == nil {
		t.Fatal("incompatible release accepted")
	}
	j, e := Reactivate(ctx, root, dir, inst, "base", id, appKey, k, false, nil)
	if e != nil {
		t.Fatal(e)
	}
	if j.Phase != "committed" {
		t.Fatal(j)
	}
	safe, e := ReadReceipt(dir, j.Safety)
	if e != nil || !safe.Protected || safe.State != "verified" {
		t.Fatal("pre-restore safety not retained", safe, e)
	}
	check := `const {DatabaseSync}=require('node:sqlite');const d=new DatabaseSync(process.argv[1],{readOnly:true});if(d.prepare('SELECT count(*) n FROM setup_session').get().n!==0||d.prepare('PRAGMA quick_check').get().quick_check!=='ok')process.exit(1);d.close()`
	if out, e := exec.Command("node", "-e", check, db).CombinedOutput(); e != nil {
		t.Fatalf("recovered db %v %s", e, out)
	}
	if exists(journalPath(dir)) {
		t.Fatal("journal not cleaned")
	}
}
func TestRestoreInterruptedRollback(t *testing.T) {
	root := t.TempDir()
	dir, _ := OpenStore(root)
	db := filepath.Join(root, DBPath)
	os.MkdirAll(filepath.Dir(db), 0700)
	os.WriteFile(db, []byte("original"), 0600)
	game := filepath.Join(root, "server-data")
	os.Mkdir(game, 0700)
	os.WriteFile(filepath.Join(game, "before"), []byte("old"), 0600)
	j := RestoreJournal{ID: NewID(), Backup: NewID(), Safety: NewID(), Game: true, Phase: "prepared", At: time.Now()}
	work := restoreDir(dir, j.ID)
	os.Mkdir(work, 0700)
	os.Rename(db, filepath.Join(work, "original-app.sqlite"))
	os.WriteFile(db, []byte("candidate"), 0600)
	os.Rename(game, filepath.Join(work, "original-game"))
	os.Mkdir(game, 0700)
	os.WriteFile(filepath.Join(game, "after"), []byte("new"), 0600)
	if e := WriteJSON(journalPath(dir), j); e != nil {
		t.Fatal(e)
	}
	if e := RecoverRestore(root, dir); e != nil {
		t.Fatal(e)
	}
	b, _ := os.ReadFile(db)
	if string(b) != "original" || !exists(filepath.Join(game, "before")) || exists(filepath.Join(game, "after")) {
		t.Fatal("rollback failed")
	}
}

func TestConcurrentSQLiteBackup(t *testing.T) {
	root := t.TempDir()
	setupDB(t, root)
	dir, _ := OpenStore(root)
	db := filepath.Join(root, DBPath)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	script := `const {DatabaseSync}=require('node:sqlite');const d=new DatabaseSync(process.argv[1]);let i=1;console.log('ready');setInterval(()=>{try{d.exec('BEGIN IMMEDIATE');d.prepare('INSERT INTO parent VALUES(?)').run(++i);d.prepare('INSERT INTO child VALUES(?)').run(i);d.exec('COMMIT')}catch{try{d.exec('ROLLBACK')}catch{}}},2)`
	cmd := exec.CommandContext(ctx, "node", "-e", script, db)
	stdout, e := cmd.StdoutPipe()
	if e != nil {
		t.Fatal(e)
	}
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() { cancel(); _ = cmd.Wait() }()
	var ready [6]byte
	if _, e = io.ReadFull(stdout, ready[:]); e != nil {
		t.Fatal(e)
	}
	time.Sleep(50 * time.Millisecond)
	k := key(t)
	m := Manifest{ID: NewID(), Instance: NewID(), Release: "base", Scope: "app", Consistency: "sqlite_online"}
	if _, e = Create(ctx, dir, root, k, m, nil); e != nil {
		t.Fatal(e)
	}
	p, _ := Archive(dir, m.ID)
	dest := filepath.Join(root, "scratch")
	if _, e = Verify(ctx, p, k, dest); e != nil {
		t.Fatal(e)
	}
	check := `const {DatabaseSync}=require('node:sqlite');const d=new DatabaseSync(process.argv[1],{readOnly:true});if(d.prepare('SELECT count(*) n FROM parent').get().n!==d.prepare('SELECT count(*) n FROM child').get().n||d.prepare('PRAGMA foreign_key_check').get())process.exit(1);d.close()`
	if out, e := exec.Command("node", "-e", check, filepath.Join(dest, DBPath)).CombinedOutput(); e != nil {
		t.Fatalf("consistent snapshot %v %s", e, out)
	}
}
func TestExternalScope(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	p := filepath.Join(outside, "defaults.cnf")
	os.WriteFile(p, []byte("[client]\nuser=fixture\n"), 0600)
	c := ExternalConfig{Driver: "mysqldump", Database: "test_db", DefaultsFile: p, TransactionalTablesConfirmed: true}
	a, e := c.arguments(root)
	if e != nil || a[len(a)-1] != "test_db" || a[0] != "--defaults-extra-file="+p {
		t.Fatal(a, e)
	}
	c.Database = "--all-databases"
	if _, e = c.arguments(root); e == nil {
		t.Fatal("database option injection accepted")
	}
	c.Database = "test_db"
	c.TransactionalTablesConfirmed = false
	if _, e = c.arguments(root); e == nil {
		t.Fatal("unsupported consistency accepted")
	}
}
