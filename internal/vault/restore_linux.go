package vault

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"time"
)

func FileDigest(path string) (string, error) {
	if !canonical(path) {
		return "", errors.New("invalid fingerprint source")
	}
	f, e := openPrivate(path)
	if e != nil {
		return "", e
	}
	defer f.Close()
	h := sha256.New()
	if _, e = io.Copy(h, io.LimitReader(f, MaxBytes+1)); e != nil {
		return "", e
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
func RuntimeDigest(data string) (string, error) {
	return FileDigest(filepath.Join(data, "runtime/fxserver/active.json"))
}

// prepareDatabase verifies the saved audit chain using the existing application
// key and instance identity, rejects privacy rollback, and clears stale access
// and side effects before a recovered database may ever start a Panel.
func prepareDatabase(ctx context.Context, candidate, current, keyPath, instance string) error {
	if !canonical(candidate) || !canonical(current) || !canonical(keyPath) {
		return errors.New("noncanonical restore source")
	}
	k, e := openPrivate(keyPath)
	if e != nil {
		return e
	}
	s, e := k.Stat()
	k.Close()
	if e != nil || s.Size() != 32 || s.Mode().Perm()&077 != 0 {
		return errors.New("invalid application credential key")
	}
	const script = `const {DatabaseSync}=require('node:sqlite');const {readFileSync}=require('node:fs');const {createHash,createHmac,timingSafeEqual}=require('node:crypto');const [p,current,keyPath,id]=process.argv.slice(1);const key=readFileSync(keyPath);const db=new DatabaseSync(p),old=new DatabaseSync(current,{readOnly:true});try{const head=db.prepare('SELECT sequence,digest,mac FROM guard_audit_anchor WHERE singleton=1').get();let seq=0,prev='0'.repeat(64),pending=null;for(const r of db.prepare('SELECT a.sequence,a.previous_digest,a.occurred_at,a.outcome,a.digest,o.id,o.actor_id,o.tenant,o.node,o.action,o.request_digest,o.result,o.policy_revision FROM guard_audit a JOIN guard_operations o ON o.id=a.operation_id ORDER BY a.sequence').iterate()){if(r.sequence!==seq+1||r.previous_digest!==prev||r.tenant!==id||r.node!==id||(pending===null?r.outcome!=='ACCEPTED':r.outcome!=='CONFIRMED'||r.id!==pending))throw Error('audit');const digest=createHash('sha256').update(JSON.stringify([r.sequence,r.previous_digest,r.occurred_at,r.outcome,[r.id,r.actor_id,r.tenant,r.node,r.action,r.request_digest,r.result,r.policy_revision]])).digest('hex');if(digest!==r.digest)throw Error('audit');pending=r.outcome==='ACCEPTED'?r.id:null;seq=r.sequence;prev=r.digest}if(!head||pending!==null||head.sequence!==seq||head.digest!==prev||db.prepare('SELECT count(*) n FROM guard_operations').get().n!==seq/2||!(head.mac instanceof Uint8Array)||head.mac.length!==32||!timingSafeEqual(head.mac,createHmac('sha256',key).update(JSON.stringify(['nodeveyr:guard-head:v1',id,seq,prev])).digest()))throw Error('key/identity');if(old.prepare('SELECT legal_hold FROM setup_privacy_policy').get()?.legal_hold===1)throw Error('legal hold');for(const r of old.prepare('SELECT person,before FROM nv_erasure').iterate()){const v=db.prepare('SELECT before FROM nv_erasure WHERE person=?').get(r.person);if(!v||v.before<r.before)throw Error('erasure rollback')}db.exec('PRAGMA foreign_keys=ON;PRAGMA journal_mode=DELETE;PRAGMA synchronous=FULL;BEGIN IMMEDIATE');db.exec("DELETE FROM setup_staff_access;DELETE FROM setup_session;DELETE FROM setup_claim;UPDATE nv_staff SET revoked=coalesce(revoked,unixepoch()*1000),invite=NULL,invite_expires=NULL,session=NULL,session_expires=NULL;UPDATE cv_portal SET invite=NULL,invite_until=NULL,session=NULL,session_until=NULL;UPDATE nv_effect SET status='unknown' WHERE status IN ('queued','dispatching','accepted','dispatched');UPDATE nv_approval SET status='rejected' WHERE status='pending';UPDATE nv_session SET ended=last_seen,interrupted=1 WHERE ended IS NULL;UPDATE nv_duty SET ended=started WHERE ended IS NULL;UPDATE nv_policy SET reversed=unixepoch()*1000,reversed_by='vault_recovery' WHERE reversed IS NULL AND id IN(SELECT allow_policy FROM cv_discord_link WHERE allow_policy IS NOT NULL);UPDATE cv_discord SET enabled=0,revision=revision+1;UPDATE cv_discord_link SET approved=0,staff=NULL,allow_policy=NULL,allow_approved_by=NULL;DELETE FROM cv_oauth;DELETE FROM cv_confirmation;UPDATE cv_delivery SET state='cancelled' WHERE state IN ('queued','retry','sending');UPDATE cv_game_delivery SET state='unknown' WHERE state IN ('queued','dispatching');UPDATE nv_alert_provider SET enabled=0;DELETE FROM staged_game_license;UPDATE installation_setup SET phase='secret_staging' WHERE phase IN ('allocation_readiness','game_deferred');");if(db.prepare('PRAGMA foreign_key_check').get())throw Error('integrity');db.exec('COMMIT');if(db.prepare('PRAGMA quick_check').get().quick_check!=='ok')throw Error('integrity')}finally{db.close();old.close();key.fill(0)}`
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "-e", script, candidate, current, keyPath, instance)
	cmd.Env = []string{"NODE_ENV=production", "TZ=UTC"}
	if e = cmd.Run(); e != nil {
		return errors.New("restore security, identity or privacy preflight failed")
	}
	return nil
}

type RestoreJournal struct {
	ID     string    `json:"id"`
	Backup string    `json:"backup"`
	Safety string    `json:"safety"`
	Game   bool      `json:"game"`
	Phase  string    `json:"phase"`
	At     time.Time `json:"at"`
}

func journalPath(dir string) string    { return filepath.Join(dir, "restore-journal.json") }
func restoreDir(dir, id string) string { return filepath.Join(dir, "restore-"+id) }
func exists(p string) bool             { _, e := os.Lstat(p); return e == nil }

// RecoverRestore is run before the Panel or game starts, while the exclusive
// instance lock is held. An interrupted prepared transaction rolls back from
// the original, renamed files; committed state is never reverted implicitly.
func RecoverRestore(data, dir string) error {
	var j RestoreJournal
	e := readJSON(journalPath(dir), &j)
	if os.IsNotExist(e) {
		// An interrupted preflight has not touched the live tree.
		rows, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		for _, row := range rows {
			if strings.HasPrefix(row.Name(), "restore-") && ValidID(strings.TrimPrefix(row.Name(), "restore-")) {
				if err = os.RemoveAll(filepath.Join(dir, row.Name())); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if e != nil || !ValidID(j.ID) || !ValidID(j.Backup) || !ValidID(j.Safety) || (j.Phase != "prepared" && j.Phase != "committed" && j.Phase != "rolled_back") {
		return errors.New("invalid recovery journal; offline repair required")
	}
	work := restoreDir(dir, j.ID)
	if j.Phase == "prepared" && !canonical(work) {
		return errors.New("restore transaction directory missing")
	}
	if j.Phase == "prepared" {
		for _, pair := range [][2]string{{filepath.Join(work, "original-app.sqlite"), filepath.Join(data, DBPath)}, {filepath.Join(work, "original-game"), filepath.Join(data, "server-data")}} {
			if !exists(pair[0]) {
				continue
			}
			if e = os.RemoveAll(pair[1]); e != nil {
				return e
			}
			if e = os.Rename(pair[0], pair[1]); e != nil {
				return e
			}
			if e = syncDir(filepath.Dir(pair[1])); e != nil {
				return e
			}
		}
	}
	if j.Phase == "prepared" {
		j.Phase = "rolled_back"
		if e = WriteJSON(journalPath(dir), j); e != nil {
			return e
		}
	}
	if e = os.RemoveAll(work); e != nil {
		return e
	}
	if e = syncDir(dir); e != nil {
		return e
	}
	if e = os.Remove(journalPath(dir)); e != nil {
		return e
	}
	if e = syncDir(dir); e != nil {
		return e
	}
	return nil
}

// Reactivate is local-offline only. It never imports into an active installation.
// A protected pre-restore archive is durable before the first replacement.
func Reactivate(ctx context.Context, data, dir, instance, release, id, appKey string, key []byte, game bool, validateGame func() error) (RestoreJournal, error) {
	var j RestoreJournal
	if !ValidID(id) || !ValidID(instance) {
		return j, errors.New("invalid restore identity")
	}
	if e := RecoverRestore(data, dir); e != nil {
		return j, e
	}
	db := filepath.Join(data, DBPath)
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if _, e := os.Lstat(db + suffix); !os.IsNotExist(e) {
			return j, errors.New("database did not quiesce cleanly")
		}
	}
	history, e := DBHistory(ctx, db)
	if e != nil {
		return j, e
	}
	p, e := Archive(dir, id)
	if e != nil {
		return j, e
	}
	job := NewID()
	work := restoreDir(dir, job)
	if e = os.Mkdir(work, 0700); e != nil {
		return j, e
	}
	defer func() {
		if !exists(journalPath(dir)) {
			_ = os.RemoveAll(work)
		}
	}()
	target := filepath.Join(work, "candidate")
	m, e := Verify(ctx, p, key, target)
	if e != nil {
		return j, e
	}
	if m.ID != id || m.Instance != instance || m.Release != release || !reflect.DeepEqual(history, m.Schema) {
		return j, errors.New("restore instance, active release or schema mismatch")
	}
	if game {
		digest, e := RuntimeDigest(data)
		if e != nil || m.Scope != "app_game" || m.RuntimeDigest != digest || !exists(filepath.Join(target, "server-data")) {
			return j, errors.New("game scope or artifact mismatch")
		}
	}
	if e = prepareDatabase(ctx, filepath.Join(target, DBPath), db, appKey, instance); e != nil {
		return j, e
	}
	safetyID := NewID()
	safety := Manifest{ID: safetyID, Instance: instance, Release: release, Scope: "app", Consistency: "offline_quiesced"}
	var sources []Source
	if game {
		safety.Scope = "app_game"
		sources, e = CollectGame(data)
		if e != nil {
			return j, e
		}
	}
	r, e := Create(ctx, dir, data, key, safety, sources)
	if e != nil {
		return j, e
	}
	r.Protected = true
	if e = SaveReceipt(dir, r); e != nil {
		return j, e
	}
	j = RestoreJournal{ID: job, Backup: id, Safety: safetyID, Game: game, Phase: "prepared", At: time.Now().UTC()}
	if e = WriteJSON(journalPath(dir), j); e != nil {
		return j, e
	}
	fail := func(cause error) (RestoreJournal, error) { return j, errors.Join(cause, RecoverRestore(data, dir)) }
	if e = os.Rename(db, filepath.Join(work, "original-app.sqlite")); e != nil {
		return fail(e)
	}
	if e = syncDir(work); e != nil {
		return fail(e)
	}
	if e = syncDir(filepath.Dir(db)); e != nil {
		return fail(e)
	}
	if e = os.Rename(filepath.Join(target, DBPath), db); e != nil {
		return fail(e)
	}
	if e = syncDir(filepath.Dir(db)); e != nil {
		return fail(e)
	}
	if game {
		gamePath := filepath.Join(data, "server-data")
		if e = os.Rename(gamePath, filepath.Join(work, "original-game")); e != nil {
			return fail(e)
		}
		if e = syncDir(work); e != nil {
			return fail(e)
		}
		if e = syncDir(data); e != nil {
			return fail(e)
		}
		if e = os.Rename(filepath.Join(target, "server-data"), gamePath); e != nil {
			return fail(e)
		}
		if e = syncDir(data); e != nil {
			return fail(e)
		}
		if validateGame == nil {
			return fail(errors.New("game configuration validator required"))
		}
		if e = validateGame(); e != nil {
			return fail(e)
		}
	}
	actual, e := DBHistory(ctx, db)
	if e != nil || !reflect.DeepEqual(actual, history) {
		return fail(errors.New("post-restore integrity failed"))
	}
	j.Phase = "committed"
	if e = WriteJSON(journalPath(dir), j); e != nil {
		return fail(e)
	}
	if e = WriteJSON(filepath.Join(dir, "last-restore.json"), j); e != nil {
		return j, e
	}
	return j, RecoverRestore(data, dir)
}

// Clone only user resource files into a fresh private staging tree. Never
// clone the application DB, identity, player key, allocation, or credentials.
// The target is a resource staging directory, NOT a bootable installation.
func CloneResources(ctx context.Context, archive, target string, key []byte) (string, error) {
	parent := filepath.Dir(target)
	if !canonical(parent) || !filepath.IsAbs(target) || filepath.Clean(target) != target || exists(target) {
		return "", errors.New("new private clone destination required")
	}
	work, e := os.MkdirTemp(parent, ".clone-")
	if e != nil {
		return "", e
	}
	defer os.RemoveAll(work)
	scratch := filepath.Join(work, "source")
	m, e := Verify(ctx, archive, key, scratch)
	if e != nil || m.Scope != "app_game" {
		return "", errors.New("verified game backup required")
	}
	src := filepath.Join(scratch, "server-data", "resources")
	if !canonical(src) {
		return "", errors.New("resources not captured")
	}
	id := NewID()
	stage := filepath.Join(work, "clone")
	if e = os.Mkdir(stage, 0700); e != nil {
		return "", e
	}
	if e = os.Rename(src, filepath.Join(stage, "resources")); e != nil {
		return "", e
	}
	if e = WriteJSON(filepath.Join(stage, "clone.json"), map[string]any{"cloneId": id, "sourceBackup": m.ID, "requiresNewInstallation": true, "reviewEmbeddedResourceSecrets": true}); e != nil {
		return "", e
	}
	if exists(target) {
		return "", errors.New("clone target exists")
	}
	if e = os.Rename(stage, target); e != nil {
		return "", e
	}
	return id, syncDir(parent)
}

func isTransientGamePath(rel string) bool {
	for _, v := range strings.Split(filepath.ToSlash(rel), "/") {
		if v == "cache" || v == "logs" || v == ".git" || v == ".nodeveyr-observability" || v == ".nodeveyr-runtime-history.json" || v == ".nodeveyr-restart.json" || strings.HasPrefix(v, ".nodeveyr-launch-") {
			return true
		}
	}
	return false
}
