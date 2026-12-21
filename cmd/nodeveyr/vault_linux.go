package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"time"

	"nodeveyr.local/core/internal/bootstrap"
	"nodeveyr.local/core/internal/core"
	"nodeveyr.local/core/internal/fxserver"
	"nodeveyr.local/core/internal/updater"
	"nodeveyr.local/core/internal/vault"
)

type vaultRequest struct {
	Action     string
	ID         string
	Scope      string
	Target     string
	Policy     vault.Policy
	IncludeKey bool
	Remote     bool
	Session    string
}
type vaultManager struct {
	mu                                           sync.Mutex
	updates                                      *updateManager
	data, instance, dir, keyPath, appKey, s3Path string
	panel                                        *core.Panel
	game                                         *fxserver.Supervisor
	queue                                        chan vaultRequest
	busy                                         bool
	cancel                                       context.CancelFunc
	cancelRequested                              bool
	ready                                        bool
	preview                                      map[string]any
}

func newVaultManager(data, instance, appKey string, panel *core.Panel, game *fxserver.Supervisor, m *updateManager) *vaultManager {
	dir, e := vault.OpenStore(data)
	return &vaultManager{updates: m, data: data, instance: instance, dir: dir, keyPath: os.Getenv("NODEVEYR_VAULT_KEY_FILE"), appKey: appKey, s3Path: os.Getenv("NODEVEYR_VAULT_S3_FILE"), panel: panel, game: game, queue: make(chan vaultRequest, 1), ready: e == nil}
}
func (v *vaultManager) key() ([]byte, error) {
	if !v.ready {
		return nil, errors.New("vault storage unavailable")
	}
	return vault.ReadKey(v.keyPath, v.data)
}
func (v *vaultManager) status(w http.ResponseWriter, r *http.Request, panel *core.Panel, authority string) {
	if !runtimeOrigin(r, authority, false) || setupSession(r) == "" {
		reply(w, 403, map[string]any{"code": "vault_access_denied"})
		return
	}
	ok, e := panel.CanReadRuntime(r.Context(), setupSession(r), false)
	if e != nil || !ok {
		reply(w, 403, map[string]any{"code": "vault_access_denied"})
		return
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	p, e := vault.ReadPolicy(v.dir)
	if e != nil {
		reply(w, 503, map[string]any{"code": "vault_unavailable"})
		return
	}
	rows, e := vault.Receipts(v.dir)
	if e != nil {
		reply(w, 503, map[string]any{"code": "vault_unavailable"})
		return
	}
	if len(rows) > 100 {
		rows = rows[:100]
	}
	k, e := v.key()
	clear(k)
	reply(w, 200, map[string]any{"configured": e == nil, "remoteConfigured": v.s3Path != "", "policy": p, "jobs": rows, "busy": v.busy, "preview": v.preview, "scope": "app_online_or_game_quiesced", "archiveLimitBytes": vault.MaxBytes})
}
func (v *vaultManager) action(w http.ResponseWriter, r *http.Request, panel *core.Panel, authority string) {
	session := setupSession(r)
	action := r.PathValue("action")
	id := r.Header.Get("Idempotency-Key")
	if !runtimeOrigin(r, authority, true) || session == "" || !vault.ValidID(id) || r.URL.RawQuery != "" || r.Header.Get("Content-Type") != "application/json" {
		reply(w, 403, map[string]any{"code": "vault_access_denied"})
		return
	}
	raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	if e != nil {
		reply(w, 400, map[string]any{"code": "invalid_request"})
		return
	}
	var q struct {
		ID         string       `json:"id,omitempty"`
		Confirm    string       `json:"confirm,omitempty"`
		Scope      string       `json:"scope,omitempty"`
		Policy     vault.Policy `json:"policy,omitempty"`
		IncludeKey bool         `json:"includeKey,omitempty"`
		Remote     bool         `json:"remote,omitempty"`
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	var extra any
	if d.Decode(&q) != nil || d.Decode(&extra) != io.EOF {
		reply(w, 400, map[string]any{"code": "invalid_request"})
		return
	}
	switch action {
	case "configure":
		if !q.Policy.Valid() {
			reply(w, 400, map[string]any{"code": "invalid_policy"})
			return
		}
	case "create":
		if q.Scope != "app" && q.Scope != "app_game" {
			reply(w, 400, map[string]any{"code": "invalid_scope"})
			return
		}
	case "verify", "hold", "release", "purge", "preview", "untrash":
		if !vault.ValidID(q.ID) {
			reply(w, 400, map[string]any{"code": "invalid_backup"})
			return
		}
		if action == "purge" && q.Confirm != q.ID {
			reply(w, 400, map[string]any{"code": "confirmation_required"})
			return
		}
	case "cancel":
	default:
		reply(w, 400, map[string]any{"code": "invalid_action"})
		return
	}
	sum := sha256.Sum256(raw)
	admission, _ := json.Marshal(map[string]string{"action": action, "fingerprint": hex.EncodeToString(sum[:]), "operationId": id})
	status, code, e := panel.AdmitVault(r.Context(), session, bytes.NewReader(admission))
	if e != nil || status != 204 {
		if status != 403 && status != 409 {
			status = 503
		}
		reply(w, status, map[string]any{"code": code})
		return
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if action == "cancel" {
		if v.busy {
			v.cancelRequested = true
		}
		if v.cancel != nil {
			v.cancel()
		}
		reply(w, 200, map[string]any{"state": "cancellation_requested"})
		return
	}
	if v.busy {
		reply(w, 409, map[string]any{"code": "vault_busy"})
		return
	}
	if action == "configure" {
		old, e := vault.ReadPolicy(v.dir)
		if e == nil {
			q.Policy.LastAttempt = old.LastAttempt
			q.Policy.LastVerify = old.LastVerify
			e = vault.SavePolicy(v.dir, q.Policy)
		}
		if e != nil {
			reply(w, 409, map[string]any{"code": "vault_policy_refused"})
			return
		}
		reply(w, 200, map[string]any{"ok": true})
		return
	}
	if action == "create" {
		q.ID = id
		if e = vault.SaveReceipt(v.dir, vault.Receipt{ID: id, Scope: q.Scope, State: "queued", Created: time.Now().UTC()}); e != nil {
			reply(w, 503, map[string]any{"code": "vault_queue_unavailable"})
			return
		}
	}
	v.busy = true
	v.queue <- vaultRequest{Action: action, ID: q.ID, Scope: q.Scope, IncludeKey: q.IncludeKey, Remote: q.Remote, Session: session}
	reply(w, 202, map[string]any{"state": "queued", "id": q.ID})
}
func (v *vaultManager) run(ctx context.Context) {
	if k, e := v.key(); e == nil {
		v.updates.mu.Lock()
		_ = vault.Recover(ctx, v.dir, k)
		v.updates.mu.Unlock()
		clear(k)
	}
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case q := <-v.queue:
			v.execute(ctx, q)
		case <-tick.C:
			v.mu.Lock()
			p, e := vault.ReadPolicy(v.dir)
			if !v.busy && e == nil && p.Enabled && time.Since(p.LastAttempt) >= time.Duration(p.IntervalHours)*time.Hour {
				p.LastAttempt = time.Now().UTC()
				if vault.SavePolicy(v.dir, p) == nil {
					v.busy = true
					job := vault.NewID()
					if vault.SaveReceipt(v.dir, vault.Receipt{ID: job, Scope: p.Scope, State: "queued", Created: time.Now().UTC()}) == nil {
						v.queue <- vaultRequest{Action: "create", ID: job, Scope: p.Scope, IncludeKey: p.IncludeKey, Remote: p.Remote}
					} else {
						v.busy = false
					}
				}
			} else if !v.busy && e == nil && p.Enabled && time.Since(p.LastVerify) >= time.Duration(p.VerifyHours)*time.Hour {
				rows, e := vault.Receipts(v.dir)
				if e == nil {
					for _, r := range rows {
						if r.State == "verified" || r.State == "degraded" {
							p.LastVerify = time.Now().UTC()
							if vault.SavePolicy(v.dir, p) == nil {
								v.busy = true
								v.queue <- vaultRequest{Action: "verify", ID: r.ID}
							}
							break
						}
					}
				}
			}
			v.mu.Unlock()
		}
	}
}
func (v *vaultManager) execute(parent context.Context, q vaultRequest) {
	ctx, cancel := context.WithTimeout(parent, 20*time.Minute)
	v.mu.Lock()
	v.cancel = cancel
	if v.cancelRequested {
		cancel()
	}
	v.preview = nil
	v.mu.Unlock()
	defer func() {
		cancel()
		v.mu.Lock()
		v.busy = false
		v.cancel = nil
		v.cancelRequested = false
		v.mu.Unlock()
	}()
	if ctx.Err() != nil {
		v.setResult(q, "cancelled")
		return
	}
	if !v.updates.mu.TryLock() {
		v.setResult(q, "blocked_by_update")
		return
	}
	defer v.updates.mu.Unlock()
	key, e := v.key()
	if e != nil {
		v.setResult(q, "vault_key_unavailable")
		return
	}
	defer clear(key)
	if q.Session != "" {
		ok, e := v.panel.CanCommitVault(ctx, q.Session)
		if e != nil || !ok {
			v.setResult(q, "authorization_expired")
			return
		}
	}
	switch q.Action {
	case "create":
		e = v.create(ctx, q, key)
	case "verify", "preview":
		var m vault.Manifest
		m, e = vault.VerifyReceipt(ctx, v.dir, q.ID, key)
		if e == nil && q.Action == "preview" {
			st, se := v.updates.store.Load()
			history, he := readAppSchema(ctx, v.data)
			v.mu.Lock()
			v.preview = map[string]any{"id": m.ID, "scope": m.Scope, "created": m.Created, "fileCount": len(m.Files), "sameInstance": m.Instance == v.instance, "compatible": se == nil && he == nil && st.Active == m.Release && reflect.DeepEqual(history, m.Schema), "restoreMode": "offline operator only; scratch by default", "sessionWarning": "restored sessions and external integrations require revocation"}
			v.mu.Unlock()
		}
	case "hold", "release":
		e = vault.Protect(v.dir, q.ID, q.Action == "hold")
	case "purge":
		e = vault.Purge(ctx, v.dir, q.ID, key)
	case "untrash":
		e = vault.Untrash(ctx, v.dir, q.ID, key)
	}
	if e != nil {
		v.setResult(q, "job_failed_or_refused")
	} else {
		v.setResult(q, "completed")
	}
}
func (v *vaultManager) setResult(q vaultRequest, state string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.preview == nil {
		v.preview = map[string]any{}
	}
	v.preview["lastAction"] = q.Action
	v.preview["lastResult"] = state
	v.preview["id"] = q.ID
	if q.Action == "create" && state != "completed" {
		if r, e := vault.ReadReceipt(v.dir, q.ID); e == nil && r.State == "queued" {
			r.State = "failed"
			r.Reason = state
			r.Finished = time.Now().UTC()
			_ = vault.SaveReceipt(v.dir, r)
		}
	}
}
func (v *vaultManager) create(ctx context.Context, q vaultRequest, key []byte) error {
	if previous, e := vault.ReadReceipt(v.dir, q.ID); e == nil && previous.State != "queued" {
		return errors.New("duplicate job")
	}
	r := vault.Receipt{ID: q.ID, Created: time.Now().UTC(), Scope: q.Scope, State: "running"}
	if e := vault.SaveReceipt(v.dir, r); e != nil {
		return e
	}
	st, e := v.updates.store.Load()
	if e != nil || st.Transaction != "" {
		r.State = "failed"
		r.Reason = "update_transaction_unresolved"
		r.Finished = time.Now().UTC()
		_ = vault.SaveReceipt(v.dir, r)
		return errors.New("update state unavailable")
	}
	m := vault.Manifest{ID: q.ID, Instance: v.instance, Release: st.Active, Scope: q.Scope, Consistency: "sqlite_online"}
	sources := []vault.Source{}
	if q.IncludeKey {
		if v.appKey == "" {
			e = errors.New("app key unavailable")
		} else {
			sources = append(sources, vault.Source{Path: "state/provider-app.key", File: v.appKey})
		}
	}
	capture := func() error {
		if q.Scope == "app_game" {
			m.Consistency = "offline_quiesced"
			game, e := vault.CollectGame(v.data)
			if e != nil {
				return e
			}
			sources = append(sources, game...)
		}
		var ce error
		r, ce = vault.Create(ctx, v.dir, v.data, key, m, sources)
		return ce
	}
	if e == nil {
		if q.Scope == "app_game" {
			if v.game == nil {
				e = errors.New("game not configured")
			} else {
				e = v.game.WithVaultSnapshot(ctx, v.panel.GameLicense, capture)
			}
		} else {
			e = capture()
		}
	}
	if e != nil {
		if r.State != "verified" {
			r.State = "failed"
			r.Reason = "capture_or_maintenance_failed"
		} else {
			r.Reason = "backup_verified_game_restart_unconfirmed"
		}
		r.Finished = time.Now().UTC()
		_ = vault.SaveReceipt(v.dir, r)
		return e
	}
	if q.Remote {
		r.Remote = "unconfirmed"
		if cfg, ce := vault.ReadS3(v.s3Path, v.data); ce == nil {
			p, _ := vault.Archive(v.dir, q.ID)
			if cfg.Upload(ctx, p, q.ID) == nil {
				r.Remote = "verified"
			}
		}
	}
	if e = vault.SaveReceipt(v.dir, r); e != nil {
		return e
	}
	p, e := vault.ReadPolicy(v.dir)
	if e == nil {
		return vault.Prune(ctx, v.dir, key, p.Retain)
	}
	return e
}

// Offline operator commands share bootstrap's exclusive instance lock. No browser
// endpoint accepts arbitrary paths, key material, external DB credentials or restores.
func runVaultOperator(command string, args []string) error {
	f := flag.NewFlagSet(command, flag.ContinueOnError)
	data := f.String("data", envOr("NODEVEYR_DATA", "/var/lib/nodeveyr"), "existing data root")
	keyFile := f.String("key-file", os.Getenv("NODEVEYR_VAULT_KEY_FILE"), "external private Vault key")
	id := f.String("id", "", "backup id")
	target := f.String("target", "", "new private scratch directory")
	confirm := f.String("confirm", "", "exact backup ID for scratch restore")
	game := f.Bool("game", false, "capture quiesced server-data")
	appKey := f.String("app-key-file", "", "optionally include separately protected app key")
	external := f.String("external-dump", "", "provider-created consistent logical SQL export")
	externalConfig := f.String("external-config", "", "provider private external DB adapter config")
	s3File := f.String("s3-file", os.Getenv("NODEVEYR_VAULT_S3_FILE"), "provider private S3 configuration")
	if e := f.Parse(args); e != nil {
		return e
	}
	if f.NArg() != 0 {
		return errors.New("unexpected arguments")
	}
	i, e := bootstrap.Open(*data, envOr("TZ", "UTC"), defaultReserve)
	if e != nil {
		return e
	}
	defer i.Close()
	dir, e := vault.OpenStore(i.Root)
	if e != nil {
		return e
	}
	key, e := vault.ReadKey(*keyFile, i.Root)
	if e != nil {
		return e
	}
	defer clear(key)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	if e = vault.Recover(ctx, dir, key); e != nil {
		return e
	}
	switch command {
	case "vault-fetch":
		if *confirm != *id {
			return errors.New("confirm exact remote backup ID")
		}
		cfg, e := vault.ReadS3(*s3File, i.Root)
		if e != nil {
			return e
		}
		r, e := cfg.Fetch(ctx, dir, *id, key)
		if e != nil {
			return e
		}
		return json.NewEncoder(os.Stdout).Encode(r)
	case "vault-list":
		rows, e := vault.Receipts(dir)
		if e != nil {
			return e
		}
		return json.NewEncoder(os.Stdout).Encode(rows)
	case "vault-reactivate":
		if *confirm != i.ID+"/"+*id {
			return errors.New("type exact instance/backup ID for offline replacement")
		}
		exe, e := os.Executable()
		if e != nil {
			return e
		}
		store, e := updater.NewStore(i.Root, filepath.Dir(exe), installedVersion)
		if e != nil {
			return e
		}
		st, e := store.Load()
		if e != nil || st.Transaction != "" {
			return errors.New("resolve update transaction before restore")
		}
		kp := *appKey
		if kp == "" {
			kp = filepath.Join(i.Root, "state/provider-app.key")
		}
		j, e := vault.Reactivate(ctx, i.Root, dir, i.ID, st.Active, *id, kp, key, *game, func() error {
			rt, e := fxserver.Active(i.Root)
			if e != nil {
				return e
			}
			_, e = fxserver.ReadConfig(i.Root, rt)
			return e
		})
		if e != nil {
			return e
		}
		return json.NewEncoder(os.Stdout).Encode(j)
	case "vault-clone":
		if *confirm != *id || *target == "" {
			return errors.New("confirm backup and provide a new resource staging path")
		}
		p, e := vault.Archive(dir, *id)
		if e != nil {
			return e
		}
		clone, e := vault.CloneResources(ctx, p, *target, key)
		if e != nil {
			return e
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"cloneId": clone, "requiresNewInstallation": true})
	case "vault-verify", "vault-restore":
		p, e := vault.Archive(dir, *id)
		if e != nil {
			return e
		}
		if command == "vault-restore" && (*target == "" || *confirm != *id) {
			return errors.New("explicit backup ID and new scratch target required")
		}
		dest := ""
		if command == "vault-restore" {
			dest = *target
		}
		m, e := vault.Verify(ctx, p, key, dest)
		if e != nil {
			return e
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"id": m.ID, "scope": m.Scope, "fileCount": len(m.Files), "schemaCount": len(m.Schema), "release": m.Release, "sameInstance": m.Instance == i.ID, "scratchOnly": dest != ""})
	case "vault-backup":
		exe, e := os.Executable()
		if e != nil {
			return e
		}
		store, e := updater.NewStore(i.Root, filepath.Dir(exe), installedVersion)
		if e != nil {
			return e
		}
		st, e := store.Load()
		if e != nil {
			return e
		}
		if st.Transaction != "" {
			return errors.New("resolve update transaction before backup")
		}
		job := vault.NewID()
		m := vault.Manifest{ID: job, Instance: i.ID, Release: st.Active, Scope: "app", Consistency: "offline_quiesced"}
		var sources []vault.Source
		if *game {
			m.Scope = "app_game"
			sources, e = vault.CollectGame(i.Root)
			if e != nil {
				return e
			}
		}
		if *appKey != "" {
			sources = append(sources, vault.Source{Path: "state/provider-app.key", File: *appKey})
		}
		if *externalConfig != "" {
			if !*game || *external != "" {
				return errors.New("external adapter requires game scope and one export source")
			}
			cfg, e := vault.ReadExternal(*externalConfig, i.Root)
			if e != nil {
				return e
			}
			p, e := cfg.Export(ctx, i.Root, dir)
			if e != nil {
				return e
			}
			defer os.Remove(p)
			*external = p
		}
		if *external != "" {
			if !*game {
				return errors.New("external dump requires explicit quiesced game scope")
			}
			sources = append(sources, vault.Source{Path: "external/game.sql", File: *external})
		}
		r := vault.Receipt{ID: job, Scope: m.Scope, Created: time.Now().UTC(), State: "running"}
		if e = vault.SaveReceipt(dir, r); e != nil {
			return e
		}
		r, e = vault.Create(ctx, dir, i.Root, key, m, sources)
		if e != nil {
			r.State = "failed"
			r.Reason = "capture_failed"
			r.Finished = time.Now().UTC()
		}
		if se := vault.SaveReceipt(dir, r); se != nil {
			return se
		}
		if e != nil {
			return e
		}
		return json.NewEncoder(os.Stdout).Encode(r)
	}
	return errors.New("invalid vault command")
}

// preUpdate is invoked only while the shared updater mutex is held. The
// transactional updater's own rollback snapshot remains mandatory even when
// this independent recovery archive is not configured.
func (v *vaultManager) preUpdate(ctx context.Context) error {
	p, e := vault.ReadPolicy(v.dir)
	if e != nil {
		return e
	}
	if !p.BeforeUpdates {
		return nil
	}
	key, e := v.key()
	if e != nil {
		return e
	}
	defer clear(key)
	return v.create(ctx, vaultRequest{Action: "create", ID: vault.NewID(), Scope: "app", IncludeKey: p.IncludeKey, Remote: false}, key)
}
