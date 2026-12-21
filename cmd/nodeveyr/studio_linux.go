package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"nodeveyr.local/core/internal/core"
	"nodeveyr.local/core/internal/studio"
	"os"
	"strings"
	"time"
)

func studioError(w http.ResponseWriter, e error) {
	status, code := 400, "studio_request_refused"
	switch {
	case errors.Is(e, studio.ErrConflict):
		status, code = 409, "revision_conflict"
	case errors.Is(e, studio.ErrMissing):
		status, code = 404, "file_missing"
	case errors.Is(e, studio.ErrLimit):
		status, code = 413, "workspace_limit"
	case errors.Is(e, studio.ErrPath):
		code = "invalid_workspace_path"
	}
	reply(w, status, map[string]any{"code": code})
}
func registerStudioRoutes(mux *http.ServeMux, panel *core.Panel, authority string, m *updateManager) {
	canRead := func(w http.ResponseWriter, r *http.Request) bool {
		w.Header().Set("Cache-Control", "no-store")
		if !runtimeOrigin(r, authority, false) || setupSession(r) == "" {
			reply(w, 403, map[string]any{"code": "studio_access_denied"})
			return false
		}
		ok, e := panel.CanReadStudio(r.Context(), setupSession(r))
		if e != nil || !ok {
			reply(w, 403, map[string]any{"code": "studio_access_denied"})
			return false
		}
		return true
	}
	mux.HandleFunc("GET /api/studio/files", func(w http.ResponseWriter, r *http.Request) {
		if !canRead(w, r) {
			return
		}
		rows, e := m.studio.List()
		if e != nil {
			studioError(w, e)
			return
		}
		reply(w, 200, map[string]any{"root": "isolated_dev", "files": rows, "maxFileBytes": studio.MaxFile})
	})
	mux.HandleFunc("GET /api/studio/file", func(w http.ResponseWriter, r *http.Request) {
		if !canRead(w, r) {
			return
		}
		path := r.URL.Query().Get("path")
		var f studio.File
		var e error
		if rev := r.URL.Query().Get("revision"); rev != "" {
			f, e = m.studio.Revision(path, rev)
		} else {
			f, e = m.studio.Read(path)
		}
		if e != nil {
			studioError(w, e)
			return
		}
		reply(w, 200, map[string]any{"path": f.Path, "revision": f.Revision, "content": f.Content, "bytes": f.Bytes})
	})
	mux.HandleFunc("GET /api/studio/history", func(w http.ResponseWriter, r *http.Request) {
		if !canRead(w, r) {
			return
		}
		rows, e := m.studio.History(r.URL.Query().Get("path"))
		if e != nil {
			studioError(w, e)
			return
		}
		reply(w, 200, map[string]any{"revisions": rows})
	})
	mux.HandleFunc("GET /api/studio/packages", func(w http.ResponseWriter, r *http.Request) {
		if !canRead(w, r) {
			return
		}
		ids, e := m.studio.Packages()
		if e != nil {
			studioError(w, e)
			return
		}
		reply(w, 200, map[string]any{"digests": ids, "gitConfigured": os.Getenv("NODEVEYR_STUDIO_GIT_MIRROR") != "", "remoteConfigured": os.Getenv("NODEVEYR_STUDIO_GIT_ORIGIN") != "", "maxTarBytes": studio.MaxTar})
	})
	mux.HandleFunc("GET /api/studio/package", func(w http.ResponseWriter, r *http.Request) {
		if !canRead(w, r) {
			return
		}
		v, e := m.studio.Package(r.URL.Query().Get("digest"))
		if e != nil {
			studioError(w, e)
			return
		}
		reply(w, 200, map[string]any{"package": v})
	})
	for _, action := range []string{"deployments", "git-review", "database", "database-schema", "database-rows", "database-history"} {
		mux.HandleFunc("GET /api/studio/"+action, func(w http.ResponseWriter, r *http.Request) {
			if canRead(w, r) {
				m.studioGet(w, r, action)
			}
		})
	}
	mux.HandleFunc("POST /api/studio/{action}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		session := setupSession(r)
		action := r.PathValue("action")
		if !runtimeOrigin(r, authority, true) || session == "" || r.URL.RawQuery != "" || r.Header.Get("Content-Type") != "application/json" {
			reply(w, 403, map[string]any{"code": "studio_access_denied"})
			return
		}
		if action != "write" && action != "delete" && action != "validate" && action != "intake" && action != "git" && action != "git-remote" && action != "deployment-plan" && action != "deployment-apply" && action != "database-plan" && action != "database-apply" && action != "config-plan" && action != "config-apply" {
			reply(w, 400, map[string]any{"code": "invalid_action"})
			return
		}
		limit := int64(2 << 20)
		if action == "intake" {
			limit = 6 << 20
		}
		raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
		if e != nil {
			reply(w, 413, map[string]any{"code": "workspace_limit"})
			return
		}
		var q struct {
			Path        string           `json:"path"`
			Base        string           `json:"base"`
			Content     string           `json:"content"`
			Resource    string           `json:"resource"`
			Commit      string           `json:"commit"`
			Archive     []byte           `json:"archive"`
			Environment string           `json:"environment"`
			Candidate   string           `json:"candidate"`
			Plan        string           `json:"plan"`
			Rollback    bool             `json:"rollback"`
			Change      studio.RowChange `json:"change"`
		}
		d := json.NewDecoder(bytes.NewReader(raw))
		d.DisallowUnknownFields()
		var extra any
		if d.Decode(&q) != nil || d.Decode(&extra) != io.EOF {
			reply(w, 400, map[string]any{"code": "invalid_request"})
			return
		}
		if action == "deployment-plan" || action == "database-plan" || action == "config-plan" {
			if !canRead(w, r) {
				return
			}
			if action == "config-plan" {
				if m.host == nil || m.host.game == nil || !strings.HasSuffix(q.Path, ".cfg") {
					studioPlanError(w, errors.New("configuration unavailable"))
					return
				}
				f, e := m.studio.Read(q.Path)
				if e != nil || f.Revision != q.Base {
					studioPlanError(w, studio.ErrConflict)
					return
				}
				v, e := m.host.game.PreviewStudioConfig(f.Content)
				if e != nil {
					studioPlanError(w, e)
					return
				}
				reply(w, 200, map[string]any{"plan": v})
				return
			}
			if action == "deployment-plan" {
				v, e := m.studio.Plan(q.Environment, q.Resource, q.Candidate, q.Rollback, q.Environment == "production" && q.Resource != "" && q.Resource == os.Getenv("NODEVEYR_STUDIO_LIVE_RESOURCE"))
				if e != nil {
					studioPlanError(w, e)
					return
				}
				reply(w, 200, map[string]any{"plan": v, "liveTarget": q.Environment == "production" && q.Resource == os.Getenv("NODEVEYR_STUDIO_LIVE_RESOURCE") && q.Resource != ""})
				return
			}
			c, e := m.studioDatabase()
			if e != nil {
				studioPlanError(w, e)
				return
			}
			v, e := c.Preview(r.Context(), m.vault.data, q.Change)
			if e != nil {
				studioPlanError(w, e)
				return
			}
			reply(w, 200, map[string]any{"plan": v, "scope": "single_row_compare_and_swap", "backupRequired": true})
			return
		}
		if action == "validate" {
			if !canRead(w, r) {
				return
			}
			reply(w, 200, map[string]any{"warnings": studio.Validate(q.Path, q.Content), "scope": "static_preview_only"})
			return
		}
		id := r.Header.Get("Idempotency-Key")
		if !runtimeOperationID.MatchString(id) {
			reply(w, 400, map[string]any{"code": "invalid_operation_id"})
			return
		}
		sum := sha256.Sum256(raw)
		admission, _ := json.Marshal(map[string]string{"action": action, "fingerprint": hex.EncodeToString(sum[:]), "operationId": id})
		status, code, e := panel.AdmitStudio(r.Context(), session, bytes.NewReader(admission))
		if e != nil || status != 204 {
			if status != 403 && status != 409 {
				status = 503
			}
			reply(w, status, map[string]any{"code": code})
			return
		}
		// Serialize against updates. Do not retain a queued authorization after the session expires.
		if !m.mu.TryLock() {
			reply(w, 409, map[string]any{"code": "maintenance_busy"})
			return
		}
		defer m.mu.Unlock()
		ok, e := panel.CanCommitStudio(r.Context(), session)
		if e != nil || !ok {
			reply(w, 403, map[string]any{"code": "studio_access_denied"})
			return
		}
		if action == "deployment-apply" || action == "database-apply" || action == "config-apply" {
			_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(4 * time.Minute))
			ctx, cancel := studioMutationContext(r)
			defer cancel()
			authorize := func() bool { ok, e := panel.CanCommitStudio(ctx, session); return e == nil && ok }
			if action == "config-apply" {
				if m.host == nil || m.host.game == nil || !strings.HasSuffix(q.Path, ".cfg") {
					studioPlanError(w, errors.New("configuration unavailable"))
					return
				}
				f, e := m.studio.Read(q.Path)
				if e != nil || f.Revision != q.Base {
					studioPlanError(w, studio.ErrConflict)
					return
				}
				backup, e := m.studioBackup(ctx, "")
				if e != nil {
					studioPlanError(w, e)
					return
				}
				e = m.host.game.WithStudioConfig(ctx, panel.GameLicense, f.Content, q.Plan, authorize)
				if e != nil {
					reply(w, 409, map[string]any{"code": "configuration_refused_or_recovery_required", "backup": backup})
					return
				}
				reply(w, 200, map[string]any{"state": "committed", "backup": backup})
				return
			}
			if action == "deployment-apply" {
				var activation []func(context.Context, studio.Package, func() error) error
				if q.Environment == "production" && q.Resource != "" && q.Resource == os.Getenv("NODEVEYR_STUDIO_LIVE_RESOURCE") {
					if m.host == nil || m.host.game == nil || m.vault == nil {
						studioPlanError(w, errors.New("game_unavailable"))
						return
					}
					activation = append(activation, func(c context.Context, p studio.Package, commit func() error) error {
						return m.host.game.WithStudioPromotion(c, panel.GameLicense, q.Resource, p.Resource != "", func() error { return studio.MaterializeRuntime(m.vault.data, q.Resource, p) }, authorize, commit)
					})
				}
				receipt, e := m.studio.Apply(ctx, q.Environment, q.Resource, q.Candidate, q.Plan, q.Rollback, func(c context.Context) (string, error) { return m.studioBackup(c, "") }, func(_ context.Context, _ studio.Package) error {
					if !authorize() {
						return errors.New("authorization_expired")
					}
					return nil
				}, activation...)
				if e != nil {
					studioPlanError(w, e)
					return
				}
				reply(w, 200, map[string]any{"receipt": receipt, "liveApplied": receipt.Live})
				return
			}
			c, e := m.studioDatabase()
			if e != nil {
				studioPlanError(w, e)
				return
			}
			if e = m.studio.RecordDatabase(studio.DatabaseEvent{Operation: id, Action: "database-apply", State: "pending"}); e != nil {
				studioError(w, e)
				return
			}
			start := time.Now()
			backup, e := c.Apply(ctx, m.vault.data, q.Change, q.Plan, func(c context.Context, sql string) (string, error) {
				b, e := m.studioBackup(c, sql)
				if e != nil {
					return b, e
				}
				e = m.studio.RecordDatabase(studio.DatabaseEvent{Operation: id, Action: "database-apply", State: "backup_verified", Backup: b})
				return b, e
			}, authorize)
			outcome := "committed"
			if e != nil {
				outcome = "refused_or_unknown"
			}
			je := m.studio.RecordDatabase(studio.DatabaseEvent{Operation: id, Action: "database-apply", State: outcome, Backup: backup, LatencyMS: float64(time.Since(start).Microseconds()) / 1000})
			if je != nil {
				e = errors.Join(e, je)
			}
			if e != nil {
				reply(w, 409, map[string]any{"code": "database_change_refused_or_outcome_unknown", "backup": backup, "inspectBeforeRetry": true})
				return
			}
			reply(w, 200, map[string]any{"state": "committed", "backup": backup})
			return
		}
		if action == "intake" || action == "git" || action == "git-remote" {
			if q.Path != "" || q.Base != "" || q.Content != "" || (action == "intake" && q.Commit != "") || ((action == "git" || action == "git-remote") && len(q.Archive) != 0) {
				reply(w, 400, map[string]any{"code": "invalid_request"})
				return
			}
			data := q.Archive
			if action == "git" || action == "git-remote" {
				_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(40 * time.Second))
				if action == "git" {
					data, e = studio.GitArchive(r.Context(), os.Getenv("NODEVEYR_STUDIO_GIT_MIRROR"), q.Commit)
				} else {
					data, e = studio.GitRemoteArchive(r.Context(), os.Getenv("NODEVEYR_STUDIO_GIT_ORIGIN"), q.Commit)
				}
				if e != nil {
					studioError(w, e)
					return
				}
			}
			if r.Context().Err() != nil {
				return
			}
			ok, e = panel.CanCommitStudio(r.Context(), session)
			if e != nil || !ok {
				reply(w, 403, map[string]any{"code": "studio_access_denied"})
				return
			}
			v, e := m.studio.Intake(q.Resource, q.Commit, data)
			if e != nil {
				studioError(w, e)
				return
			}
			reply(w, 200, map[string]any{"package": v, "state": "isolated_package", "operationId": id, "liveApplied": false})
			return
		}
		if q.Resource != "" || q.Commit != "" || len(q.Archive) != 0 {
			reply(w, 400, map[string]any{"code": "invalid_request"})
			return
		}
		f, e := m.studio.Write(q.Path, q.Base, q.Content, action == "delete")
		if e != nil {
			studioError(w, e)
			return
		}
		reply(w, 200, map[string]any{"file": f, "state": "workspace_changed", "operationId": id, "liveApplied": false})
	})
}
