package main

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"nodeveyr.local/core/internal/studio"
	"nodeveyr.local/core/internal/vault"
)

// A production-like promotion retains the previous content-addressed package
// and requires an independently verified, protected application backup.
func (m *updateManager) studioBackup(ctx context.Context, compensation string) (string, error) {
	v := m.vault
	if v == nil {
		return "", errors.New("vault_unavailable")
	}
	key, e := v.key()
	if e != nil {
		return "", e
	}
	defer clear(key)
	st, e := m.store.Load()
	if e != nil || st.Transaction != "" {
		return "", errors.New("update_transaction_unresolved")
	}
	id := vault.NewID()
	manifest := vault.Manifest{ID: id, Instance: v.instance, Release: st.Active, Scope: "app", Consistency: "sqlite_online"}
	sources := []vault.Source{}
	if compensation != "" {
		f, e := os.CreateTemp(v.dir, ".studio-compensation-")
		if e != nil {
			return "", e
		}
		defer os.Remove(f.Name())
		_, e = f.WriteString(compensation + "\n")
		if e == nil {
			e = f.Sync()
		}
		ce := f.Close()
		if e != nil {
			return "", e
		}
		if ce != nil {
			return "", ce
		}
		sources = append(sources, vault.Source{Path: "external/game.sql", File: f.Name()})
	}
	r, e := vault.Create(ctx, v.dir, v.data, key, manifest, sources)
	if e != nil {
		return "", e
	}
	r.Protected = true
	if e = vault.SaveReceipt(v.dir, r); e != nil {
		return "", e
	}
	return id, nil
}
func (m *updateManager) studioDatabase() (studio.DatabaseConfig, error) {
	if m.vault == nil {
		return studio.DatabaseConfig{}, errors.New("database_unavailable")
	}
	return studio.ReadDatabaseConfig(os.Getenv("NODEVEYR_STUDIO_DATABASE_FILE"), m.vault.data)
}
func (m *updateManager) studioGet(w http.ResponseWriter, r *http.Request, action string) {
	switch action {
	case "deployments":
		v, e := m.studio.DeploymentState()
		if e != nil {
			studioError(w, e)
			return
		}
		reply(w, 200, map[string]any{"state": v, "scope": "isolated_or_provider_managed", "liveResource": os.Getenv("NODEVEYR_STUDIO_LIVE_RESOURCE")})
	case "git-review":
		v, e := studio.ReviewGit(r.Context(), os.Getenv("NODEVEYR_STUDIO_GIT_MIRROR"), r.URL.Query().Get("commit"))
		if e != nil {
			studioError(w, e)
			return
		}
		reply(w, 200, map[string]any{"result": v})
	case "database":
		if m.vault == nil {
			reply(w, 503, map[string]any{"code": "database_unavailable"})
			return
		}
		v, e := studio.AppSchema(r.Context(), filepath.Join(m.vault.data, vault.DBPath))
		if e != nil {
			studioError(w, e)
			return
		}
		c, ce := m.studioDatabase()
		reply(w, 200, map[string]any{"application": v, "externalConfigured": ce == nil, "writeConfigured": ce == nil && c.WriteDefaults != "", "table": c.Table, "key": c.Key, "columns": c.Columns})
	case "database-history":
		v, e := m.studio.DatabaseHistory()
		if e != nil {
			studioError(w, e)
			return
		}
		reply(w, 200, map[string]any{"history": v})
	case "database-schema", "database-rows":
		c, e := m.studioDatabase()
		if e != nil {
			studioError(w, e)
			return
		}
		var v studio.QueryResult
		if action == "database-schema" {
			v, e = c.Schema(r.Context(), m.vault.data)
		} else {
			v, e = c.Read(r.Context(), m.vault.data, 100)
		}
		if e != nil {
			studioError(w, e)
			return
		}
		if e = m.studio.RecordDatabase(studio.DatabaseEvent{Action: action, State: "observed", LatencyMS: v.LatencyMS}); e != nil {
			studioError(w, e)
			return
		}
		reply(w, 200, map[string]any{"result": v})
	}
}
func studioPlanError(w http.ResponseWriter, e error) {
	if errors.Is(e, studio.ErrConflict) {
		reply(w, 409, map[string]any{"code": "revision_conflict"})
		return
	}
	reply(w, 400, map[string]any{"code": "plan_or_qualification_refused"})
}
func studioMutationContext(r *http.Request) (context.Context, context.CancelFunc) {
	return context.WithTimeout(r.Context(), 4*time.Minute)
}
