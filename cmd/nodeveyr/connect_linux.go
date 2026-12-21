package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"nodeveyr.local/core/internal/connect"
	"nodeveyr.local/core/internal/core"
	"nodeveyr.local/core/internal/fxserver"
	"os"
	"sort"
	"time"
)

func (m *updateManager) connectFacts(game *fxserver.Supervisor) connect.Facts {
	u := m.view()
	f := connect.Facts{Health: "inactive", Product: u.State.Active, Maintenance: "none", UpdateAvailable: u.State.Candidate != nil}
	if u.State.Approved && u.State.Candidate != nil {
		f.Maintenance = "approved_update"
	}
	if game != nil {
		g := game.State()
		f.Health = g.State
		f.Runtime = g.Build
		f.Generation = g.Generation
		b := game.BridgeStatus()
		if b.ObservedAt != nil && time.Since(*b.ObservedAt) >= 0 && time.Since(*b.ObservedAt) <= 15*time.Second && b.Generation == g.Generation && b.State == "ready" {
			f.Players = b.Players
			f.Ready = g.State == "running"
		}
	}
	return f
}
func connectIncidents(game *fxserver.Supervisor) []connect.Incident {
	out := []connect.Incident{}
	if game != nil {
		for _, v := range game.Incidents() {
			out = append(out, connect.Incident{ID: v.ID, At: v.At.Unix(), Generation: v.Generation, Severity: v.Severity, Acknowledged: v.Acknowledged})
		}
		sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	}
	return out
}
func (m *updateManager) runConnect(ctx context.Context, game *fxserver.Supervisor) {
	if m.connect == nil || os.Getenv("NODEVEYR_CONNECT_ENABLED") != "1" {
		return
	}
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	client := connect.Client()
	for {
		_ = m.connect.Observe(m.connectFacts(game), time.Now())
		if url := os.Getenv("NODEVEYR_CONNECT_WEBHOOK_URL"); url != "" {
			_ = m.connect.Deliver(ctx, client, url, time.Now())
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
func registerConnect(mux *http.ServeMux, panel *core.Panel, authority string, m *updateManager, game *fxserver.Supervisor) {
	s := m.connect
	if s == nil {
		return
	}
	enabled := os.Getenv("NODEVEYR_CONNECT_ENABLED") == "1"
	if enabled {
		mux.Handle(connect.Prefix, &connect.API{Store: s, Authority: authority, Facts: func() connect.Facts { return m.connectFacts(game) }, Incidents: func() []connect.Incident { return connectIncidents(game) }})
	}
	read := func(w http.ResponseWriter, r *http.Request) bool {
		if !runtimeOrigin(r, authority, false) || r.URL.RawQuery != "" || setupSession(r) == "" {
			reply(w, 403, map[string]any{"code": "connect_access_denied"})
			return false
		}
		ok, e := panel.CanReadStudio(r.Context(), setupSession(r))
		if e != nil || !ok {
			reply(w, 403, map[string]any{"code": "connect_access_denied"})
			return false
		}
		return true
	}
	mux.HandleFunc("GET /api/connect", func(w http.ResponseWriter, r *http.Request) {
		if !read(w, r) {
			return
		}
		observabilityJSON(w, map[string]any{"enabled": enabled, "state": s.View(), "extensionTrustConfigured": os.Getenv("NODEVEYR_CONNECT_EXTENSION_ROOT") != "", "webhookConfigured": os.Getenv("NODEVEYR_CONNECT_WEBHOOK_URL") != "", "providerServer": os.Getenv("NODEVEYR_CONNECT_PROVIDER_SERVER"), "peerServer": os.Getenv("NODEVEYR_CONNECT_PEER_SERVER")})
	})
	mux.HandleFunc("POST /api/connect/{action}", func(w http.ResponseWriter, r *http.Request) {
		if !read(w, r) {
			return
		}
		action := r.PathValue("action")
		id := r.Header.Get("Idempotency-Key")
		if !enabled || !runtimeOrigin(r, authority, true) || r.Header.Get("Content-Type") != "application/json" || !runtimeOperationID.MatchString(id) {
			reply(w, 403, map[string]any{"code": "connect_access_denied"})
			return
		}
		var q struct {
			Label        string           `json:"label,omitempty"`
			ID           string           `json:"id,omitempty"`
			Scopes       []string         `json:"scopes,omitempty"`
			TTL          int64            `json:"ttl,omitempty"`
			URL          string           `json:"url,omitempty"`
			Consent      bool             `json:"consent,omitempty"`
			Version      string           `json:"version,omitempty"`
			Digest       string           `json:"digest,omitempty"`
			Confirmation string           `json:"confirmation"`
			Catalog      *connect.Catalog `json:"catalog,omitempty"`
			Package      *connect.Package `json:"package,omitempty"`
			Permissions  []string         `json:"permissions,omitempty"`
		}
		raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 512<<10))
		if e != nil {
			reply(w, 400, map[string]any{"code": "invalid_request"})
			return
		}
		d := json.NewDecoder(bytes.NewReader(raw))
		d.DisallowUnknownFields()
		var extra any
		if d.Decode(&q) != nil || d.Decode(&extra) != io.EOF || q.Confirmation != action {
			reply(w, 400, map[string]any{"code": "confirmation_required"})
			return
		}
		switch action {
		case "issue", "revoke", "hook-enable", "hook-disable", "catalog", "catalog-fetch", "install", "catalog-install", "enable", "disable", "rollback", "remove", "run", "provider-read", "peer-read":
		default:
			reply(w, 400, map[string]any{"code": "invalid_action"})
			return
		}
		hash := sha256.Sum256(raw)
		admission, _ := json.Marshal(map[string]string{"action": action, "fingerprint": hex.EncodeToString(hash[:]), "operationId": id})
		session := setupSession(r)
		status, code, e := panel.AdmitConnect(r.Context(), session, bytes.NewReader(admission))
		if e != nil || status != 204 {
			if status != 403 && status != 409 {
				status = 503
			}
			reply(w, status, map[string]any{"code": code})
			return
		}
		emergency := action == "revoke" || action == "hook-disable" || action == "disable"
		allow := func() bool { ok, e := panel.CanCommitConnect(r.Context(), session, emergency); return e == nil && ok }
		now := time.Now()
		root := os.Getenv("NODEVEYR_CONNECT_EXTENSION_ROOT")
		out := map[string]any{}
		switch action {
		case "issue":
			var t connect.Token
			var token string
			t, token, e = s.Issue(q.Label, q.Scopes, q.TTL, now, allow)
			out["credential"] = token
			out["token"] = t
		case "revoke":
			e = s.Revoke(q.ID, now, allow)
		case "hook-enable":
			var h connect.Hook
			var secret string
			h, secret, e = s.AddHook(q.Label, q.URL, os.Getenv("NODEVEYR_CONNECT_WEBHOOK_URL"), q.Consent, now, allow)
			out["hook"] = h
			out["credential"] = secret
		case "hook-disable":
			e = s.DisableHook(q.ID, now, allow)
		case "catalog":
			if q.Catalog == nil {
				e = connect.ErrDenied
			} else {
				e = s.Catalog(*q.Catalog, root, now, allow)
			}
		case "catalog-fetch":
			if !allow() {
				e = connect.ErrDenied
			} else {
				var c connect.Catalog
				c, e = connect.FetchCatalog(r.Context(), connect.Client(), os.Getenv("NODEVEYR_CONNECT_CATALOG_URL"))
				if e == nil {
					e = s.Catalog(c, root, now, allow)
				}
			}
		case "catalog-install":
			e = s.FetchInstall(r.Context(), connect.Client(), os.Getenv("NODEVEYR_CONNECT_PACKAGE_ORIGIN"), q.ID, q.Version, q.Digest, root, q.Permissions, now, allow)
		case "install":
			if q.Package == nil {
				e = connect.ErrDenied
			} else {
				e = s.Install(r.Context(), *q.Package, root, q.Permissions, now, allow)
			}
		case "enable", "disable", "rollback", "remove":
			e = s.PluginAction(q.ID, action, root, now, allow)
		case "run":
			var value int32
			value, e = s.Run(r.Context(), q.ID, root, m.connectFacts(game).Players, now, allow)
			out["result"] = value
		case "provider-read", "peer-read":
			if !allow() {
				e = connect.ErrDenied
				break
			}
			if action == "provider-read" {
				var key string
				key, e = connect.CredentialFromEnv("NODEVEYR_CONNECT_PROVIDER_CREDENTIAL_FILE")
				if e == nil {
					out["provider"], e = connect.FetchProvider(r.Context(), connect.Client(), os.Getenv("NODEVEYR_CONNECT_PROVIDER_ORIGIN"), os.Getenv("NODEVEYR_CONNECT_PROVIDER_SERVER"), key, now)
				}
			} else {
				var key string
				key, e = connect.CredentialFromEnv("NODEVEYR_CONNECT_PEER_CREDENTIAL_FILE")
				if e == nil {
					out["peer"], e = connect.FetchPeer(r.Context(), connect.Client(), os.Getenv("NODEVEYR_CONNECT_PEER_ORIGIN"), os.Getenv("NODEVEYR_CONNECT_PEER_SERVER"), key, now)
				}
			}
			if !allow() {
				e = connect.ErrDenied
			}
		}
		if e != nil {
			reply(w, 409, map[string]any{"code": "connect_action_refused_or_unknown"})
			return
		}
		out["state"] = s.View()
		observabilityJSON(w, out)
	})
}
