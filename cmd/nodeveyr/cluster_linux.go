package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"nodeveyr.local/core/internal/cluster"
	"nodeveyr.local/core/internal/core"
	"os"
	"time"
)

func registerClusterRoutes(mux *http.ServeMux, panel *core.Panel, authority string, s *cluster.Store) {
	origin := "https://" + authority
	primaryEnabled := os.Getenv("NODEVEYR_CLUSTER_PRIMARY") == "1"
	approved := os.Getenv("NODEVEYR_CLUSTER_PRIMARY_URL")
	if primaryEnabled && s != nil {
		mux.HandleFunc("POST "+cluster.EnrollmentPath, cluster.EnrollmentHandler(s, origin))
	}
	read := func(w http.ResponseWriter, r *http.Request) bool {
		session := setupSession(r)
		if !runtimeOrigin(r, authority, false) || r.URL.RawQuery != "" || session == "" {
			reply(w, 403, map[string]any{"code": "cluster_access_denied"})
			return false
		}
		ok, e := panel.CanReadStudio(r.Context(), session)
		if e != nil || !ok {
			reply(w, 403, map[string]any{"code": "cluster_access_denied"})
			return false
		}
		if s == nil {
			reply(w, 503, map[string]any{"code": "cluster_state_unavailable"})
			return false
		}
		return true
	}
	mux.HandleFunc("GET /api/cluster", func(w http.ResponseWriter, r *http.Request) {
		if !read(w, r) {
			return
		}
		v, e := s.View(time.Now())
		if e != nil {
			reply(w, 503, map[string]any{"code": "cluster_state_unavailable"})
			return
		}
		observabilityJSON(w, map[string]any{"membership": v, "primaryEnabled": primaryEnabled, "approvedPrimary": approved})
	})
	mux.HandleFunc("POST /api/cluster/{action}", func(w http.ResponseWriter, r *http.Request) {
		if !read(w, r) {
			return
		}
		id := r.Header.Get("Idempotency-Key")
		action := r.PathValue("action")
		session := setupSession(r)
		if !runtimeOrigin(r, authority, true) || r.Header.Get("Content-Type") != "application/json" || !runtimeOperationID.MatchString(id) {
			reply(w, 403, map[string]any{"code": "cluster_access_denied"})
			return
		}
		var q struct {
			Revision   uint64              `json:"revision"`
			Node       string              `json:"node,omitempty"`
			Invitation *cluster.Invitation `json:"invitation,omitempty"`
		}
		raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
		if e != nil {
			reply(w, 400, map[string]any{"code": "invalid_request"})
			return
		}
		d := json.NewDecoder(bytes.NewReader(raw))
		d.DisallowUnknownFields()
		var extra any
		if d.Decode(&q) != nil || d.Decode(&extra) != io.EOF || q.Revision == 0 {
			reply(w, 400, map[string]any{"code": "invalid_request"})
			return
		}
		switch action {
		case "create", "invite":
			if !primaryEnabled || q.Invitation != nil || q.Node != "" {
				reply(w, 403, map[string]any{"code": "cluster_provider_disabled"})
				return
			}
		case "join":
			if q.Invitation == nil || q.Invitation.Origin != approved || !cluster.Origin(approved) || q.Node != "" {
				reply(w, 403, map[string]any{"code": "cluster_origin_not_approved"})
				return
			}
		case "revoke":
			if q.Node == "" || q.Invitation != nil {
				reply(w, 400, map[string]any{"code": "invalid_request"})
				return
			}
		case "leave", "cancel-invites", "reset-identity", "rotate-key":
			if q.Node != "" || q.Invitation != nil {
				reply(w, 400, map[string]any{"code": "invalid_request"})
				return
			}
		default:
			reply(w, 400, map[string]any{"code": "invalid_action"})
			return
		}
		hash := sha256.Sum256(raw)
		admission, _ := json.Marshal(map[string]string{"action": action, "fingerprint": hex.EncodeToString(hash[:]), "operationId": id})
		status, code, e := panel.AdmitCluster(r.Context(), session, bytes.NewReader(admission))
		if e != nil || status != 204 {
			if status != 403 && status != 409 {
				status = 503
			}
			reply(w, status, map[string]any{"code": code})
			return
		}
		allow := func() bool {
			ok, e := panel.CanCommitCluster(r.Context(), session, action == "revoke" || action == "leave" || action == "cancel-invites")
			return e == nil && ok
		}
		now := time.Now()
		var v cluster.View
		var invitation cluster.Invitation
		switch action {
		case "create":
			v, e = s.Create(q.Revision, origin, now, allow)
		case "invite":
			v, invitation, e = s.Invite(q.Revision, now, allow)
		case "join":
			v, e = cluster.Join(r.Context(), s, cluster.Client(), approved, q.Revision, *q.Invitation, allow)
		case "revoke":
			v, e = s.Revoke(q.Revision, q.Node, now, allow)
		case "leave":
			v, e = s.Leave(q.Revision, now, allow)
		case "cancel-invites":
			v, e = s.CancelInvites(q.Revision, now, allow)
		case "reset-identity":
			v, e = s.ResetStandalone(q.Revision, now, allow)
		case "rotate-key":
			v, e = s.Rotate(q.Revision, now, allow)
		}
		if e != nil {
			reply(w, 409, map[string]any{"code": "cluster_action_refused_or_unknown"})
			return
		}
		out := map[string]any{"membership": v}
		if action == "invite" {
			out["invitation"] = invitation
		}
		observabilityJSON(w, out)
	})
}
