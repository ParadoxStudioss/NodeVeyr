package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"nodeveyr.local/core/internal/core"
	"nodeveyr.local/core/internal/fxserver"
	"regexp"
	"unicode/utf8"
)

func worldReadHandler(panel *core.Panel, authority string, game *fxserver.Supervisor) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		view := r.PathValue("view")
		session := setupSession(r)
		if !runtimeOrigin(r, authority, false) || session == "" || r.URL.RawQuery != "" {
			reply(w, 403, map[string]any{"code": "world_denied"})
			return
		}
		allowed, err := panel.CanReadWorld(r.Context(), session, view)
		if err != nil {
			reply(w, 503, map[string]any{"code": "world_unavailable"})
			return
		}
		if !allowed {
			reply(w, 403, map[string]any{"code": "world_denied"})
			return
		}
		out := fxserver.WorldSnapshot{State: "offline", Rows: []fxserver.WorldRow{}}
		if game != nil {
			out = game.World(view)
			if view == "network" {
				probe := game.ProbeNetwork(r.Context())
				out.Endpoint = &probe
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	}
}
func worldDutyHandler(panel *core.Panel, authority string, game *fxserver.Supervisor) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		session := setupSession(r)
		if !runtimeOrigin(r, authority, true) || session == "" || r.URL.RawQuery != "" {
			reply(w, 403, map[string]any{"code": "world_denied"})
			return
		}
		kind, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || kind != "application/json" {
			reply(w, 415, map[string]any{"code": "invalid_content_type"})
			return
		}
		var request struct {
			Confirmed bool                      `json:"confirmed"`
			Operation fxserver.OperationRequest `json:"operation"`
		}
		d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
		d.DisallowUnknownFields()
		if d.Decode(&request) != nil || d.Decode(new(json.RawMessage)) != io.EOF || !request.Confirmed || request.Operation.Effect != "framework.duty" || !request.Operation.Valid() {
			reply(w, 400, map[string]any{"code": "invalid_world_action"})
			return
		}
		q := request.Operation
		if game == nil {
			reply(w, 409, map[string]any{"code": "world_unavailable"})
			return
		}
		canonical, _ := json.Marshal(q)
		fingerprint := sha256.Sum256(canonical)
		body, _ := json.Marshal(map[string]any{"effect": q.Effect, "operationId": q.ID, "generation": q.Generation, "fingerprint": hex.EncodeToString(fingerprint[:]), "reason": q.Reason})
		status, code, err := panel.AdmitRuntimeEffect(r.Context(), session, bytes.NewReader(body))
		if err != nil || status != 204 && status != 403 && status != 409 {
			reply(w, 503, map[string]any{"code": "world_authorization_unavailable"})
			return
		}
		if status != 204 {
			reply(w, status, map[string]any{"code": code})
			return
		}
		if game.QueueWorldDuty(q, func(ctx context.Context) (bool, error) { return panel.CanCommitWorld(ctx, session) }) != nil {
			reply(w, 409, map[string]any{"code": "world_action_not_queued", "operationId": q.ID})
			return
		}
		reply(w, 202, map[string]any{"operationId": q.ID, "result": "accepted"})
	}
}

var alertProviderPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,47}$`)
var alertSignaturePattern = regexp.MustCompile(`^[0-9a-f]{128}$`)

func registerAlertRoutes(mux *http.ServeMux, panel *core.Panel, authority string, game *fxserver.Supervisor) {
	var intakeLimit communityLimit
	for _, route := range []string{"admin", "intake"} {
		mux.HandleFunc("POST /api/alerts/"+route, func(w http.ResponseWriter, r *http.Request) {
			if !runtimeOrigin(r, authority, route == "admin") || r.URL.RawQuery != "" {
				reply(w, 403, map[string]any{"code": "alert_origin"})
				return
			}
			if route == "intake" && !intakeLimit.allow(120) {
				reply(w, 429, map[string]any{"code": "rate_limited"})
				return
			}
			kind, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if err != nil || kind != "application/json" {
				reply(w, 415, map[string]any{"code": "invalid_content_type"})
				return
			}
			body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
			if err != nil || !json.Valid(body) || !utf8.Valid(body) {
				reply(w, 400, map[string]any{"code": "invalid_request"})
				return
			}
			session := setupSession(r)
			path := "/alerts/admin"
			if route == "admin" && session == "" {
				reply(w, 403, map[string]any{"code": "alert_denied"})
				return
			}
			if route == "intake" {
				session = ""
				path = "/operator/alerts/intake"
				p, sig := r.Header.Values("X-NodeVeyr-Alert-Provider"), r.Header.Values("X-NodeVeyr-Alert-Signature")
				if len(p) != 1 || len(sig) != 1 || !alertProviderPattern.MatchString(p[0]) || !alertSignaturePattern.MatchString(sig[0]) {
					reply(w, 401, map[string]any{"code": "invalid_alert_signature"})
					return
				}
				var hint struct {
					Session string `json:"session"`
				}
				_ = json.Unmarshal(body, &hint)
				live := ""
				if game != nil && game.FreshWorldSession(hint.Session) {
					live = hint.Session
				}
				body, _ = json.Marshal(map[string]string{"raw": string(body), "provider": p[0], "signature": sig[0], "liveSession": live})
			}
			response, err := panel.SubmitSetup(r.Context(), path, session, "", bytes.NewReader(body))
			if err != nil {
				reply(w, 503, map[string]any{"code": "alert_unavailable"})
				return
			}
			defer response.Body.Close()
			out, err := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
			if err != nil || len(out) > 1<<20 || !json.Valid(out) {
				reply(w, 503, map[string]any{"code": "alert_unavailable"})
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(response.StatusCode)
			_, _ = w.Write(out)
		})
	}
}
