package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"nodeveyr.local/core/internal/core"
	"nodeveyr.local/core/internal/fxserver"
	"regexp"
	"strconv"
	"time"
)

func telemetryHandler(panel *core.Panel, authority string, game *fxserver.Supervisor) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		session := setupSession(r)
		if !runtimeOrigin(r, authority, false) || session == "" {
			reply(w, 403, map[string]any{"code": "runtime_access_denied"})
			return
		}
		allowed, e := panel.CanReadRuntime(r.Context(), session, false)
		if e != nil {
			reply(w, 503, map[string]any{"code": "runtime_status_unavailable"})
			return
		}
		if !allowed {
			reply(w, 403, map[string]any{"code": "runtime_access_denied"})
			return
		}
		if game == nil {
			reply(w, 409, map[string]any{"code": "runtime_inactive"})
			return
		}
		q, e := url.ParseQuery(r.URL.RawQuery)
		if e != nil || len(q) > 1 {
			reply(w, 400, map[string]any{"code": "invalid_range"})
			return
		}
		window := 30 * time.Minute
		if len(q) > 0 {
			v, ok := q["range"]
			if !ok || len(v) != 1 {
				reply(w, 400, map[string]any{"code": "invalid_range"})
				return
			}
			var found bool
			window, found = map[string]time.Duration{"30m": 30 * time.Minute, "6h": 6 * time.Hour, "24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour}[v[0]]
			if !found {
				reply(w, 400, map[string]any{"code": "invalid_range"})
				return
			}
		}
		samples, status := game.TelemetryHistory(window)
		reply(w, 200, map[string]any{"intervalMs": 5000, "retention": "bounded_disk_up_to_7_days_and_live_ring", "source": "linux_cgroup_v2_proc_statfs_bridge", "samples": samples, "status": status, "rangeMs": window.Milliseconds()})
	}
}

func observabilityRead(w http.ResponseWriter, r *http.Request, panel *core.Panel, authority string, game *fxserver.Supervisor) bool {
	w.Header().Set("Cache-Control", "no-store")
	if !runtimeOrigin(r, authority, false) || setupSession(r) == "" {
		reply(w, 403, map[string]any{"code": "observability_access_denied"})
		return false
	}
	ok, e := panel.CanReadRuntime(r.Context(), setupSession(r), true)
	if e != nil {
		reply(w, 503, map[string]any{"code": "observability_unavailable"})
		return false
	}
	if !ok {
		reply(w, 403, map[string]any{"code": "observability_access_denied"})
		return false
	}
	if game == nil {
		reply(w, 409, map[string]any{"code": "runtime_inactive"})
		return false
	}
	return true
}
func evidenceHandler(panel *core.Panel, authority string, game *fxserver.Supervisor) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !observabilityRead(w, r, panel, authority, game) {
			return
		}
		q, e := url.ParseQuery(r.URL.RawQuery)
		if e != nil || len(q) > 1 {
			reply(w, 400, map[string]any{"code": "invalid_cursor"})
			return
		}
		if v, ok := q["at"]; ok {
			if len(v) != 1 {
				reply(w, 400, map[string]any{"code": "invalid_time"})
				return
			}
			at, err := time.Parse(time.RFC3339Nano, v[0])
			if err != nil {
				reply(w, 400, map[string]any{"code": "invalid_time"})
				return
			}
			observabilityJSON(w, game.Evidence(game.EvidenceCursorNear(at), false))
			return
		}
		var after uint64
		tail := len(q) == 0
		if !tail {
			v, ok := q["after"]
			if !ok || len(v) != 1 {
				reply(w, 400, map[string]any{"code": "invalid_cursor"})
				return
			}
			after, e = strconv.ParseUint(v[0], 10, 53)
			if e != nil {
				reply(w, 400, map[string]any{"code": "invalid_cursor"})
				return
			}
		}
		observabilityJSON(w, game.Evidence(after, tail))
	}
}
func incidentHandler(panel *core.Panel, authority string, game *fxserver.Supervisor) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !observabilityRead(w, r, panel, authority, game) {
			return
		}
		if r.URL.RawQuery != "" {
			reply(w, 400, map[string]any{"code": "invalid_incident"})
			return
		}
		v := r.PathValue("id")
		if v == "" {
			reply(w, 200, map[string]any{"incidents": game.Incidents()})
			return
		}
		id, e := strconv.ParseUint(v, 10, 53)
		if e != nil || id == 0 {
			reply(w, 400, map[string]any{"code": "invalid_incident"})
			return
		}
		report, ok := game.IncidentReport(id)
		if !ok {
			reply(w, 404, map[string]any{"code": "incident_not_retained"})
			return
		}
		observabilityJSON(w, report)
	}
}
func dependencyHandler(panel *core.Panel, authority string, game *fxserver.Supervisor) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !observabilityRead(w, r, panel, authority, game) {
			return
		}
		if r.URL.RawQuery != "" {
			reply(w, 400, map[string]any{"code": "invalid_query"})
			return
		}
		reply(w, 200, game.DependencyEvidence())
	}
}

var profileResourceName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,95}$`)

type observabilityAction struct {
	Effect      string `json:"effect"`
	OperationID string `json:"operationId"`
	Generation  uint64 `json:"generation"`
	Resource    string `json:"resource,omitempty"`
	Serial      uint64 `json:"serial,omitempty"`
	IncidentID  uint64 `json:"incidentId,omitempty"`
}

func (q observabilityAction) valid() bool {
	if !runtimeOperationID.MatchString(q.OperationID) || q.Generation > 1<<53-1 {
		return false
	}
	switch q.Effect {
	case "profile.capture":
		return q.IncidentID == 0 && q.Generation > 0 && q.Serial > 0 && q.Serial <= 1<<53-1 && profileResourceName.MatchString(q.Resource)
	case "incident.ack", "incident.bookmark", "incident.export":
		return q.Generation == 0 && q.Resource == "" && q.Serial == 0 && q.IncidentID > 0 && q.IncidentID <= 1<<53-1
	}
	return false
}
func observabilityActionHandler(panel *core.Panel, authority string, game *fxserver.Supervisor) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !observabilityRead(w, r, panel, authority, game) {
			return
		}
		session := setupSession(r)
		if !runtimeOrigin(r, authority, true) || r.URL.RawQuery != "" {
			reply(w, 403, map[string]any{"code": "observability_access_denied"})
			return
		}
		kind, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if e != nil || kind != "application/json" {
			reply(w, 415, map[string]any{"code": "invalid_content_type"})
			return
		}
		var q observabilityAction
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
		dec.DisallowUnknownFields()
		var trailing any
		if dec.Decode(&q) != nil || !errors.Is(dec.Decode(&trailing), io.EOF) || !q.valid() {
			reply(w, 400, map[string]any{"code": "invalid_observability_action"})
			return
		}
		encoded, _ := json.Marshal(q)
		digest := sha256.Sum256(encoded)
		body, _ := json.Marshal(map[string]any{"effect": q.Effect, "generation": q.Generation, "operationId": q.OperationID, "fingerprint": hex.EncodeToString(digest[:])})
		status, code, e := panel.AdmitRuntimeEffect(r.Context(), session, bytes.NewReader(body))
		if e != nil {
			reply(w, 503, map[string]any{"code": "observability_unavailable"})
			return
		}
		if status != 204 {
			if status != 403 && status != 409 {
				status = 503
			}
			reply(w, status, map[string]any{"code": code})
			return
		}
		if q.Effect == "profile.capture" {
			e = game.StartProfile(q.Generation, q.Serial, q.Resource, q.OperationID, func(ctx context.Context) (bool, error) { return panel.CanCommitObservability(ctx, session) })
			if e != nil {
				reply(w, 409, map[string]any{"code": "profile_scope_or_cooldown"})
				return
			}
			reply(w, 202, map[string]any{"state": "queued", "operationId": q.OperationID})
			return
		}
		if q.Effect == "incident.export" {
			report, ok := game.IncidentReport(q.IncidentID)
			if !ok {
				reply(w, 404, map[string]any{"code": "incident_not_retained"})
				return
			}
			w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=nodeveyr-incident-%d.json", q.IncidentID))
			observabilityJSON(w, report)
			return
		}
		state := "acknowledged"
		if q.Effect == "incident.bookmark" {
			state = "bookmarked"
		}
		if !game.AnnotateIncident(q.IncidentID, state, q.OperationID) {
			reply(w, 409, map[string]any{"code": "annotation_unavailable"})
			return
		}
		reply(w, 202, map[string]any{"state": "queued", "operationId": q.OperationID})
	}
}

func observabilityJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(200)
	_ = json.NewEncoder(w).Encode(value)
}
