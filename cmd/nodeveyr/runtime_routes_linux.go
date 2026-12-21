package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"nodeveyr.local/core/internal/core"
	"nodeveyr.local/core/internal/fxserver"
)

var runtimeOperationID = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

type runtimeEffect struct {
	Effect       string `json:"effect"`
	Generation   uint64 `json:"generation"`
	OperationID  string `json:"operationId"`
	Command      string `json:"command,omitempty"`
	DelaySeconds uint64 `json:"delaySeconds,omitempty"`
}

func runtimeOrigin(r *http.Request, authority string, exact bool) bool {
	origins := r.Header.Values("Origin")
	if r.TLS == nil || r.Host != authority || len(origins) > 1 {
		return false
	}
	if len(origins) == 0 {
		return !exact
	}
	return origins[0] == "https://"+authority
}

func runtimeConsoleHandler(panel *core.Panel, authority string, game *fxserver.Supervisor) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		session := setupSession(r)
		if !runtimeOrigin(r, authority, false) || session == "" {
			reply(w, 403, map[string]any{"code": "runtime_access_denied"})
			return
		}
		allowed, err := panel.CanReadRuntime(r.Context(), session, true)
		if err != nil {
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
		after, err := strconv.ParseUint(r.URL.Query().Get("after"), 10, 64)
		if err != nil {
			reply(w, 400, map[string]any{"code": "invalid_console_cursor"})
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(game.Console(after))
	}
}

func runtimePlayersHandler(panel *core.Panel, authority string, game *fxserver.Supervisor) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		session := setupSession(r)
		if !runtimeOrigin(r, authority, false) || session == "" || r.URL.RawQuery != "" {
			reply(w, 403, map[string]any{"code": "runtime_access_denied"})
			return
		}
		allowed, err := panel.CanReadPlayerRoster(r.Context(), session)
		if err != nil {
			reply(w, 503, map[string]any{"code": "runtime_status_unavailable"})
			return
		}
		if !allowed {
			reply(w, 403, map[string]any{"code": "runtime_access_denied"})
			return
		}
		if game == nil {
			reply(w, 200, map[string]any{"bridge": fxserver.BridgeStatus{State: "offline"}, "sessions": nil})
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(game.Roster())
	}
}

func runtimeEffectHandler(panel *core.Panel, authority string, game *fxserver.Supervisor) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		session := setupSession(r)
		if !runtimeOrigin(r, authority, true) || r.URL.RawQuery != "" || session == "" {
			reply(w, 403, map[string]any{"code": "runtime_access_denied"})
			return
		}
		kind, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || kind != "application/json" {
			reply(w, 415, map[string]any{"code": "runtime_content_type"})
			return
		}
		operation := runtimeEffect{Generation: ^uint64(0)}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
		decoder.DisallowUnknownFields()
		var trailing any
		if decoder.Decode(&operation) != nil || !errors.Is(decoder.Decode(&trailing), io.EOF) || !operation.valid() {
			reply(w, 400, map[string]any{"code": "invalid_runtime_effect"})
			return
		}
		fingerprint := sha256.Sum256([]byte(operation.Command + "\n" + strconv.FormatUint(operation.DelaySeconds, 10)))
		body, _ := json.Marshal(map[string]any{"effect": operation.Effect, "operationId": operation.OperationID,
			"generation": operation.Generation, "fingerprint": hex.EncodeToString(fingerprint[:])})
		status, code, err := panel.AdmitRuntimeEffect(r.Context(), session, bytes.NewReader(body))
		if err != nil || status != 204 && status != 403 && status != 409 {
			reply(w, 503, map[string]any{"code": "runtime_authorization_unavailable"})
			return
		}
		if status != 204 {
			reply(w, status, map[string]any{"code": code})
			return
		}
		if game == nil {
			reply(w, 409, map[string]any{"code": "runtime_inactive"})
			return
		}
		planner := operation.Effect == "schedule" || operation.Effect == "postpone" || operation.Effect == "cancel"
		if planner {
			err = game.PlanRestart(operation.Effect, operation.Generation, time.Duration(operation.DelaySeconds)*time.Second)
		} else {
			err = game.Apply(r.Context(), operation.Effect, operation.Generation, operation.Command, panel.GameLicense)
		}
		if err != nil {
			game.RecordLifecycleReceipt(operation.OperationID, operation.Effect, "failed_or_unknown", operation.Generation)
			code := "runtime_effect_failed"
			if errors.Is(err, fxserver.ErrGenerationChanged) {
				code = "runtime_generation_changed"
			}
			reply(w, 409, map[string]any{"code": code, "operationId": operation.OperationID})
			return
		}
		result := "process_observed"
		if operation.Effect == "command" {
			result = "queued"
		}
		if planner {
			result = "plan_recorded"
		}
		game.RecordLifecycleReceipt(operation.OperationID, operation.Effect, result, game.State().Generation)
		reply(w, 200, map[string]any{"operationId": operation.OperationID, "result": result, "generation": game.State().Generation})
	}
}

func (r runtimeEffect) valid() bool {
	if !runtimeOperationID.MatchString(r.OperationID) || r.Generation > 1<<53-1 {
		return false
	}
	switch r.Effect {
	case "start", "stop", "restart", "cancel":
		return r.Command == "" && r.DelaySeconds == 0
	case "command":
		return fxserver.AllowedCommand(r.Command) && r.DelaySeconds == 0
	case "schedule", "postpone":
		return r.Command == "" && r.DelaySeconds >= 5 && r.DelaySeconds <= 86400
	default:
		return false
	}
}

func runtimeOperationsHandler(panel *core.Panel, authority string, game *fxserver.Supervisor) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		session := setupSession(r)
		if !runtimeOrigin(r, authority, false) || session == "" || r.URL.RawQuery != "" {
			reply(w, 403, map[string]any{"code": "runtime_access_denied"})
			return
		}
		allowed, err := panel.CanReadOperations(r.Context(), session)
		if err != nil {
			reply(w, 503, map[string]any{"code": "runtime_status_unavailable"})
			return
		}
		if !allowed {
			reply(w, 403, map[string]any{"code": "runtime_access_denied"})
			return
		}
		out := fxserver.OperationsSnapshot{Bridge: fxserver.BridgeStatus{State: "offline"}}
		if game != nil {
			out = game.Operations()
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	}
}

func runtimeActionHandler(panel *core.Panel, authority string, game *fxserver.Supervisor) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		session := setupSession(r)
		if !runtimeOrigin(r, authority, true) || session == "" || r.URL.RawQuery != "" {
			reply(w, 403, map[string]any{"code": "runtime_access_denied"})
			return
		}
		kind, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || kind != "application/json" {
			reply(w, 415, map[string]any{"code": "runtime_content_type"})
			return
		}
		var q fxserver.OperationRequest
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
		dec.DisallowUnknownFields()
		var trailing any
		if dec.Decode(&q) != nil || !errors.Is(dec.Decode(&trailing), io.EOF) || !q.Valid() || q.Moderated || q.Effect == "player.warn" || q.Effect == "framework.duty" || q.Reason != "" {
			reply(w, 400, map[string]any{"code": "invalid_runtime_action"})
			return
		}
		if q.Effect == "player.kick" {
			reply(w, 409, map[string]any{"code": "use_moderation_workspace"})
			return
		}
		canonical, _ := json.Marshal(q)
		fingerprint := sha256.Sum256(canonical)
		body, _ := json.Marshal(map[string]any{"effect": q.Effect, "operationId": q.ID, "generation": q.Generation, "fingerprint": hex.EncodeToString(fingerprint[:])})
		status, code, err := panel.AdmitRuntimeEffect(r.Context(), session, bytes.NewReader(body))
		if err != nil || status != 204 && status != 403 && status != 409 {
			reply(w, 503, map[string]any{"code": "runtime_authorization_unavailable"})
			return
		}
		if status != 204 {
			reply(w, status, map[string]any{"code": code})
			return
		}
		if game == nil || game.QueueOperation(q) != nil {
			reply(w, 409, map[string]any{"code": "operation_not_queued", "operationId": q.ID})
			return
		}
		reply(w, 202, map[string]any{"operationId": q.ID, "result": "accepted"})
	}
}

func runtimeEventsHandler(panel *core.Panel, authority string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		session := setupSession(r)
		if !runtimeOrigin(r, authority, true) || session == "" || r.URL.RawQuery != "" {
			reply(w, 403, map[string]any{"code": "runtime_access_denied"})
			return
		}
		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") || !containsHTTPToken(r.Header.Values("Connection"), "upgrade") || r.ContentLength != 0 {
			reply(w, 400, map[string]any{"code": "websocket_upgrade_required"})
			return
		}
		panel.RuntimeEvents(w, r, session)
	}
}
