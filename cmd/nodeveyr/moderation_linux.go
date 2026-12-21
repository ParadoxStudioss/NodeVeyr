package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"nodeveyr.local/core/internal/core"
	"nodeveyr.local/core/internal/fxserver"
	"time"
)

const moderationCookie = "__Host-NodeVeyr-Moderation"

func registerModerationRoutes(mux *http.ServeMux, panel *core.Panel, authority string) {
	for _, path := range []string{"/moderation/accept", "/moderation/command", "/moderation/staff-command"} {
		mux.HandleFunc("POST /api"+path, func(w http.ResponseWriter, r *http.Request) {
			if !runtimeOrigin(r, authority, true) || r.URL.RawQuery != "" {
				reply(w, 403, map[string]any{"code": "moderation_origin"})
				return
			}
			kind, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if err != nil || kind != "application/json" {
				reply(w, 415, map[string]any{"code": "moderation_content_type"})
				return
			}
			body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
			if err != nil {
				reply(w, 400, map[string]any{"code": "invalid_request"})
				return
			}
			defer clear(body)
			session := setupSession(r)
			target := path
			if path == "/moderation/staff-command" {
				session = setupSessionFromCookie(r, moderationCookie)
				target = "/moderation/command"
			}
			response, err := panel.SubmitSetup(r.Context(), target, session, "", bytes.NewReader(body))
			if err != nil {
				reply(w, 503, map[string]any{"code": "moderation_unavailable"})
				return
			}
			defer response.Body.Close()
			payload, err := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
			if err != nil || len(payload) > 1<<20 || !json.Valid(payload) {
				reply(w, 503, map[string]any{"code": "moderation_unavailable"})
				return
			}
			if path == "/moderation/accept" && response.StatusCode == 201 {
				s := response.Header.Get("X-NodeVeyr-Setup-Session")
				if !setupToken.MatchString(s) {
					reply(w, 503, map[string]any{"code": "moderation_unavailable"})
					return
				}
				http.SetCookie(w, &http.Cookie{Name: moderationCookie, Value: s, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: 900})
			}
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(response.StatusCode)
			_, _ = w.Write(payload)
		})
	}
}

func moderationCall(ctx context.Context, panel *core.Panel, action string, body any, output any) error {
	data, e := json.Marshal(body)
	if e != nil {
		return e
	}
	defer clear(data)
	response, e := panel.ModerationInternal(ctx, action, bytes.NewReader(data))
	if e != nil {
		return e
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		return errors.New("moderation authority unavailable")
	}
	return json.NewDecoder(io.LimitReader(response.Body, 65536)).Decode(output)
}
func moderationAdmission(panel *core.Panel) func(context.Context, string) (bool, error) {
	return func(ctx context.Context, person string) (bool, error) {
		var result struct {
			Allow    bool `json:"allow"`
			Revision int  `json:"revision"`
		}
		e := moderationCall(ctx, panel, "admission", map[string]string{"person": person}, &result)
		if e != nil || result.Revision < 1 {
			return false, errors.New("moderation decision unavailable")
		}
		return result.Allow, nil
	}
}
func runModeration(ctx context.Context, panel *core.Panel, game *fxserver.Supervisor) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			roster := game.Roster()
			operations := game.Operations()
			// Only coherent live frames can introduce a current session. Historical
			// observations and receipts are safe to replay independently.
			if roster.Bridge.Boot != operations.Bridge.Boot || roster.Bridge.Generation != operations.Bridge.Generation || roster.Bridge.Sequence != operations.Bridge.Sequence {
				roster.Sessions = nil
				roster.Bridge.State = "stale"
			}
			frame := map[string]any{"bridge": roster.Bridge, "sessions": roster.Sessions, "history": operations.Sessions, "operations": operations.Operations}
			var next struct {
				Action *fxserver.OperationRequest `json:"action"`
				Notice *struct {
					ID      string `json:"id"`
					Message string `json:"message"`
				} `json:"notice"`
			}
			if moderationCall(ctx, panel, "observe", frame, &next) != nil {
				continue
			}
			if next.Notice != nil {
				// A queue acceptance is not evidence that a player saw the announcement.
				accepted := game.Command("say "+next.Notice.Message) == nil
				var result struct {
					Status string `json:"status"`
				}
				_ = moderationCall(ctx, panel, "notice-result", map[string]any{"id": next.Notice.ID, "accepted": accepted}, &result)
			}
			if next.Action == nil {
				continue
			}
			// The domain has revalidated issuer, expiry and person. Core now fences
			// the actual session/boot/generation and Lua rechecks immediately before native calls.
			accepted := game.QueueOperation(*next.Action) == nil
			var result struct {
				Status string `json:"status"`
			}
			_ = moderationCall(ctx, panel, "result", map[string]any{"id": next.Action.ID, "accepted": accepted}, &result)
		}
	}
}

func moderationAuthorize(panel *core.Panel) func(context.Context, string) (bool, error) {
	return func(ctx context.Context, id string) (bool, error) {
		var result struct {
			Allow bool `json:"allow"`
		}
		e := moderationCall(ctx, panel, "authorize", map[string]string{"id": id}, &result)
		return result.Allow, e
	}
}
