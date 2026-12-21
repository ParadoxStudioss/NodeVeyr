package main

import (
	"bytes"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"nodeveyr.local/core/internal/core"
	"sync"
	"time"
	"unicode/utf8"
)

const communityCookie = "__Host-NodeVeyr-Community"

// Fixed-window global protection for anonymous invite attempts and signed callbacks.
// Does not trust spoofable forwarded IP headers and has constant memory cost.
type communityLimit struct {
	mu    sync.Mutex
	start time.Time
	count int
}

func (l *communityLimit) allow(max int) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if now.Sub(l.start) >= time.Minute {
		l.start = now
		l.count = 0
	}
	if l.count >= max {
		return false
	}
	l.count++
	return true
}
func registerCommunityRoutes(mux *http.ServeMux, panel *core.Panel, authority string) {
	var inviteLimit, interactionLimit, publicLimit communityLimit
	for _, route := range []string{"command", "staff-command", "portal", "accept", "public", "interaction"} {
		mux.HandleFunc("POST /api/community/"+route, func(w http.ResponseWriter, r *http.Request) {
			if !runtimeOrigin(r, authority, route != "interaction") || r.URL.RawQuery != "" {
				reply(w, 403, map[string]any{"code": "community_origin"})
				return
			}
			if (route == "accept" && !inviteLimit.allow(60)) || (route == "interaction" && !interactionLimit.allow(180)) || (route == "public" && !publicLimit.allow(600)) {
				reply(w, 429, map[string]any{"code": "rate_limited"})
				return
			}
			kind, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if err != nil || kind != "application/json" {
				reply(w, 415, map[string]any{"code": "invalid_content_type"})
				return
			}
			body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 65536))
			if err != nil || !json.Valid(body) || !utf8.Valid(body) {
				reply(w, 400, map[string]any{"code": "invalid_request"})
				return
			}
			defer clear(body)
			session := setupSession(r)
			target := route
			switch route {
			case "staff-command":
				session = setupSessionFromCookie(r, moderationCookie)
				target = "command"
			case "portal":
				session = setupSessionFromCookie(r, communityCookie)
			case "accept", "public":
				session = ""
			case "interaction":
				session = ""
				sig := r.Header.Values("X-Signature-Ed25519")
				ts := r.Header.Values("X-Signature-Timestamp")
				if len(sig) != 1 || len(ts) != 1 {
					reply(w, 401, map[string]any{"code": "invalid_interaction_signature"})
					return
				}
				body, err = json.Marshal(map[string]string{"raw": string(body), "signature": sig[0], "timestamp": ts[0]})
				if err != nil {
					reply(w, 400, map[string]any{"code": "invalid_request"})
					return
				}
			}
			response, err := panel.SubmitSetup(r.Context(), "/community/"+target, session, "", bytes.NewReader(body))
			if err != nil {
				reply(w, 503, map[string]any{"code": "community_unavailable"})
				return
			}
			defer response.Body.Close()
			payload, err := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
			if err != nil || len(payload) > 1<<20 || !json.Valid(payload) {
				reply(w, 503, map[string]any{"code": "community_unavailable"})
				return
			}
			if route == "accept" && response.StatusCode == 201 {
				s := response.Header.Get("X-NodeVeyr-Setup-Session")
				if !setupToken.MatchString(s) {
					reply(w, 503, map[string]any{"code": "community_unavailable"})
					return
				}
				http.SetCookie(w, &http.Cookie{Name: communityCookie, Value: s, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: 86400})
			}
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(response.StatusCode)
			_, _ = w.Write(payload)
		})
	}
}
