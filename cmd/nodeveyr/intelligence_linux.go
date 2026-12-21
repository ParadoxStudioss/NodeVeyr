package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"time"

	"nodeveyr.local/core/internal/core"
	"nodeveyr.local/core/internal/fxserver"
	"nodeveyr.local/core/internal/intelligence"
)

func intelligenceRead(w http.ResponseWriter, r *http.Request, panel *core.Panel, authority string, game *fxserver.Supervisor) bool {
	if !observabilityRead(w, r, panel, authority, game) {
		return false
	}
	ok, e := panel.CanReadStudio(r.Context(), setupSession(r))
	if e != nil || !ok {
		reply(w, 403, map[string]any{"code": "intelligence_access_denied"})
		return false
	}
	return true
}
func diagnosticReport(game *fxserver.Supervisor, manager *updateManager, t intelligence.Thresholds) intelligence.Report {
	now := time.Now().UTC()
	events, status, gap := game.DiagnosticEvidence(now.Add(-intelligence.Window))
	in := intelligence.Input{Events: events, RecorderStatus: status, Gap: gap}
	studioAvailable := manager != nil && manager.studio != nil
	if studioAvailable {
		db, de := manager.studio.DatabaseHistory()
		d, ee := manager.studio.DeploymentState()
		if de == nil {
			in.Database = db
		}
		if ee == nil {
			in.Deployments = d.History
		}
		studioAvailable = de == nil && ee == nil
	}
	report := intelligence.Evaluate(now, in, t)
	if !studioAvailable {
		report.Unavailable = append(report.Unavailable, "Studio database/deployment evidence unavailable")
	}
	return report
}

// Diagnostics includes owner-only Studio evidence. Do not expose that data to
// read-only game staff. Threshold overrides are local previews, not mutations.
func intelligenceHandler(panel *core.Panel, authority string, game *fxserver.Supervisor, manager *updateManager) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !intelligenceRead(w, r, panel, authority, game) {
			return
		}
		t := intelligence.Defaults()
		if manager != nil && manager.intelligence != nil {
			v, e := manager.intelligence.Read()
			if e != nil {
				reply(w, 503, map[string]any{"code": "intelligence_settings_unavailable"})
				return
			}
			t = v.Thresholds
		}
		q, e := url.ParseQuery(r.URL.RawQuery)
		if e != nil {
			reply(w, 400, map[string]any{"code": "invalid_threshold"})
			return
		}
		params := map[string]*int{"hitchMs": &t.HitchMS, "memoryMiB": &t.MemoryMiB, "latencyMs": &t.LatencyMS, "dbLatencyMs": &t.DBLatencyMS, "departures": &t.Departures}
		for key, vals := range q {
			dst, ok := params[key]
			if !ok || len(vals) != 1 || len(vals[0]) > 6 {
				reply(w, 400, map[string]any{"code": "invalid_threshold"})
				return
			}
			v, e := strconv.Atoi(vals[0])
			if e != nil {
				reply(w, 400, map[string]any{"code": "invalid_threshold"})
				return
			}
			*dst = v
		}
		if !t.Valid() {
			reply(w, 400, map[string]any{"code": "invalid_threshold"})
			return
		}
		observabilityJSON(w, diagnosticReport(game, manager, t))
	}
}
func configuredDiagnosticProvider(m *updateManager) (intelligence.Provider, intelligence.ProviderInfo) {
	info := intelligence.ProviderInfo{DailyLimit: intelligence.AIDailyLimit, TokenLimit: intelligence.AITokenLimit}
	if m == nil || m.vault == nil {
		return intelligence.Provider{}, info
	}
	p, e := intelligence.LoadProvider(os.Getenv("NODEVEYR_INTELLIGENCE_AI_FILE"), m.vault.data)
	if e != nil {
		return intelligence.Provider{}, info
	}
	info, e = p.Info()
	if e != nil {
		return intelligence.Provider{}, intelligence.ProviderInfo{DailyLimit: intelligence.AIDailyLimit, TokenLimit: intelligence.AITokenLimit}
	}
	return p, info
}
func registerIntelligenceSettings(mux *http.ServeMux, panel *core.Panel, authority string, game *fxserver.Supervisor, m *updateManager) {
	canRead := func(w http.ResponseWriter, r *http.Request) bool {
		if !intelligenceRead(w, r, panel, authority, game) {
			return false
		}
		if m == nil || m.intelligence == nil {
			reply(w, 503, map[string]any{"code": "intelligence_settings_unavailable"})
			return false
		}
		return true
	}
	mux.HandleFunc("GET /api/intelligence/settings", func(w http.ResponseWriter, r *http.Request) {
		if !canRead(w, r) {
			return
		}
		if r.URL.RawQuery != "" {
			reply(w, 400, map[string]any{"code": "invalid_query"})
			return
		}
		v, e := m.intelligence.Read()
		if e != nil {
			reply(w, 503, map[string]any{"code": "intelligence_settings_unavailable"})
			return
		}
		_, provider := configuredDiagnosticProvider(m)
		observabilityJSON(w, map[string]any{"settings": v, "provider": provider})
	})
	mux.HandleFunc("POST /api/intelligence/settings/{action}", func(w http.ResponseWriter, r *http.Request) {
		if !canRead(w, r) {
			return
		}
		id := r.Header.Get("Idempotency-Key")
		action := r.PathValue("action")
		session := setupSession(r)
		if !runtimeOrigin(r, authority, true) || r.URL.RawQuery != "" || r.Header.Get("Content-Type") != "application/json" || !runtimeOperationID.MatchString(id) {
			reply(w, 403, map[string]any{"code": "intelligence_access_denied"})
			return
		}
		var q struct {
			Revision         uint64                   `json:"revision"`
			Thresholds       *intelligence.Thresholds `json:"thresholds,omitempty"`
			Rule             string                   `json:"rule,omitempty"`
			Verdict          string                   `json:"verdict,omitempty"`
			EvidenceRevision string                   `json:"evidenceRevision,omitempty"`
			Provider         string                   `json:"provider,omitempty"`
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
		p, provider := configuredDiagnosticProvider(m)
		emergency := action == "revoke-ai"
		if action == "thresholds" {
			if q.Provider != "" || q.Thresholds == nil || !q.Thresholds.Valid() || q.Rule != "" || q.Verdict != "" || q.EvidenceRevision != "" {
				reply(w, 400, map[string]any{"code": "invalid_threshold"})
				return
			}
		} else if action == "feedback" {
			if q.Provider != "" || q.Thresholds != nil || (q.Verdict != "useful" && q.Verdict != "not_useful" && q.Verdict != "uncertain") {
				reply(w, 400, map[string]any{"code": "invalid_feedback"})
				return
			}
		} else if action == "consent-ai" || action == "analyze" || action == "revoke-ai" {
			if q.Thresholds != nil || q.Rule != "" || q.Verdict != "" || q.EvidenceRevision != "" || (!emergency && (!provider.Configured || q.Provider != provider.Fingerprint)) || (emergency && q.Provider != "") {
				reply(w, 400, map[string]any{"code": "invalid_provider_or_consent"})
				return
			}
		} else {
			reply(w, 400, map[string]any{"code": "invalid_action"})
			return
		}
		current, e := m.intelligence.Read()
		if e != nil || (!emergency && current.Revision != q.Revision) {
			reply(w, 409, map[string]any{"code": "revision_conflict"})
			return
		}
		if action == "feedback" {
			report := diagnosticReport(game, m, current.Thresholds)
			found := false
			for _, f := range report.Findings {
				if f.Rule == q.Rule && f.Revision == q.EvidenceRevision {
					found = true
				}
			}
			if !found {
				reply(w, 409, map[string]any{"code": "finding_changed"})
				return
			}
		}
		hash := sha256.Sum256(raw)
		admission, _ := json.Marshal(map[string]string{"action": action, "fingerprint": hex.EncodeToString(hash[:]), "operationId": id})
		status, code, e := panel.AdmitIntelligence(r.Context(), session, bytes.NewReader(admission))
		if e != nil || status != 204 {
			if status != 403 && status != 409 {
				status = 503
			}
			reply(w, status, map[string]any{"code": code})
			return
		}
		if action == "analyze" {
			if current.AIConsent != provider.Fingerprint {
				reply(w, 403, map[string]any{"code": "ai_consent_required"})
				return
			}
			report := diagnosticReport(game, m, current.Thresholds)
			_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(20 * time.Second))
			result, e := m.assistant.Analyze(r.Context(), m.intelligence, p, m.vault.data, report, q.Revision, func() bool { ok, e := panel.CanCommitIntelligence(r.Context(), session, false); return e == nil && ok })
			if e != nil {
				reply(w, 409, map[string]any{"code": "diagnostic_assistant_refused_or_unavailable"})
				return
			}
			observabilityJSON(w, result)
			return
		}
		revision := q.Revision
		if emergency {
			revision = 0
		}
		v, e := m.intelligence.Change(revision, func(s *intelligence.Settings) error {
			ok, e := panel.CanCommitIntelligence(r.Context(), session, emergency)
			if e != nil || !ok {
				return intelligence.ErrState
			}
			if action == "thresholds" {
				s.Thresholds = *q.Thresholds
			} else if action == "consent-ai" {
				intelligence.SetConsent(s, provider, time.Now())
			} else if action == "revoke-ai" {
				intelligence.RevokeConsent(s, time.Now())
			} else {
				intelligence.AddFeedback(s, intelligence.Feedback{Rule: q.Rule, Verdict: q.Verdict, At: time.Now().UTC(), EvidenceRevision: q.EvidenceRevision})
			}
			return nil
		})
		if e != nil {
			reply(w, 409, map[string]any{"code": "settings_change_refused"})
			return
		}
		if emergency {
			m.assistant.Cancel()
		}
		observabilityJSON(w, map[string]any{"settings": v, "provider": provider})
	})
}
