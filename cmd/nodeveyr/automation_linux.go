package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"nodeveyr.local/core/internal/cluster"
	"nodeveyr.local/core/internal/core"
	"nodeveyr.local/core/internal/fxserver"
	"nodeveyr.local/core/internal/intelligence"
	"nodeveyr.local/core/internal/vault"
	"os"
	"time"
)

func automationPreviewHandler(panel *core.Panel, authority string, game *fxserver.Supervisor, m *updateManager) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !intelligenceRead(w, r, panel, authority, game) {
			return
		}
		if !runtimeOrigin(r, authority, true) || r.URL.RawQuery != "" || r.Header.Get("Content-Type") != "application/json" {
			reply(w, 403, map[string]any{"code": "automation_access_denied"})
			return
		}
		if m == nil || m.intelligence == nil {
			reply(w, 503, map[string]any{"code": "automation_unavailable"})
			return
		}
		var wf intelligence.Workflow
		d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
		d.DisallowUnknownFields()
		var extra any
		if d.Decode(&wf) != nil || d.Decode(&extra) != io.EOF {
			reply(w, 400, map[string]any{"code": "invalid_workflow"})
			return
		}
		settings, e := m.intelligence.Read()
		if e != nil {
			reply(w, 503, map[string]any{"code": "automation_unavailable"})
			return
		}
		report := diagnosticReport(game, m, settings.Thresholds)
		preview, e := intelligence.PreviewGraph(wf, report, automationInspector(game, m))
		if e != nil {
			reply(w, 400, map[string]any{"code": "invalid_or_unsupported_workflow"})
			return
		}
		observabilityJSON(w, preview)
	}
}

func automationInspector(game *fxserver.Supervisor, m *updateManager) func(intelligence.Action) (bool, string) {
	return func(a intelligence.Action) (bool, string) {
		switch a.Kind {
		case "cluster.backup", "cluster.update-check":
			if m.cluster == nil {
				return false, "Cluster unavailable"
			}
			nodes, e := cluster.BatchTargets(a.ClusterTargets)
			v, ve := m.cluster.View(time.Now())
			if e != nil || ve != nil || !cluster.ReviewBatch(v, nodes) {
				return false, "Selected member is not enrolled or has been revoked"
			}
			return true, cluster.ReviewFingerprint(v, nodes)
		case "vault.backup":
			if m.vault == nil {
				return false, "Vault unavailable"
			}
			key, e := m.vault.key()
			clear(key)
			if e != nil {
				return false, "Vault key unavailable"
			}
			m.vault.mu.Lock()
			busy := m.vault.busy
			m.vault.mu.Unlock()
			if busy {
				return false, "Vault job already active"
			}
			_, e = vault.ReadPolicy(m.vault.dir)
			if e != nil {
				return false, "Vault policy unavailable"
			}
			return true, ""
		case "studio.promote":
			if m.studio == nil {
				return false, "Studio unavailable"
			}
			live := a.Environment == "production" && a.Resource == os.Getenv("NODEVEYR_STUDIO_LIVE_RESOURCE")
			p, e := m.studio.Plan(a.Environment, a.Resource, a.Candidate, false, live)
			if e != nil || p.ID != a.Plan {
				return false, "Studio plan missing or stale"
			}
			if live {
				return true, "Live activation will require an empty admission drain and fresh approval; no activation in dry run"
			}
			return true, "Isolated deployment plan"
		case "incident.bookmark":
			if _, ok := game.IncidentReport(a.IncidentID); !ok {
				return false, "Incident not retained"
			}
			return true, ""
		}
		return false, "Unsupported action"
	}
}

// Scheduled triggers create review records; privileged execution requires a fresh owner approval.
func (m *updateManager) runAutomation(ctx context.Context, game *fxserver.Supervisor) {
	if m.automation == nil || game == nil || m.intelligence == nil {
		return
	}
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			state, e := m.automation.Read()
			if e != nil || state.Paused {
				continue
			}
			settings, e := m.intelligence.Read()
			if e != nil {
				continue
			}
			report := diagnosticReport(game, m, settings.Thresholds)
			_, _ = m.automation.Tick(time.Now(), report, automationInspector(game, m))
		}
	}
}
func registerAutomationState(mux *http.ServeMux, panel *core.Panel, authority string, game *fxserver.Supervisor, m *updateManager) {
	read := func(w http.ResponseWriter, r *http.Request) bool {
		if !intelligenceRead(w, r, panel, authority, game) {
			return false
		}
		if m == nil || m.automation == nil || m.intelligence == nil {
			reply(w, 503, map[string]any{"code": "automation_unavailable"})
			return false
		}
		return true
	}
	mux.HandleFunc("GET /api/automation/state", func(w http.ResponseWriter, r *http.Request) {
		if !read(w, r) {
			return
		}
		if r.URL.RawQuery != "" {
			reply(w, 400, map[string]any{"code": "invalid_query"})
			return
		}
		s, e := m.automation.Read()
		if e != nil {
			reply(w, 503, map[string]any{"code": "automation_unavailable"})
			return
		}
		observabilityJSON(w, s)
	})
	mux.HandleFunc("GET /api/automation/review/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !read(w, r) {
			return
		}
		if r.URL.RawQuery != "" || !vault.ValidID(r.PathValue("id")) {
			reply(w, 400, map[string]any{"code": "invalid_review"})
			return
		}
		run, p, e := m.automation.RunPolicy(r.PathValue("id"))
		if e != nil || run.State != "pending_approval" {
			reply(w, 409, map[string]any{"code": "review_unavailable"})
			return
		}
		settings, e := m.intelligence.Read()
		if e != nil {
			reply(w, 503, map[string]any{"code": "automation_unavailable"})
			return
		}
		preview, e := intelligence.PreviewGraph(p.Workflow, diagnosticReport(game, m, settings.Thresholds), automationInspector(game, m))
		if e != nil {
			reply(w, 409, map[string]any{"code": "review_unavailable"})
			return
		}
		observabilityJSON(w, map[string]any{"runId": run.ID, "revision": run.Revision, "preview": preview})
	})
	mux.HandleFunc("POST /api/automation/run-approve", func(w http.ResponseWriter, r *http.Request) {
		if !read(w, r) {
			return
		}
		session := setupSession(r)
		op := r.Header.Get("Idempotency-Key")
		if !runtimeOrigin(r, authority, true) || r.URL.RawQuery != "" || r.Header.Get("Content-Type") != "application/json" || !vault.ValidID(op) {
			reply(w, 403, map[string]any{"code": "automation_access_denied"})
			return
		}
		var q struct {
			ID         string `json:"id"`
			Revision   uint64 `json:"revision"`
			PlanDigest string `json:"planDigest"`
		}
		raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 2048))
		if e != nil {
			reply(w, 400, map[string]any{"code": "invalid_review"})
			return
		}
		d := json.NewDecoder(bytes.NewReader(raw))
		d.DisallowUnknownFields()
		var extra any
		if d.Decode(&q) != nil || d.Decode(&extra) != io.EOF || !vault.ValidID(q.ID) || q.Revision == 0 || len(q.PlanDigest) != 64 {
			reply(w, 400, map[string]any{"code": "invalid_review"})
			return
		}
		run, p, e := m.automation.RunPolicy(q.ID)
		if e != nil || run.Revision != q.Revision || run.State != "pending_approval" {
			reply(w, 409, map[string]any{"code": "review_stale"})
			return
		}
		settings, e := m.intelligence.Read()
		if e != nil {
			reply(w, 503, map[string]any{"code": "automation_unavailable"})
			return
		}
		preview, e := intelligence.PreviewGraph(p.Workflow, diagnosticReport(game, m, settings.Thresholds), automationInspector(game, m))
		if e != nil || preview.PlanDigest != q.PlanDigest || preview.State != "preview_ready" {
			reply(w, 409, map[string]any{"code": "review_stale_refresh_required"})
			return
		}
		sum := sha256.Sum256(raw)
		body, _ := json.Marshal(map[string]string{"action": "run-approve", "fingerprint": hex.EncodeToString(sum[:]), "operationId": op})
		status, code, e := panel.AdmitIntelligence(r.Context(), session, bytes.NewReader(body))
		if e != nil || status != 204 {
			if status != 403 && status != 409 {
				status = 503
			}
			reply(w, status, map[string]any{"code": code})
			return
		}
		authorize := func() bool {
			ok, e := panel.CanCommitIntelligence(r.Context(), session, false)
			return e == nil && ok && r.Context().Err() == nil
		}
		if _, e = m.automation.Approve(q.ID, q.Revision, preview, op, time.Now(), authorize); e != nil {
			reply(w, 409, map[string]any{"code": "approval_refused_or_run_active"})
			return
		}
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(4 * time.Minute))
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
		defer cancel()
		recheck := func(current intelligence.Run, policy intelligence.Policy) bool {
			if !authorize() {
				return false
			}
			settings, e := m.intelligence.Read()
			if e != nil {
				return false
			}
			// Re-evaluate the exact condition revision and selected path, not availability of earlier completed steps.
			v, e := intelligence.PreviewGraph(policy.Workflow, diagnosticReport(game, m, settings.Thresholds), nil)
			if e != nil || v.GraphDigest != current.Preview.GraphDigest || v.ConditionRevision != current.Preview.ConditionRevision || len(v.Steps) != len(current.Steps) {
				return false
			}
			for i, s := range v.Steps {
				if s.Node != current.Steps[i].Node || s.Action != current.Steps[i].Action {
					return false
				}
			}
			return true
		}
		e = m.automation.Execute(ctx, q.ID, recheck, func(c context.Context, step intelligence.StepReceipt, fresh func() bool) intelligence.Outcome {
			return m.automationDispatch(c, panel, game, session, q.ID, step, fresh)
		})
		if e != nil {
			_ = m.automation.Stop(q.ID, "execution_journal_unavailable", time.Now())
			reply(w, 503, map[string]any{"code": "execution_journal_unavailable_inspect_before_retry"})
			return
		}
		state, e := m.automation.Read()
		if e != nil {
			reply(w, 503, map[string]any{"code": "automation_unavailable"})
			return
		}
		observabilityJSON(w, state)
	})
	mux.HandleFunc("POST /api/automation/{action}", func(w http.ResponseWriter, r *http.Request) {
		if !read(w, r) {
			return
		}
		action := r.PathValue("action")
		id := r.Header.Get("Idempotency-Key")
		session := setupSession(r)
		if !runtimeOrigin(r, authority, true) || r.URL.RawQuery != "" || r.Header.Get("Content-Type") != "application/json" || !runtimeOperationID.MatchString(id) {
			reply(w, 403, map[string]any{"code": "automation_access_denied"})
			return
		}
		var q struct {
			Revision uint64                 `json:"revision"`
			ID       string                 `json:"id,omitempty"`
			Workflow *intelligence.Workflow `json:"workflow,omitempty"`
			Enabled  *bool                  `json:"enabled,omitempty"`
		}
		raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 20<<10))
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
		valid := false
		emergency := action == "pause" || action == "workflow-revoke"
		switch action {
		case "workflow-save":
			if q.Workflow != nil && q.Enabled != nil && (q.ID == "" || vault.ValidID(q.ID)) {
				_, e = intelligence.Compile(*q.Workflow)
				valid = e == nil
			}
		case "workflow-revoke":
			valid = vault.ValidID(q.ID) && q.Workflow == nil && q.Enabled == nil
		case "pause", "resume":
			valid = q.ID == "" && q.Workflow == nil && q.Enabled == nil
		}
		if !valid {
			reply(w, 400, map[string]any{"code": "invalid_action_or_workflow"})
			return
		}
		hash := sha256.Sum256(raw)
		b, _ := json.Marshal(map[string]string{"action": action, "fingerprint": hex.EncodeToString(hash[:]), "operationId": id})
		status, code, e := panel.AdmitIntelligence(r.Context(), session, bytes.NewReader(b))
		if e != nil || status != 204 {
			if status != 403 && status != 409 {
				status = 503
			}
			reply(w, status, map[string]any{"code": code})
			return
		}
		authorize := func() bool {
			ok, e := panel.CanCommitIntelligence(r.Context(), session, emergency)
			return e == nil && ok
		}
		now := time.Now()
		var state intelligence.AutomationState
		if emergency {
			if action == "pause" {
				state, e = m.automation.Pause(now, authorize)
			} else {
				state, e = m.automation.Revoke(q.ID, now, authorize)
			}
		} else {
			settings, err := m.intelligence.Read()
			if err != nil {
				reply(w, 503, map[string]any{"code": "automation_unavailable"})
				return
			}
			report := diagnosticReport(game, m, settings.Thresholds)
			if action == "resume" {
				state, e = m.automation.Resume(q.Revision, now, report, authorize)
			} else {
				state, e = m.automation.Save(q.Revision, q.ID, *q.Workflow, *q.Enabled, now, report, authorize)
			}
		}
		if e != nil {
			reply(w, 409, map[string]any{"code": "automation_change_refused"})
			return
		}
		observabilityJSON(w, state)
	})
}
