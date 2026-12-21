package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	"nodeveyr.local/core/internal/cluster"
	"nodeveyr.local/core/internal/fxserver"
	"nodeveyr.local/core/internal/intelligence"
	"nodeveyr.local/core/internal/studio"
	"nodeveyr.local/core/internal/vault"
)

func automationOutcome(state, result, reference string) intelligence.Outcome {
	return intelligence.Outcome{State: state, Result: result, Reference: reference}
}
func automationBody(step intelligence.StepReceipt, action string, runtime bool) []byte {
	raw, _ := json.Marshal(step.Action)
	sum := sha256.Sum256(raw)
	body := map[string]any{"action": action, "operationId": step.OperationID, "fingerprint": hex.EncodeToString(sum[:])}
	if runtime {
		delete(body, "action")
		body["effect"] = action
		body["generation"] = 0
	}
	b, _ := json.Marshal(body)
	return b
}
func automationAdmit(ctx context.Context, session string, step intelligence.StepReceipt, action string, runtime bool, admit func(context.Context, string, io.Reader) (int, string, error)) bool {
	status, _, e := admit(ctx, session, bytes.NewReader(automationBody(step, action, runtime)))
	return e == nil && status == 204
}

// This interface is implemented by Core's Panel and permits disposable domain
// fixtures to inject only the Guard boundary, not the actual effect implementation.
type automationAuthority interface {
	CanCommitIntelligence(context.Context, string, bool) (bool, error)
	CanCommitVault(context.Context, string) (bool, error)
	CanCommitStudio(context.Context, string) (bool, error)
	CanCommitObservability(context.Context, string) (bool, error)
	AdmitVault(context.Context, string, io.Reader) (int, string, error)
	AdmitStudio(context.Context, string, io.Reader) (int, string, error)
	AdmitRuntimeEffect(context.Context, string, io.Reader) (int, string, error)
	GameLicense(context.Context) ([]byte, error)
}

func (m *updateManager) automationDispatch(ctx context.Context, panel automationAuthority, game *fxserver.Supervisor, session, runID string, step intelligence.StepReceipt, fresh func() bool) intelligence.Outcome {
	a := step.Action
	op := step.OperationID
	refused := automationOutcome("refused", "domain_authority_or_precondition_refused", "")
	unknown := automationOutcome("unknown", "domain_outcome_unknown", op)
	busy := automationOutcome("retry_safe", "maintenance_busy_before_admission", "")
	// Fresh evidence is checked outside domain locks (Studio evidence uses its own lock).
	if !fresh() {
		return refused
	}
	fence := func() bool {
		ok, e := panel.CanCommitIntelligence(ctx, session, false)
		return ctx.Err() == nil && e == nil && ok && m.automation.Allowed(runID, time.Now())
	}
	switch a.Kind {
	case "alert.local":
		if !fence() {
			return refused
		}
		return automationOutcome("confirmed", "local_alert_recorded", op)
	case "cluster.backup", "cluster.update-check":
		if m.cluster == nil || !fence() {
			return refused
		}
		nodes, e := cluster.BatchTargets(a.ClusterTargets)
		if e != nil {
			return refused
		}
		run, policy, e := m.automation.RunPolicy(runID)
		if e != nil {
			return refused
		}
		effect := "backup.application"
		if a.Kind == "cluster.update-check" {
			effect = "update.check"
		}
		expected := ""
		for _, reviewed := range run.Preview.Steps {
			if reviewed.Node == step.Node && reviewed.Action == a && reviewed.Available {
				expected = reviewed.Reason
			}
		}
		if e = m.cluster.StartApprovedBatch(op, effect, nodes, policy.ID, policy.Revision, time.Now(), expected, fence); e != nil {
			return refused
		}
		return automationOutcome("queued_unconfirmed", "cluster_batch_queued_review_member_receipts", op)
	case "vault.backup":
		v := m.vault
		if v == nil {
			return refused
		}
		if !m.mu.TryLock() {
			return busy
		}
		defer m.mu.Unlock()
		v.mu.Lock()
		if v.busy {
			v.mu.Unlock()
			return busy
		}
		v.busy = true
		jobCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		v.cancel = cancel
		v.mu.Unlock()
		defer func() {
			cancel()
			v.mu.Lock()
			v.busy = false
			v.cancel = nil
			v.cancelRequested = false
			v.mu.Unlock()
		}()
		key, e := v.key()
		if e != nil {
			return refused
		}
		defer clear(key)
		if !fence() || !automationAdmit(jobCtx, session, step, "create", false, panel.AdmitVault) {
			return refused
		}
		ok, e := panel.CanCommitVault(jobCtx, session)
		if e != nil || !ok || !fence() || jobCtx.Err() != nil {
			return refused
		}
		if _, e = os.Lstat(filepath.Join(v.dir, op+".json")); !os.IsNotExist(e) {
			return unknown
		}
		if e = vault.SaveReceipt(v.dir, vault.Receipt{ID: op, Scope: "app", State: "queued", Created: time.Now().UTC()}); e != nil {
			return unknown
		}
		e = v.create(jobCtx, vaultRequest{Action: "create", ID: op, Scope: "app"}, key)
		if e == nil && m.automationReceipt(game, step) {
			return automationOutcome("confirmed", "vault_backup_verified", op)
		}
		return unknown
	case "studio.promote":
		if m.studio == nil {
			return refused
		}
		if !m.mu.TryLock() {
			return busy
		}
		defer m.mu.Unlock()
		if !fence() || !automationAdmit(ctx, session, step, "deployment-apply", false, panel.AdmitStudio) {
			return refused
		}
		authorize := func() bool { ok, e := panel.CanCommitStudio(ctx, session); return e == nil && ok && fence() }
		if !authorize() {
			return refused
		}
		live := a.Environment == "production" && a.Resource == os.Getenv("NODEVEYR_STUDIO_LIVE_RESOURCE")
		var activation []func(context.Context, studio.Package, func() error) error
		if live {
			if m.host == nil || m.host.game == nil || m.vault == nil {
				return refused
			}
			activation = append(activation, func(c context.Context, p studio.Package, commit func() error) error {
				return m.host.game.WithStudioPromotion(c, panel.GameLicense, a.Resource, p.Resource != "", func() error { return studio.MaterializeRuntime(m.vault.data, a.Resource, p) }, authorize, commit)
			})
		}
		receipt, e := m.studio.ApplyWithOperation(ctx, a.Environment, a.Resource, a.Candidate, a.Plan, false, op, func(c context.Context) (string, error) {
			if !authorize() {
				return "", errors.New("authorization_expired")
			}
			return m.studioBackup(c, "")
		}, func(context.Context, studio.Package) error {
			if !authorize() {
				return errors.New("authorization_expired")
			}
			return nil
		}, activation...)
		if e == nil && receipt.State == "committed" && receipt.OperationID == op {
			return automationOutcome("confirmed", "studio_promotion_committed", op)
		}
		return unknown
	case "incident.bookmark":
		if !fence() || !automationAdmit(ctx, session, step, "incident.bookmark", true, panel.AdmitRuntimeEffect) {
			return refused
		}
		ok, e := panel.CanCommitObservability(ctx, session)
		if e != nil || !ok || !fence() {
			return refused
		}
		if !game.AnnotateIncident(a.IncidentID, "bookmarked", op) {
			return refused
		}
		wait, cancel := context.WithTimeout(ctx, 12*time.Second)
		defer cancel()
		tick := time.NewTicker(250 * time.Millisecond)
		defer tick.Stop()
		for {
			if game.HasIncidentAnnotation(a.IncidentID, op) {
				return automationOutcome("confirmed", "incident_bookmark_persisted", op)
			}
			select {
			case <-wait.Done():
				return automationOutcome("queued_unconfirmed", "incident_annotation_not_observed", op)
			case <-tick.C:
			}
		}
	}
	return refused
}

// Restart recovery accepts only exact durable receipts. Live Studio activation
// may have committed the pointer before a subsequent restart failed; never infer its outcome.
func (m *updateManager) automationReceipt(game *fxserver.Supervisor, step intelligence.StepReceipt) bool {
	op := step.OperationID
	if !vault.ValidID(op) {
		return false
	}
	switch step.Action.Kind {
	case "vault.backup":
		if m.vault != nil {
			r, e := vault.ReadReceipt(m.vault.dir, op)
			return e == nil && r.ID == op && r.Scope == "app" && r.State == "verified" && r.Reason == ""
		}
	case "studio.promote":
		if m.studio != nil {
			s, e := m.studio.DeploymentState()
			if e == nil {
				for _, r := range s.History {
					a := step.Action
					if r.OperationID == op && r.State == "committed" && !r.Live && r.Plan == a.Plan && r.After == a.Candidate && r.Environment == a.Environment && r.Resource == a.Resource {
						return true
					}
				}
			}
		}
	case "incident.bookmark":
		return game != nil && game.HasIncidentAnnotation(step.Action.IncidentID, op)
	}
	return false
}
