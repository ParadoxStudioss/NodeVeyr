package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"nodeveyr.local/core/internal/cluster"
	"nodeveyr.local/core/internal/core"
	"nodeveyr.local/core/internal/fxserver"
	"nodeveyr.local/core/internal/vault"
	"os"
	"path/filepath"
	"time"
)

func clusterEpoch() string {
	var b [16]byte
	if _, e := rand.Read(b[:]); e != nil {
		return ""
	}
	return hex.EncodeToString(b[:])
}
func (m *updateManager) clusterSnapshot(game *fxserver.Supervisor) cluster.NodeSnapshot {
	u := m.view()
	s := cluster.NodeSnapshot{Epoch: m.clusterEpoch, Runtime: "inactive", Active: u.State.Active, UpdatePhase: u.State.Phase}
	if u.Settings != nil {
		s.UpdateMode = u.Settings.Mode
	}
	if u.State.Candidate != nil {
		s.Candidate = u.State.Candidate.SHA256
	}
	if game == nil {
		return s
	}
	g := game.State()
	samples := game.Telemetry()
	if len(samples) > 0 {
		last := samples[len(samples)-1]
		age := time.Since(last.At)
		if age >= 0 && age <= 15*time.Second && last.Generation == g.Generation {
			s.MetricsAt = last.At.Unix()
			s.CPUUsedCores = last.CPUUsedCores
			s.MemoryBytes = last.MemoryBytes
			s.MemoryLimitBytes = last.MemoryLimitBytes
		}
	}
	s.Generation = g.Generation
	s.Runtime = g.State
	o := game.Operations()
	s.Boot = o.Bridge.Boot
	s.Players = o.Bridge.Players
	s.Ready = g.State == "running" && o.Bridge.State == "ready"
	if o.Bridge.ObservedAt == nil || time.Since(*o.Bridge.ObservedAt) > 15*time.Second {
		s.Players = nil
		s.Ready = false
	}
	for _, r := range o.Resources {
		if len(s.Resources) >= 128 {
			break
		}
		s.Resources = append(s.Resources, cluster.ResourceView{Name: r.Name, Serial: r.Serial, Protected: r.Protected, State: r.State})
	}
	if c, e := m.cluster.ControlView(); e == nil && c.ShareConsole {
		p := game.Console(0)
		s.ConsoleCursor = p.Cursor
		s.ConsoleGap = p.Gap
		start := len(p.Lines) - 16
		if start < 0 {
			start = 0
		}
		for _, l := range p.Lines[start:] {
			text := l.Text
			if len(text) > 256 {
				text = text[:256]
			}
			s.Console = append(s.Console, text)
		}
	}
	return s
}
func (m *updateManager) runCluster(ctx context.Context, game *fxserver.Supervisor) {
	if m.cluster == nil || m.clusterEpoch == "" {
		return
	}
	client := cluster.Client()
	client.Timeout = 45 * time.Second
	for ctx.Err() == nil {
		if v, e := m.cluster.View(time.Now()); e == nil && v.Role == "primary" {
			_ = m.cluster.CheckBatches(time.Now(), m.clusterPolicySnapshot())
			_ = m.cluster.Sweep(time.Now())
		}
		if v, e := m.cluster.View(time.Now()); e == nil && v.Role == "member" {
			_ = m.cluster.Session(ctx, client, os.Getenv("NODEVEYR_CLUSTER_PRIMARY_URL"), func() cluster.NodeSnapshot { return m.clusterSnapshot(game) }, 3*time.Second)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(3 * time.Second):
		}
	}
}
func (m *updateManager) clusterExecute(ctx context.Context, p *core.Panel, game *fxserver.Supervisor, session string, q cluster.Command, extra ...func() bool) string {
	fresh := func() bool {
		ok, e := p.CanCommitCluster(ctx, session, false)
		return (len(extra) == 0 || extra[0]()) && e == nil && ok && ctx.Err() == nil && m.cluster.Fresh(q.ID, time.Now()) && m.clusterEpoch == q.Epoch && (game == nil && q.Generation == 0 || game != nil && game.State().Generation == q.Generation)
	}
	if !fresh() {
		return "rejected"
	}
	raw, _ := json.Marshal(q)
	hash := sha256.Sum256(raw)
	admit := func(action string, runtime bool, fn func(context.Context, string, io.Reader) (int, string, error)) bool {
		b := map[string]any{"action": action, "fingerprint": hex.EncodeToString(hash[:]), "operationId": q.ID}
		if runtime {
			delete(b, "action")
			b["effect"] = action
			b["generation"] = q.Generation
		}
		body, _ := json.Marshal(b)
		status, _, e := fn(ctx, session, bytes.NewReader(body))
		return status == 204 && e == nil && fresh()
	}
	switch q.Effect {
	case "start", "stop", "restart", "command":
		if game == nil || q.Effect == "command" && !fxserver.AllowedCommand(q.Target) || !admit(q.Effect, true, p.AdmitRuntimeEffect) {
			return "rejected"
		}
		if e := game.Apply(ctx, q.Effect, q.Generation, q.Target, p.GameLicense); e != nil {
			game.RecordLifecycleReceipt(q.ID, q.Effect, "failed_or_unknown", q.Generation)
			return "unknown"
		}
		if q.Effect == "command" {
			game.RecordLifecycleReceipt(q.ID, q.Effect, "queued", q.Generation)
			return "dispatched"
		}
		game.RecordLifecycleReceipt(q.ID, q.Effect, "process_observed", game.State().Generation)
		return "confirmed"
	case "resource.start", "resource.stop", "resource.restart":
		op := fxserver.OperationRequest{ID: q.ID, Effect: q.Effect, Boot: q.Boot, Generation: q.Generation, Target: q.Target, Serial: q.Serial}
		if game == nil || !op.Valid() || !admit(q.Effect, true, p.AdmitRuntimeEffect) {
			return "rejected"
		}
		if game.QueueClusterResource(op, func(check context.Context) (bool, error) {
			ok, e := p.CanCommitCluster(check, session, false)
			return ok && (len(extra) == 0 || extra[0]()) && ctx.Err() == nil && m.cluster.Fresh(q.ID, time.Now()), e
		}) != nil {
			return "rejected"
		}
		deadline := time.NewTimer(10 * time.Second)
		defer deadline.Stop()
		for {
			for _, r := range game.Operations().Operations {
				if r.ID == q.ID {
					switch r.State {
					case "confirmed":
						return "confirmed"
					case "rejected", "failed", "expired":
						return "rejected"
					case "unknown":
						return "unknown"
					}
				}
			}
			select {
			case <-ctx.Done():
				return "unknown"
			case <-deadline.C:
				return "unknown"
			case <-time.After(250 * time.Millisecond):
			}
		}
	case "update.check", "update.approve":
		a := "check"
		if q.Effect == "update.approve" {
			a = "approve"
			if !m.cluster.RolloutPermit(q.Target, time.Now()) {
				return "rejected"
			}
		}
		if !admit(a, false, p.AdmitUpdate) {
			return "rejected"
		}
		b, _ := json.Marshal(map[string]string{"digest": q.Target})
		if e := m.command(a, bytes.NewReader(b)); e != nil {
			return "rejected"
		}
		return "confirmed"
	case "backup.application":
		v := m.vault
		if v == nil || !m.mu.TryLock() {
			return "rejected"
		}
		defer m.mu.Unlock()
		v.mu.Lock()
		if v.busy {
			v.mu.Unlock()
			return "rejected"
		}
		v.busy = true
		v.mu.Unlock()
		defer func() { v.mu.Lock(); v.busy = false; v.mu.Unlock() }()
		k, e := v.key()
		if e != nil {
			return "rejected"
		}
		defer clear(k)
		if !admit("create", false, p.AdmitVault) {
			return "rejected"
		}
		ok, e := p.CanCommitVault(ctx, session)
		if !ok || e != nil || !fresh() {
			return "rejected"
		}
		if _, e = os.Lstat(filepath.Join(v.dir, q.ID+".json")); !os.IsNotExist(e) {
			return "unknown"
		}
		if e = vault.SaveReceipt(v.dir, vault.Receipt{ID: q.ID, Scope: "app", State: "queued", Created: time.Now().UTC()}); e != nil {
			return "unknown"
		}
		if v.create(ctx, vaultRequest{Action: "create", ID: q.ID, Scope: "app"}, k) != nil {
			return "unknown"
		}
		r, e := vault.ReadReceipt(v.dir, q.ID)
		if e == nil && r.State == "verified" {
			return "confirmed"
		}
		return "unknown"
	}
	return "rejected"
}
func registerClusterControl(mux *http.ServeMux, p *core.Panel, authority string, m *updateManager, game *fxserver.Supervisor) {
	s := m.cluster
	if s == nil {
		return
	}
	origin := "https://" + authority
	if os.Getenv("NODEVEYR_CLUSTER_PRIMARY") == "1" {
		mux.HandleFunc("GET "+cluster.SessionPath, cluster.SessionHandler(s, origin))
	}
	read := func(w http.ResponseWriter, r *http.Request) bool {
		ok, e := p.CanReadStudio(r.Context(), setupSession(r))
		if !runtimeOrigin(r, authority, false) || r.URL.RawQuery != "" || !ok || e != nil {
			reply(w, 403, map[string]any{"code": "cluster_access_denied"})
			return false
		}
		return true
	}
	mux.HandleFunc("GET /api/cluster-control", func(w http.ResponseWriter, r *http.Request) {
		if !read(w, r) {
			return
		}
		c, e := s.ControlView()
		if e != nil {
			reply(w, 503, map[string]any{"code": "cluster_unavailable"})
			return
		}
		m.clusterGrantMu.Lock()
		grant := m.clusterGrant
		m.clusterGrantMu.Unlock()
		observabilityJSON(w, map[string]any{"control": c, "grantUntil": grant.Until, "grantScopes": grant.Scopes})
	})
	mux.HandleFunc("POST /api/cluster-control/{action}", func(w http.ResponseWriter, r *http.Request) {
		if !read(w, r) {
			return
		}
		session := setupSession(r)
		action := r.PathValue("action")
		id := r.Header.Get("Idempotency-Key")
		if !runtimeOrigin(r, authority, true) || r.Header.Get("Content-Type") != "application/json" || !runtimeOperationID.MatchString(id) {
			reply(w, 403, map[string]any{"code": "cluster_access_denied"})
			return
		}
		raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 65536))
		if e != nil {
			reply(w, 400, map[string]any{"code": "invalid_request"})
			return
		}
		var q struct {
			Revision  uint64                  `json:"revision"`
			Command   cluster.Command         `json:"command"`
			ID        string                  `json:"id"`
			Rules     []cluster.SharedPolicy  `json:"rules"`
			Mappings  []cluster.PolicyMapping `json:"mappings"`
			Enabled   bool                    `json:"enabled"`
			Digest    string                  `json:"digest"`
			Nodes     []string                `json:"nodes"`
			Effect    string                  `json:"effect"`
			Scopes    []string                `json:"scopes"`
			Candidate string                  `json:"candidate"`
		}
		d := json.NewDecoder(bytes.NewReader(raw))
		d.DisallowUnknownFields()
		if d.Decode(&q) != nil || d.Decode(new(any)) != io.EOF {
			reply(w, 400, map[string]any{"code": "invalid_request"})
			return
		}
		hash := sha256.Sum256(raw)
		a, _ := json.Marshal(map[string]string{"action": action, "fingerprint": hex.EncodeToString(hash[:]), "operationId": id})
		status, code, e := p.AdmitCluster(r.Context(), session, bytes.NewReader(a))
		if e != nil || status != 204 {
			reply(w, 403, map[string]any{"code": code})
			return
		}
		emergency := action == "revoke-grant" || action == "cancel-command" || action == "pause-rollout" || action == "hold-rollout" || action == "cancel-batch"
		allow := func() bool { ok, e := p.CanCommitCluster(r.Context(), session, emergency); return ok && e == nil }
		now := time.Now()
		if action == "grant" || action == "revoke-grant" {
			v, e := s.View(now)
			if e != nil || v.Role != "member" || !allow() {
				reply(w, 403, map[string]any{"code": "cluster_grant_refused"})
				return
			}
			m.clusterGrantMu.Lock()
			defer m.clusterGrantMu.Unlock()
			if action == "revoke-grant" {
				m.clusterGrant = memberGrant{}
			} else {
				if !validGrant(q.Scopes, q.Candidate) {
					reply(w, 400, map[string]any{"code": "invalid_grant_scope"})
					return
				}
				m.clusterGrant = memberGrant{Session: session, Cluster: v.Cluster, Node: v.Node, PublicKey: v.PublicKey, Until: now.Add(2 * time.Minute).Unix(), Scopes: q.Scopes, Candidate: q.Candidate}
			}
			reply(w, 200, map[string]any{"ok": true})
			return
		}
		if action == "approve-command" {
			cmd, e := s.Begin(q.ID, now, allow)
			if e != nil {
				reply(w, 409, map[string]any{"code": "cluster_command_refused"})
				return
			}
			_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(2 * time.Minute))
			ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
			defer cancel()
			result := m.clusterExecute(ctx, p, game, session, cmd)
			if s.Finish(cmd.ID, result, time.Now()) != nil {
				result = "unknown"
			}
			reply(w, 200, map[string]any{"state": result})
			return
		}
		policyAllowed := m.clusterPolicySnapshot()
		_, e = s.MutateControl(q.Revision, now, allow, func(c *cluster.Control, v cluster.View) error {
			switch action {
			case "queue":
				return cluster.Queue(c, v, q.Command, now)
			case "cancel-command":
				return cluster.CancelCommand(c, v, q.ID, now)
			case "policy":
				return cluster.SetPolicy(c, v, q.Rules, now)
			case "mapping":
				return cluster.SetMappings(c, v, q.Mappings)
			case "console-sharing":
				if v.Role != "member" {
					return cluster.ErrDenied
				}
				c.ShareConsole = q.Enabled
				return nil
			case "batch":
				return cluster.StartBatch(c, v, id, q.Effect, q.Nodes, "", 0, now)
			case "retry-batch":
				for _, b := range c.Batches {
					if b.ID == q.ID && b.Policy != "" && !policyAllowed(b.Policy, b.PolicyRevision) {
						return cluster.ErrDenied
					}
				}
				return cluster.RetryBatch(c, v, q.ID, now)
			case "cancel-batch":
				return cluster.CancelBatch(c, v, q.ID, now)
			case "rollout":
				return cluster.StartRollout(c, v, id, q.Digest, q.Nodes, now)
			case "pause-rollout":
				return cluster.PauseRollout(c, v, now)
			case "hold-rollout":
				return cluster.HoldRollout(c, v, now)
			case "resume-rollout":
				return cluster.ResumeRollout(c, v, now)
			default:
				return cluster.ErrDenied
			}
		})
		if e != nil {
			reply(w, 409, map[string]any{"code": "cluster_control_refused_or_stale"})
			return
		}
		reply(w, 200, map[string]any{"ok": true})
	})
}

func clusterAdmission(panel *core.Panel, s *cluster.Store) func(context.Context, string) (bool, error) {
	return func(ctx context.Context, person string) (bool, error) {
		var r struct {
			Allow             bool `json:"allow"`
			Revision          int  `json:"revision"`
			Identified        bool `json:"identified"`
			BlockedByBan      bool `json:"blockedByBan"`
			AllowlistRequired bool `json:"allowlistRequired"`
		}
		e := moderationCall(ctx, panel, "admission", map[string]string{"person": person}, &r)
		if e != nil || r.Revision < 1 {
			return false, cluster.ErrDenied
		}
		if s == nil {
			return r.Allow, nil
		}
		ban, allow := s.SharedDecision(person, time.Now())
		return !ban && !r.BlockedByBan && (r.Allow || allow && r.Identified && r.AllowlistRequired), nil
	}
}

func (m *updateManager) clusterPolicyAllowed(id string, rev uint64) bool {
	if m.automation == nil {
		return false
	}
	state, e := m.automation.Read()
	if e != nil || state.Paused {
		return false
	}
	for _, p := range state.Policies {
		if p.ID == id && p.Revision == rev && p.Enabled {
			return true
		}
	}
	return false
}

// A member owner explicitly grants scoped, short-lived, in-memory authority.
// Session credentials never cross the wire or persist in cluster state.
type memberGrant struct {
	Session, Cluster, Node, PublicKey string
	Until                             int64
	Scopes                            []string
	Candidate                         string
}

func validGrant(scopes []string, candidate string) bool {
	if len(scopes) == 0 || len(scopes) > 6 {
		return false
	}
	seen := map[string]bool{}
	for _, s := range scopes {
		if seen[s] {
			return false
		}
		seen[s] = true
		switch s {
		case "lifecycle", "console", "resources", "backup", "update-check":
		case "rollout":
			b, e := hex.DecodeString(candidate)
			if e != nil || len(b) != 32 {
				return false
			}
		default:
			return false
		}
	}
	return seen["rollout"] || candidate == ""
}
func (g memberGrant) permits(q cluster.Command) bool {
	scope := ""
	switch q.Effect {
	case "start", "stop", "restart":
		scope = "lifecycle"
	case "command":
		scope = "console"
	case "resource.start", "resource.stop", "resource.restart":
		scope = "resources"
	case "backup.application":
		scope = "backup"
	case "update.check":
		scope = "update-check"
	case "update.approve":
		if q.Target != g.Candidate {
			return false
		}
		scope = "rollout"
	}
	for _, s := range g.Scopes {
		if s == scope {
			return true
		}
	}
	return false
}
func (m *updateManager) runClusterGrants(ctx context.Context, p *core.Panel, game *fxserver.Supervisor) {
	if m.cluster == nil {
		return
	}
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		m.clusterGrantMu.Lock()
		g := m.clusterGrant
		m.clusterGrantMu.Unlock()
		if g.Session == "" || time.Now().Unix() >= g.Until {
			continue
		}
		v, e := m.cluster.View(time.Now())
		if e != nil || v.Role != "member" || v.Cluster != g.Cluster || v.Node != g.Node || v.PublicKey != g.PublicKey {
			continue
		}
		c, e := m.cluster.ControlView()
		if e != nil {
			continue
		}
		for _, q := range c.Commands {
			if q.State != "accepted" || !g.permits(q) {
				continue
			}
			valid := func() bool {
				m.clusterGrantMu.Lock()
				cur := m.clusterGrant
				m.clusterGrantMu.Unlock()
				return cur.Session == g.Session && cur.Node == g.Node && cur.PublicKey == g.PublicKey && cur.Until == g.Until && time.Now().Unix() < g.Until && cur.permits(q)
			}
			allow := func() bool { ok, e := p.CanCommitCluster(ctx, g.Session, false); return e == nil && ok && valid() }
			cmd, e := m.cluster.Begin(q.ID, time.Now(), allow)
			if e != nil {
				continue
			}
			opCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
			result := m.clusterExecute(opCtx, p, game, g.Session, cmd, valid)
			cancel()
			_ = m.cluster.Finish(cmd.ID, result, time.Now())
			break
		}
	}
}
func (m *updateManager) clusterPolicySnapshot() func(string, uint64) bool {
	allowed := map[string]uint64{}
	if m.automation != nil {
		if state, e := m.automation.Read(); e == nil && !state.Paused {
			for _, p := range state.Policies {
				if p.Enabled {
					allowed[p.ID] = p.Revision
				}
			}
		}
	}
	return func(id string, rev uint64) bool { return allowed[id] == rev && rev > 0 }
}
