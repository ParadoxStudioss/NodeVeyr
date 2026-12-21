package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"nodeveyr.local/core/internal/bootstrap"
	"nodeveyr.local/core/internal/cluster"
	"nodeveyr.local/core/internal/connect"
	"nodeveyr.local/core/internal/core"
	"nodeveyr.local/core/internal/fxserver"
	"nodeveyr.local/core/internal/intelligence"
	"nodeveyr.local/core/internal/studio"
	"nodeveyr.local/core/internal/updater"
)

const installedVersion = "0.1.0" // release pipeline must update this for a new immutable Core.
type handlerSwitch struct{ value atomic.Value }

func (h *handlerSwitch) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.value.Load().(http.HandlerFunc)(w, r)
}
func (h *handlerSwitch) set(v http.Handler) { h.value.Store(http.HandlerFunc(v.ServeHTTP)) }

type updateHost struct {
	panel     *core.Panel
	live      *handlerSwitch
	pending   http.Handler
	authority string
	game      *fxserver.Supervisor
	manager   *updateManager
	data      string
}

func (h *updateHost) StopPanel() error { h.pending = nil; return h.panel.StopChild() }
func (h *updateHost) StartPanel(ctx context.Context, dir string) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	return h.panel.StartCandidate(filepath.Join(dir, "panel.cjs"))
}
func (h *updateHost) CheckPanel(ctx context.Context, dir string) error {
	if e := h.panel.CheckCandidate(ctx); e != nil {
		return e
	}
	v, e := browserHandler(filepath.Join(dir, "public"), h.panel, h.authority, h.game, h.manager)
	if e == nil {
		h.pending = v
	}
	return e
}
func (h *updateHost) publish() {
	if h.pending != nil {
		h.live.set(h.pending)
		h.panel.PublishCandidate()
		h.pending = nil
	}
}

// Read actual SQLite state using the provider-pinned Node runtime. Never let a
// candidate report its own migration success. All existing history entries must
// match the pre-activation database, and new entries the signed release suffix.
func readAppSchema(ctx context.Context, data string) ([]string, error) {
	return updater.ReadMigrationHistory(ctx, filepath.Join(data, "data", "app", "app.sqlite"))
}
func (h *updateHost) MigrationHistory(ctx context.Context) ([]string, error) {
	return readAppSchema(ctx, h.data)
}
func (h *updateHost) WithGameMaintenance(ctx context.Context, fn func(func() error) error) error {
	if h.game == nil {
		return errors.New("game maintenance requires configured game supervisor")
	}
	return h.game.WithUpdateMaintenance(ctx, h.panel.GameLicense, fn)
}

type updateManager struct {
	connect        *connect.Store
	cluster        *cluster.Store
	clusterEpoch   string
	clusterGrantMu sync.Mutex
	clusterGrant   memberGrant

	assistant        intelligence.Assistant
	intelligence     *intelligence.Store
	automation       *intelligence.AutomationStore
	studio           *studio.Workspace
	vault            *vaultManager
	mu               sync.Mutex
	store            *updater.Store
	anchor           updater.Anchor
	host             *updateHost
	lastDiscovery    time.Time
	lastTrustAttempt time.Time
	status           atomic.Value
}
type updateStatus struct {
	State           updater.State     `json:"state"`
	Settings        *updater.Settings `json:"settings,omitempty"`
	TrustConfigured bool              `json:"trustConfigured"`
	LastCheck       time.Time         `json:"lastCheck"`
	Decision        string            `json:"decision"`
	DefaultZone     string            `json:"defaultZone"`
}

func (m *updateManager) refreshStatus(st updater.State, c *updater.Settings, reason string) {
	st.History = append([]updater.Event(nil), st.History...)
	if st.Candidate != nil {
		candidate := *st.Candidate
		st.Candidate = &candidate
	}
	m.status.Store(updateStatus{st, c, m.anchor.File != "" && m.anchor.SHA256 != "", m.lastDiscovery, reason, envOr("TZ", "UTC")})
}
func (m *updateManager) view() updateStatus {
	if v := m.status.Load(); v != nil {
		return v.(updateStatus)
	}
	return updateStatus{Decision: "initializing"}
}
func (m *updateManager) initialize(st updater.State) {
	c, e := m.store.Settings()
	if e != nil {
		m.refreshStatus(st, nil, "updates_not_configured")
	} else {
		m.refreshStatus(st, &c, "waiting_for_check")
	}
}
func (m *updateManager) run(ctx context.Context) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		m.tick(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
func (m *updateManager) tick(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	st, e := m.store.Load()
	if e != nil {
		m.refreshStatus(updater.State{}, nil, "journal_unavailable")
		return
	}
	c, e := m.store.Settings()
	var settings *updater.Settings
	if e == nil {
		settings = &c
	}
	defer func() {
		if v, e := m.store.Load(); e == nil {
			st = v
		}
		v := m.view()
		m.refreshStatus(st, settings, v.Decision)
	}()
	if st.Phase == "QUARANTINED" || st.Phase == "PREPARED" || st.Phase == "SWITCHED" || st.Phase == "HEALTHY" {
		m.refreshStatus(st, settings, "recovery_required")
		return
	}
	if m.host.panel.Exited() {
		dir, e := m.store.ReleasePath(st.Active)
		if e == nil {
			e = m.store.VerifyRelease(st.Active)
		}
		if e == nil {
			e = m.host.StopPanel()
		}
		if e == nil {
			e = m.host.StartPanel(ctx, dir)
		}
		if e == nil {
			e = m.host.CheckPanel(ctx, dir)
		}
		if e == nil {
			var history []string
			history, e = m.host.MigrationHistory(ctx)
			if e == nil && len(history) != st.ActiveSchema {
				e = errors.New("active schema does not match journal")
			}
		}
		if e != nil {
			_ = m.host.StopPanel()
			m.refreshStatus(st, settings, "panel_restart_failed")
			return
		}
		m.host.publish()
	}
	if settings == nil || m.anchor.File == "" || m.anchor.SHA256 == "" {
		m.refreshStatus(st, settings, "updates_not_configured")
		return
	}
	if time.Since(m.lastDiscovery) >= 30*time.Minute && st.Phase != "READY" && st.Phase != "WINDOW_WAIT" {
		m.lastDiscovery = time.Now().UTC()
		if e = m.store.Discover(ctx, &st, c, m.anchor); e != nil {
			m.refreshStatus(st, settings, "discovery_failed")
			return
		}
		_ = m.store.Prune(st)
	}
	obs := updater.Observation{}
	if m.host.game != nil && (c.Mode == "empty" || st.Candidate != nil && st.Candidate.Impact != updater.PanelOnly) {
		v := m.host.game.Observe(ctx)
		obs = updater.Observation{Ready: v.Ready, PlayerCount: v.Players, At: v.ObservedAt}
	}
	decision, e := m.store.Evaluate(&st, c, time.Now(), obs)
	if e != nil {
		decision = "schedule_failed"
	}
	// Record one pre-maintenance announcement attempt per candidate/window. Do
	// not announce on every poll; notices are queue acknowledgments, not delivery.
	if e == nil && st.Candidate != nil && st.Candidate.Impact != updater.PanelOnly && m.host.game != nil && c.Mode == "scheduled" && decision == "waiting_window" && time.Until(st.Window.DueAt) <= 15*time.Minute && !time.Now().Before(st.NotBefore) {
		notice := st.Candidate.SHA256 + "/" + st.Window.ID
		if st.NoticeOccurrence != notice {
			st.NoticeOccurrence = notice
			if m.store.Save(&st, st.Phase, "pre-maintenance notice attempted") == nil {
				_ = m.host.game.Command("say NodeVeyr maintenance is scheduled when the server is empty. Please plan accordingly.")
			}
		}
	}
	m.refreshStatus(st, settings, decision)
	if e != nil || decision != "eligible" {
		return
	}
	// Panel-only changes leave the game untouched. Game-affecting releases use
	// the fenced supervisor drain and restart; candidate routes remain unpublished.
	if time.Since(m.lastTrustAttempt) < 30*time.Second {
		return
	}
	m.lastTrustAttempt = time.Now()
	if e = m.store.Revalidate(ctx, &st, c, m.anchor); e != nil {
		m.refreshStatus(st, settings, "candidate_trust_refresh_failed")
		return
	}
	// Recheck the window and current policy after potentially slow network work.
	if m.host.game != nil && (c.Mode == "empty" || st.Candidate != nil && st.Candidate.Impact != updater.PanelOnly) {
		v := m.host.game.Observe(ctx)
		obs = updater.Observation{Ready: v.Ready, PlayerCount: v.Players, At: v.ObservedAt}
	}
	decision, e = m.store.Evaluate(&st, c, time.Now(), obs)
	if e != nil || decision != "eligible" {
		m.refreshStatus(st, settings, "maintenance_window_changed")
		return
	}
	// Do not begin a game drain at the very end of a scheduled window.
	if c.Mode == "scheduled" && st.Candidate != nil && st.Candidate.Impact != updater.PanelOnly && time.Until(st.Window.DueAt.Add(15*time.Minute)) < 45*time.Second {
		m.refreshStatus(st, settings, "insufficient_maintenance_window")
		return
	}
	if m.vault != nil {
		if e = m.vault.preUpdate(ctx); e != nil {
			m.refreshStatus(st, settings, "vault_preupdate_backup_failed")
			return
		}
	}
	if m.cluster != nil && st.Candidate != nil && !m.cluster.RolloutPermit(st.Candidate.SHA256, time.Now()) {
		m.refreshStatus(st, settings, "cluster_rollout_permit_unavailable")
		return
	}
	if e = m.store.Activate(ctx, &st, m.host); e != nil {
		if st.Phase == "ROLLED_BACK" {
			dir, _ := m.store.ReleasePath(st.Active)
			if m.host.CheckPanel(ctx, dir) == nil {
				history, checkErr := m.host.MigrationHistory(ctx)
				if checkErr == nil && len(history) == st.ActiveSchema {
					m.host.publish()
				}
			}
		}
		if st.Phase == "READY" || st.Phase == "WINDOW_WAIT" {
			st.NotBefore = time.Now().Add(5 * time.Minute).UTC()
			_ = m.store.Save(&st, st.Phase, "activation deferred; cooldown after failed preflight or drain")
		}
		m.refreshStatus(st, settings, "activation_failed")
		return
	}
	m.host.publish()
	_ = m.store.Prune(st)
	m.refreshStatus(st, settings, "update_committed")
}
func (m *updateManager) command(command string, body io.Reader) error {
	if !m.mu.TryLock() {
		return errors.New("update manager busy; retry later")
	}
	defer m.mu.Unlock()
	st, e := m.store.Load()
	if e != nil {
		return e
	}
	if st.Phase == "PREPARED" || st.Phase == "SWITCHED" || st.Phase == "HEALTHY" || st.Phase == "QUARANTINED" {
		return errors.New("recover update transaction before changing settings")
	}
	switch command {
	case "configure":
		var c updater.Settings
		d := json.NewDecoder(io.LimitReader(body, 4096))
		d.DisallowUnknownFields()
		if e = d.Decode(&c); e != nil {
			return e
		}
		if d.Decode(new(any)) != io.EOF {
			return errors.New("invalid settings")
		}
		if e = c.Validate(); e != nil {
			return e
		}
		st.Approved = false
		st.Window = updater.Window{}
		st.NotBefore = time.Time{}
		if st.Candidate != nil && (st.Phase == "READY" || st.Phase == "WINDOW_WAIT") {
			st.Candidate = nil
			if e = m.store.Save(&st, "IDLE", "settings changed; rediscovery required"); e != nil {
				return e
			}
		}
		if e = m.store.Configure(c); e != nil {
			return e
		}
		m.lastDiscovery = time.Time{}
		m.refreshStatus(st, &c, "settings_changed")
		return nil
	case "approve", "postpone":
		var target struct {
			Digest string `json:"digest"`
		}
		d := json.NewDecoder(io.LimitReader(body, 1024))
		d.DisallowUnknownFields()
		if e = d.Decode(&target); e != nil || d.Decode(new(any)) != io.EOF || st.Candidate == nil || target.Digest != st.Candidate.SHA256 {
			return errors.New("candidate selection is stale")
		}
		c, e := m.store.Settings()
		if e != nil {
			return e
		}
		if st.Candidate == nil || (st.Phase != "READY" && st.Phase != "WINDOW_WAIT") {
			return errors.New("no ready candidate")
		}
		if command == "approve" {
			if c.Mode != "manual" {
				return errors.New("approval requires manual policy")
			}
			if st.Window.ID == "" {
				st.Window, e = updater.NextWindow(time.Now(), c.Zone, c.Hour, c.Minute)
				if e != nil {
					return e
				}
			}
			st.Approved = true
			return m.store.Save(&st, "WINDOW_WAIT", "local operator approved")
		}
		st.Approved = false
		st.LastOccurrence = st.Window.ID
		after := time.Now()
		if st.Window.DueAt.After(after) {
			after = st.Window.DueAt
		}
		st.Window, e = updater.NextWindow(after, c.Zone, c.Hour, c.Minute)
		if e != nil {
			return e
		}
		st.NotBefore = st.Window.DueAt
		return m.store.Save(&st, "WINDOW_WAIT", "local operator postponed")
	case "check":
		m.lastDiscovery = time.Time{}
		return nil
	default:
		return errors.New("unsupported operator action")
	}
}
func (m *updateManager) registerOperator(mux *http.ServeMux) {
	mux.HandleFunc("GET /updates", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		v := m.view()
		if latest, err := m.store.Load(); err == nil {
			v.State = latest
		}
		_ = json.NewEncoder(w).Encode(v)
	})
	mux.HandleFunc("POST /updates/{action}", func(w http.ResponseWriter, r *http.Request) {
		if e := m.command(r.PathValue("action"), r.Body); e != nil {
			reply(w, 409, map[string]any{"code": "update_action_denied", "reason": e.Error()})
			return
		}
		reply(w, 200, map[string]any{"ok": true})
	})
}
func (m *updateManager) browserStatus(panel *core.Panel, authority string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		session := setupSession(r)
		if !runtimeOrigin(r, authority, false) || session == "" {
			reply(w, 403, map[string]any{"code": "update_access_denied"})
			return
		}
		allowed, e := panel.CanReadRuntime(r.Context(), session, false)
		if e != nil || !allowed {
			reply(w, 403, map[string]any{"code": "update_access_denied"})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		v := m.view()
		if latest, err := m.store.Load(); err == nil {
			v.State = latest
		}
		_ = json.NewEncoder(w).Encode(v)
	}
}
func runUpdateOperator(command string, args []string) error {
	opt := flag.NewFlagSet(command, flag.ContinueOnError)
	data := opt.String("data", envOr("NODEVEYR_DATA", "/var/lib/nodeveyr"), "existing instance directory")
	repo := opt.String("repo", "", "GitHub owner/repository")
	channel := opt.String("channel", "stable", "release channel")
	zone := opt.String("zone", envOr("TZ", "UTC"), "IANA maintenance timezone")
	mode := opt.String("mode", "scheduled", "scheduled, empty, manual or disabled")
	hour := opt.Int("hour", 0, "local maintenance hour")
	minute := opt.Int("minute", 0, "local maintenance minute")
	expected := opt.String("digest", "", "expected candidate or active release digest")
	if e := opt.Parse(args); e != nil {
		return e
	}
	if opt.NArg() != 0 {
		return errors.New("unexpected arguments")
	}
	if command == "update-recover" || command == "update-configure-offline" || command == "update-rollback" {
		instance, e := bootstrap.Open(*data, envOr("TZ", "UTC"), defaultReserve)
		if e != nil {
			return e
		}
		defer instance.Close()
		exe, e := os.Executable()
		if e != nil {
			return e
		}
		s, e := updater.NewStore(instance.Root, filepath.Dir(exe), installedVersion)
		if e != nil {
			return e
		}
		if command == "update-configure-offline" {
			return s.Configure(updater.Settings{Repo: *repo, Channel: *channel, Zone: *zone, Mode: *mode, Hour: *hour, Minute: *minute})
		}
		st, e := s.Load()
		if e != nil {
			return e
		}
		if command == "update-rollback" {
			history, inspectErr := readAppSchema(context.Background(), instance.Root)
			if inspectErr != nil || len(history) != st.ActiveSchema {
				return errors.Join(errors.New("active schema mismatch"), inspectErr)
			}
			if e = s.RollbackCommitted(&st, *expected); e != nil {
				return e
			}
			return json.NewEncoder(os.Stdout).Encode(st)
		}
		if st.Phase == "QUARANTINED" {
			e = s.RecoverQuarantine(&st, *expected)
		} else {
			e = s.Recover(&st)
		}
		if e != nil {
			return e
		}
		return json.NewEncoder(os.Stdout).Encode(st)
	}
	client, e := localOperatorClient(*data, command)
	if e != nil {
		return e
	}
	defer client.CloseIdleConnections()
	var res *http.Response
	if command == "update-status" {
		res, e = client.Get("http://operator.local/updates")
	} else {
		action := command[len("update-"):]
		var body io.Reader = http.NoBody
		if action == "approve" || action == "postpone" {
			b, _ := json.Marshal(map[string]string{"digest": *expected})
			body = bytes.NewReader(b)
		}
		if action == "configure" {
			c := updater.Settings{Repo: *repo, Channel: *channel, Zone: *zone, Mode: *mode, Hour: *hour, Minute: *minute}
			if e = c.Validate(); e != nil {
				return e
			}
			b, _ := json.Marshal(c)
			body = bytes.NewReader(b)
		}
		res, e = client.Post("http://operator.local/updates/"+action, "application/json", body)
	}
	if e != nil {
		return e
	}
	defer res.Body.Close()
	_, _ = io.Copy(os.Stdout, io.LimitReader(res.Body, 1<<20))
	if res.StatusCode != 200 {
		return fmt.Errorf("update operator returned %d", res.StatusCode)
	}
	return nil
}

func (m *updateManager) browserAction(panel *core.Panel, authority string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		session := setupSession(r)
		action := r.PathValue("action")
		if !runtimeOrigin(r, authority, true) || r.URL.RawQuery != "" || session == "" || (action != "configure" && action != "check" && action != "approve" && action != "postpone") {
			reply(w, 403, map[string]any{"code": "update_access_denied"})
			return
		}
		if r.Header.Get("Content-Type") != "application/json" {
			reply(w, 415, map[string]any{"code": "invalid_request"})
			return
		}
		body, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
		if e != nil {
			reply(w, 400, map[string]any{"code": "invalid_request"})
			return
		}
		id := r.Header.Get("Idempotency-Key")
		if !runtimeOperationID.MatchString(id) {
			reply(w, 400, map[string]any{"code": "invalid_operation_id"})
			return
		}
		sum := sha256.Sum256(body)
		admission, _ := json.Marshal(map[string]string{"action": action, "fingerprint": hex.EncodeToString(sum[:]), "operationId": id})
		status, code, e := panel.AdmitUpdate(r.Context(), session, bytes.NewReader(admission))
		if e != nil || status != 204 {
			if status != 403 && status != 409 {
				status = 503
			}
			reply(w, status, map[string]any{"code": code})
			return
		}
		if e = m.command(action, bytes.NewReader(body)); e != nil {
			reply(w, 409, map[string]any{"code": "update_action_denied", "reason": e.Error()})
			return
		}
		reply(w, 200, map[string]any{"ok": true})
	}
}
