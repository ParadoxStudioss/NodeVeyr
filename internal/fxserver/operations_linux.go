package fxserver

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const operationsCapability = "operations.v1"
const maxResources = 2048
const actionTTL = 8 * time.Second
const historyLimit = 64
const sessionHistoryLimit = 4096
const runtimeHistoryMaxBytes = 2 << 20

var resourceName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,95}$`)
var operationID = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
var protectedResources = map[string]bool{"nodeveyr_bridge": true, "nodeveyr_admin": true, "monitor": true, "mapmanager": true, "chat": true, "spawnmanager": true, "basic-gamemode": true, "fivem-map-skater": true, "sessionmanager": true, "hardcap": true, "baseevents": true, "rconlog": true, "playernames": true}

type Resource struct {
	Name         string   `json:"name"`
	Serial       uint64   `json:"serial"`
	State        string   `json:"state"`
	Dependencies []string `json:"dependencies,omitempty"`
	Constraints  bool     `json:"constraints,omitempty"`
	Protected    bool     `json:"protected"`
}

type OperationRequest struct {
	ID              string `json:"operationId"`
	Effect          string `json:"effect"`
	Boot            string `json:"boot"`
	Generation      uint64 `json:"generation"`
	Target          string `json:"target,omitempty"`
	Serial          uint64 `json:"serial,omitempty"`
	Reason          string `json:"reason,omitempty"`
	Moderated       bool   `json:"moderated,omitempty"`
	Character       string `json:"character,omitempty"`
	CharacterSerial uint64 `json:"characterSerial,omitempty"`
	ResourceSerial  uint64 `json:"resourceSerial,omitempty"`
	Job             string `json:"job,omitempty"`
	ExpectedDuty    string `json:"expectedDuty,omitempty"`
	Duty            string `json:"duty,omitempty"`
}

type bridgeAction struct {
	ID              string `json:"id"`
	Effect          string `json:"effect"`
	Target          string `json:"target,omitempty"`
	Source          int    `json:"source,omitempty"`
	Serial          uint64 `json:"serial,omitempty"`
	Expires         int64  `json:"expires"`
	Reason          string `json:"reason,omitempty"`
	CharacterSerial uint64 `json:"characterSerial,omitempty"`
	ResourceSerial  uint64 `json:"resourceSerial,omitempty"`
	Job             string `json:"job,omitempty"`
	ExpectedDuty    string `json:"expectedDuty,omitempty"`
	Duty            string `json:"duty,omitempty"`
}

type actionResult struct {
	ID    string `json:"id"`
	State string `json:"state"`
}

type OperationRecord struct {
	OperationRequest
	State string    `json:"state"`
	At    time.Time `json:"at"`
}

type SessionHistory struct {
	ID        string     `json:"id"`
	PersonID  string     `json:"personId,omitempty"`
	FirstSeen time.Time  `json:"firstSeen"`
	LastSeen  time.Time  `json:"lastSeen"`
	Ended     *time.Time `json:"ended,omitempty"`
	// Interrupted means the observation stream ended, not that the player disconnected.
	Interrupted bool `json:"interrupted,omitempty"`
}

type historyData struct {
	Operations []OperationRecord `json:"operations"`
	Sessions   []SessionHistory  `json:"sessions"`
}

type historyStore struct {
	mu        sync.Mutex
	file      string
	data      historyData
	lastFlush time.Time
}

func openHistory(directory string) (*historyStore, error) {
	h := &historyStore{file: filepath.Join(directory, ".nodeveyr-runtime-history.json")}
	raw, err := readPrivateBounded(h.file, runtimeHistoryMaxBytes)
	if err == nil {
		if json.Unmarshal(raw, &h.data) != nil {
			return nil, errors.New("invalid runtime history")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	for i := range h.data.Operations {
		if h.data.Operations[i].State == "accepted" || h.data.Operations[i].State == "dispatched" {
			h.data.Operations[i].State = "unknown"
		}
	}
	// An interrupted process does not prove a disconnect. LastSeen is the last observation.
	for i := range h.data.Sessions {
		if h.data.Sessions[i].Ended == nil {
			h.data.Sessions[i].Interrupted = true
		}
	}
	if err := h.save(); err != nil {
		return nil, err
	}
	return h, nil
}

func (h *historyStore) save() error {
	cutoff := time.Now().Add(-30 * 24 * time.Hour)
	h.data.Operations = slices.DeleteFunc(h.data.Operations, func(r OperationRecord) bool { return r.At.Before(cutoff) })
	h.data.Sessions = slices.DeleteFunc(h.data.Sessions, func(r SessionHistory) bool { return r.LastSeen.Before(cutoff) })
	if len(h.data.Operations) > historyLimit {
		h.data.Operations = h.data.Operations[len(h.data.Operations)-historyLimit:]
	}
	if len(h.data.Sessions) > sessionHistoryLimit {
		// Never evict currently observed sessions to make room for old history.
		active := make([]SessionHistory, 0, len(h.data.Sessions))
		inactive := make([]SessionHistory, 0, len(h.data.Sessions))
		for _, r := range h.data.Sessions {
			if r.Ended == nil && !r.Interrupted {
				active = append(active, r)
			} else {
				inactive = append(inactive, r)
			}
		}
		if len(active) > sessionHistoryLimit {
			return errors.New("active session history capacity exceeded")
		}
		slices.SortFunc(inactive, func(a, b SessionHistory) int { return a.LastSeen.Compare(b.LastSeen) })
		keep := min(len(inactive), sessionHistoryLimit-len(active))
		h.data.Sessions = append(inactive[len(inactive)-keep:], active...)
	}
	if h.file == "" {
		return nil
	}
	body, err := json.Marshal(h.data)
	if err != nil {
		return err
	}
	if len(body) > runtimeHistoryMaxBytes {
		return errors.New("runtime history capacity exceeded")
	}
	return atomicFile(h.file, body)
}
func (h *historyStore) set(record OperationRecord) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	previous := slices.Clone(h.data.Operations)
	found := false
	for i := range h.data.Operations {
		if h.data.Operations[i].ID == record.ID {
			h.data.Operations[i] = record
			found = true
			break
		}
	}
	if !found {
		h.data.Operations = append(h.data.Operations, record)
	}
	if err := h.save(); err != nil {
		h.data.Operations = previous
		return err
	}
	return nil
}
func (h *historyStore) has(id string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.ContainsFunc(h.data.Operations, func(r OperationRecord) bool { return r.ID == id })
}
func (h *historyStore) snapshot() historyData {
	h.mu.Lock()
	defer h.mu.Unlock()
	return historyData{slices.Clone(h.data.Operations), slices.Clone(h.data.Sessions)}
}
func (h *historyStore) observe(previous, current []PlayerSession, now time.Time) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	before := slices.Clone(h.data.Sessions)
	changed := false
	indices := make(map[string]int, len(h.data.Sessions)+len(current))
	for i, r := range h.data.Sessions {
		indices[r.ID] = i
	}
	observed := make(map[string]bool, len(current))
	for _, p := range current {
		observed[p.ID] = true
		idx, exists := indices[p.ID]
		if !exists {
			changed = true
			indices[p.ID] = len(h.data.Sessions)
			h.data.Sessions = append(h.data.Sessions, SessionHistory{ID: p.ID, PersonID: p.PersonID, FirstSeen: now, LastSeen: now})
		} else {
			h.data.Sessions[idx].LastSeen = now
			h.data.Sessions[idx].Ended = nil
			if h.data.Sessions[idx].Interrupted {
				changed = true
			}
			h.data.Sessions[idx].Interrupted = false
		}
	}
	for _, p := range previous {
		if !observed[p.ID] {
			if i, exists := indices[p.ID]; exists {
				changed = true
				end := now
				h.data.Sessions[i].Ended = &end
				h.data.Sessions[i].Interrupted = false
			}
		}
	}
	// Do not write a file every idle heartbeat: persistence changes only when sessions are observed.
	if !changed && now.Sub(h.lastFlush) < 15*time.Second {
		return nil
	}
	if err := h.save(); err != nil {
		h.data.Sessions = before
		return err
	}
	h.lastFlush = now
	return nil
}

// Mark gaps without inferring a disconnect or a new identity. A subsequent
// snapshot from the same Bridge epoch may restore an interrupted session.
func (h *historyStore) interrupt(roster []PlayerSession) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	before := slices.Clone(h.data.Sessions)
	changed := false
	for _, p := range roster {
		i := slices.IndexFunc(h.data.Sessions, func(r SessionHistory) bool { return r.ID == p.ID })
		if i >= 0 && h.data.Sessions[i].Ended == nil && !h.data.Sessions[i].Interrupted {
			h.data.Sessions[i].Interrupted = true
			changed = true
		}
	}
	if !changed {
		return nil
	}
	if err := h.save(); err != nil {
		h.data.Sessions = before
		return err
	}
	return nil
}

type OperationsSnapshot struct {
	Framework  *FrameworkSnapshot `json:"framework,omitempty"`
	Bridge     BridgeStatus       `json:"bridge"`
	Resources  []Resource         `json:"resources"`
	Operations []OperationRecord  `json:"operations"`
	Sessions   []SessionHistory   `json:"history"`
}

func validResources(resources []Resource) bool {
	if len(resources) > maxResources {
		return false
	}
	seen := map[string]bool{}
	for _, r := range resources {
		if !resourceName.MatchString(r.Name) || seen[r.Name] || r.Serial == 0 || r.Serial > 1<<53-1 || len(r.Dependencies) > 64 {
			return false
		}
		switch r.State {
		case "started", "starting", "stopped", "stopping", "uninitialized", "unknown":
		default:
			return false
		}
		seen[r.Name] = true
		for _, d := range r.Dependencies {
			if !resourceName.MatchString(d) {
				return false
			}
		}
	}
	return true
}
func (q OperationRequest) Valid() bool {
	if !operationID.MatchString(q.ID) || len(q.Boot) == 0 || len(q.Boot) > 64 || q.Generation == 0 || q.Generation > 1<<53-1 || q.Serial > 1<<53-1 || (q.Moderated && q.Effect != "player.kick" && q.Effect != "player.warn") {
		return false
	}
	if q.Effect != "framework.duty" && (q.Character != "" || q.CharacterSerial != 0 || q.ResourceSerial != 0 || q.Job != "" || q.ExpectedDuty != "" || q.Duty != "") {
		return false
	}
	switch q.Effect {
	case "framework.duty":
		return !q.Moderated && q.Serial == 0 && len(q.Target) > 0 && len(q.Target) <= 128 && len(q.Character) == 43 && q.CharacterSerial > 0 && q.CharacterSerial <= 1<<53-1 && q.ResourceSerial > 0 && q.ResourceSerial <= 1<<53-1 && itemName.MatchString(q.Job) && ((q.ExpectedDuty == "on" && q.Duty == "off") || (q.ExpectedDuty == "off" && q.Duty == "on")) && len(strings.TrimSpace(q.Reason)) > 0 && safeText(q.Reason, 240)
	case "player.kick", "player.warn":
		return len(q.Target) > 0 && len(q.Target) <= 128 && q.Serial == 0 && len(q.Reason) <= 1024 && (q.Effect != "player.warn" || q.Reason != "")
	case "resource.refresh":
		return q.Target == "" && q.Serial == 0
	case "resource.start", "resource.stop", "resource.restart":
		return resourceName.MatchString(q.Target) && q.Serial > 0
	}
	return false
}

func (b *runtimeBridge) resetOperations(now time.Time) {
	if b.active != nil {
		_ = b.finishAction("unknown", now)
	}
	b.resources = nil
	b.lastAction = nil
	b.queuedAction = nil
	b.active = nil
	b.actionSequence = 0
	b.worldRequest = nil
	b.worldAuthority = nil
	b.worldCommitted = false
	b.resourceAuthority = nil
	b.resourceActor = ""
}
func (b *runtimeBridge) finishAction(state string, now time.Time) error {
	if b.active == nil {
		return nil
	}
	record := *b.active
	record.State = state
	record.At = now.UTC()
	if err := b.history.set(record); err != nil {
		return err
	}
	b.active = nil
	b.lastAction = nil
	b.queuedAction = nil
	b.worldRequest = nil
	b.worldAuthority = nil
	b.worldCommitted = false
	b.resourceAuthority = nil
	b.resourceActor = ""
	return nil
}
func (b *runtimeBridge) expireAction(now time.Time) {
	if b.active != nil && !now.Before(b.actionDeadline) {
		_ = b.finishAction("unknown", now)
	}
}
func (b *runtimeBridge) confirmedBySnapshot(roster []PlayerSession, resources []Resource) bool {
	if b.active == nil {
		return false
	}
	q := b.active.OperationRequest
	if q.Effect == "player.warn" {
		return false
	} // Native dispatch cannot prove client receipt.
	if q.Effect == "player.kick" {
		return !slices.ContainsFunc(roster, func(p PlayerSession) bool { return p.ID == q.Target })
	}
	if q.Effect == "resource.refresh" {
		return false
	}
	want := "started"
	if q.Effect == "resource.stop" {
		want = "stopped"
	}
	return slices.ContainsFunc(resources, func(r Resource) bool { return r.Name == q.Target && r.State == want && r.Serial != q.Serial })
}
func (b *runtimeBridge) enqueue(q OperationRequest, now time.Time) error {
	return b.enqueueAuthorized(q, now, nil)
}
func (b *runtimeBridge) enqueueAuthorized(q OperationRequest, now time.Time, authority func(context.Context) (bool, error), adminActor ...string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.maintenance != "" {
		return errors.New("game maintenance is draining")
	}
	if !q.Valid() || q.Boot != b.boot || q.Generation != b.generation || b.statusLocked(now).State != "ready" || b.capability != operationsCapability {
		return ErrGenerationChanged
	}
	b.expireAction(now)
	if b.active != nil || b.history.has(q.ID) {
		return errors.New("operation already active or recorded")
	}
	a := bridgeAction{ID: q.ID, Effect: q.Effect, Target: q.Target, Serial: q.Serial, Expires: now.Add(actionTTL).Unix(), Reason: q.Reason}
	if q.Effect == "framework.duty" {
		if authority == nil || !b.worldDutyMatches(q, now, q.ExpectedDuty) {
			return errors.New("world action unavailable or stale")
		}
		a.CharacterSerial = q.CharacterSerial
		a.ResourceSerial = q.ResourceSerial
		a.Job = q.Job
		a.ExpectedDuty = q.ExpectedDuty
		a.Duty = q.Duty
	}
	if q.Effect == "player.kick" || q.Effect == "player.warn" || q.Effect == "framework.duty" {
		i := slices.IndexFunc(b.roster, func(p PlayerSession) bool { return p.ID == q.Target })
		if i < 0 {
			return ErrGenerationChanged
		}
		p := b.roster[i]
		a.Source = p.Source
		prefix := b.boot + "." + strconv.FormatInt(b.epoch, 36) + "."
		tail, ok := strings.CutPrefix(p.ID, prefix)
		if !ok {
			return ErrGenerationChanged
		}
		serial, err := strconv.ParseUint(tail, 36, 64)
		if err != nil {
			return err
		}
		a.Serial = serial
	} else if q.Effect != "resource.refresh" {
		i := slices.IndexFunc(b.resources, func(r Resource) bool { return r.Name == q.Target })
		if i < 0 {
			return ErrGenerationChanged
		}
		r := b.resources[i]
		if r.Serial != q.Serial || r.Protected || protectedResources[r.Name] || r.Constraints {
			return errors.New("resource unavailable or protected")
		}
		if (q.Effect == "resource.start" && r.State != "stopped" && r.State != "uninitialized") || (q.Effect != "resource.start" && r.State != "started") {
			return errors.New("resource state changed")
		}
		if q.Effect != "resource.stop" {
			for _, d := range r.Dependencies {
				if !slices.ContainsFunc(b.resources, func(x Resource) bool { return x.Name == d && x.State == "started" }) {
					return errors.New("dependency not ready")
				}
			}
		}
		if q.Effect != "resource.start" {
			for _, x := range b.resources {
				if x.State == "started" && slices.Contains(x.Dependencies, r.Name) {
					return errors.New("active dependent resource")
				}
			}
		}
	}
	q.Reason = ""
	// Keep sensitive character references out of the general runtime history. The active action retains them in memory only.
	record := OperationRecord{OperationRequest: q, State: "accepted", At: now.UTC()}
	if q.Effect == "framework.duty" {
		record.Character = ""
		record.CharacterSerial = 0
		record.ResourceSerial = 0
		record.Job = ""
		record.ExpectedDuty = ""
		record.Duty = ""
	}
	if err := b.history.set(record); err != nil {
		return err
	}
	if q.Effect == "framework.duty" {
		b.worldRequest = &q
		b.worldAuthority = authority
		b.worldCommitted = false
	}
	if q.Effect != "framework.duty" && strings.HasPrefix(q.Effect, "resource.") {
		b.resourceAuthority = authority
		if len(adminActor) == 1 {
			b.resourceActor = adminActor[0]
		}
	}
	b.active = &record
	b.queuedAction = &a
	b.actionDeadline = now.Add(actionTTL)
	return nil
}

func (s *Supervisor) QueueOperation(q OperationRequest) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.current == nil || s.snapshot.State != "running" {
		return ErrGenerationChanged
	}
	return s.current.bridge.enqueue(q, time.Now())
}

// QueueClusterResource authorizes server-side remote actions without a client actor.
// The exact boot/resource generation is checked by the existing queue.
func (s *Supervisor) QueueClusterResource(q OperationRequest, authority func(context.Context) (bool, error)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.current == nil || s.snapshot.State != "running" || !strings.HasPrefix(q.Effect, "resource.") || authority == nil {
		return ErrGenerationChanged
	}
	return s.current.bridge.enqueueAuthorized(q, time.Now(), authority)
}
func (s *Supervisor) Operations() OperationsSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := OperationsSnapshot{Bridge: BridgeStatus{State: "offline"}}
	if s.history != nil {
		h := s.history.snapshot()
		out.Operations = h.Operations
		out.Sessions = h.Sessions
	}
	if s.current == nil || s.snapshot.State != "running" {
		return out
	}
	b := s.current.bridge
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	b.expireAction(now)
	out.Bridge = b.statusLocked(now)
	if out.Bridge.State == "ready" && b.capability != operationsCapability {
		out.Bridge.State = "unsupported"
	}
	if out.Bridge.State == "ready" {
		out.Resources = slices.Clone(b.resources)
		out.Framework = b.framework
	}
	if b.history != nil {
		h := b.history.snapshot()
		out.Operations = h.Operations
		out.Sessions = h.Sessions
	}
	return out
}

// RuntimeFrame is a coherent, bounded read model for the private operations stream.
type RuntimeFrame struct {
	Roster     RosterSnapshot     `json:"roster"`
	Operations OperationsSnapshot `json:"operations"`
	Console    ConsolePage        `json:"console"`
}

func (s *Supervisor) LiveFrame(after uint64) RuntimeFrame {
	s.mu.Lock()
	defer s.mu.Unlock()
	status := BridgeStatus{State: "offline"}
	frame := RuntimeFrame{Roster: RosterSnapshot{Bridge: status}, Operations: OperationsSnapshot{Bridge: status}, Console: s.consoleLocked(after)}
	if s.history != nil {
		h := s.history.snapshot()
		frame.Operations.Operations = h.Operations
		frame.Operations.Sessions = h.Sessions
	}
	if s.current == nil || s.snapshot.State != "running" {
		return frame
	}
	b := s.current.bridge
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	b.expireAction(now)
	status = b.statusLocked(now)
	frame.Roster.Bridge = status
	frame.Operations.Bridge = status
	if status.State == "ready" {
		if b.capability == operationsCapability || b.capability == rosterCapability {
			frame.Roster.Sessions = slices.Clone(b.roster)
		} else {
			frame.Roster.Bridge.State = "unsupported"
		}
		if b.capability == operationsCapability {
			frame.Operations.Resources = slices.Clone(b.resources)
			frame.Operations.Framework = b.framework
		} else {
			frame.Operations.Bridge.State = "unsupported"
		}
	}
	if b.history != nil {
		h := b.history.snapshot()
		frame.Operations.Operations = h.Operations
		frame.Operations.Sessions = h.Sessions
	}
	return frame
}
