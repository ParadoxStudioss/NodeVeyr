package fxserver

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// The journal owns only sanitized operational evidence, never arbitrary log text,
// player IDs, console commands, credentials or moderation reasons. Disk work is
// performed by the Core collector, not the game supervisor or console writer.
const journalSlots = 32
const journalSegmentMax = 256 << 10
const journalRecordsMax = 12000
const journalPageMax = 200
const journalAge = 7 * 24 * time.Hour

func retentionAge() time.Duration {
	hours, e := strconv.Atoi(os.Getenv("NODEVEYR_TELEMETRY_RETENTION_HOURS"))
	if e == nil && hours >= 1 && hours <= 168 {
		return time.Duration(hours) * time.Hour
	}
	return journalAge
}

type EvidenceEvent struct {
	Cursor         uint64           `json:"cursor"`
	At             time.Time        `json:"at"`
	ReceivedAt     time.Time        `json:"receivedAt"`
	Generation     uint64           `json:"generation"`
	Source         string           `json:"source"`
	Kind           string           `json:"kind"`
	State          string           `json:"state,omitempty"`
	Resource       string           `json:"resource,omitempty"`
	Correlation    string           `json:"correlation,omitempty"`
	ConsoleCursor  uint64           `json:"consoleCursor,omitempty"`
	HitchMS        *uint64          `json:"hitchMs,omitempty"`
	Sample         *TelemetrySample `json:"sample,omitempty"`
	Process        *Snapshot        `json:"process,omitempty"`
	ConfigDigest   string           `json:"configDigest,omitempty"`
	Count          *int             `json:"count,omitempty"`
	IncidentID     uint64           `json:"incidentId,omitempty"`
	Profile        *ProfileSummary  `json:"profile,omitempty"`
	ArtifactDigest string           `json:"artifactDigest,omitempty"`
}
type evidenceSegment struct {
	First  uint64          `json:"first"`
	Events []EvidenceEvent `json:"events"`
}
type segmentEnvelope struct {
	Digest string          `json:"sha256"`
	Data   json.RawMessage `json:"data"`
}
type EvidencePage struct {
	Events      []EvidenceEvent `json:"events"`
	Cursor      uint64          `json:"cursor"`
	Oldest      uint64          `json:"oldest"`
	Latest      uint64          `json:"latest"`
	Gap         bool            `json:"gap"`
	More        bool            `json:"more"`
	Status      string          `json:"status"`
	Dropped     uint64          `json:"dropped"`
	Quarantined uint64          `json:"quarantined"`
	Evicted     uint64          `json:"evicted"`
}
type Incident struct {
	ID           uint64    `json:"id"`
	At           time.Time `json:"at"`
	Generation   uint64    `json:"generation"`
	Severity     string    `json:"severity"`
	Process      *Snapshot `json:"process,omitempty"`
	Acknowledged bool      `json:"acknowledged"`
	Bookmarked   bool      `json:"bookmarked"`
}
type IncidentReport struct {
	Incident     Incident        `json:"incident"`
	Evidence     []EvidenceEvent `json:"evidence"`
	Completeness string          `json:"completeness"`
	Attribution  string          `json:"attribution"`
	Truncated    bool            `json:"truncated"`
}
type observationStore struct {
	mu                            sync.RWMutex // only published bounded read model, never held over IO
	records                       []EvidenceEvent
	status                        string
	dropped, quarantined, evicted uint64
	acknowledged, bookmarked      map[uint64]bool
	queue                         chan EvidenceEvent
	priority                      chan EvidenceEvent
	lost                          atomic.Uint64
	// Only the telemetry collector touches these writer fields.
	dir       string
	slot      int
	segment   evidenceSegment
	next      uint64
	persisted []evidenceSegment
	slots     map[int]evidenceSegment
	reserved  uint64
	ready     bool
}

func newObservationStore() *observationStore {
	return &observationStore{status: "initializing", queue: make(chan EvidenceEvent, 128), priority: make(chan EvidenceEvent, 16), acknowledged: map[uint64]bool{}, bookmarked: map[uint64]bool{}, slots: map[int]evidenceSegment{}}
}
func (o *observationStore) enqueue(event EvidenceEvent) bool {
	if o == nil {
		return false
	}
	select {
	case o.queue <- event:
		return true
	default:
		o.lost.Add(1)
		return false
	}
}
func (o *observationStore) fail() { o.mu.Lock(); o.status = "degraded"; o.mu.Unlock() }
func slotFile(dir string, slot int) string {
	return filepath.Join(dir, fmt.Sprintf("segment-%02d.json", slot))
}
func encodeSegment(seg evidenceSegment) ([]byte, error) {
	data, e := json.Marshal(seg)
	if e != nil {
		return nil, e
	}
	sum := sha256.Sum256(data)
	return json.Marshal(segmentEnvelope{hex.EncodeToString(sum[:]), data})
}
func decodeSegment(raw []byte) (evidenceSegment, error) {
	var envelope segmentEnvelope
	var seg evidenceSegment
	if json.Unmarshal(raw, &envelope) != nil {
		return seg, errors.New("invalid envelope")
	}
	sum := sha256.Sum256(envelope.Data)
	if envelope.Digest != hex.EncodeToString(sum[:]) || json.Unmarshal(envelope.Data, &seg) != nil || len(seg.Events) == 0 || len(seg.Events) > journalRecordsMax || seg.First == 0 {
		return seg, errors.New("invalid segment")
	}
	for i, e := range seg.Events {
		if e.Cursor != seg.First+uint64(i) || e.At.IsZero() || e.ReceivedAt.IsZero() {
			return seg, errors.New("invalid event cursor")
		}
	}
	return seg, nil
}
func (o *observationStore) open(directory string) error {
	if err := ownedDirectory(directory); err != nil {
		return err
	}
	o.dir = filepath.Join(directory, ".nodeveyr-observability")
	if e := os.Mkdir(o.dir, 0700); e != nil && !errors.Is(e, os.ErrExist) {
		return e
	}
	if e := ownedDirectory(o.dir); e != nil {
		return e
	}
	type found struct {
		slot    int
		segment evidenceSegment
	}
	var segments []found
	for i := 0; i < journalSlots; i++ {
		p := slotFile(o.dir, i)
		raw, e := readPrivateBounded(p, journalSegmentMax)
		if errors.Is(e, os.ErrNotExist) {
			continue
		}
		seg, de := decodeSegment(raw)
		if e != nil || de != nil {
			o.mu.Lock()
			o.quarantined++
			o.mu.Unlock() // fixed quarantine slot; never follow links or read untrusted content
			if info, le := os.Lstat(p); le == nil && info.Mode().IsRegular() && info.Size() <= journalSegmentMax {
				_ = os.Rename(p, p+".bad")
			}
			continue
		}
		segments = append(segments, found{i, seg})
	}
	sort.Slice(segments, func(i, j int) bool { return segments[i].segment.First < segments[j].segment.First })
	o.slot = 0
	o.next = 1
	for _, f := range segments {
		seg := f.segment
		last := seg.Events[len(seg.Events)-1].Cursor
		if seg.First < o.next {
			o.mu.Lock()
			o.quarantined++
			o.mu.Unlock()
			continue
		}
		o.next = last + 1
		o.slot = (f.slot + 1) % journalSlots
		o.slots[f.slot] = seg
		o.persisted = append(o.persisted, seg)
	}
	// A new segment on each Core boot avoids reusing the old generation's monotonic clock.
	o.segment = evidenceSegment{}
	// Reserve cursor ranges durably before any event can use them. A restart can
	// leave a visible gap, but cannot reuse an incident ID after tail corruption.
	path := filepath.Join(o.dir, "watermark")
	raw, e := readPrivate(path)
	if e == nil {
		n, pe := strconv.ParseUint(string(raw), 10, 64)
		if pe != nil || n < o.next || n >= 1<<53-8192 {
			return errors.New("invalid journal watermark")
		}
		o.next = n
	} else if !errors.Is(e, os.ErrNotExist) || len(segments) > 0 || o.quarantined > 0 {
		return errors.New("missing or invalid journal watermark")
	}
	if e := o.reserve(); e != nil {
		return e
	}
	o.ready = true
	o.publish(time.Now().UTC())
	return nil
}
func (o *observationStore) reserve() error {
	if o.next >= 1<<53-8192 {
		return errors.New("journal cursor exhausted")
	}
	end := o.next + 4096
	if e := atomicFile(filepath.Join(o.dir, "watermark"), []byte(strconv.FormatUint(end, 10))); e != nil {
		return e
	}
	o.reserved = end
	return nil
}
func (o *observationStore) rebuild() {
	o.persisted = o.persisted[:0]
	for _, seg := range o.slots {
		o.persisted = append(o.persisted, seg)
	}
	sort.Slice(o.persisted, func(i, j int) bool { return o.persisted[i].First < o.persisted[j].First })
}
func (o *observationStore) publish(now time.Time) {
	// Preserve only the bounded tail, with an explicit count of expired/evicted records.
	rows := make([]EvidenceEvent, 0)
	for _, seg := range o.persisted {
		for _, e := range seg.Events {
			if now.Sub(e.ReceivedAt) <= retentionAge() {
				rows = append(rows, e)
			}
		}
	}
	if len(rows) > journalRecordsMax {
		rows = rows[len(rows)-journalRecordsMax:]
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.records = rows
	o.acknowledged = map[uint64]bool{}
	o.bookmarked = map[uint64]bool{}
	for _, e := range rows {
		if e.Kind == "incident_annotation" {
			if e.State == "acknowledged" {
				o.acknowledged[e.IncidentID] = true
			}
			if e.State == "bookmarked" {
				o.bookmarked[e.IncidentID] = true
			}
		}
	}
	o.status = "recording"
	o.dropped = o.lost.Load()
}
func (o *observationStore) appendBatch(events []EvidenceEvent, now time.Time) error {
	if len(events) == 0 {
		return nil
	}
	if !o.ready || o.dir == "" {
		return errors.New("journal unavailable")
	}
	if e := ownedDirectory(o.dir); e != nil {
		return e
	}
	if len(events) > 300 {
		return errors.New("too many journal events")
	}
	if o.next+uint64(len(events)) > o.reserved {
		if e := o.reserve(); e != nil {
			return e
		}
	}
	// Physically remove fully expired partitions; mixed partitions are filtered at read time.
	for slot, seg := range o.slots {
		if now.Sub(seg.Events[len(seg.Events)-1].ReceivedAt) > retentionAge() {
			if e := os.Remove(slotFile(o.dir, slot)); e == nil {
				delete(o.slots, slot)
				if slot == o.slot {
					o.segment = evidenceSegment{}
				}
				o.mu.Lock()
				o.evicted += uint64(len(seg.Events))
				o.mu.Unlock()
			}
		}
	}
	// Reserve a monotonic cursor for each accepted event. Never silently reuse a cursor
	// after a failed write within this process; gap is visible in the next segment.
	for i := range events {
		events[i].Cursor = o.next
		o.next++
		events[i].ReceivedAt = now
		if events[i].At.IsZero() {
			events[i].At = now
		}
	}
	candidate := evidenceSegment{First: events[0].Cursor, Events: events}
	if len(o.segment.Events) > 0 && o.segment.Events[len(o.segment.Events)-1].Cursor+1 == events[0].Cursor {
		candidate.First = o.segment.First
		candidate.Events = append(append([]EvidenceEvent{}, o.segment.Events...), events...)
	}
	raw, e := encodeSegment(candidate)
	if e != nil {
		return e
	}
	if len(raw) > journalSegmentMax {
		candidate = evidenceSegment{First: events[0].Cursor, Events: events}
		raw, e = encodeSegment(candidate)
		if e != nil || len(raw) > journalSegmentMax {
			return errors.New("journal batch exceeds segment budget")
		}
	}
	replacing := len(o.segment.Events) > 0 && candidate.First == o.segment.First
	slot := o.slot
	if !replacing && len(o.segment.Events) > 0 {
		slot = (slot + 1) % journalSlots
	}
	if e = atomicFile(slotFile(o.dir, slot), raw); e != nil {
		o.segment = evidenceSegment{}
		o.slot = (slot + 1) % journalSlots
		return e
	}
	if old, ok := o.slots[slot]; ok && !replacing {
		o.mu.Lock()
		o.evicted += uint64(len(old.Events))
		o.mu.Unlock()
	}
	o.slots[slot] = candidate
	o.rebuild()

	o.segment = candidate
	o.slot = slot
	o.publish(now)
	return nil
}
func (o *observationStore) page(after uint64, tail bool) EvidencePage {
	o.mu.RLock()
	defer o.mu.RUnlock()
	p := EvidencePage{Events: []EvidenceEvent{}, Cursor: after, Status: o.status, Dropped: o.lost.Load(), Quarantined: o.quarantined, Evicted: o.evicted}
	if len(o.records) == 0 {
		return p
	}
	p.Oldest = o.records[0].Cursor
	p.Latest = o.records[len(o.records)-1].Cursor
	if tail {
		i := len(o.records) - journalPageMax
		if i < 0 {
			i = 0
		}
		p.Events = append(p.Events, o.records[i:]...)
		for j, e := range p.Events {
			if e.Kind == "gap" || j > 0 && e.Cursor != p.Events[j-1].Cursor+1 {
				p.Gap = true
			}
		}
		p.Cursor = p.Latest
		return p
	}
	p.Gap = after > p.Latest || (after != 0 && after+1 < p.Oldest)
	if after > p.Latest {
		after = 0
	}
	for _, e := range o.records {
		if e.Cursor <= after {
			continue
		}
		if len(p.Events) == journalPageMax {
			p.More = true
			break
		}
		if e.Kind == "gap" || p.Cursor != 0 && e.Cursor != p.Cursor+1 {
			p.Gap = true
		}
		p.Events = append(p.Events, e)
		p.Cursor = e.Cursor
	}
	return p
}
func (o *observationStore) incidents() []Incident {
	o.mu.RLock()
	defer o.mu.RUnlock()
	rows := []Incident{}
	for i := len(o.records) - 1; i >= 0 && len(rows) < 100; i-- {
		e := o.records[i]
		if e.Kind == "incident" {
			rows = append(rows, Incident{e.Cursor, e.At, e.Generation, "error", e.Process, o.acknowledged[e.Cursor], o.bookmarked[e.Cursor]})
		}
	}
	return rows
}
func (o *observationStore) report(id uint64) (IncidentReport, bool) {
	o.mu.RLock()
	defer o.mu.RUnlock()
	var hit *EvidenceEvent
	for i := range o.records {
		if o.records[i].Cursor == id && o.records[i].Kind == "incident" {
			hit = &o.records[i]
			break
		}
	}
	if hit == nil {
		return IncidentReport{}, false
	}
	r := IncidentReport{Incident: Incident{hit.Cursor, hit.At, hit.Generation, "error", hit.Process, o.acknowledged[id], o.bookmarked[id]}, Evidence: []EvidenceEvent{}, Completeness: "bounded_sampled_evidence", Attribution: "Process exited unexpectedly; root cause is not established by temporal correlation."}
	start, end := hit.ReceivedAt.Add(-5*time.Minute), hit.ReceivedAt.Add(2*time.Minute)
	var before, after []EvidenceEvent
	for _, e := range o.records {
		if e.ReceivedAt.Before(start) || e.ReceivedAt.After(end) {
			continue
		}
		if e.Cursor < id {
			before = append(before, e)
		} else if e.Cursor > id {
			after = append(after, e)
		}
	}
	if len(before) > 699 {
		before = before[len(before)-699:]
		r.Truncated = true
	}
	if len(after) > 300 {
		after = after[:300]
		r.Truncated = true
	}
	r.Evidence = append(r.Evidence, before...)
	r.Evidence = append(r.Evidence, *hit)
	r.Evidence = append(r.Evidence, after...)
	if r.Truncated || o.records[0].ReceivedAt.After(start) || o.records[len(o.records)-1].ReceivedAt.Before(end) || o.quarantined > 0 || o.lost.Load() > 0 || o.status != "recording" {
		r.Completeness = "partial_or_pending"
	}
	for i, e := range r.Evidence {
		if e.Kind == "gap" || e.Sample != nil && e.Sample.Gap || i > 0 && e.Cursor != r.Evidence[i-1].Cursor+1 {
			r.Completeness = "partial_or_pending"
		}
	}
	return r, true
}

var hitchPattern = regexp.MustCompile(`(?i)\b(?:server|sync|network) thread hitch warning: timer interval of ([0-9]{1,8}) milliseconds\b`)
var scriptPattern = regexp.MustCompile(`(?i)^\s*(?:\[\s*script:([a-z0-9_.-]{1,96})\s*\]\s*)?script error\b`)

func classifyConsole(line ConsoleLine, _ uint64) EvidenceEvent {
	e := EvidenceEvent{At: line.Time, Generation: line.Generation, Source: "fxserver_console", Kind: "console", State: "line_observed", ConsoleCursor: line.Cursor}
	if line.Stream == "stderr" {
		e.State = "stderr_observed"
	}
	if line.Stream == "core" {
		e.State = "core_message"
	}
	if m := hitchPattern.FindStringSubmatch(line.Text); len(m) == 2 {
		if n, err := strconv.ParseUint(m[1], 10, 64); err == nil {
			e.Kind = "hitch"
			e.HitchMS = &n
			e.State = "reported_not_profiled"
		}
	}
	if m := scriptPattern.FindStringSubmatch(line.Text); len(m) == 2 {
		e.Kind = "script_error"
		e.State = "reported"
		if resourceName.MatchString(m[1]) {
			e.Resource = m[1]
		}
	}
	return e
}
func (s *Supervisor) recordExit(state Snapshot) {
	if s.observability == nil {
		return
	}
	kind := "process_exit"
	if state.State == "failed" || state.State == "exited" {
		kind = "incident"
	}
	state.PID = 0
	event := EvidenceEvent{At: state.ChangedAt, Generation: state.Generation, Source: "core_supervisor", Kind: kind, State: state.State, Process: &state}
	select {
	case s.observability.priority <- event:
	default:
		s.observability.lost.Add(1)
	}
}
func digestFile(path string) string {
	b, e := readPrivateBounded(path, 64<<10)
	if e != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// EvidenceCursorNear selects the start of a bounded page around an observed time.
func (s *Supervisor) EvidenceCursorNear(at time.Time) uint64 {
	o := s.observability
	o.mu.RLock()
	defer o.mu.RUnlock()
	for _, e := range o.records {
		if !e.At.Before(at.Add(-time.Minute)) {
			return e.Cursor - 1
		}
	}
	if len(o.records) > 0 {
		return o.records[len(o.records)-1].Cursor
	}
	return 0
}

func (s *Supervisor) Evidence(after uint64, tail bool) EvidencePage {
	return s.observability.page(after, tail)
}

// DiagnosticEvidence returns a bounded copy of the already sanitized journal.
// This is an internal Core-only snapshot, not an unrestricted browser endpoint.
func (s *Supervisor) DiagnosticEvidence(since time.Time) ([]EvidenceEvent, string, bool) {
	o := s.observability
	if o == nil {
		return nil, "unavailable", true
	}
	o.mu.RLock()
	defer o.mu.RUnlock()
	rows := make([]EvidenceEvent, 0, len(o.records))
	partial := o.status != "recording" || o.lost.Load() > 0 || o.quarantined > 0
	if len(o.records) == 0 || o.records[0].ReceivedAt.After(since) {
		partial = true
	}
	var last uint64
	for _, e := range o.records {
		if e.ReceivedAt.Before(since) {
			continue
		}
		if e.Kind == "gap" || last != 0 && e.Cursor != last+1 {
			partial = true
		}
		last = e.Cursor
		rows = append(rows, e)
	}
	return rows, o.status, partial
}

func (s *Supervisor) Incidents() []Incident { return s.observability.incidents() }
func (s *Supervisor) IncidentReport(id uint64) (IncidentReport, bool) {
	return s.observability.report(id)
}

// Current dependency evidence is intentionally read from declared manifests only.
func (s *Supervisor) DependencyEvidence() map[string]any {
	ops, _, generation := s.evidenceFrame()
	trends := map[string]int{}
	o := s.observability
	o.mu.RLock()
	for _, e := range o.records {
		if e.Kind == "script_error" && e.Resource != "" {
			if _, ok := trends[e.Resource]; ok || len(trends) < 2048 {
				trends[e.Resource]++
			}
		}
	}
	o.mu.RUnlock()
	return map[string]any{"generation": generation, "errorTrends": trends, "state": ops.Bridge.State, "source": "bridge_declared_manifest_dependencies", "dynamicEdges": "unknown", "resources": ops.Resources, "resourceTiming": "on_demand_opt_in_native_profiler", "profileEnabled": s.profileEnabled()}
}
func (s *Supervisor) RecordLifecycleReceipt(id, effect, state string, generation uint64) {
	if !operationID.MatchString(id) {
		return
	}
	s.observability.enqueue(EvidenceEvent{At: time.Now().UTC(), Generation: generation, Source: "core_guard_receipt", Kind: "operation", State: effect + ":" + state, Correlation: id})
}
func (s *Supervisor) AnnotateIncident(id uint64, kind, correlation string) bool {
	if kind != "acknowledged" && kind != "bookmarked" {
		return false
	}
	r, ok := s.IncidentReport(id)
	if !ok {
		return false
	}
	return s.observability.enqueue(EvidenceEvent{At: time.Now().UTC(), Generation: r.Incident.Generation, Source: "core_guard_receipt", Kind: "incident_annotation", State: kind, IncidentID: id, Correlation: correlation})
}
func (s *Supervisor) collectEvidence(sample TelemetrySample, after *uint64, previous map[string]string, seen map[string]string, sessions map[string]bool) []EvidenceEvent {
	now := sample.At
	gen := sample.Generation
	events := []EvidenceEvent{{At: now, Generation: gen, Source: "core_sampler", Kind: "metric", Sample: &sample}}
	page := s.Console(*after)
	if page.Gap {
		events = append(events, EvidenceEvent{At: now, Generation: gen, Source: "core_console", Kind: "gap", State: "console_cursor_lost"})
	}
	lines := page.Lines
	if len(lines) > 96 {
		lines = lines[len(lines)-96:]
		events = append(events, EvidenceEvent{At: now, Generation: gen, Source: "core_console", Kind: "gap", State: "console_batch_limited"})
	}
	for _, line := range lines {
		events = append(events, classifyConsole(line, gen))
	}
	*after = page.Cursor
	ops, roster, generation := s.evidenceFrame()
	if generation != gen {
		ops.Bridge.State = "transition"
	}
	if ops.Bridge.State == "ready" {
		nextSessions := map[string]bool{}
		for _, p := range roster {
			nextSessions[p.ID] = true
		}
		if len(sessions) > 0 || sessions[""] {
			joined, left := 0, 0
			for id := range nextSessions {
				if !sessions[id] {
					joined++
				}
			}
			for id := range sessions {
				if id != "" && !nextSessions[id] {
					left++
				}
			}
			if joined > 0 {
				events = append(events, EvidenceEvent{At: now, Generation: gen, Source: "bridge_roster_snapshot", Kind: "connection_observation", State: "newly_observed", Count: &joined})
			}
			if left > 0 {
				events = append(events, EvidenceEvent{At: now, Generation: gen, Source: "bridge_roster_snapshot", Kind: "connection_observation", State: "no_longer_observed", Count: &left})
			}
		}
		clear(sessions)
		for id := range nextSessions {
			sessions[id] = true
		}
		sessions[""] = true

		next := map[string]string{}
		for _, r := range ops.Resources {
			if !resourceName.MatchString(r.Name) {
				continue
			}
			v := fmt.Sprintf("%d:%s", r.Serial, r.State)
			next[r.Name] = v
			if previous[r.Name] != v && len(events) < 220 {
				events = append(events, EvidenceEvent{At: now, Generation: gen, Source: "bridge_resource_snapshot", Kind: "resource_state", Resource: r.Name, State: r.State})
			}
		}
		if len(next) > 0 && len(events) >= 220 {
			events = append(events, EvidenceEvent{At: now, Generation: gen, Source: "bridge_resource_snapshot", Kind: "gap", State: "resource_batch_limited"})
		}
		for k := range previous {
			if _, ok := next[k]; !ok && len(events) < 220 {
				events = append(events, EvidenceEvent{At: now, Generation: gen, Source: "bridge_resource_snapshot", Kind: "resource_state", Resource: k, State: "no_longer_observed"})
			}
			delete(previous, k)
		}
		for k, v := range next {
			previous[k] = v
		}
	} else {
		if len(sessions) > 0 {
			events = append(events, EvidenceEvent{At: now, Generation: gen, Source: "bridge_roster_snapshot", Kind: "gap", State: "roster_observation_interrupted"})
		}
		clear(sessions)
		for k := range previous {
			delete(previous, k)
		}
	}
	for _, r := range ops.Operations {
		if !operationID.MatchString(r.ID) || len(r.State) > 32 {
			continue
		}
		if seen[r.ID] != r.State && len(events) < 280 {
			resource := ""
			if strings.HasPrefix(r.Effect, "resource.") && resourceName.MatchString(r.Target) {
				resource = r.Target
			}
			events = append(events, EvidenceEvent{At: r.At, Generation: r.Generation, Source: "bridge_operation_receipt", Kind: "operation", State: r.State, Resource: resource, Correlation: r.ID})
			seen[r.ID] = r.State
		}
	}
	if len(events) >= 280 {
		events = append(events, EvidenceEvent{At: now, Generation: gen, Source: "core_collector", Kind: "gap", State: "operation_batch_limited"})
	}
	if len(seen) > 512 {
		clear(seen)
	}
	return events
}

// Take a non-mutating snapshot. Unlike Operations(), this never expires an
// operation or persists history while holding supervisor/Bridge locks.
func (s *Supervisor) evidenceFrame() (OperationsSnapshot, []PlayerSession, uint64) {
	out := OperationsSnapshot{Bridge: BridgeStatus{State: "unavailable"}}
	if !s.mu.TryLock() {
		return out, nil, 0
	}
	defer s.mu.Unlock()
	generation := s.snapshot.Generation
	h := s.history
	var roster []PlayerSession
	if s.current != nil && s.snapshot.State == "running" {
		b := s.current.bridge
		if !b.mu.TryLock() {
			return out, nil, generation
		}
		defer b.mu.Unlock()
		out.Bridge = b.statusLocked(time.Now())
		if b.maintenance != "" && out.Bridge.State == "ready" {
			out.Bridge.State = "maintenance"
		}
		if b.capability == operationsCapability && (out.Bridge.State == "ready" || out.Bridge.State == "maintenance") {
			out.Resources = append([]Resource{}, b.resources...)
			roster = append([]PlayerSession{}, b.roster...)
		}
		if b.history != nil {
			h = b.history
		}
	} else {
		out.Bridge.State = "offline"
	}
	if h != nil && h.mu.TryLock() {
		out.Operations = append([]OperationRecord{}, h.data.Operations...)
		h.mu.Unlock()
	}
	return out, roster, generation
}

// Sample at the requested time resolution without inventing interpolation or
// converting missing samples to zero. Historical buckets carry observed peaks.
func (s *Supervisor) TelemetryHistory(window time.Duration) ([]TelemetrySample, string) {
	if window <= 30*time.Minute {
		return s.Telemetry(), "live_ring"
	}
	o := s.observability
	now := time.Now().UTC()
	start := now.Add(-window)
	step := window / 360
	o.mu.RLock()
	defer o.mu.RUnlock()
	buckets := make([]*TelemetrySample, 360)
	var last time.Time
	lastCursor := uint64(0)
	lost := false
	for _, event := range o.records {
		if event.ReceivedAt.Before(start) {
			continue
		}
		if event.Kind == "gap" || lastCursor != 0 && event.Cursor != lastCursor+1 {
			lost = true
		}
		lastCursor = event.Cursor
		if event.Sample == nil || event.At.Before(start) || event.At.After(now) {
			continue
		}
		v := *event.Sample
		i := int(event.At.Sub(start) / step)
		if i >= len(buckets) {
			i = len(buckets) - 1
		}
		if !last.IsZero() && event.At.Sub(last) > 15*time.Second {
			lost = true
		}
		v.Gap = v.Gap || lost
		lost = false
		last = event.At
		v.BucketSamples = 1
		v.CPUPeakCores = v.CPUUsedCores
		v.MemoryPeakBytes = v.MemoryBytes
		v.PlayersPeak = v.Players
		if prev := buckets[i]; prev != nil {
			v.BucketSamples += prev.BucketSamples
			v.Gap = v.Gap || prev.Gap
			v.CPUPeakCores = maxMetric(prev.CPUPeakCores, v.CPUPeakCores)
			v.MemoryPeakBytes = maxMetric(prev.MemoryPeakBytes, v.MemoryPeakBytes)
			v.PlayersPeak = maxMetric(prev.PlayersPeak, v.PlayersPeak)
		}
		buckets[i] = &v
	}
	out := []TelemetrySample{}
	prevIndex := -1
	for i, v := range buckets {
		if v == nil {
			continue
		}
		if prevIndex < 0 || i > prevIndex+1 {
			v.Gap = true
		}
		prevIndex = i
		out = append(out, *v)
	}
	return out, o.status
}
func maxMetric[T ~int | ~uint64 | ~float64](a, b *T) *T {
	if a == nil {
		return b
	}
	if b == nil || *a > *b {
		return a
	}
	return b
}

// HasIncidentAnnotation checks the persisted, published journal rather than an enqueue acknowledgement.
func (s *Supervisor) HasIncidentAnnotation(id uint64, correlation string) bool {
	o := s.observability
	o.mu.RLock()
	defer o.mu.RUnlock()
	for _, e := range o.records {
		if e.Kind == "incident_annotation" && e.State == "bookmarked" && e.IncidentID == id && e.Correlation == correlation {
			return true
		}
	}
	return false
}
