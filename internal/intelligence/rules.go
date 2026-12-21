// Package intelligence evaluates retained, redacted operational evidence. It has
// no effect dispatcher, network client, or authority to mutate game state.
package intelligence

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"time"

	"nodeveyr.local/core/internal/fxserver"
	"nodeveyr.local/core/internal/studio"
)

const RuleVersion = "nv-diagnostics-v1"
const Window = 30 * time.Minute
const Recent = 5 * time.Minute

type Thresholds struct {
	HitchMS     int `json:"hitchMs"`
	MemoryMiB   int `json:"memoryMiB"`
	LatencyMS   int `json:"latencyMs"`
	DBLatencyMS int `json:"dbLatencyMs"`
	Departures  int `json:"departures"`
}

func Defaults() Thresholds { return Thresholds{200, 64, 100, 250, 5} }
func (t Thresholds) Valid() bool {
	return t.HitchMS >= 100 && t.HitchMS <= 60000 && t.MemoryMiB >= 16 && t.MemoryMiB <= 16384 && t.LatencyMS >= 10 && t.LatencyMS <= 60000 && t.DBLatencyMS >= 10 && t.DBLatencyMS <= 60000 && t.Departures >= 2 && t.Departures <= 2048
}

type Input struct {
	Events         []fxserver.EvidenceEvent
	Database       []studio.DatabaseEvent
	Deployments    []studio.DeploymentReceipt
	RecorderStatus string
	Gap            bool
}
type Pointer struct {
	Source string    `json:"source"`
	Cursor uint64    `json:"cursor,omitempty"`
	At     time.Time `json:"at"`
	Metric string    `json:"metric"`
	Value  float64   `json:"value"`
}
type Finding struct {
	Revision    string    `json:"revision"`
	Rule        string    `json:"rule"`
	Title       string    `json:"title"`
	Confidence  string    `json:"confidence"`
	Rationale   string    `json:"rationale"`
	Remediation string    `json:"remediation"`
	Baseline    *float64  `json:"baseline,omitempty"`
	Evidence    []Pointer `json:"evidence"`
}
type Report struct {
	Version       string     `json:"version"`
	At            time.Time  `json:"at"`
	WindowSeconds int        `json:"windowSeconds"`
	Generation    uint64     `json:"generation"`
	State         string     `json:"state"`
	Context       string     `json:"context"`
	Findings      []Finding  `json:"findings"`
	Unavailable   []string   `json:"unavailable"`
	Thresholds    Thresholds `json:"thresholds"`
}

func validNumber(v float64) bool { return !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0 }
func median(p []Pointer) float64 {
	v := make([]float64, len(p))
	for i, s := range p {
		v[i] = s.Value
	}
	sort.Float64s(v)
	n := len(v)
	if n%2 == 0 {
		return (v[n/2-1] + v[n/2]) / 2
	}
	return v[n/2]
}
func eventTime(e fxserver.EvidenceEvent) time.Time {
	if !e.At.IsZero() {
		return e.At
	}
	return e.ReceivedAt
}
func ptr(e fxserver.EvidenceEvent, metric string, value float64) Pointer {
	return Pointer{Source: "blackbox", Cursor: e.Cursor, At: eventTime(e), Metric: metric, Value: value}
}
func bounded(p []Pointer) []Pointer {
	if len(p) > 12 {
		return p[len(p)-12:]
	}
	return p
}
func consecutive(p []Pointer, limit time.Duration) bool {
	for i := 1; i < len(p); i++ {
		d := p[i].At.Sub(p[i-1].At)
		if d <= 0 || d > limit {
			return false
		}
	}
	return true
}
func latest(p []Pointer, n int) []Pointer {
	if len(p) > n {
		return p[len(p)-n:]
	}
	return p
}
func (r *Report) add(rule, title, why, advice string, baseline *float64, p []Pointer, complete bool) {
	confidence := "limited"
	if complete {
		confidence = "supported_observation"
	}
	p = bounded(p)
	b, _ := json.Marshal(struct {
		Rule     string
		Evidence []Pointer
		Baseline *float64
	}{rule, p, baseline})
	sum := sha256.Sum256(b)
	r.Findings = append(r.Findings, Finding{Revision: hex.EncodeToString(sum[:]), Rule: rule, Title: title, Confidence: confidence, Rationale: why, Remediation: advice, Baseline: baseline, Evidence: p})
}

// Evaluate is deliberately pure. Window and cursor fences are server-derived.
// A missing value is never substituted with zero. Thresholds affect diagnosis
// only; no finding is evidence of causation or authorization for an operation.
func Evaluate(now time.Time, in Input, t Thresholds) Report {
	if !t.Valid() {
		t = Defaults()
	}
	r := Report{Version: RuleVersion, At: now.UTC(), WindowSeconds: int(Window.Seconds()), State: "insufficient_evidence", Context: "No compatible recent runtime context", Findings: []Finding{}, Unavailable: []string{}, Thresholds: t}
	cutoff, recent := now.Add(-Window), now.Add(-Recent)
	events := make([]fxserver.EvidenceEvent, 0, len(in.Events))
	for _, e := range in.Events {
		at := eventTime(e)
		if e.Cursor > 0 && !at.Before(cutoff) && !at.After(now) {
			events = append(events, e)
		}
	}
	sort.SliceStable(events, func(i, j int) bool { return events[i].Cursor < events[j].Cursor })
	unique := events[:0]
	for _, e := range events {
		if len(unique) == 0 || unique[len(unique)-1].Cursor != e.Cursor {
			unique = append(unique, e)
		}
	}
	events = unique
	// Newest actual sample establishes the scope. Events from earlier boots or
	// pre-change fingerprints cannot establish the current baseline.
	var current fxserver.EvidenceEvent
	for _, e := range events {
		if e.Sample != nil && e.Kind == "metric" {
			current = e
		}
	}
	complete := in.RecorderStatus == "recording" && !in.Gap
	fresh := current.Sample != nil && !eventTime(current).Before(now.Add(-30*time.Second)) && current.Generation > 0
	if fresh {
		r.Generation = current.Generation
		r.Context = "Current generation and matching artifact/configuration fingerprints"
		r.State = "observed"
	}
	if !complete {
		r.State = "partial_evidence"
	}
	if !fresh {
		r.Unavailable = append(r.Unavailable, "fresh runtime metrics")
	}
	var memory, latency, cpu, baselineLatency, baselineMemory, hitches, errorsFound, departures, exits, endpointFailures []Pointer
	// Restrict metric baselines to the current uninterrupted run and fingerprints.
	// Gaps reset metric runs and prevent comparisons across missing observations.
	var lastMetric time.Time
	if fresh {
		for _, e := range events {
			at := eventTime(e)
			if e.Generation != current.Generation || e.Cursor > current.Cursor {
				continue
			}
			if e.Kind == "gap" {
				memory = nil
				latency = nil
				cpu = nil
				baselineLatency = nil
				baselineMemory = nil
				endpointFailures = nil
				lastMetric = time.Time{}
				complete = false
				continue
			}
			s := e.Sample
			if e.Kind != "metric" || s == nil {
				continue
			}
			if s.Gap || (!lastMetric.IsZero() && (at.Sub(lastMetric) > 20*time.Second || !at.After(lastMetric))) {
				memory = nil
				latency = nil
				cpu = nil
				baselineLatency = nil
				baselineMemory = nil
				endpointFailures = nil
				complete = false
			}
			lastMetric = at
			if e.ConfigDigest == "" || e.ArtifactDigest == "" || e.ConfigDigest != current.ConfigDigest || e.ArtifactDigest != current.ArtifactDigest || s.RuntimeState != "running" || s.Gap {
				memory = nil
				latency = nil
				cpu = nil
				baselineLatency = nil
				baselineMemory = nil
				endpointFailures = nil
				continue
			}
			if s.MemoryBytes != nil {
				p := ptr(e, "memory_mib", float64(*s.MemoryBytes)/1048576)
				if at.Before(recent) {
					baselineMemory = append(baselineMemory, p)
				} else {
					memory = append(memory, p)
				}
			}
			if s.EndpointLatencyMS != nil && *s.EndpointLatencyMS >= 0 && s.EndpointState == "responded" {
				p := ptr(e, "local_http_ms", float64(*s.EndpointLatencyMS))
				if at.Before(recent) {
					baselineLatency = append(baselineLatency, p)
				} else {
					latency = append(latency, p)
				}
			}
			if !at.Before(recent) && s.CPUUsedCores != nil && s.CPUQuotaCores != nil && *s.CPUQuotaCores > 0 {
				v := *s.CPUUsedCores / *s.CPUQuotaCores
				if validNumber(v) {
					cpu = append(cpu, ptr(e, "cpu_quota_fraction", v))
				}
			}
			if !at.Before(recent) && (s.EndpointState == "connection_failed" || s.EndpointState == "http_error" || s.EndpointState == "invalid_response") {
				endpointFailures = append(endpointFailures, ptr(e, "endpoint_failure_observation", 1))
			} else if s.EndpointState == "responded" {
				endpointFailures = nil
			}
		}
	}
	// Time-bounded event findings retain direct evidence even if the latest run is
	// unavailable; they are not merged across unrelated runtime generations.
	gen := r.Generation
	if gen == 0 {
		for _, e := range events {
			if e.Generation > 0 {
				gen = e.Generation
			}
		}
		r.Generation = gen
	}
	for _, e := range events {
		if e.Generation != gen || eventTime(e).Before(recent) {
			continue
		}
		switch e.Kind {
		case "hitch":
			if e.HitchMS != nil && *e.HitchMS >= uint64(t.HitchMS) {
				hitches = append(hitches, ptr(e, "reported_hitch_ms", float64(*e.HitchMS)))
			}
		case "script_error":
			errorsFound = append(errorsFound, ptr(e, "reported_script_error", 1))
		case "connection_observation":
			if e.State == "no_longer_observed" && e.Count != nil && *e.Count > 0 {
				departures = append(departures, ptr(e, "sessions_no_longer_observed", float64(*e.Count)))
			}
		case "incident":
			exits = append(exits, ptr(e, "unexpected_process_exit", 1))
		}
	}
	if len(memory) >= 3 && len(baselineMemory) >= 6 {
		b := median(baselineMemory)
		a := latest(memory, 3)
		if consecutive(a, 20*time.Second) && b > 0 && a[0].Value >= b+float64(t.MemoryMiB) && a[0].Value >= b*1.2 && a[1].Value >= a[0].Value && a[2].Value >= a[1].Value && now.Sub(a[2].At) <= 30*time.Second {
			r.add("memory-growth", "Sustained memory elevation", "Three recent measurements exceed the matching-context historical median and are non-decreasing; this does not establish a leak.", "Inspect resource timing, memory limits and recent changes before considering maintenance.", &b, append(latest(baselineMemory, 3), a...), complete)
		}
	} else {
		r.Unavailable = append(r.Unavailable, "matching-context memory baseline")
	}
	if len(latency) >= 3 && len(baselineLatency) >= 6 {
		b := median(baselineLatency)
		a := latest(latency, 3)
		if consecutive(a, 35*time.Second) && a[0].Value >= math.Max(float64(t.LatencyMS), 2*b) && a[1].Value >= math.Max(float64(t.LatencyMS), 2*b) && a[2].Value >= math.Max(float64(t.LatencyMS), 2*b) && now.Sub(a[2].At) <= 45*time.Second {
			r.add("endpoint-latency", "Local endpoint latency elevated", "Three measured local HTTP probes exceed the baseline and threshold; this is not player network latency.", "Inspect CPU throttling, local endpoint availability and runtime logs.", &b, append(latest(baselineLatency, 3), a...), complete)
		}
	} else {
		r.Unavailable = append(r.Unavailable, "matching-context local HTTP baseline")
	}
	if len(cpu) >= 3 {
		a := latest(cpu, 3)
		if consecutive(a, 20*time.Second) && a[0].Value >= .9 && a[1].Value >= .9 && a[2].Value >= .9 && now.Sub(a[2].At) <= 30*time.Second {
			r.add("cpu-pressure", "CPU quota pressure", "Three recent CPU observations exceed 90% of the assigned quota.", "Inspect throttling and resource profiles; compare to the allocated quota.", nil, a, complete)
		}
	} else {
		r.Unavailable = append(r.Unavailable, "CPU quota observations")
	}
	if len(hitches) >= 2 {
		r.add("hitch-burst", "Repeated reported server hitches", "Multiple classified console hitch warnings exceed the configured threshold; these are reported intervals, not a native profile.", "Inspect the matching Blackbox evidence and request a bounded resource profile if authorized.", nil, hitches, complete)
	}
	if len(errorsFound) >= 3 {
		r.add("script-errors", "Repeated reported script errors", "At least three classified script errors were retained in the last five minutes.", "Inspect the resource evidence and declared dependencies; do not restart protected resources automatically.", nil, errorsFound, complete)
	}
	var count float64
	for _, p := range departures {
		count += p.Value
	}
	if count >= float64(t.Departures) && len(departures) >= 2 {
		r.add("departures", "Session departures observed", fmt.Sprintf("%.0f sessions ceased to be observed across multiple snapshots; reason unknown.", count), "Compare roster observation gaps and connection diagnostics. Ordinary player departures are possible.", nil, departures, complete)
	}
	if len(exits) > 0 {
		r.add("process-exit", "Unexpected process exit recorded", "Core retained an incident event for the observed runtime generation.", "Open the Blackbox incident using its evidence cursor; review surrounding evidence.", nil, exits, complete)
	}
	if len(endpointFailures) >= 2 && now.Sub(endpointFailures[len(endpointFailures)-1].At) <= 45*time.Second {
		r.add("endpoint-failures", "Repeated local endpoint failures", "Multiple local probe failures were recorded within the current compatible runtime context.", "Inspect FXServer readiness and local transport before retrying.", nil, endpointFailures, complete)
	}
	// Database observations are from Studio's explicitly measured operations.
	// Compare only like operation types; never use SQL or result content.
	for _, action := range []string{"database-schema", "database-rows"} {
		var before, after []Pointer
		for _, e := range in.Database {
			if e.Action != action || e.State != "observed" || e.At.Before(cutoff) || e.At.After(now) || !validNumber(e.LatencyMS) {
				continue
			}
			p := Pointer{Source: "studio_database", At: e.At, Metric: action + "_ms", Value: e.LatencyMS}
			if e.At.Before(recent) {
				before = append(before, p)
			} else {
				after = append(after, p)
			}
		}
		sort.Slice(before, func(i, j int) bool { return before[i].At.Before(before[j].At) })
		sort.Slice(after, func(i, j int) bool { return after[i].At.Before(after[j].At) })
		if len(before) < 6 || len(after) < 3 {
			r.Unavailable = append(r.Unavailable, "Studio "+action+" latency baseline")
			continue
		}
		b := median(before)
		a := latest(after, 3)
		limit := math.Max(float64(t.DBLatencyMS), 2*b)
		if a[0].Value >= limit && a[1].Value >= limit && a[2].Value >= limit {
			r.add("db-latency-"+action, "Studio database operation latency elevated", "Three like-for-like Studio observations exceed the recent median and configured threshold; backend cause is not established.", "Review the database's own performance metrics and query plans.", &b, append(latest(before, 3), a...), false)
		}
	}
	// A deployment is only temporal context, never a diagnosis by itself. Show
	// a correlation only if an actual finding has subsequent evidence.
	for i := len(in.Deployments) - 1; i >= 0; i-- {
		d := in.Deployments[i]
		if !d.Live || d.Environment != "production" || d.State != "committed" || d.At.Before(recent) || d.At.After(now) || d.Before == d.After {
			continue
		}
		for _, f := range r.Findings {
			for _, p := range f.Evidence {
				if p.Source == "blackbox" && p.At.After(d.At) {
					r.add("deployment-correlation", "Recent live deployment precedes an observation", "A recorded live deployment occurred before a finding's evidence. Temporal order is not proof of regression or cause.", "Review Studio's deployment receipt and compare equivalent before/after metrics; consider rollback only through its approved workflow.", nil, []Pointer{{Source: "studio_deployment", At: d.At, Metric: "live_deployment", Value: 1}, p}, false)
					goto doneDeployment
				}
			}
		}
	}
doneDeployment:
	r.Unavailable = append(r.Unavailable, "entity activity baseline (no retained aggregate entity series)", "connection failure attribution (no verified reason series)")
	if !complete && r.State == "observed" {
		r.State = "partial_evidence"
	}
	return r
}
