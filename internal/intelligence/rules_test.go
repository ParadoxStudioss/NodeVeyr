package intelligence

import (
	"nodeveyr.local/core/internal/fxserver"
	"nodeveyr.local/core/internal/studio"
	"testing"
	"time"
)

func pointer[T any](v T) *T { return &v }

var clock = time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

func fixture() Input {
	in := Input{RecorderStatus: "recording"}
	for i := 0; i <= 120; i++ {
		at := clock.Add(time.Duration(i-120) * 5 * time.Second)
		mem := uint64(200 * 1048576)
		lat := int64(10)
		cpu := .3
		if i >= 112 {
			mem = uint64((300 + i) * 1048576)
			lat = 500
			cpu = .99
		}
		s := fxserver.TelemetrySample{At: at, Generation: 1, RuntimeState: "running", MemoryBytes: &mem, CPUQuotaCores: pointer(1.), CPUUsedCores: &cpu}
		if i%3 == 0 {
			s.EndpointLatencyMS = &lat
			s.EndpointState = "responded"
		}
		in.Events = append(in.Events, fxserver.EvidenceEvent{Cursor: uint64(i + 1), At: at, ReceivedAt: at, Generation: 1, Source: "core_sampler", Kind: "metric", Sample: &s, ConfigDigest: "config-one", ArtifactDigest: "artifact-one"})
	}
	return in
}
func has(r Report, k string) bool {
	for _, f := range r.Findings {
		if f.Rule == k {
			return true
		}
	}
	return false
}
func TestMatchingBaselineAndPressure(t *testing.T) {
	r := Evaluate(clock, fixture(), Defaults())
	for _, k := range []string{"memory-growth", "endpoint-latency", "cpu-pressure"} {
		if !has(r, k) {
			t.Fatalf("missing %s: %+v", k, r)
		}
	}
	for _, f := range r.Findings {
		if len(f.Evidence) == 0 || f.Confidence != "supported_observation" {
			t.Fatalf("bad evidence %+v", f)
		}
	}
}
func TestScopeChangeAndGapPreventBaseline(t *testing.T) {
	for _, kind := range []string{"generation", "config", "artifact", "gap", "missing"} {
		t.Run(kind, func(t *testing.T) {
			in := fixture()
			for i := 110; i < len(in.Events); i++ {
				e := &in.Events[i]
				switch kind {
				case "generation":
					e.Generation = 2
					e.Sample.Generation = 2
				case "config":
					e.ConfigDigest = "config-two"
				case "artifact":
					e.ArtifactDigest = "artifact-two"
				case "gap":
					if i == 110 {
						e.Sample.Gap = true
					}
				case "missing":
					e.Sample.MemoryBytes = nil
					e.Sample.EndpointLatencyMS = nil
				}
			}
			r := Evaluate(clock, in, Defaults())
			if has(r, "memory-growth") || has(r, "endpoint-latency") {
				t.Fatal("crossed invalid baseline", kind)
			}
		})
	}
}
func TestStaleAndHealthyData(t *testing.T) {
	in := fixture()
	r := Evaluate(clock.Add(time.Minute), in, Defaults())
	if has(r, "memory-growth") || has(r, "cpu-pressure") {
		t.Fatal("stale metrics accepted")
	}
	for _, e := range in.Events {
		e.Sample.MemoryBytes = pointer(uint64(200 * 1048576))
		e.Sample.CPUUsedCores = pointer(.1)
		if e.Sample.EndpointLatencyMS != nil {
			e.Sample.EndpointLatencyMS = pointer(int64(10))
		}
	}
	r = Evaluate(clock, in, Defaults())
	if len(r.Findings) != 0 {
		t.Fatal(r.Findings)
	}
	r = Evaluate(clock, Input{}, Defaults())
	if r.State != "partial_evidence" || len(r.Findings) != 0 {
		t.Fatal(r)
	}
}
func TestEventsDeduplicationAndPartialEvidence(t *testing.T) {
	in := Input{RecorderStatus: "recording", Gap: true}
	for i := 0; i < 2; i++ {
		e := fxserver.EvidenceEvent{Cursor: uint64(i + 1), At: clock.Add(-time.Duration(2-i) * time.Second), Generation: 1, Kind: "hitch", HitchMS: pointer(uint64(500))}
		in.Events = append(in.Events, e, e)
	}
	r := Evaluate(clock, in, Defaults())
	if !has(r, "hitch-burst") || r.Findings[0].Confidence != "limited" || len(r.Findings[0].Evidence) != 2 {
		t.Fatal(r)
	}
	in.Events = in.Events[:2]
	if has(Evaluate(clock, in, Defaults()), "hitch-burst") {
		t.Fatal("duplicate created burst")
	}
}
func TestDBDelayAndTemporalDeployment(t *testing.T) {
	in := fixture()
	for i := 0; i < 6; i++ {
		in.Database = append(in.Database, studio.DatabaseEvent{Action: "database-rows", State: "observed", At: clock.Add(time.Duration(i-15) * time.Minute), LatencyMS: 20})
	}
	for i := 0; i < 3; i++ {
		in.Database = append(in.Database, studio.DatabaseEvent{Action: "database-rows", State: "observed", At: clock.Add(time.Duration(i-3) * time.Minute), LatencyMS: 800})
	}
	in.Deployments = []studio.DeploymentReceipt{{Environment: "production", State: "committed", Live: true, Before: "one", After: "two", At: clock.Add(-time.Minute)}}
	r := Evaluate(clock, in, Defaults())
	if !has(r, "db-latency-database-rows") || !has(r, "deployment-correlation") {
		t.Fatal(r)
	}
	in.Deployments[0].Live = false
	if has(Evaluate(clock, in, Defaults()), "deployment-correlation") {
		t.Fatal("isolated deployment called live")
	}
}
func TestThresholdsAndUnobservedProbe(t *testing.T) {
	tune := Defaults()
	tune.MemoryMiB = 2048
	tune.LatencyMS = 2000
	r := Evaluate(clock, fixture(), tune)
	if has(r, "memory-growth") || has(r, "endpoint-latency") {
		t.Fatal(r)
	}
	in := fixture()
	for _, e := range in.Events {
		e.Sample.EndpointState = "unsupported_binding"
	}
	if has(Evaluate(clock, in, Defaults()), "endpoint-failures") {
		t.Fatal("unsupported probe treated as failure")
	}
	tune.HitchMS = -1
	if tune.Valid() {
		t.Fatal("bad threshold accepted")
	}
}
