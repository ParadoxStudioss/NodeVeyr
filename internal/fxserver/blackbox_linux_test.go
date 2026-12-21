package fxserver

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func privateTestDir(t testing.TB) string {
	t.Helper()
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	return dir
}
func TestBlackboxDurableCursorRecoveryAndCorruption(t *testing.T) {
	dir := privateTestDir(t)
	o := newObservationStore()
	if err := o.open(dir); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if e := o.appendBatch([]EvidenceEvent{{Kind: "metric", Source: "fixture"}, {Kind: "incident", Source: "fixture", Process: &Snapshot{State: "failed"}}}, now); e != nil {
		t.Fatal(e)
	}
	id := o.incidents()[0].ID
	if e := o.appendBatch([]EvidenceEvent{{Kind: "incident_annotation", State: "bookmarked", IncidentID: id}}, now); e != nil {
		t.Fatal(e)
	}
	r, ok := o.report(id)
	if !ok || !r.Incident.Bookmarked || r.Completeness != "partial_or_pending" {
		t.Fatalf("unexpected incident %+v", r)
	}
	reopened := newObservationStore()
	if e := reopened.open(dir); e != nil {
		t.Fatal(e)
	}
	if len(reopened.incidents()) != 1 || !reopened.incidents()[0].Bookmarked {
		t.Fatal("durable annotation lost")
	}
	if e := reopened.appendBatch([]EvidenceEvent{{Kind: "gap", Source: "fixture"}}, now); e != nil {
		t.Fatal(e)
	}
	last := reopened.page(0, true).Latest
	if last <= id || !reopened.page(id, false).Gap {
		t.Fatal("restart cursor gap missing")
	}
	if e := os.WriteFile(slotFile(reopened.dir, reopened.slot), []byte("torn"), 0600); e != nil {
		t.Fatal(e)
	}
	recovered := newObservationStore()
	if e := recovered.open(dir); e != nil {
		t.Fatal(e)
	}
	if e := recovered.appendBatch([]EvidenceEvent{{Kind: "metric", Source: "fixture"}}, now); e != nil {
		t.Fatal(e)
	}
	p := recovered.page(0, true)
	if p.Quarantined != 1 || p.Latest <= last {
		t.Fatalf("corruption recovery reused cursor: %+v", p)
	}
	if _, e := os.Stat(slotFile(reopened.dir, reopened.slot) + ".bad"); e != nil {
		t.Fatal(e)
	}
}
func TestBlackboxRotationAndQuota(t *testing.T) {
	o := newObservationStore()
	if e := o.open(privateTestDir(t)); e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC()
	for i := 0; i < journalSlots+4; i++ {
		events := make([]EvidenceEvent, 230)
		for j := range events {
			events[j] = EvidenceEvent{Source: "fixture", Kind: "console", State: strings.Repeat("x", 900)}
		}
		if e := o.appendBatch(events, now.Add(time.Duration(i)*time.Second)); e != nil {
			t.Fatal(e)
		}
	}
	p := o.page(1, false)
	if p.Evicted == 0 || !p.Gap || p.Oldest <= 1 || len(p.Events) > journalPageMax || !p.More {
		t.Fatalf("rotation invalid: oldest %d evicted %d gap %v rows %d", p.Oldest, p.Evicted, p.Gap, len(p.Events))
	}
	files, _ := filepath.Glob(filepath.Join(o.dir, "segment-*.json"))
	if len(files) > journalSlots {
		t.Fatal("too many segments")
	}
	for _, file := range files {
		st, e := os.Stat(file)
		if e != nil || st.Size() > journalSegmentMax {
			t.Fatal("quota violated")
		}
	}
}
func TestBlackboxRedactionAndBoundedPriority(t *testing.T) {
	line := ConsoleLine{Time: time.Now(), Generation: 4, Cursor: 9, Stream: "stderr", Text: "secret_token=do-not-retain; server thread hitch warning: timer interval of 320 milliseconds"}
	ev := classifyConsole(line, 4)
	b, _ := json.Marshal(ev)
	if strings.Contains(string(b), "do-not-retain") || ev.HitchMS == nil || *ev.HitchMS != 320 || ev.Generation != 4 {
		t.Fatalf("invalid classification %s", b)
	}
	s := NewSupervisor(Runtime{}, GameConfig{Directory: privateTestDir(t)}, time.Second)
	for i := 0; i < 128; i++ {
		if !s.observability.enqueue(ev) {
			t.Fatal("premature backpressure")
		}
	}
	if s.observability.enqueue(ev) {
		t.Fatal("unbounded regular queue")
	}
	s.recordExit(Snapshot{State: "failed", ChangedAt: time.Now(), Generation: 4})
	select {
	case p := <-s.observability.priority:
		if p.Kind != "incident" {
			t.Fatal(p.Kind)
		}
	default:
		t.Fatal("priority exit lost in flooded queue")
	}
	if s.observability.lost.Load() != 1 {
		t.Fatal("loss count")
	}
}
func TestBlackboxUnexpectedChildExitPersists(t *testing.T) {
	runtimeDir, data := privateTestDir(t), privateTestDir(t)
	for _, r := range vanillaResources {
		putFixture(t, filepath.Join(data, "resources", r, "fxmanifest.lua"), "fixture", 0600)
	}
	putFixture(t, filepath.Join(runtimeDir, "alpine/opt/cfx-server/citizen/system_resources/chat/fxmanifest.lua"), "fixture", 0600)
	putFixture(t, filepath.Join(runtimeDir, "alpine/opt/cfx-server/ld-musl-x86_64.so.1"), "#!/bin/sh\nprintf 'server thread hitch warning: timer interval of 400 milliseconds\\n'\nwhile IFS= read -r line; do :; done\n", 0700)
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	address := l.Addr().String()
	l.Close()
	s := NewSupervisor(Runtime{Directory: runtimeDir}, GameConfig{Directory: data, Allocation: Allocation{TCP: address, UDP: address}, MaxClients: 8, GameBuild: 3751}, time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	if e = s.Start(ctx, []byte("cfxk_"+strings.Repeat("a", 24))); e != nil {
		t.Fatal(e)
	}
	done := make(chan struct{})
	go func() { defer close(done); s.RunTelemetry(ctx) }()
	t.Cleanup(func() { cancel(); <-done; _ = s.Stop(context.Background()) })
	pid := s.State().PID
	if e = syscall.Kill(pid, syscall.SIGKILL); e != nil {
		t.Fatal(e)
	}
	deadline := time.Now().Add(8 * time.Second)
	for len(s.Incidents()) == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	inc := s.Incidents()
	if len(inc) != 1 || inc[0].Process == nil || inc[0].Process.ExitSignal == "" {
		t.Fatalf("missing crash evidence %+v", inc)
	}
	cancel()
	<-done
	o := newObservationStore()
	if e = o.open(data); e != nil {
		t.Fatal(e)
	}
	if len(o.incidents()) != 1 || o.incidents()[0].ID != inc[0].ID {
		t.Fatal("crash not persisted")
	}
}
func TestProfilerTraceScopeAndLimits(t *testing.T) {
	raw := []byte(`{"traceEvents":[{"cat":"blink.user_timing","name":"tick (example)","ph":"B","ts":100,"pid":1,"tid":2},{"cat":"blink.user_timing","name":"private scope","ph":"B","ts":110,"pid":1,"tid":2},{"cat":"blink.user_timing","name":"private scope","ph":"E","ts":120,"pid":1,"tid":2},{"cat":"blink.user_timing","name":"tick (example)","ph":"E","ts":150,"pid":1,"tid":2}]}`)
	s, e := summarizeTrace(raw, "example", 5)
	if e != nil || s.TotalInclusiveUS != 50 || s.MatchedSpans != 1 || s.MaxInclusiveUS != 50 {
		t.Fatalf("summary %+v %v", s, e)
	}
	if _, e = summarizeTrace(raw, "other", 5); e == nil {
		t.Fatal("unattributed trace accepted")
	}
	if _, e = summarizeTrace(raw, "example", 61); e == nil {
		t.Fatal("frame budget bypass")
	}
	if _, e = summarizeTrace(raw, "../example", 5); e == nil {
		t.Fatal("invalid resource scope accepted")
	}
	if _, e = summarizeTrace([]byte(`{"traceEvents":[{"cat":"blink.user_timing","name":"tick (example)","ph":"E","ts":100}]}`), "example", 5); e == nil {
		t.Fatal("unmatched scope accepted")
	}
}
func TestTelemetryMountedCgroupAndHistory(t *testing.T) {
	membership := "0::/tenant/game\n"
	mi := "42 31 0:28 /tenant /sys/fs/cgroup rw - cgroup2 cgroup rw\n"
	if p := mountedCgroup(membership, mi); p != "/sys/fs/cgroup/game" {
		t.Fatalf("unexpected mount path %s", p)
	}
	if p := mountedCgroup("0::/other", mi); p != "" {
		t.Fatalf("wrong mount accepted %s", p)
	}
	s := NewSupervisor(Runtime{}, GameConfig{Directory: privateTestDir(t)}, time.Second)
	o := s.observability
	if e := o.open(s.config.Directory); e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC().Add(-30 * time.Second)
	a, b := 2.0, 1.0
	for i, v := range []*float64{&a, &b} {
		at := now.Add(time.Duration(i) * time.Second)
		if e := o.appendBatch([]EvidenceEvent{{At: at, Kind: "metric", Sample: &TelemetrySample{At: at, CPUUsedCores: v}}}, at); e != nil {
			t.Fatal(e)
		}
	}
	rows, _ := s.TelemetryHistory(6 * time.Hour)
	if len(rows) == 0 || len(rows) > 360 {
		t.Fatal("history unavailable")
	}
	found := false
	for _, r := range rows {
		if r.CPUPeakCores != nil && *r.CPUPeakCores == 2 {
			found = true
		}
	}
	if !found {
		t.Fatal("peak lost")
	}
}
func BenchmarkTelemetryLocalSample(b *testing.B) {
	s := NewSupervisor(Runtime{}, GameConfig{Directory: privateTestDir(b)}, time.Second)
	start := time.Now()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = s.sampleTelemetry(start)
	}
}
func BenchmarkBlackboxAppendBatch(b *testing.B) {
	o := newObservationStore()
	if e := o.open(privateTestDir(b)); e != nil {
		b.Fatal(e)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if e := o.appendBatch([]EvidenceEvent{{Kind: "metric", Sample: &TelemetrySample{At: time.Now()}}, {Kind: "console", Source: "fixture"}}, time.Now().UTC()); e != nil {
			b.Fatal(e)
		}
	}
}

func TestAutomationBookmarkCorrelationSurvivesReopen(t *testing.T) {
	dir := privateTestDir(t)
	o := newObservationStore()
	if e := o.open(dir); e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC()
	if e := o.appendBatch([]EvidenceEvent{{Kind: "incident", Source: "fixture"}}, now); e != nil {
		t.Fatal(e)
	}
	id := o.incidents()[0].ID
	op := "12345678-1234-4234-8234-123456789abc"
	if e := o.appendBatch([]EvidenceEvent{{Kind: "incident_annotation", State: "bookmarked", IncidentID: id, Correlation: op}}, now); e != nil {
		t.Fatal(e)
	}
	reopened := newObservationStore()
	if e := reopened.open(dir); e != nil {
		t.Fatal(e)
	}
	s := &Supervisor{observability: reopened}
	if !s.HasIncidentAnnotation(id, op) || s.HasIncidentAnnotation(id+1, op) || s.HasIncidentAnnotation(id, "other") {
		t.Fatal("incorrect correlation")
	}
}
