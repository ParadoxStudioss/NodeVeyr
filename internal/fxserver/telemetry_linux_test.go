package fxserver

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestTelemetryCgroupFixtures(t *testing.T) {
	dir := t.TempDir()
	for name, v := range map[string]string{"cpu.stat": "usage_usec 123456\nuser_usec 1\n", "cpu.max": "200000 100000", "memory.current": "1024", "memory.max": "max"} {
		if e := os.WriteFile(filepath.Join(dir, name), []byte(v), 0600); e != nil {
			t.Fatal(e)
		}
	}
	s := TelemetrySample{}
	readCgroup(dir, &s)
	if s.CgroupState != "measured" || s.CPUUsageUS == nil || *s.CPUUsageUS != 123456 || s.CPUQuotaCores == nil || *s.CPUQuotaCores != 2 || s.MemoryBytes == nil || *s.MemoryBytes != 1024 || s.MemoryLimitBytes != nil {
		t.Fatalf("unexpected sample %+v", s)
	}
	readCgroup(filepath.Join(dir, "absent"), &s)
	if s.CgroupState != "unavailable" || s.CPUUsageUS != nil || s.MemoryBytes != nil {
		t.Fatal("absent measurements not unavailable")
	}
	if cgroupPath("0::/../../host", dir) != "" || cgroupPath("1:cpu:/", dir) != "" || cgroupPath("0::/tenant/game", dir) != filepath.Join(dir, "tenant/game") {
		t.Fatal("membership handling")
	}
}
func TestTelemetryRingBoundAndGaps(t *testing.T) {
	r := telemetryRing{}
	a, b := uint64(100000), uint64(5100000)
	r.append(TelemetrySample{MonotonicMs: 0, Generation: 1, CPUUsageUS: &a})
	r.append(TelemetrySample{MonotonicMs: 5000, Generation: 1, CPUUsageUS: &b})
	s := r.snapshot()
	if s[1].CPUUsedCores == nil || *s[1].CPUUsedCores != 1 {
		t.Fatal("CPU delta")
	}
	r.append(TelemetrySample{MonotonicMs: 10000, Generation: 2, CPUUsageUS: &b})
	r.append(TelemetrySample{MonotonicMs: 40000, Generation: 2, CPUUsageUS: &b})
	s = r.snapshot()
	if !s[2].Gap || !s[3].Gap || s[2].CPUUsedCores != nil || s[3].CPUUsedCores != nil {
		t.Fatal("gap incorrectly interpreted")
	}
	for i := 0; i < telemetryCapacity+20; i++ {
		r.append(TelemetrySample{MonotonicMs: int64(45000 + i*5000), Generation: 2})
	}
	if len(r.snapshot()) != telemetryCapacity {
		t.Fatal("unbounded retention")
	}
}
func TestTelemetryLocalSample(t *testing.T) {
	s := NewSupervisor(Runtime{}, GameConfig{Directory: t.TempDir()}, time.Second)
	v := s.sampleTelemetry(time.Now())
	if v.CoreRSSBytes == nil || v.VolumeTotalBytes == nil || v.GameRSSBytes != nil || v.Players != nil || v.RuntimeState != "stopped" {
		t.Fatalf("unexpected local sample %+v", v)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s.RunTelemetry(ctx)
	if len(s.Telemetry()) != 0 {
		t.Fatal("cancelled collector sampled")
	}
}
