package fxserver

import (
	"context"

	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// A nil measurement is unavailable, not zero. CPU usage is cumulative microseconds
// for the cgroup; ratios are calculated only across uninterrupted samples.
type TelemetrySample struct {
	At                   time.Time `json:"at"`
	MonotonicMs          int64     `json:"monotonicMs"`
	Generation           uint64    `json:"generation"`
	RuntimeState         string    `json:"runtimeState"`
	BridgeState          string    `json:"bridgeState"`
	Players              *int      `json:"players,omitempty"`
	CPUUsageUS           *uint64   `json:"cpuUsageUs,omitempty"`
	CPUQuotaCores        *float64  `json:"cpuQuotaCores,omitempty"`
	CPUUsedCores         *float64  `json:"cpuUsedCores,omitempty"`
	MemoryBytes          *uint64   `json:"memoryBytes,omitempty"`
	MemoryLimitBytes     *uint64   `json:"memoryLimitBytes,omitempty"`
	CPUThrottledUS       *uint64   `json:"cpuThrottledUs,omitempty"`
	CPUThrottlePeriods   *uint64   `json:"cpuThrottlePeriods,omitempty"`
	CoreCPUTicks         *uint64   `json:"coreCpuTicks,omitempty"`
	GameCPUTicks         *uint64   `json:"gameCpuTicks,omitempty"`
	PanelCPUTicks        *uint64   `json:"panelCpuTicks,omitempty"`
	PanelRSSBytes        *uint64   `json:"panelRssBytes,omitempty"`
	PendingAdmissions    *int      `json:"pendingAdmissions,omitempty"`
	BridgeAgeMS          *int64    `json:"bridgeAgeMs,omitempty"`
	BridgeSequence       uint64    `json:"bridgeSequence"`
	EndpointLatencyMS    *int64    `json:"endpointLatencyMs,omitempty"`
	EndpointState        string    `json:"endpointState,omitempty"`
	BucketSamples        int       `json:"bucketSamples,omitempty"`
	CPUPeakCores         *float64  `json:"cpuPeakCores,omitempty"`
	MemoryPeakBytes      *uint64   `json:"memoryPeakBytes,omitempty"`
	PlayersPeak          *int      `json:"playersPeak,omitempty"`
	CollectionUS         int64     `json:"collectionUs"`
	CoreRSSBytes         *uint64   `json:"coreRssBytes,omitempty"`
	GameRSSBytes         *uint64   `json:"gameRssBytes,omitempty"`
	VolumeTotalBytes     *uint64   `json:"volumeTotalBytes,omitempty"`
	VolumeAvailableBytes *uint64   `json:"volumeAvailableBytes,omitempty"`
	CgroupState          string    `json:"cgroupState"`
	Gap                  bool      `json:"gap"`
}
type telemetryRing struct {
	mu      sync.Mutex
	samples []TelemetrySample
}

const telemetryCapacity = 360
const telemetryInterval = 5 * time.Second

func (r *telemetryRing) append(s TelemetrySample) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if n := len(r.samples); n > 0 {
		p := r.samples[n-1]
		dt := s.MonotonicMs - p.MonotonicMs
		s.Gap = s.Gap || dt <= 0 || dt > int64(telemetryInterval/time.Millisecond)*3 || p.Generation != s.Generation
		if p.CPUUsageUS != nil && s.CPUUsageUS != nil && *s.CPUUsageUS < *p.CPUUsageUS {
			s.Gap = true
		}
		if !s.Gap && p.CPUUsageUS != nil && s.CPUUsageUS != nil && *s.CPUUsageUS >= *p.CPUUsageUS {
			v := float64(*s.CPUUsageUS-*p.CPUUsageUS) / (float64(dt) * 1000)
			s.CPUUsedCores = &v
		}
	}
	if len(r.samples) == telemetryCapacity {
		copy(r.samples, r.samples[1:])
		r.samples = r.samples[:telemetryCapacity-1]
	}
	r.samples = append(r.samples, s)
}
func (r *telemetryRing) snapshot() []TelemetrySample {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]TelemetrySample{}, r.samples...)
}
func readSmall(path string) string {
	f, e := os.Open(path)
	if e != nil {
		return ""
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, 8193))
	if e != nil || len(b) > 8192 {
		return ""
	}
	return strings.TrimSpace(string(b))
}
func uintMetric(v string) *uint64 {
	n, e := strconv.ParseUint(strings.TrimSpace(v), 10, 64)
	if e != nil {
		return nil
	}
	return &n
}
func metricField(text, key string) *uint64 {
	for _, line := range strings.Split(text, "\n") {
		p := strings.Fields(line)
		if len(p) == 2 && p[0] == key {
			return uintMetric(p[1])
		}
	}
	return nil
}

// Resolve only our own v2 membership. Reject traversal and do not silently use a
// host parent cgroup if the process's own cgroup is not exposed.
func cgroupPath(membership, root string) string {
	for _, line := range strings.Split(membership, "\n") {
		if !strings.HasPrefix(line, "0::/") {
			continue
		}
		p := strings.TrimPrefix(line, "0::/")
		for _, part := range strings.Split(p, "/") {
			if part == ".." || part == "." {
				return ""
			}
		}
		return filepath.Join(root, p)
	}
	return ""
}
func readCgroup(dir string, s *TelemetrySample) {
	s.CgroupState = "unavailable"
	s.CPUUsageUS, s.MemoryBytes, s.MemoryLimitBytes, s.CPUQuotaCores = nil, nil, nil, nil
	s.CPUThrottledUS, s.CPUThrottlePeriods = nil, nil
	if dir == "" {
		return
	}
	cpu := readSmall(filepath.Join(dir, "cpu.stat"))
	s.CPUUsageUS = metricField(cpu, "usage_usec")
	s.CPUThrottledUS = metricField(cpu, "throttled_usec")
	s.CPUThrottlePeriods = metricField(cpu, "nr_throttled")
	s.MemoryBytes = uintMetric(readSmall(filepath.Join(dir, "memory.current")))
	s.MemoryLimitBytes = uintMetric(readSmall(filepath.Join(dir, "memory.max")))
	q := strings.Fields(readSmall(filepath.Join(dir, "cpu.max")))
	if len(q) == 2 {
		quota, period := uintMetric(q[0]), uintMetric(q[1])
		if quota != nil && period != nil && *period > 0 {
			v := float64(*quota) / float64(*period)
			s.CPUQuotaCores = &v
		}
	}
	if s.CPUUsageUS != nil || s.MemoryBytes != nil {
		s.CgroupState = "measured"
	}
}
func rss(pid int) *uint64 {
	if pid <= 0 {
		return nil
	}
	p := strings.Fields(readSmall(filepath.Join("/proc", strconv.Itoa(pid), "statm")))
	if len(p) < 2 {
		return nil
	}
	n := uintMetric(p[1])
	if n == nil || *n > ^uint64(0)/uint64(os.Getpagesize()) {
		return nil
	}
	v := *n * uint64(os.Getpagesize())
	return &v
}

// Read process CPU counters in kernel clock ticks; never assume USER_HZ.
func processTicks(pid int) *uint64 {
	if pid <= 0 {
		return nil
	}
	raw := readSmall(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
	end := strings.LastIndex(raw, ")")
	if end < 0 {
		return nil
	}
	fields := strings.Fields(raw[end+1:])
	if len(fields) < 13 {
		return nil
	}
	u, k := uintMetric(fields[11]), uintMetric(fields[12])
	if u == nil || k == nil || *u > ^uint64(0)-*k {
		return nil
	}
	v := *u + *k
	return &v
}

// Resolve the cgroup2 mount root using mountinfo rather than assuming host membership.
func mountedCgroup(membership, mountinfo string) string {
	var member string
	for _, line := range strings.Split(membership, "\n") {
		if strings.HasPrefix(line, "0::/") {
			member = strings.TrimPrefix(line, "0::")
			break
		}
	}
	if member == "" {
		return ""
	}
	for _, part := range strings.Split(member, "/") {
		if part == ".." || part == "." {
			return ""
		}
	}
	for _, line := range strings.Split(mountinfo, "\n") {
		sides := strings.SplitN(line, " - ", 2)
		if len(sides) != 2 || !strings.HasPrefix(sides[1], "cgroup2 ") {
			continue
		}
		f := strings.Fields(sides[0])
		if len(f) < 5 || strings.ContainsAny(f[3]+f[4], "\\") {
			continue
		}
		root, mount := f[3], f[4]
		if !filepath.IsAbs(root) || !filepath.IsAbs(mount) {
			continue
		}
		if root == "/" || member == root || strings.HasPrefix(member, root+"/") {
			return filepath.Join(mount, strings.TrimPrefix(member, root))
		}
	}
	return ""
}
func (s *Supervisor) SetPanelPID(f func() int) { s.panelPID = f } // Set once before collector start.
func (s *Supervisor) sampleTelemetry(start time.Time) TelemetrySample {
	now := time.Now()
	before := s.State()
	b := s.BridgeStatus()
	sample := TelemetrySample{At: now.UTC(), MonotonicMs: now.Sub(start).Milliseconds(), Generation: before.Generation, RuntimeState: before.State, BridgeState: b.State}
	if b.State == "ready" {
		sample.Players = b.Players
	}
	readCgroup(mountedCgroup(readSmall("/proc/self/cgroup"), readMountInfo()), &sample)
	sample.CoreCPUTicks = processTicks(os.Getpid())
	if s.panelPID != nil {
		pid := s.panelPID()
		sample.PanelRSSBytes = rss(pid)
		sample.PanelCPUTicks = processTicks(pid)
		if s.panelPID() != pid {
			sample.PanelRSSBytes = nil
			sample.PanelCPUTicks = nil
		}
	}
	sample.BridgeSequence = b.Sequence
	if b.ObservedAt != nil {
		age := now.Sub(*b.ObservedAt).Milliseconds()
		if age >= 0 {
			sample.BridgeAgeMS = &age
		}
	}
	s.mu.Lock()
	if s.current != nil && s.snapshot.Generation == before.Generation {
		br := s.current.bridge
		br.mu.Lock()
		if b.State == "ready" && br.pendingAdmissions != nil {
			v := *br.pendingAdmissions
			sample.PendingAdmissions = &v
		}
		br.mu.Unlock()
	}
	s.mu.Unlock()
	sample.CoreRSSBytes = rss(os.Getpid())
	if before.State == "running" {
		sample.GameRSSBytes = rss(before.PID)
		sample.GameCPUTicks = processTicks(before.PID)
	}
	after := s.State()
	if before.Generation != after.Generation || before.PID != after.PID || before.State != after.State {
		sample.GameRSSBytes = nil
		sample.GameCPUTicks = nil
		sample.PendingAdmissions = nil
		sample.Players = nil
		sample.BridgeState = "transition"
		sample.Gap = true
	}
	var fs syscall.Statfs_t
	if syscall.Statfs(s.config.Directory, &fs) == nil && fs.Bsize > 0 {
		size := uint64(fs.Bsize)
		if fs.Blocks <= ^uint64(0)/size && fs.Bavail <= ^uint64(0)/size {
			total, avail := fs.Blocks*size, fs.Bavail*size
			sample.VolumeTotalBytes = &total
			sample.VolumeAvailableBytes = &avail
		}
	}
	sample.CollectionUS = time.Since(now).Microseconds()
	return sample
}

// RunTelemetry is owned by the Core lifetime, not the game or Panel candidate.
func readMountInfo() string {
	f, e := os.Open("/proc/self/mountinfo")
	if e != nil {
		return ""
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, 1<<20))
	if e != nil {
		return ""
	}
	return string(b)
}
func (s *Supervisor) RunTelemetry(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	start := time.Now()
	o := s.observability
	if o == nil {
		return
	}
	if e := o.open(s.config.Directory); e != nil {
		o.fail()
	}
	persist := func(events []EvidenceEvent) {
		if e := o.appendBatch(events, time.Now().UTC()); e != nil {
			o.lost.Add(uint64(len(events)))
			o.fail()
		}
	}
	persist([]EvidenceEvent{{Source: "core_collector", Kind: "gap", State: "collector_started_or_restarted"}})
	var consoleCursor uint64
	previous, seen := map[string]string{}, map[string]string{}
	sessions := map[string]bool{}
	var lastState string
	var lastGeneration uint64
	var lastBuild int
	var lastDigest string
	var lastArtifact string
	var lastProbe time.Time
	ticker := time.NewTicker(telemetryInterval)
	defer ticker.Stop()
	defer func() {
		for i := 0; i < 144; i++ {
			select {
			case e := <-o.priority:
				persist([]EvidenceEvent{e})
				continue
			default:
			}
			select {
			case e := <-o.queue:
				persist([]EvidenceEvent{e})
			default:
				return
			}
		}
	}()
	for {
		select {
		case e := <-o.priority:
			persist([]EvidenceEvent{e})
		default:
		}
		if ctx.Err() != nil {
			return
		}
		sample := s.sampleTelemetry(start)
		if sample.RuntimeState == "running" && time.Since(lastProbe) >= 15*time.Second {
			p := s.ProbeNetwork(ctx)
			sample.EndpointState = p.State
			sample.EndpointLatencyMS = p.ElapsedMS
			lastProbe = time.Now()
		}
		s.telemetry.append(sample)
		rows := s.telemetry.snapshot()
		sample = rows[len(rows)-1]
		events := s.collectEvidence(sample, &consoleCursor, previous, seen, sessions)
		state := s.State()
		digest := digestFile(filepath.Join(s.config.Directory, "owner.cfg"))
		artifact := s.runtime.Receipt.Pin.SHA256
		// Attach the actual configuration/artifact identity to every metric so
		// downstream baselines never mix incompatible deployment contexts.
		for i := range events {
			if events[i].Kind == "metric" {
				events[i].ConfigDigest = digest
				events[i].ArtifactDigest = artifact
			}
		}
		if state.State != lastState || state.Generation != lastGeneration || state.Build != lastBuild || digest != lastDigest || artifact != lastArtifact {
			state.PID = 0
			events = append(events, EvidenceEvent{At: state.ChangedAt, Generation: state.Generation, Source: "core_supervisor", Kind: "runtime_state", State: state.State, Process: &state, ConfigDigest: digest, ArtifactDigest: artifact})
			lastState, lastGeneration, lastBuild, lastDigest, lastArtifact = state.State, state.Generation, state.Build, digest, artifact
		}
		persist(events)
	wait:
		for {
			select {
			case <-ctx.Done():
				return
			case e := <-o.priority:
				persist([]EvidenceEvent{e})
			case e := <-o.queue:
				persist([]EvidenceEvent{e})
			case <-ticker.C:
				break wait
			}
		}

	}
}
func (s *Supervisor) Telemetry() []TelemetrySample { return s.telemetry.snapshot() }
