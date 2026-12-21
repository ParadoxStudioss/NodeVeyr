package fxserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Native FXServer profiler is explicitly enabled for an owner-selected build.
// This integration is a bounded adapter, not general console or filesystem access.
const profileFrames = 60
const profileLimit = 8 << 20
const profileCooldown = 2 * time.Minute

type ProfileSummary struct {
	Resource         string `json:"resource"`
	Frames           int    `json:"frames"`
	MatchedSpans     int    `json:"matchedSpans"`
	TotalInclusiveUS uint64 `json:"totalInclusiveUs"`
	MaxInclusiveUS   uint64 `json:"maxInclusiveUs"`
	Provenance       string `json:"provenance"`
}
type traceEvent struct {
	Cat       string `json:"cat"`
	Name      string `json:"name"`
	Phase     string `json:"ph"`
	Timestamp uint64 `json:"ts"`
	PID       uint64 `json:"pid"`
	TID       uint64 `json:"tid"`
}

func summarizeTrace(raw []byte, resource string, frames int) (ProfileSummary, error) {
	out := ProfileSummary{Resource: resource, Frames: frames, Provenance: "fxserver_native_trace_inclusive_wall_time_not_cpu"}
	if len(raw) > profileLimit || !resourceName.MatchString(resource) || frames < 1 || frames > profileFrames {
		return out, errors.New("invalid profile scope")
	}
	var trace struct {
		Events []traceEvent `json:"traceEvents"`
	}
	if json.Unmarshal(raw, &trace) != nil || len(trace.Events) == 0 || len(trace.Events) > 100000 {
		return out, errors.New("invalid trace")
	}
	type thread struct{ pid, tid uint64 }
	stack := map[thread][]traceEvent{}
	for _, e := range trace.Events {
		if e.Cat != "blink.user_timing" || e.Phase != "B" && e.Phase != "E" {
			continue
		}
		k := thread{e.PID, e.TID}
		if e.Phase == "B" {
			if len(stack) > 256 || len(stack[k]) >= 128 {
				return out, errors.New("trace scope budget")
			}
			stack[k] = append(stack[k], e)
			continue
		}
		prev := stack[k]
		if len(prev) == 0 {
			return out, errors.New("unmatched trace scope")
		}
		start := prev[len(prev)-1]
		stack[k] = prev[:len(prev)-1]
		if start.Name != e.Name || e.Timestamp < start.Timestamp {
			return out, errors.New("trace scope mismatch")
		}
		if strings.HasSuffix(e.Name, " ("+resource+")") {
			duration := e.Timestamp - start.Timestamp
			if duration > 60*1000000 || out.TotalInclusiveUS > ^uint64(0)-duration {
				return out, errors.New("invalid trace duration")
			}
			out.MatchedSpans++
			out.TotalInclusiveUS += duration
			if duration > out.MaxInclusiveUS {
				out.MaxInclusiveUS = duration
			}
		}
	}
	for _, v := range stack {
		if len(v) > 0 {
			return out, errors.New("incomplete trace")
		}
	}
	if out.MatchedSpans == 0 {
		return out, errors.New("no attributed resource spans")
	}
	return out, nil
}
func (s *Supervisor) profileEnabled() bool {
	build, e := strconv.Atoi(os.Getenv("NODEVEYR_PROFILE_BUILD"))
	return e == nil && build > 0 && build == s.runtime.Receipt.Pin.Build
}
func (s *Supervisor) profileResourceValid(gen, serial uint64, resource string) bool {
	if !s.profileEnabled() || !resourceName.MatchString(resource) || s.State().Generation != gen {
		return false
	}
	ops, _, actual := s.evidenceFrame()
	if actual != gen {
		return false
	}
	if ops.Bridge.State != "ready" {
		return false
	}
	for _, r := range ops.Resources {
		if r.Name == resource && r.Serial == serial && r.State == "started" {
			return true
		}
	}
	return false
}

// All strings reaching this method are constructed inside the adapter. Public
// console commands are still constrained by AllowedCommand.
func (s *Supervisor) profileCommand(gen uint64, cmd string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.current == nil || s.snapshot.State != "running" || s.snapshot.Generation != gen {
		return ErrGenerationChanged
	}
	select {
	case s.current.tasks <- cmd:
		return nil
	default:
		return errors.New("command queue unavailable")
	}
}

var profileBuffer = regexp.MustCompile(`^Buffer: ([0-9]{1,9}) events over ([0-9]{1,5}) frames$`)

func profileMessage(line string) string {
	line = strings.TrimSpace(line)
	if strings.HasPrefix(line, "[") {
		if i := strings.IndexByte(line, ']'); i >= 0 {
			line = strings.TrimSpace(line[i+1:])
		}
	}
	return line
}
func (s *Supervisor) waitProfile(ctx context.Context, gen uint64, after *uint64, accept func(string) bool) error {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		if s.State().Generation != gen || s.State().State != "running" {
			return ErrGenerationChanged
		}
		page := s.Console(*after)
		if page.Gap {
			return errors.New("profile console observation gap")
		}
		for _, l := range page.Lines {
			*after = l.Cursor
			if l.Generation == gen && l.Stream != "core" && accept(profileMessage(l.Text)) {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}
func (s *Supervisor) profileStatus(ctx context.Context, gen uint64) (bool, int, int, error) {
	after := s.Console(0).Cursor
	if e := s.profileCommand(gen, "profiler status"); e != nil {
		return false, 0, 0, e
	}
	recording := ""
	events, frames := 0, 0
	e := s.waitProfile(ctx, gen, &after, func(msg string) bool {
		if msg == "Recording: No" || strings.HasPrefix(msg, "Recording: Yes") {
			recording = msg
			return false
		}
		m := profileBuffer.FindStringSubmatch(msg)
		if recording != "" && len(m) == 3 {
			events, _ = strconv.Atoi(m[1])
			frames, _ = strconv.Atoi(m[2])
			return true
		}
		return false
	})
	return strings.HasPrefix(recording, "Recording: Yes"), events, frames, e
}
func readProfile(path string) ([]byte, error) {
	fd, e := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	info, e := f.Stat()
	if e != nil || !info.Mode().IsRegular() || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) || info.Size() > profileLimit {
		return nil, errors.New("unsafe profile file")
	}
	raw, e := io.ReadAll(io.LimitReader(f, profileLimit+1))
	if e != nil || len(raw) > profileLimit {
		return nil, errors.New("profile read budget")
	}
	return raw, nil
}
func (s *Supervisor) StartProfile(gen, serial uint64, resource, id string, authorize func(context.Context) (bool, error)) error {
	if !operationID.MatchString(id) || !s.profileResourceValid(gen, serial, resource) {
		return errors.New("profile scope unavailable")
	}
	s.profileMu.Lock()
	if s.profileActive || time.Since(s.profileLast) < profileCooldown {
		s.profileMu.Unlock()
		return errors.New("profile cooldown")
	}
	s.profileActive = true
	s.profileLast = time.Now()
	s.profileMu.Unlock()
	go func() {
		defer func() { s.profileMu.Lock(); s.profileActive = false; s.profileMu.Unlock() }()
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		event := EvidenceEvent{At: time.Now().UTC(), Generation: gen, Source: "fxserver_native_profiler", Kind: "profile", State: "unknown", Resource: resource, Correlation: id}
		defer func() { s.observability.enqueue(event) }()
		check := func() bool {
			allowed, e := authorize(ctx)
			return e == nil && allowed && s.profileResourceValid(gen, serial, resource)
		}
		if !check() {
			event.State = "authorization_or_scope_changed"
			return
		}
		// Fixed private slot, no operator path, no raw trace returned. Refuse an
		// existing file rather than consuming a stale or delayed capture.
		dir := filepath.Join(s.config.Directory, ".nodeveyr-observability")
		if ownedDirectory(dir) != nil {
			event.State = "journal_unavailable"
			return
		}
		path := filepath.Join(dir, "native-profile.json")
		if _, e := os.Lstat(path); !errors.Is(e, os.ErrNotExist) {
			event.State = "previous_capture_requires_local_cleanup"
			return
		}
		active, _, _, e := s.profileStatus(ctx, gen)
		if e != nil || active {
			event.State = "profiler_busy_or_unavailable"
			return
		}
		if !check() {
			event.State = "authorization_or_scope_changed"
			return
		}
		after := s.Console(0).Cursor
		if e = s.profileCommand(gen, fmt.Sprintf("profiler resource %s %d", resource, profileFrames)); e != nil {
			event.State = "dispatch_failed"
			return
		}
		started := false
		e = s.waitProfile(ctx, gen, &after, func(msg string) bool {
			started = msg == "Started recording"
			return started || msg == "A recording is already taking place"
		})
		if e != nil || !started {
			event.State = "start_unconfirmed"
			return
		} // A concurrent external recorder is not stopped or overwritten by NodeVeyr.
		// The recorder is finite; never issue a global stop or allow unbounded frames.
		var frames int
		for {
			if !check() {
				event.State = "authorization_or_scope_changed"
				return
			}
			var count int
			active, count, frames, e = s.profileStatus(ctx, gen)
			if e != nil {
				event.State = "status_unconfirmed"
				return
			}
			if count > 20000 || frames > profileFrames {
				event.State = "capture_budget_exceeded"
				return
			}
			if !active {
				if frames < 1 || count < 1 {
					event.State = "empty_capture"
					return
				}
				break
			}
			select {
			case <-ctx.Done():
				event.State = "capture_timeout"
				return
			case <-time.After(time.Second):
			}
		}
		if !check() {
			event.State = "authorization_or_scope_changed"
			return
		}
		after = s.Console(0).Cursor
		relative := ".nodeveyr-observability/native-profile.json"
		if e = s.profileCommand(gen, "profiler saveJSON "+relative); e != nil {
			event.State = "save_dispatch_failed"
			return
		}
		saving := false
		e = s.waitProfile(ctx, gen, &after, func(msg string) bool {
			if msg == "Saving the recording as JSON to: "+relative+"." {
				saving = true
			}
			return saving && msg == "Save complete"
		})
		if e != nil {
			event.State = "save_unconfirmed"
			return
		}
		defer os.Remove(path)
		if !check() {
			event.State = "authorization_or_scope_changed"
			return
		}
		raw, e := readProfile(path)
		if e != nil {
			event.State = "trace_unavailable"
			return
		}
		summary, e := summarizeTrace(raw, resource, frames)
		if e != nil {
			event.State = "trace_unattributed"
			return
		}
		event.State = "sampled_native_trace"
		event.Profile = &summary
	}()
	return nil
}
