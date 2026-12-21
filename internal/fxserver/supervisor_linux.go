package fxserver

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

const terminateGrace = 3 * time.Second

var secretSyntax = regexp.MustCompile(`^[A-Za-z0-9_-]{20,128}$`)
var consoleSyntax = regexp.MustCompile(`^[a-zA-Z0-9 .,!?_'-]{1,140}$`)

var ErrGenerationChanged = errors.New("FXServer process generation changed")

type Snapshot struct {
	State        string    `json:"state"`
	Build        int       `json:"build"`
	PID          int       `json:"pid,omitempty"`
	Generation   uint64    `json:"generation"`
	ExitCode     *int      `json:"exitCode,omitempty"`
	ExitSignal   string    `json:"exitSignal,omitempty"`
	ChangedAt    time.Time `json:"changedAt"`
	FailureCount uint64    `json:"failureCount"`
}

type child struct {
	process *os.Process
	tasks   chan string
	done    chan struct{}
	stdin   io.WriteCloser
	bridge  *runtimeBridge
}

type Supervisor struct {
	op                sync.Mutex
	networkMu         sync.Mutex
	networkProbe      NetworkProbe
	mu                sync.Mutex
	runtime           Runtime
	config            GameConfig
	grace             time.Duration
	current           *child
	snapshot          Snapshot
	console           []ConsoleLine
	cursor            uint64
	restartPlan       RestartPlan
	history           *historyStore
	updateMaintenance string // only accessed under op lock
	admissionPolicy   func(context.Context, string) (bool, error)
	moderationPolicy  func(context.Context, string) (bool, error)
	adminPolicy       AdminAuthority
	telemetry         telemetryRing
	profileMu         sync.Mutex
	profileLast       time.Time
	profileActive     bool
	observability     *observationStore
	panelPID          func() int
	studioManaged     string
	studioPrepare     func() error
}

func NewSupervisor(runtime Runtime, config GameConfig, grace time.Duration) *Supervisor {
	return &Supervisor{observability: newObservationStore(), runtime: runtime, config: config, grace: grace, restartPlan: restoreRestartPlan(config.Directory),
		snapshot: Snapshot{State: "stopped", Build: runtime.Receipt.Pin.Build, ChangedAt: time.Now().UTC()}}
}

func (s *Supervisor) State() Snapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.snapshot
}

func (s *Supervisor) BridgeStatus() BridgeStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.current == nil || s.snapshot.State != "running" {
		return BridgeStatus{State: "offline"}
	}
	return s.current.bridge.status(time.Now())
}

func (s *Supervisor) Console(after uint64) ConsolePage {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.consoleLocked(after)
}

func (s *Supervisor) consoleLocked(after uint64) ConsolePage {
	page := ConsolePage{Lines: []ConsoleLine{}, Cursor: s.cursor, Gap: after > s.cursor || len(s.console) > 0 && after < s.console[0].Cursor-1}
	for _, line := range s.console {
		if page.Gap || line.Cursor > after {
			page.Lines = append(page.Lines, line)
		}
	}
	return page
}

func (s *Supervisor) record(stream, text string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cursor++
	if len(s.console) >= consoleCapacity {
		copy(s.console, s.console[1:])
		s.console = s.console[:consoleCapacity-1]
	}
	s.console = append(s.console, ConsoleLine{Cursor: s.cursor, Generation: s.snapshot.Generation, Time: time.Now().UTC(), Stream: stream, Text: text})
}

func (s *Supervisor) Start(ctx context.Context, license []byte) error {
	s.op.Lock()
	defer s.op.Unlock()
	return s.start(ctx, license)
}

func (s *Supervisor) Restart(ctx context.Context, license []byte) error {
	s.op.Lock()
	defer s.op.Unlock()
	if !secretSyntax.Match(license) {
		return errors.New("a valid staged Cfx license is required")
	}
	if err := s.stop(ctx); err != nil {
		return err
	}
	return s.start(ctx, license)
}

func (s *Supervisor) Stop(ctx context.Context) error {
	s.op.Lock()
	defer s.op.Unlock()
	return s.stop(ctx)
}

func (s *Supervisor) Apply(ctx context.Context, effect string, generation uint64, command string, loadLicense func(context.Context) ([]byte, error)) error {
	s.op.Lock()
	defer s.op.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.State().Generation != generation {
		return ErrGenerationChanged
	}
	if effect == "command" {
		return s.Command(command)
	}
	if effect == "stop" {
		return s.stop(ctx)
	}
	if effect != "start" && effect != "restart" {
		return errors.New("unsupported FXServer lifecycle effect")
	}
	license, err := loadLicense(ctx)
	if err != nil {
		return err
	}
	defer clear(license)
	if !secretSyntax.Match(license) {
		return errors.New("a valid staged Cfx license is required")
	}
	if effect == "restart" {
		if err := s.stop(ctx); err != nil {
			return err
		}
	}
	return s.start(ctx, license)
}

func (s *Supervisor) start(ctx context.Context, license []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	running := s.current != nil
	s.mu.Unlock()
	if running {
		return nil
	}
	if !secretSyntax.Match(license) {
		return errors.New("a valid staged Cfx license is required")
	}
	if err := s.config.Allocation.probe(); err != nil {
		return err
	}
	if s.studioPrepare != nil {
		if e := s.studioPrepare(); e != nil {
			return fmt.Errorf("prepare Studio-managed resource: %w", e)
		}
	}
	if err := validateRecipe(s.config.Directory, s.runtime); err != nil {
		return err
	}
	// Legacy FXServer binds its worker sockets directly under /tmp, independently of TMPDIR.
	scratch, err := os.MkdirTemp("/tmp", "nodeveyr-fxserver-")
	if err != nil {
		return errors.New("FXServer needs writable /tmp for its worker sockets")
	}
	if err := os.Remove(scratch); err != nil {
		return errors.New("FXServer temporary-directory preflight could not clean up")
	}
	if err := installBridge(s.config.Directory); err != nil {
		return fmt.Errorf("install private FXServer Bridge: %w", err)
	}
	personKey, err := loadPersonKey(s.config.Directory)
	if err != nil {
		return errors.New("could not load the private FXServer player identity key")
	}
	history, err := openHistory(s.config.Directory)
	if err != nil {
		return fmt.Errorf("load runtime history: %w", err)
	}
	bridge, err := newRuntimeBridge(s.config.MaxClients, personKey)
	if err != nil {
		return err
	}
	bridge.mu.Lock()
	bridge.history = history
	bridge.maintenance = s.updateMaintenance
	bridge.admissionPolicy = s.admissionPolicy
	bridge.moderationPolicy = s.moderationPolicy
	bridge.adminPolicy = s.adminPolicy
	bridge.mu.Unlock()
	started := false
	defer func() {
		if !started {
			bridge.close()
		}
	}()
	launch, err := launchConfig(s.config, license, bridge)
	if err != nil {
		return err
	}
	cmd, err := s.runtime.command(s.config.Directory, filepath.Base(launch))
	if err != nil {
		os.Remove(launch)
		return err
	}
	secrets := []string{string(license), bridge.credential}
	stdout := &consoleWriter{stream: "stdout", secrets: secrets, appendLine: s.record}
	stderr := &consoleWriter{stream: "stderr", secrets: secrets, appendLine: s.record}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		os.Remove(launch)
		return err
	}
	if err := cmd.Start(); err != nil {
		stdin.Close()
		os.Remove(launch)
		return err
	}
	started = true
	process := &child{process: cmd.Process, tasks: make(chan string, 16), done: make(chan struct{}), stdin: stdin, bridge: bridge}
	s.mu.Lock()
	s.current = process
	s.history = history
	s.snapshot.State = "running"
	s.snapshot.PID = cmd.Process.Pid
	s.snapshot.Generation++
	s.snapshot.ExitCode = nil
	s.snapshot.ExitSignal = ""
	s.snapshot.ChangedAt = time.Now().UTC()
	s.mu.Unlock()
	s.record("core", "FXServer process started")
	go s.writeCommands(process)
	go s.reap(process, cmd, launch, stdout, stderr)
	return nil
}

func (s *Supervisor) reap(process *child, cmd *exec.Cmd, launch string, stdout, stderr *consoleWriter) {
	result := cmd.Wait()
	process.bridge.close()
	// Sweep the process group if helpers outlived their leader.
	_ = syscall.Kill(-process.process.Pid, syscall.SIGKILL)
	stdout.flush()
	stderr.flush()
	if err := os.Remove(launch); err != nil && !errors.Is(err, os.ErrNotExist) {
		s.record("core", "Private launch file cleanup needs attention")
	}
	s.record("core", "FXServer process exited")
	s.mu.Lock()
	s.snapshot.ExitSignal = ""
	code := cmd.ProcessState.ExitCode()
	s.snapshot.ExitCode = &code
	if status, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok && status.Signaled() {
		s.snapshot.ExitSignal = status.Signal().String()
	}
	if s.snapshot.State == "stopping" {
		s.snapshot.State = "stopped"
	} else {
		s.snapshot.State = "exited"
		if result != nil {
			s.snapshot.State = "failed"
			s.snapshot.FailureCount++
		}
	}
	s.snapshot.PID = 0
	s.snapshot.ChangedAt = time.Now().UTC()
	s.current = nil
	state := s.snapshot
	s.recordExit(state)
	close(process.done)
	s.mu.Unlock()
}

func (s *Supervisor) writeCommands(process *child) {
	for {
		select {
		case <-process.done:
			return
		case line := <-process.tasks:
			if _, err := io.WriteString(process.stdin, line+"\n"); err != nil {
				s.record("core", "FXServer command pipe closed")
				return
			}
			s.record("core", "FXServer command written to stdin")
		}
	}
}

func AllowedCommand(line string) bool {
	line = strings.TrimSpace(line)
	return line == "status" || line == "players" || strings.HasPrefix(line, "say ") && consoleSyntax.MatchString(line)
}

func (s *Supervisor) Command(line string) error {
	line = strings.TrimSpace(line)
	if !AllowedCommand(line) {
		return errors.New("unsupported FXServer console command")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.current == nil || s.snapshot.State != "running" {
		return errors.New("FXServer is not running")
	}
	select {
	case s.current.tasks <- line:
		return nil
	default:
		return errors.New("FXServer command queue is full")
	}
}

func (s *Supervisor) stop(ctx context.Context) error {
	s.mu.Lock()
	running := s.current
	if running == nil {
		s.mu.Unlock()
		return nil
	}
	s.snapshot.State = "stopping"
	s.snapshot.ChangedAt = time.Now().UTC()
	select {
	case running.tasks <- "quit":
	default:
	}
	s.mu.Unlock()
	running.bridge.close()
	if waitForChild(ctx, running.done, s.grace) {
		return nil
	}
	_ = syscall.Kill(-running.process.Pid, syscall.SIGTERM)
	if waitForChild(ctx, running.done, terminateGrace) {
		return nil
	}
	_ = syscall.Kill(-running.process.Pid, syscall.SIGKILL)
	if !waitForChild(context.Background(), running.done, terminateGrace) {
		return errors.New("FXServer did not reap after shutdown escalation")
	}
	return nil
}

func waitForChild(ctx context.Context, done <-chan struct{}, duration time.Duration) bool {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-done:
		return true
	case <-ctx.Done():
		return false
	case <-timer.C:
		return false
	}
}

func (r Runtime) command(directory, config string) (*exec.Cmd, error) {
	if strings.ContainsRune(r.Directory, ':') || filepath.Base(config) != config {
		return nil, errors.New("invalid FXServer launch path")
	}
	alpine := filepath.Join(r.Directory, "alpine")
	server := filepath.Join(alpine, "opt", "cfx-server")
	libraries := strings.Join([]string{filepath.Join(alpine, "usr/lib/v8"), filepath.Join(alpine, "lib"), filepath.Join(alpine, "usr/lib")}, ":")
	cmd := exec.Command(filepath.Join(server, "ld-musl-x86_64.so.1"), "--library-path", libraries, "--", filepath.Join(server, "FXServer"),
		"+set", "citizen_dir", filepath.Join(server, "citizen")+"/", "+exec", config)
	cmd.Dir = directory
	cmd.Env = []string{"PATH=/usr/bin:/bin", "TZ=UTC", "LANG=C.UTF-8", "HOME=" + directory}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	cmd.WaitDelay = 2 * time.Second
	return cmd, nil
}

func launchConfig(config GameConfig, license []byte, bridge *runtimeBridge) (string, error) {
	addr, err := config.Allocation.address()
	if err != nil {
		return "", err
	}
	file, err := os.CreateTemp(config.Directory, ".nodeveyr-launch-*.cfg")
	if err != nil {
		return "", err
	}
	_, writeErr := fmt.Fprintf(file, `sv_licenseKey "%s"
endpoint_add_tcp "%s"
endpoint_add_udp "%s"
sv_maxclients %d
sv_enforceGameBuild %d
sv_scriptHookAllowed 0
sv_master1 ""
set onesync on
set resources_useSystemChat true
ensure mapmanager
ensure chat
ensure spawnmanager
ensure basic-gamemode
ensure fivem-map-skater
set nodeveyr_maintenance_token "%s"
set nodeveyr_bridge_port %s
set nodeveyr_bridge_credential "%s"
add_ace resource.nodeveyr_bridge command.refresh allow
`, license, addr, addr, config.MaxClients, config.GameBuild, bridge.maintenance, bridge.port(), bridge.credential)
	if writeErr == nil {
		keys := make([]string, 0, len(config.FrameworkSettings))
		for key := range config.FrameworkSettings {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			value := config.FrameworkSettings[key]
			if !validFrameworkSetting(key, value) {
				writeErr = errors.New("invalid framework setting")
				break
			}
			if _, writeErr = fmt.Fprintf(file, "set %s \"%s\"\n", key, value); writeErr != nil {
				break
			}
		}
		if writeErr == nil {
			for _, name := range config.FrameworkResources {
				if !resourceName.MatchString(name) || protectedResources[name] {
					writeErr = errors.New("invalid framework resource")
					break
				}
				if _, writeErr = fmt.Fprintf(file, "ensure %s\n", name); writeErr != nil {
					break
				}
			}
		}
		if writeErr == nil && config.StudioResource != "" {
			if !resourceName.MatchString(config.StudioResource) || protectedResources[config.StudioResource] || !strings.HasPrefix(config.StudioResource, "studio_") {
				writeErr = errors.New("invalid Studio resource")
			} else {
				_, writeErr = fmt.Fprintf(file, "ensure %s\n", config.StudioResource)
			}
		}
		if writeErr == nil {
			_, writeErr = fmt.Fprintln(file, "ensure nodeveyr_bridge\nensure nodeveyr_admin")
		}
	}
	if err := errors.Join(writeErr, file.Close()); err != nil {
		os.Remove(file.Name())
		return "", err
	}
	return file.Name(), nil
}

// SetAdmissionPolicy must run before any child is started. Core is the only caller.
func (s *Supervisor) SetAdmissionPolicy(policy func(context.Context, string) (bool, error)) {
	s.op.Lock()
	defer s.op.Unlock()
	s.admissionPolicy = policy
}

func (s *Supervisor) SetModerationPolicy(policy func(context.Context, string) (bool, error)) {
	s.op.Lock()
	defer s.op.Unlock()
	s.moderationPolicy = policy
}
