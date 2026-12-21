package core

import (
	"context"
	"errors"
	"io"
	"net/http"
	"sync"
	"time"
)

// Panel is a stable capability handle shared by Core routes, the operator
// socket and game scheduler. An unpublished candidate cannot accept requests.
type Panel struct {
	mu                  sync.RWMutex
	current, candidate  *panelProcess
	data, instance, key string
	log                 io.Writer
}

var ErrPanelUnavailable = errors.New("Panel is undergoing recovery or maintenance")

func StartPanel(dataRoot, instanceID, entry, appKeyPath string, log io.Writer) (*Panel, error) {
	p := &Panel{data: dataRoot, instance: instanceID, key: appKeyPath, log: log}
	if e := p.StartCandidate(entry); e != nil {
		return nil, e
	}
	if e := p.CheckCandidate(context.Background()); e != nil {
		_ = p.StopChild()
		return nil, e
	}
	p.PublishCandidate()
	return p, nil
}
func (p *Panel) StartCandidate(entry string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.current != nil || p.candidate != nil {
		return errors.New("Panel child already exists")
	}
	c, e := startPanelProcess(p.data, p.instance, entry, p.key, p.log)
	if e == nil {
		p.candidate = c
	}
	return e
}
func (p *Panel) CheckCandidate(ctx context.Context) error {
	p.mu.RLock()
	c := p.candidate
	p.mu.RUnlock()
	if c == nil {
		return ErrPanelUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t := time.NewTicker(100 * time.Millisecond)
	defer t.Stop()
	for {
		if r, e := c.Ready(ctx); e == nil && r.Ready {
			return nil
		}
		select {
		case <-c.exited:
			return errors.New("candidate exited")
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
}
func (p *Panel) PublishCandidate() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.current == nil {
		p.current = p.candidate
		p.candidate = nil
	}
}
func (p *Panel) StopChild() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range []*panelProcess{p.current, p.candidate} {
		if c != nil {
			c.Close()
			select {
			case <-c.exited:
			default:
				return errors.New("Panel child did not exit")
			}
		}
	}
	p.current = nil
	p.candidate = nil
	return nil
}
func (p *Panel) Close() { _ = p.StopChild() }
func (p *Panel) Exited() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.current == nil {
		return true
	}
	select {
	case <-p.current.exited:
		return true
	default:
		return false
	}
}
func (p *Panel) Ready(ctx context.Context) (PanelReady, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.current == nil {
		return PanelReady{}, ErrPanelUnavailable
	}
	return p.current.Ready(ctx)
}
func (p *Panel) SetupPhase(ctx context.Context, s string) (*http.Response, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.current == nil {
		return nil, ErrPanelUnavailable
	}
	return p.current.SetupPhase(ctx, s)
}
func (p *Panel) SubmitSetup(ctx context.Context, path, s, k string, b io.Reader) (*http.Response, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.current == nil {
		return nil, ErrPanelUnavailable
	}
	return p.current.SubmitSetup(ctx, path, s, k, b)
}
func (p *Panel) IssueClaim(ctx context.Context) (*http.Response, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.current == nil {
		return nil, ErrPanelUnavailable
	}
	return p.current.IssueClaim(ctx)
}
func (p *Panel) RecoverOwner(ctx context.Context) (*http.Response, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.current == nil {
		return nil, ErrPanelUnavailable
	}
	return p.current.RecoverOwner(ctx)
}
func (p *Panel) GameLicense(ctx context.Context) ([]byte, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.current == nil {
		return nil, ErrPanelUnavailable
	}
	return p.current.GameLicense(ctx)
}
func (p *Panel) CanReadRuntime(ctx context.Context, s string, c bool) (bool, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.current == nil {
		return false, ErrPanelUnavailable
	}
	return p.current.CanReadRuntime(ctx, s, c)
}
func (p *Panel) CanReadPlayerRoster(ctx context.Context, s string) (bool, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.current == nil {
		return false, ErrPanelUnavailable
	}
	return p.current.CanReadPlayerRoster(ctx, s)
}
func (p *Panel) CanReadOperations(ctx context.Context, s string) (bool, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.current == nil {
		return false, ErrPanelUnavailable
	}
	return p.current.CanReadOperations(ctx, s)
}
func (p *Panel) CanCommitWorld(ctx context.Context, s string) (bool, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.current == nil {
		return false, ErrPanelUnavailable
	}
	return p.current.canReadRuntime(ctx, "/operator/world-commit", s)
}
func (p *Panel) CanReadWorld(ctx context.Context, s, view string) (bool, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.current == nil {
		return false, ErrPanelUnavailable
	}
	switch view {
	case "map", "characters", "inventory", "economy", "network":
		return p.current.canReadRuntime(ctx, "/operator/world-"+view, s)
	}
	return false, nil
}
func (p *Panel) AdmitRuntimeEffect(ctx context.Context, s string, b io.Reader) (int, string, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.current == nil {
		return 0, "", ErrPanelUnavailable
	}
	return p.current.AdmitRuntimeEffect(ctx, s, b)
}
func (p *Panel) StaffEvents(w http.ResponseWriter, r *http.Request, s string) {
	p.mu.RLock()
	c := p.current
	p.mu.RUnlock()
	if c == nil {
		http.Error(w, "Panel unavailable", 503)
		return
	}
	c.StaffEvents(w, r, s)
}
func (p *Panel) RuntimeEvents(w http.ResponseWriter, r *http.Request, s string) {
	p.mu.RLock()
	c := p.current
	p.mu.RUnlock()
	if c == nil {
		http.Error(w, "Panel unavailable", 503)
		return
	}
	c.RuntimeEvents(w, r, s)
}

func (p *Panel) AdmitUpdate(ctx context.Context, s string, b io.Reader) (int, string, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.current == nil {
		return 0, "", ErrPanelUnavailable
	}
	return p.current.admit(ctx, s, "/operator/update-admit", b)
}

func (p *Panel) AdmitVault(ctx context.Context, s string, b io.Reader) (int, string, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.current == nil {
		return 0, "", ErrPanelUnavailable
	}
	return p.current.admit(ctx, s, "/operator/vault-admit", b)
}

// ModerationInternal is restricted to fixed Core-owned paths. Browser input
// cannot select an operator endpoint or provide a trusted player identity.
func (p *Panel) ModerationInternal(ctx context.Context, action string, body io.Reader) (*http.Response, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.current == nil {
		return nil, ErrPanelUnavailable
	}
	switch action {
	case "observe", "admission", "result", "authorize", "notice-result", "game-admin":
	default:
		return nil, errors.New("invalid moderation action")
	}
	return p.current.request(ctx, http.MethodPost, "/operator/moderation/"+action, body)
}

// TelemetryPID returns only the published Panel child, never a candidate.
func (p *Panel) TelemetryPID() int {
	if !p.mu.TryRLock() {
		return 0
	}
	defer p.mu.RUnlock()
	if p.current == nil || p.current.cmd == nil || p.current.cmd.Process == nil {
		return 0
	}
	select {
	case <-p.current.exited:
		return 0
	default:
		return p.current.cmd.Process.Pid
	}
}

func (p *Panel) CanCommitObservability(ctx context.Context, s string) (bool, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.current == nil {
		return false, ErrPanelUnavailable
	}
	return p.current.canReadRuntime(ctx, "/operator/observability-commit", s)
}

func (p *Panel) CanCommitVault(ctx context.Context, s string) (bool, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.current == nil {
		return false, ErrPanelUnavailable
	}
	return p.current.canReadRuntime(ctx, "/operator/vault-commit", s)
}

func (p *Panel) AdmitStudio(ctx context.Context, s string, b io.Reader) (int, string, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.current == nil {
		return 0, "", ErrPanelUnavailable
	}
	return p.current.admit(ctx, s, "/operator/studio-admit", b)
}
func (p *Panel) CanReadStudio(ctx context.Context, s string) (bool, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.current == nil {
		return false, ErrPanelUnavailable
	}
	return p.current.canReadRuntime(ctx, "/operator/studio-read", s)
}
func (p *Panel) CanCommitStudio(ctx context.Context, s string) (bool, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.current == nil {
		return false, ErrPanelUnavailable
	}
	return p.current.canReadRuntime(ctx, "/operator/studio-commit", s)
}

func (p *Panel) AdmitIntelligence(ctx context.Context, s string, b io.Reader) (int, string, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.current == nil {
		return 0, "", ErrPanelUnavailable
	}
	return p.current.admit(ctx, s, "/operator/intelligence-admit", b)
}
func (p *Panel) CanCommitIntelligence(ctx context.Context, s string, emergency bool) (bool, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.current == nil {
		return false, ErrPanelUnavailable
	}
	path := "/operator/intelligence-commit"
	if emergency {
		path = "/operator/intelligence-emergency"
	}
	return p.current.canReadRuntime(ctx, path, s)
}

func (p *Panel) AdmitCluster(ctx context.Context, s string, b io.Reader) (int, string, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.current == nil {
		return 0, "", ErrPanelUnavailable
	}
	return p.current.admit(ctx, s, "/operator/cluster-admit", b)
}
func (p *Panel) CanCommitCluster(ctx context.Context, s string, emergency bool) (bool, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.current == nil {
		return false, ErrPanelUnavailable
	}
	path := "/operator/cluster-commit"
	if emergency {
		path = "/operator/cluster-emergency"
	}
	return p.current.canReadRuntime(ctx, path, s)
}

func (p *Panel) AdmitConnect(ctx context.Context, s string, b io.Reader) (int, string, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.current == nil {
		return 0, "", ErrPanelUnavailable
	}
	return p.current.admit(ctx, s, "/operator/connect-admit", b)
}
func (p *Panel) CanCommitConnect(ctx context.Context, s string, emergency bool) (bool, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.current == nil {
		return false, ErrPanelUnavailable
	}
	path := "/operator/connect-commit"
	if emergency {
		path = "/operator/connect-emergency"
	}
	return p.current.canReadRuntime(ctx, path, s)
}
