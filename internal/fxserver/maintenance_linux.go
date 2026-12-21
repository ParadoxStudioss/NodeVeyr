package fxserver

import (
	"context"
	"encoding/base64"
	"errors"
	"time"
)

// The admission gate is confirmed by a NEW authenticated Bridge poll after
// delivery. Stale, legacy, occupied or pending admission snapshots cannot drain.
func (b *runtimeBridge) beginDrain() (string, uint64, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.maintenance != "" || b.capability != operationsCapability || b.statusLocked(time.Now()).State != "ready" || b.pendingAdmissions == nil {
		return "", 0, errors.New("current Bridge cannot acknowledge maintenance")
	}
	b.maintenance = base64.RawURLEncoding.EncodeToString(randBytes())
	b.maintenanceAck = ""
	return b.maintenance, b.generation, nil
}
func (b *runtimeBridge) endDrain(token string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.maintenance == token {
		b.maintenance = ""
		b.maintenanceAck = ""
	}
}
func (b *runtimeBridge) drained(token string, generation uint64, now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.expireAction(now)
	return token != "" && b.maintenance == token && b.maintenanceAck == token && b.generation == generation && b.statusLocked(now).State == "ready" && now.Sub(b.observed) <= 5*time.Second && b.players == 0 && b.pendingAdmissions != nil && *b.pendingAdmissions == 0 && b.active == nil
}

// WithUpdateMaintenance is the only autonomous game-impact update boundary.
// The current certified artifact is retained; the Bridge is embedded in Core.
// No new players are forcibly kicked. Lifecycle and scheduled restart operations
// serialize on op. The update callback restarts and checks readiness before its
// durable commit. On failure, independently recover the same game runtime.
func (s *Supervisor) WithUpdateMaintenance(ctx context.Context, loadLicense func(context.Context) ([]byte, error), fn func(func() error) error) error {
	return s.withUpdateMaintenance(ctx, loadLicense, fn, 15*time.Second, 40*time.Second)
}

func (s *Supervisor) withUpdateMaintenance(ctx context.Context, loadLicense func(context.Context) ([]byte, error), fn func(func() error) error, notice, drainLimit time.Duration, recoverOnCallbackError ...bool) error {
	if !s.op.TryLock() {
		return errors.New("another game lifecycle operation is active")
	}
	defer s.op.Unlock()
	state := s.State()
	if state.State != "running" {
		return errors.New("game runtime not observed running")
	}
	obs := s.Observe(ctx)
	if !obs.Ready || obs.Players == nil || *obs.Players != 0 {
		return errors.New("game occupancy unknown or not empty")
	}
	if s.restartPlan.State == "scheduled" || s.restartPlan.State == "waiting_for_empty" || s.restartPlan.State == "executing" {
		return errors.New("existing restart plan must be resolved")
	}
	s.mu.Lock()
	child := s.current
	s.mu.Unlock()
	if child == nil {
		return ErrGenerationChanged
	}
	token, generation, err := child.bridge.beginDrain()
	if err != nil {
		return err
	}
	// Hold admission closed across the replacement game boot until commit/rollback.
	s.updateMaintenance = token
	defer func() {
		s.updateMaintenance = ""
		child.bridge.endDrain(token)
		s.mu.Lock()
		current := s.current
		s.mu.Unlock()
		if current != nil && current != child {
			current.bridge.endDrain(token)
		}
	}()
	if err = s.Command("say NodeVeyr update maintenance begins shortly. Please reconnect after maintenance."); err != nil {
		return err
	}
	start := time.Now()
	drain, cancel := context.WithTimeout(ctx, drainLimit)
	defer cancel()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		if s.State().Generation != state.Generation || s.State().State != "running" {
			return ErrGenerationChanged
		}
		if time.Since(start) >= notice && child.bridge.drained(token, generation, time.Now()) {
			fresh := s.Observe(drain)
			if fresh.Ready && fresh.Players != nil && *fresh.Players == 0 && child.bridge.drained(token, generation, time.Now()) {
				break
			}
		}
		select {
		case <-drain.Done():
			return errors.New("maintenance drain not confirmed; game left running")
		case <-ticker.C:
		}
	}
	license, err := loadLicense(ctx)
	defer clear(license)
	if err != nil || !secretSyntax.Match(license) {
		return errors.New("game license unavailable for recovery")
	}
	// Check again after credential retrieval. Do not stop a changed or occupied game.
	if ctx.Err() != nil || !child.bridge.drained(token, generation, time.Now()) || s.State().Generation != state.Generation {
		return errors.New("maintenance drain changed")
	}
	if err = s.stop(ctx); err != nil {
		return err
	}
	restart := func(c context.Context) error {
		if err := s.start(c, license); err != nil {
			return err
		}
		ready, cancel := context.WithTimeout(c, 60*time.Second)
		defer cancel()
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for {
			if s.Observe(ready).Ready {
				s.mu.Lock()
				current := s.current
				s.mu.Unlock()
				if current != nil {
					current.bridge.mu.Lock()
					generation := current.bridge.generation
					current.bridge.mu.Unlock()
					if current.bridge.drained(token, generation, time.Now()) {
						return nil
					}
				}
			}
			if s.State().State != "running" {
				return errors.New("game exited during maintenance health check")
			}
			select {
			case <-ready.Done():
				return errors.New("game did not become ready after maintenance")
			case <-tick.C:
			}
		}
	}
	restarted := false
	err = fn(func() error { e := restart(ctx); restarted = e == nil; return e })
	if !restarted || (len(recoverOnCallbackError) == 1 && recoverOnCallbackError[0] && err != nil) {
		recovery, cancel := context.WithTimeout(context.Background(), 80*time.Second)
		defer cancel()
		if s.State().State == "running" {
			if e := s.stop(recovery); e != nil {
				return errors.Join(err, e)
			}
		}
		err = errors.Join(err, restart(recovery))
		if err == nil {
			return errors.New("game recovery required after incomplete update")
		}
	}
	return err
}

// Vault uses the same generation-fenced lifecycle exclusion as updater. A
// stopped game stays stopped; a running game must pass the empty drain.
func (s *Supervisor) WithVaultSnapshot(ctx context.Context, loadLicense func(context.Context) ([]byte, error), capture func() error) error {
	if s.State().State == "running" {
		return s.WithUpdateMaintenance(ctx, loadLicense, func(restart func() error) error {
			if e := capture(); e != nil {
				return e
			}
			return restart()
		})
	}
	if !s.op.TryLock() {
		return errors.New("another game lifecycle operation is active")
	}
	defer s.op.Unlock()
	s.mu.Lock()
	safe := s.current == nil && s.snapshot.State == "stopped"
	s.mu.Unlock()
	if !safe {
		return errors.New("game not safely quiesced")
	}
	return capture()
}
