package fxserver

import (
	"context"
	"errors"
	"strings"
	"time"
)

// Called before the game child is started; only one explicitly reserved,
// provider-approved resource is managed by this first runtime integration.
func (s *Supervisor) ConfigureStudio(name string, active bool, prepare func() error) error {
	s.op.Lock()
	defer s.op.Unlock()
	if !resourceName.MatchString(name) || !strings.HasPrefix(name, "studio_") || protectedResources[name] || prepare == nil || s.State().State != "stopped" {
		return errors.New("invalid Studio runtime configuration")
	}
	for _, n := range s.config.FrameworkResources {
		if n == name {
			return errors.New("Studio resource conflicts with owner configuration")
		}
	}
	s.studioManaged = name
	s.studioPrepare = prepare
	if active {
		s.config.StudioResource = name
	}
	return nil
}

// Candidate activation uses the existing confirmed-empty maintenance boundary.
// A fresh Bridge must observe the managed resource started (or absent after
// removal). Commit only after readiness; on failure restore the old desired
// materialization and have the maintenance coordinator restart it.
func (s *Supervisor) WithStudioPromotion(ctx context.Context, loadLicense func(context.Context) ([]byte, error), name string, active bool, prepare func() error, authorize func() bool, commit func() error) error {
	if prepare == nil || authorize == nil || commit == nil {
		return errors.New("Studio activation unavailable")
	}
	return s.withUpdateMaintenance(ctx, loadLicense, func(restart func() error) error {
		if s.studioManaged != name || !authorize() {
			return errors.New("Studio authority unavailable")
		}
		oldPrepare, oldName := s.studioPrepare, s.config.StudioResource
		s.studioPrepare = prepare
		s.config.StudioResource = ""
		if active {
			s.config.StudioResource = name
		}
		success := false
		defer func() {
			if !success {
				s.studioPrepare = oldPrepare
				s.config.StudioResource = oldName
			}
		}()
		if e := restart(); e != nil {
			return e
		}
		check, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		ticker := time.NewTicker(250 * time.Millisecond)
		defer ticker.Stop()
		for {
			snapshot := s.Operations()
			if snapshot.Bridge.State == "ready" {
				found, started := false, false
				for _, r := range snapshot.Resources {
					if r.Name == name {
						found = true
						started = r.State == "started"
						break
					}
				}
				if (active && started) || (!active && !found) {
					break
				}
			}
			select {
			case <-check.Done():
				return errors.New("Studio resource health check failed")
			case <-ticker.C:
			}
		}
		if !authorize() {
			return errors.New("Studio authority expired")
		}
		if e := commit(); e != nil {
			return e
		}
		success = true
		return nil
	}, 15*time.Second, 40*time.Second, true)
}
