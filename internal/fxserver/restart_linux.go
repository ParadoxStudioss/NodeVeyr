package fxserver

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"time"
)

type Observation struct {
	Ready      bool      `json:"ready"`
	Players    *int      `json:"players,omitempty"`
	ObservedAt time.Time `json:"observedAt"`
}

type RestartPlan struct {
	State      string    `json:"state"`
	Generation uint64    `json:"generation"`
	DueAt      time.Time `json:"dueAt,omitempty"`
	ExpiresAt  time.Time `json:"expiresAt,omitempty"`
}

var loopbackHTTP = &http.Client{Timeout: time.Second, Transport: &http.Transport{DisableKeepAlives: true},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func (s *Supervisor) Observe(ctx context.Context) Observation {
	observation := Observation{ObservedAt: time.Now().UTC()}
	before := s.State()
	if before.State != "running" {
		return observation
	}
	allocation, err := s.config.Allocation.address()
	if err != nil {
		return observation
	}
	// Restrict probes to the local game listener and never follow a redirect.
	address := allocation.String()
	if allocation.Addr().IsUnspecified() {
		address = "127.0.0.1:" + allocation.String()[len("0.0.0.0:"):]
	}
	var info struct {
		Resources []string `json:"resources"`
	}
	if !probeJSON(ctx, "http://"+address+"/info.json", &info) {
		return observation
	}
	for _, resource := range []string{"chat", "mapmanager", "spawnmanager", "basic-gamemode", "fivem-map-skater"} {
		if !slices.Contains(info.Resources, resource) {
			return observation
		}
	}
	if slices.Contains(info.Resources, "monitor") || slices.Contains(info.Resources, "txadmin") {
		return observation
	}
	observation.Ready = true
	var players []json.RawMessage
	if probeJSON(ctx, "http://"+address+"/players.json", &players) && players != nil {
		count := len(players)
		observation.Players = &count
	}
	after := s.State()
	if after.Generation != before.Generation || after.State != "running" {
		return Observation{ObservedAt: observation.ObservedAt}
	}
	return observation
}

func probeJSON(ctx context.Context, address string, value any) bool {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return false
	}
	response, err := loopbackHTTP.Do(request)
	if err != nil {
		return false
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return false
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, 65537))
	return err == nil && len(data) <= 65536 && json.Unmarshal(data, value) == nil
}

func (s *Supervisor) RestartPlan() RestartPlan {
	s.op.Lock()
	defer s.op.Unlock()
	return s.restartPlan
}

func (s *Supervisor) PlanRestart(effect string, generation uint64, delay time.Duration) error {
	s.op.Lock()
	defer s.op.Unlock()
	process := s.State()
	if process.Generation != generation {
		return ErrGenerationChanged
	}
	active := s.restartPlan.State == "scheduled" || s.restartPlan.State == "waiting_for_empty"
	if effect == "cancel" {
		if !active {
			return errors.New("no scheduled FXServer restart")
		}
		plan := s.restartPlan
		plan.State = "cancelled"
		return s.saveRestartPlan(plan)
	}
	if process.State != "running" || (effect == "postpone") != active || delay < 5*time.Second || delay > 24*time.Hour {
		return errors.New("FXServer restart requires a running process and a valid time")
	}
	due := time.Now().UTC().Add(delay)
	plan := RestartPlan{State: "scheduled", Generation: generation, DueAt: due, ExpiresAt: due.Add(5 * time.Minute)}
	if err := s.saveRestartPlan(plan); err != nil {
		return err
	}
	_ = s.Command("say A restart is scheduled when the server is empty.")
	return nil
}

func (s *Supervisor) RunRestartSchedule(ctx context.Context, loadLicense func(context.Context) ([]byte, error)) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			s.checkRestartPlan(ctx, now, loadLicense)
		}
	}
}

func (s *Supervisor) checkRestartPlan(ctx context.Context, now time.Time, loadLicense func(context.Context) ([]byte, error)) {
	s.op.Lock()
	defer s.op.Unlock()
	plan := s.restartPlan
	if plan.State != "scheduled" && plan.State != "waiting_for_empty" || now.Before(plan.DueAt) || ctx.Err() != nil {
		return
	}
	if s.State().Generation != plan.Generation || now.After(plan.ExpiresAt) {
		plan.State = "expired"
		_ = s.saveRestartPlan(plan)
		return
	}
	observation := s.Observe(ctx)
	if !observation.Ready || observation.Players == nil || *observation.Players != 0 {
		if plan.State != "waiting_for_empty" {
			plan.State = "waiting_for_empty"
			_ = s.saveRestartPlan(plan)
		}
		return
	}
	plan.State = "executing"
	if err := s.saveRestartPlan(plan); err != nil {
		return
	}
	license, err := loadLicense(ctx)
	defer clear(license)
	if err == nil && !secretSyntax.Match(license) {
		err = errors.New("staged license unavailable")
	}
	if err == nil {
		err = s.stop(ctx)
	}
	if err == nil {
		err = s.start(ctx, license)
	}
	plan.State = "launched"
	if err != nil {
		plan.State = "failed"
	}
	_ = s.saveRestartPlan(plan)
}

func restoreRestartPlan(directory string) RestartPlan {
	input, err := readPrivate(filepath.Join(directory, ".nodeveyr-restart.json"))
	if errors.Is(err, os.ErrNotExist) {
		return RestartPlan{State: "none"}
	}
	var plan RestartPlan
	if err != nil || json.Unmarshal(input, &plan) != nil {
		return RestartPlan{State: "unavailable"}
	}
	if plan.State == "scheduled" || plan.State == "waiting_for_empty" || plan.State == "executing" {
		plan.State = "stale"
	}
	return plan
}

func (s *Supervisor) saveRestartPlan(plan RestartPlan) error {
	data, err := json.Marshal(plan)
	if err != nil {
		return err
	}
	if err := atomicFile(filepath.Join(s.config.Directory, ".nodeveyr-restart.json"), data); err != nil {
		return err
	}
	s.restartPlan = plan
	return nil
}
