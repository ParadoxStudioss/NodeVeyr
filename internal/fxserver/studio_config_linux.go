package fxserver

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type StudioConfigPlan struct {
	ID               string `json:"id"`
	MaxClientsBefore int    `json:"maxClientsBefore"`
	MaxClientsAfter  int    `json:"maxClientsAfter"`
	GameBuildBefore  int    `json:"gameBuildBefore"`
	GameBuildAfter   int    `json:"gameBuildAfter"`
}

func studioConfigPatch(current []byte, draft string, config GameConfig) (StudioConfigPlan, []byte, error) {
	p := StudioConfigPlan{MaxClientsBefore: config.MaxClients, MaxClientsAfter: config.MaxClients, GameBuildBefore: config.GameBuild, GameBuildAfter: config.GameBuild}
	if len(draft) > 4096 {
		return p, nil, errors.New("Studio configuration too large")
	}
	changes := map[string]int{}
	for _, line := range strings.Split(draft, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 2 || (f[0] != "sv_maxclients" && f[0] != "sv_enforceGameBuild") || changes[f[0]] != 0 {
			return p, nil, errors.New("unsupported configuration change")
		}
		n, e := strconv.Atoi(f[1])
		if e != nil || n < 1 || (f[0] == "sv_maxclients" && n > 2048) || (f[0] == "sv_enforceGameBuild" && n > 100000) {
			return p, nil, errors.New("invalid configuration value")
		}
		changes[f[0]] = n
	}
	if len(changes) == 0 {
		return p, nil, errors.New("no configuration changes")
	}
	if v := changes["sv_maxclients"]; v != 0 {
		p.MaxClientsAfter = v
	}
	if v := changes["sv_enforceGameBuild"]; v != 0 {
		p.GameBuildAfter = v
	}
	if p.MaxClientsBefore == p.MaxClientsAfter && p.GameBuildBefore == p.GameBuildAfter {
		return p, nil, errors.New("no configuration changes")
	}
	lines := strings.Split(string(current), "\n")
	seen := map[string]bool{}
	for i, line := range lines {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		for k, v := range changes {
			if strings.EqualFold(f[0], k) {
				if len(f) != 2 || seen[k] {
					return p, nil, errors.New("configuration changed or ambiguous")
				}
				old, e := strconv.Atoi(strings.Trim(f[1], "\""))
				want := p.MaxClientsBefore
				if k == "sv_enforceGameBuild" {
					want = p.GameBuildBefore
				}
				if e != nil || old != want {
					return p, nil, errors.New("configuration drift")
				}
				lines[i] = fmt.Sprintf("%s %d", k, v)
				seen[k] = true
			}
		}
	}
	for _, k := range []string{"sv_maxclients", "sv_enforceGameBuild"} {
		if v := changes[k]; v != 0 && !seen[k] {
			lines = append(lines, fmt.Sprintf("%s %d", k, v))
		}
	}
	out := []byte(strings.TrimRight(strings.Join(lines, "\n"), "\n") + "\n")
	h := sha256.New()
	h.Write(current)
	h.Write([]byte{0})
	h.Write(out)
	p.ID = hex.EncodeToString(h.Sum(nil))
	return p, out, nil
}
func (s *Supervisor) PreviewStudioConfig(draft string) (StudioConfigPlan, error) {
	if !s.op.TryLock() {
		return StudioConfigPlan{}, errors.New("game maintenance busy")
	}
	defer s.op.Unlock()
	current, e := readPrivate(filepath.Join(s.config.Directory, "owner.cfg"))
	if e != nil {
		return StudioConfigPlan{}, e
	}
	p, _, e := studioConfigPatch(current, draft, s.config)
	return p, e
}
func (s *Supervisor) WithStudioConfig(ctx context.Context, loadLicense func(context.Context) ([]byte, error), draft, plan string, authorize func() bool) error {
	if authorize == nil {
		return errors.New("authorization required")
	}
	return s.withUpdateMaintenance(ctx, loadLicense, func(restart func() error) error {
		file := filepath.Join(s.config.Directory, "owner.cfg")
		old, e := readPrivate(file)
		if e != nil {
			return e
		}
		p, next, e := studioConfigPatch(old, draft, s.config)
		if e != nil || p.ID != plan || !authorize() {
			return errors.New("configuration plan changed")
		}
		if e = atomicFile(filepath.Join(s.config.Directory, ".nodeveyr-studio-config.previous"), old); e != nil {
			return e
		}
		before := s.config
		s.config.MaxClients = p.MaxClientsAfter
		s.config.GameBuild = p.GameBuildAfter
		success := false
		defer func() {
			if !success {
				s.config.MaxClients = before.MaxClients
				s.config.GameBuild = before.GameBuild
			}
		}()
		if e = restart(); e != nil {
			return e
		}
		current, e := readPrivate(file)
		if e != nil || string(current) != string(old) || !authorize() {
			return errors.New("configuration drift or expired authorization")
		}
		if e = atomicFile(file, next); e != nil {
			return e
		}
		success = true
		return nil
	}, 15*time.Second, 40*time.Second, true)
}
