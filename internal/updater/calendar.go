// Package updater contains the independent update-policy primitives. It does not
// authorize downloads, activate releases, or replace the TUF trust client.
package updater

import (
	"errors"
	"fmt"
	"time"
	_ "time/tzdata"
)

// Window describes a single daily maintenance occurrence. Store the UTC instant
// and the ID together; the same wall date cannot be executed twice in a fold.
type Window struct {
	ID    string    `json:"id"`
	Zone  string    `json:"zone"`
	DueAt time.Time `json:"dueAt"`
}

// NextWindow returns the first daily occurrence strictly after now. A repeated
// wall time uses its first occurrence; a gap uses the first valid later minute.
// A skipped calendar date is not a maintenance occurrence.
func NextWindow(now time.Time, zone string, hour, minute int) (Window, error) {
	if zone == "" || zone == "Local" || hour < 0 || hour > 23 || minute < 0 || minute > 59 {
		return Window{}, errors.New("invalid maintenance policy")
	}
	loc, err := time.LoadLocation(zone)
	if err != nil {
		return Window{}, err
	}
	y, m, d := now.In(loc).Date()
	date := time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 8; i++ {
		day := date.AddDate(0, 0, i)
		dy, dm, dd := day.Date()
		// Walk actual instants, not ambiguous time.Date values in the local zone.
		// The range covers all IANA civil offsets, including date-line transitions.
		var first time.Time
		for t := day.Add(-26 * time.Hour); !t.After(day.Add(50 * time.Hour)); t = t.Add(time.Minute) {
			local := t.In(loc)
			ly, lm, ld := local.Date()
			if ly != dy || lm != dm || ld != dd {
				continue
			}
			if local.Hour()*60+local.Minute() >= hour*60+minute {
				first = t
				break
			}
		}
		if !first.IsZero() && first.After(now) {
			return Window{ID: fmt.Sprintf("%s/%04d-%02d-%02d/%02d:%02d", zone, dy, dm, dd, hour, minute), Zone: zone, DueAt: first.UTC()}, nil
		}
	}
	return Window{}, errors.New("no valid upcoming maintenance window")
}

type Impact string

const (
	PanelOnly           Impact = "panel_only"
	BridgeReload        Impact = "bridge_reload"
	GameRestart         Impact = "game_restart"
	ProviderMaintenance Impact = "provider_maintenance"
)

type Policy struct {
	Mode     string // scheduled, empty, manual, disabled
	Approved bool
}
type Observation struct {
	Ready       bool
	PlayerCount *int
	At          time.Time
}

// Decision is advisory only. The activation coordinator must separately hold
// the durable operation lock, validate trust and enforce current authorization.
// A stale or unknown roster never implies an empty game server.
func Decision(now time.Time, window Window, grace time.Duration, lastID string, policy Policy, impact Impact, obs Observation) string {
	if impact == ProviderMaintenance {
		return "provider_required"
	}
	if impact != PanelOnly && impact != BridgeReload && impact != GameRestart {
		return "invalid_impact"
	}
	if policy.Mode == "disabled" {
		return "disabled"
	}
	if policy.Mode != "scheduled" && policy.Mode != "empty" && policy.Mode != "manual" {
		return "invalid_policy"
	}
	if window.ID == "" || window.DueAt.IsZero() || grace <= 0 || grace > 24*time.Hour {
		return "invalid_window"
	}
	if lastID == window.ID {
		return "already_consumed"
	}
	if policy.Mode == "manual" && !policy.Approved {
		return "approval_required"
	}
	if policy.Mode == "scheduled" {
		if now.Before(window.DueAt) {
			return "waiting_window"
		}
		if !now.Before(window.DueAt.Add(grace)) {
			return "missed_window"
		}
	}
	if impact != PanelOnly || policy.Mode == "empty" {
		age := now.Sub(obs.At)
		if !obs.Ready || obs.PlayerCount == nil || *obs.PlayerCount < 0 || age < 0 || age > 15*time.Second {
			return "roster_unknown"
		}
		if *obs.PlayerCount != 0 {
			return "players_connected"
		}
	}
	return "eligible"
}
