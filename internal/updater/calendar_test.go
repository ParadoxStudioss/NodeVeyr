package updater

import (
	"testing"
	"time"
)

func at(s string) time.Time {
	t, e := time.Parse(time.RFC3339, s)
	if e != nil {
		panic(e)
	}
	return t
}
func TestNextWindow(t *testing.T) {
	cases := []struct {
		name, now, zone, want string
		h, m                  int
	}{
		{"midnight", "2026-12-15T13:00:00Z", "Europe/Prague", "2026-12-15T23:00:00Z", 0, 0},
		{"summer midnight", "2026-07-01T10:00:00Z", "Europe/Prague", "2026-07-01T22:00:00Z", 0, 0},
		{"DST gap", "2026-03-29T00:00:00Z", "Europe/Prague", "2026-03-29T01:00:00Z", 2, 30},
		{"DST fold first", "2026-10-25T00:00:00Z", "Europe/Prague", "2026-10-25T00:30:00Z", 2, 30},
		{"DST fold no repeat", "2026-10-25T00:45:00Z", "Europe/Prague", "2026-10-26T01:30:00Z", 2, 30},
		{"date skipped", "2011-12-30T09:00:00Z", "Pacific/Apia", "2011-12-30T10:00:00Z", 0, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w, e := NextWindow(at(c.now), c.zone, c.h, c.m)
			if e != nil || !w.DueAt.Equal(at(c.want)) {
				t.Fatalf("got %v %v want %v", w, e, c.want)
			}
		})
	}
	if _, e := NextWindow(time.Now(), "Local", 0, 0); e == nil {
		t.Fatal("accepted unpinned timezone")
	}
}
func TestDecision(t *testing.T) {
	now := at("2026-12-15T23:00:00Z")
	w := Window{ID: "a", Zone: "Europe/Prague", DueAt: now}
	empty, occupied := 0, 1
	for _, c := range []struct {
		name string
		n    time.Time
		last string
		p    Policy
		i    Impact
		o    Observation
		want string
	}{
		{"panel keeps game", now, "", Policy{Mode: "scheduled"}, PanelOnly, Observation{}, "eligible"},
		{"future", now.Add(-time.Second), "", Policy{Mode: "scheduled"}, PanelOnly, Observation{}, "waiting_window"},
		{"missed", now.Add(time.Hour), "", Policy{Mode: "scheduled"}, PanelOnly, Observation{}, "missed_window"},
		{"duplicate", now, "a", Policy{Mode: "scheduled"}, PanelOnly, Observation{}, "already_consumed"},
		{"unknown", now, "", Policy{Mode: "scheduled"}, GameRestart, Observation{}, "roster_unknown"},
		{"occupied", now, "", Policy{Mode: "scheduled"}, GameRestart, Observation{true, &occupied, now}, "players_connected"},
		{"empty", now, "", Policy{Mode: "scheduled"}, GameRestart, Observation{true, &empty, now}, "eligible"},
		{"stale", now, "", Policy{Mode: "scheduled"}, BridgeReload, Observation{true, &empty, now.Add(-time.Minute)}, "roster_unknown"},
		{"manual", now, "", Policy{Mode: "manual"}, PanelOnly, Observation{}, "approval_required"},
		{"provider", now, "", Policy{Mode: "scheduled"}, ProviderMaintenance, Observation{}, "provider_required"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := Decision(c.n, w, 5*time.Minute, c.last, c.p, c.i, c.o); got != c.want {
				t.Fatalf("%s != %s", got, c.want)
			}
		})
	}
}
