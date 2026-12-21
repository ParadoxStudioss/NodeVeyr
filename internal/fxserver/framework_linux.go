package fxserver

import (
	"regexp"
	"time"
)

// FrameworkDiscovery is a versioned, non-sensitive observation. It is not a
// certification or an assertion that any framework export can be invoked.
type FrameworkDiscovery struct {
	Schema         int               `json:"schema"`
	Selection      string            `json:"selection"`
	Versions       map[string]string `json:"versions,omitempty"`
	CustomResource string            `json:"customResource,omitempty"`
}

type FrameworkCandidate struct {
	ID       string `json:"id"`
	Resource string `json:"resource"`
	Serial   uint64 `json:"serial"`
	State    string `json:"state"`
	Version  string `json:"version,omitempty"`
}

type FrameworkSnapshot struct {
	Schema     int                  `json:"schema"`
	State      string               `json:"state"`
	Selection  string               `json:"selection"`
	Selected   string               `json:"selected,omitempty"`
	Candidates []FrameworkCandidate `json:"candidates"`
	ObservedAt time.Time            `json:"observedAt"`
}

var frameworkResources = []struct{ id, resource string }{
	{"esx", "es_extended"}, {"qbcore", "qb-core"}, {"qbox", "qbx_core"},
}
var frameworkVersion = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+\-]{0,63}$`)

// deriveFramework trusts only the resource inventory from the same accepted
// poll. Unknown protocol versions or malformed metadata disable this projection
// without invalidating the independent vanilla runtime observation.
func deriveFramework(observation *FrameworkDiscovery, resources []Resource, now time.Time) *FrameworkSnapshot {
	if observation == nil || observation.Schema != 1 || len(observation.Versions) > len(frameworkResources)+1 {
		return nil
	}
	s := &FrameworkSnapshot{Schema: 1, Selection: observation.Selection, State: "not_ready", Candidates: []FrameworkCandidate{}, ObservedAt: now.UTC()}
	known := map[string]bool{"auto": true, "standalone": true}
	resourcesList := append([]struct{ id, resource string }{}, frameworkResources...)
	if observation.Selection == "custom" && resourceName.MatchString(observation.CustomResource) && !protectedResources[observation.CustomResource] {
		for _, f := range resourcesList {
			if f.resource == observation.CustomResource {
				return nil
			}
		}
		resourcesList = append(resourcesList, struct{ id, resource string }{"custom", observation.CustomResource})
	} else if observation.CustomResource != "" {
		return nil
	}
	for _, f := range resourcesList {
		known[f.id] = true
	}
	if !known[s.Selection] {
		s.Selection = "invalid"
		s.State = "invalid_selection"
		return s
	}
	for id, v := range observation.Versions {
		if !known[id] || id == "auto" || id == "standalone" || !frameworkVersion.MatchString(v) {
			return nil
		}
	}
	started := 0
	present := 0
	for _, f := range resourcesList {
		for _, r := range resources {
			if r.Name != f.resource {
				continue
			}
			present++
			c := FrameworkCandidate{ID: f.id, Resource: f.resource, Serial: r.Serial, State: r.State, Version: observation.Versions[f.id]}
			s.Candidates = append(s.Candidates, c)
			if r.State == "started" {
				started++
				if s.Selection == "auto" || s.Selection == f.id {
					s.Selected = f.id
				}
			}
		}
	}
	switch s.Selection {
	case "standalone":
		s.State = "standalone"
		s.Selected = "standalone"
	case "auto":
		switch {
		case started > 1:
			s.State = "ambiguous"
			s.Selected = ""
		case started == 1:
			s.State = "detected"
		case present == 0:
			s.State = "standalone"
			s.Selected = "standalone"
		default:
			s.State = "not_ready"
		}
	default:
		if s.Selected != "" {
			s.State = "detected"
		}
	}
	return s
}

// Only these non-secret, non-replicated local settings can enter the generated launch file.
func validFrameworkSetting(key, value string) bool {
	switch key {
	case "nodeveyr_framework":
		switch value {
		case "auto", "standalone", "esx", "qbcore", "qbox", "custom":
			return true
		}
	case "nodeveyr_adapter_version", "nodeveyr_medical_version", "nodeveyr_weather_version":
		return frameworkVersion.MatchString(value)
	case "nodeveyr_adapter_resource":
		return resourceName.MatchString(value) && !protectedResources[value]
	case "nodeveyr_weather_authority":
		return value == "off" || value == "standalone" || value == "qb-weathersync"
	case "nodeveyr_revive_write", "nodeveyr_world_read", "nodeveyr_character_read", "nodeveyr_inventory_read", "nodeveyr_economy_read", "nodeveyr_duty_write":
		return value == "0" || value == "1"
	}
	return false
}
