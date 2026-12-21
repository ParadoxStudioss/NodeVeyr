package fxserver

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"math"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
)

// The optional world projection is deliberately kept out of the general
// operations stream and history journal. Only separately guarded reads expose it.
const worldMaxRows = 32
const worldTTL = 5 * time.Second
const maxEconomyChanges = 256

type WorldPosition struct {
	X      float64 `json:"x"`
	Y      float64 `json:"y"`
	Z      float64 `json:"z"`
	Bucket *int    `json:"bucket,omitempty"`
}
type WorldVehicle struct {
	Model     int64 `json:"model"`
	NetworkID int   `json:"networkId"`
	Owner     *int  `json:"owner,omitempty"`
}
type WorldItem struct {
	Name  string `json:"name"`
	Count int64  `json:"count"`
}
type WorldInventory struct {
	Items []WorldItem `json:"items,omitempty"`
	Total int         `json:"total"`
}
type WorldCharacter struct {
	Authority       string             `json:"authority"`
	Resource        string             `json:"resource"`
	ResourceSerial  uint64             `json:"resourceSerial"`
	Character       string             `json:"character"`
	CharacterSerial uint64             `json:"characterSerial"`
	DutyWritable    bool               `json:"dutyWritable"`
	Label           string             `json:"label,omitempty"`
	Job             string             `json:"job,omitempty"`
	Duty            string             `json:"duty,omitempty"`
	Inventory       *WorldInventory    `json:"inventory,omitempty"`
	Balances        map[string]float64 `json:"balances,omitempty"`
}
type WorldSample struct {
	Source    int             `json:"source"`
	Serial    uint64          `json:"serial"`
	Ping      *int            `json:"ping,omitempty"`
	Position  *WorldPosition  `json:"position,omitempty"`
	Vehicle   *WorldVehicle   `json:"vehicle,omitempty"`
	Character *WorldCharacter `json:"character,omitempty"`
}
type WorldMoneyEvent struct {
	Sequence        uint64  `json:"sequence"`
	Source          int     `json:"source"`
	Serial          uint64  `json:"serial"`
	CharacterSerial uint64  `json:"characterSerial"`
	ResourceSerial  uint64  `json:"resourceSerial"`
	Authority       string  `json:"authority"`
	Account         string  `json:"account"`
	Operation       string  `json:"operation"`
	Amount          float64 `json:"amount"`
}
type EconomyEvent struct {
	Sequence  uint64    `json:"sequence"`
	Session   string    `json:"session"`
	Character string    `json:"character"`
	Authority string    `json:"authority"`
	Account   string    `json:"account"`
	Operation string    `json:"operation"`
	Amount    float64   `json:"amount"`
	At        time.Time `json:"at"`
}
type WorldObservation struct {
	Schema           int               `json:"schema"`
	WorldEnabled     bool              `json:"worldEnabled"`
	CharacterEnabled bool              `json:"characterEnabled"`
	InventoryEnabled bool              `json:"inventoryEnabled"`
	EconomyEnabled   bool              `json:"economyEnabled"`
	VersionPinned    bool              `json:"versionPinned"`
	Total            int               `json:"total"`
	Rows             []WorldSample     `json:"rows"`
	Events           []WorldMoneyEvent `json:"events,omitempty"`
	EventDropped     int               `json:"eventDropped,omitempty"`
}
type WorldRow struct {
	Session   string          `json:"session"`
	Source    int             `json:"source"`
	Name      string          `json:"name"`
	Ping      *int            `json:"ping,omitempty"`
	Position  *WorldPosition  `json:"position,omitempty"`
	Vehicle   *WorldVehicle   `json:"vehicle,omitempty"`
	Character *WorldCharacter `json:"character,omitempty"`
}
type EconomyChange struct {
	Session   string    `json:"session"`
	Character string    `json:"character"`
	Account   string    `json:"account"`
	Before    float64   `json:"before"`
	After     float64   `json:"after"`
	At        time.Time `json:"at"`
}
type WorldSnapshot struct {
	State        string          `json:"state"`
	Bridge       BridgeStatus    `json:"bridge"`
	ObservedAt   time.Time       `json:"observedAt,omitempty"`
	Total        int             `json:"total"`
	Sampled      int             `json:"sampled"`
	Enabled      bool            `json:"enabled"`
	Pinned       bool            `json:"pinned"`
	Rows         []WorldRow      `json:"rows"`
	Changes      []EconomyChange `json:"changes,omitempty"`
	Events       []EconomyEvent  `json:"events,omitempty"`
	EventDropped int             `json:"eventDropped,omitempty"`
	Endpoint     *NetworkProbe   `json:"endpoint,omitempty"`
	Provenance   string          `json:"provenance"`
}
type worldProjection struct {
	observation     WorldObservation
	rows            []WorldRow
	at              time.Time
	changes         []EconomyChange
	events          []EconomyEvent
	previous        map[string]WorldRow
	frameworkSerial uint64
}

var itemName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.\-]{0,95}$`)

func validNumber(v, min, max float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0) && v >= min && v <= max
}
func safeText(v string, limit int) bool {
	return len(v) <= limit && !strings.ContainsFunc(v, func(r rune) bool { return unicode.IsControl(r) || unicode.In(r, unicode.Cf) })
}
func charHash(key []byte, authority, resource, id string) string {
	h := hmac.New(sha256.New, key)
	h.Write([]byte("nodeveyr / character / v1\x00" + authority + "\x00" + resource + "\x00" + id))
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}
func selectedCandidate(f *FrameworkSnapshot) *FrameworkCandidate {
	if f == nil || f.State != "detected" {
		return nil
	}
	for _, c := range f.Candidates {
		if c.ID == f.Selected && c.State == "started" {
			return &c
		}
	}
	return nil
}
func cleanCharacter(c *WorldCharacter, f *FrameworkCandidate, o *WorldObservation, key []byte) *WorldCharacter {
	if c == nil || f == nil || !o.CharacterEnabled || !o.VersionPinned || c.Authority != f.ID || c.Resource != f.Resource || c.ResourceSerial != f.Serial || f.Version == "" || c.CharacterSerial == 0 || c.CharacterSerial > 1<<53-1 || c.Character == "" || !safeText(c.Character, 160) || len(key) != 32 {
		return nil
	}
	out := *c
	out.Character = charHash(key, c.Authority, c.Resource, c.Character)
	// Labels from arbitrary adapters are optional and can contain sensitive data.
	// Do not expose them. Only an opaque character reference and job token are retained.
	out.Label = ""
	out.DutyWritable = c.DutyWritable && (c.Authority == "qbcore" || c.Authority == "qbox")
	if !itemName.MatchString(c.Job) {
		out.Job = ""
		out.DutyWritable = false
	}
	if c.Duty != "on" && c.Duty != "off" {
		out.Duty = ""
		out.DutyWritable = false
	}
	if !o.InventoryEnabled || c.Inventory == nil || c.Inventory.Total != len(c.Inventory.Items) || len(c.Inventory.Items) > 64 {
		out.Inventory = nil
	} else {
		for _, i := range c.Inventory.Items {
			if !itemName.MatchString(i.Name) || i.Count < 0 || i.Count > 1e9 {
				out.Inventory = nil
				break
			}
		}
	}
	out.Balances = nil
	if o.EconomyEnabled && len(c.Balances) > 0 && len(c.Balances) <= 5 {
		m := map[string]float64{}
		for k, v := range c.Balances {
			switch k {
			case "money", "cash", "bank", "black_money", "crypto":
				if validNumber(v, -1e12, 1e12) {
					m[k] = v
				}
			}
		}
		if len(m) > 0 {
			out.Balances = m
		}
	}
	return &out
}
func projectWorld(o *WorldObservation, f *FrameworkSnapshot, roster []PlayerSession, raw []bridgePlayer, key []byte, now time.Time, old *worldProjection) *worldProjection {
	if o == nil || o.Schema != 1 || o.Total != len(roster) || len(o.Rows) > worldMaxRows || len(o.Rows) > o.Total || len(o.Events) > 64 || o.EventDropped < 0 || o.EventDropped > 2147483647 || o.InventoryEnabled && !o.CharacterEnabled || o.EconomyEnabled && !o.CharacterEnabled {
		return nil
	}
	out := &worldProjection{observation: *o, at: now.UTC(), rows: []WorldRow{}, previous: map[string]WorldRow{}}
	out.observation.Rows = nil
	out.observation.Events = nil // raw character IDs and values never survive projection
	current := map[int]PlayerSession{}
	serials := map[int]uint64{}
	live := map[string]bool{}
	for _, p := range roster {
		current[p.Source] = p
		live[p.ID] = true
	}
	for _, p := range raw {
		serials[p.Source] = p.Serial
	}
	candidate := selectedCandidate(f)
	if candidate != nil {
		out.frameworkSerial = candidate.Serial
	}
	// Only compare adjacent, fresh samples with identical framework and character.
	// The history is explicitly observed balance deltas, not transaction evidence.
	same := old != nil && now.Sub(old.at) <= worldTTL && old.frameworkSerial == out.frameworkSerial && old.observation.EconomyEnabled && o.EconomyEnabled && o.VersionPinned
	if same {
		for _, d := range old.changes {
			if live[d.Session] && now.Sub(d.At) < 5*time.Minute {
				out.changes = append(out.changes, d)
			}
		}
	}
	seen := map[int]bool{}
	for _, r := range o.Rows {
		p, ok := current[r.Source]
		if !ok || seen[r.Source] || r.Serial != serials[r.Source] || r.Serial == 0 {
			return nil
		}
		seen[r.Source] = true
		row := WorldRow{Session: p.ID, Source: p.Source, Name: p.Name}
		if r.Ping != nil && *r.Ping >= 0 && *r.Ping <= 60000 {
			row.Ping = r.Ping
		}
		if o.WorldEnabled && r.Position != nil {
			v := r.Position
			if validNumber(v.X, -20000, 20000) && validNumber(v.Y, -20000, 20000) && validNumber(v.Z, -2000, 20000) && (v.Bucket == nil || *v.Bucket >= 0 && *v.Bucket <= 2147483647) {
				row.Position = v
			}
		}
		if o.WorldEnabled && r.Vehicle != nil {
			v := *r.Vehicle
			if v.Model >= -2147483648 && v.Model <= 4294967295 && v.NetworkID > 0 && v.NetworkID <= 2147483647 {
				if v.Owner != nil {
					if _, ok := current[*v.Owner]; !ok {
						v.Owner = nil
					}
				}
				row.Vehicle = &v
			}
		}
		row.Character = cleanCharacter(r.Character, candidate, o, key)
		if same && row.Character != nil && row.Character.Balances != nil {
			prev, ok := old.previous[row.Session]
			if ok && prev.Character != nil && prev.Character.Character == row.Character.Character && prev.Character.CharacterSerial == row.Character.CharacterSerial {
				for _, account := range []string{"money", "cash", "bank", "black_money", "crypto"} {
					before, had := prev.Character.Balances[account]
					after, has := row.Character.Balances[account]
					if had && has && before != after {
						out.changes = append(out.changes, EconomyChange{row.Session, row.Character.Character, account, before, after, now.UTC()})
					}
				}
			}
		}
		out.rows = append(out.rows, row)
		out.previous[row.Session] = row
	}
	// Retain only source-attributed events linked to a currently sampled character.
	// Exact sequence deduplication accepts out-of-order delivery due to rotation.
	knownEvents := map[uint64]bool{}
	if same {
		for _, e := range old.events {
			if live[e.Session] && now.Sub(e.At) < 5*time.Minute {
				out.events = append(out.events, e)
				knownEvents[e.Sequence] = true
			}
		}
	}
	if o.EconomyEnabled && o.VersionPinned && candidate != nil {
		for _, e := range o.Events {
			if e.Sequence == 0 || e.Sequence > 1<<53-1 || knownEvents[e.Sequence] || e.Authority != candidate.ID || e.ResourceSerial != candidate.Serial || serials[e.Source] != e.Serial || !validNumber(e.Amount, 0, 1e12) {
				continue
			}
			if e.Operation != "add" && e.Operation != "remove" && e.Operation != "set" {
				continue
			}
			switch e.Account {
			case "money", "cash", "bank", "black_money", "crypto":
			default:
				continue
			}
			player, ok := current[e.Source]
			if !ok {
				continue
			}
			r, ok := out.previous[player.ID]
			if !ok || r.Character == nil || r.Character.CharacterSerial != e.CharacterSerial || r.Character.Authority != e.Authority {
				continue
			}
			out.events = append(out.events, EconomyEvent{e.Sequence, player.ID, r.Character.Character, e.Authority, e.Account, e.Operation, e.Amount, now.UTC()})
			knownEvents[e.Sequence] = true
		}
	}
	if len(out.events) > maxEconomyChanges {
		out.events = out.events[len(out.events)-maxEconomyChanges:]
	}
	if len(out.changes) > maxEconomyChanges {
		out.changes = out.changes[len(out.changes)-maxEconomyChanges:]
	}
	return out
}

// All values remain memory-only, and no stale view is served after a lease gap.
func (s *Supervisor) World(view string) WorldSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := WorldSnapshot{State: "offline", Bridge: BridgeStatus{State: "offline"}, Rows: []WorldRow{}}
	if s.current == nil || s.snapshot.State != "running" {
		return out
	}
	b := s.current.bridge
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	out.Bridge = b.statusLocked(now)
	if out.Bridge.State != "ready" || b.world == nil || now.Sub(b.world.at) > worldTTL {
		out.State = "unavailable"
		return out
	}
	w := b.world
	out.ObservedAt = w.at
	out.Total = w.observation.Total
	out.Sampled = len(w.rows)
	out.Pinned = w.observation.VersionPinned
	out.State = "sampled"
	out.Provenance = "server-observed, rotating sample; gaps are unknown"
	switch view {
	case "map":
		out.Enabled = w.observation.WorldEnabled
	case "characters":
		out.Enabled = w.observation.CharacterEnabled
	case "inventory":
		out.Enabled = w.observation.InventoryEnabled
	case "economy":
		out.Enabled = w.observation.EconomyEnabled
	case "network":
		out.Enabled = true
	default:
		out.State = "unavailable"
		return out
	}
	if !out.Enabled {
		out.State = "disabled"
		return out
	}
	for _, r := range w.rows {
		row := WorldRow{Session: r.Session, Source: r.Source, Name: r.Name}
		switch view {
		case "map":
			row.Position = r.Position
			row.Vehicle = r.Vehicle
		case "network":
			row.Ping = r.Ping
		default:
			if r.Character != nil {
				c := *r.Character
				c.Inventory = nil
				c.Balances = nil
				if view != "characters" {
					c.DutyWritable = false
				}
				if view == "inventory" {
					c.Inventory = r.Character.Inventory
				}
				if view == "economy" {
					c.Balances = r.Character.Balances
				}
				row.Character = &c
			}
		}
		out.Rows = append(out.Rows, row)
	}
	if view == "economy" {
		out.Changes = slices.Clone(w.changes)
		out.Events = slices.Clone(w.events)
		out.EventDropped = w.observation.EventDropped
		out.Provenance = "adjacent observed balances in framework units; not transaction history; no inferred transfers"
	}
	return out
}

// Used by the signed alert adapter to distinguish current and historical player IDs.
func (s *Supervisor) FreshWorldSession(id string) bool {
	r := s.Roster()
	return r.Bridge.State == "ready" && slices.ContainsFunc(r.Sessions, func(p PlayerSession) bool { return p.ID == id })
}

func (b *runtimeBridge) worldDutyMatches(q OperationRequest, now time.Time, want string) bool {
	if b.world == nil || now.Sub(b.world.at) > worldTTL || b.statusLocked(now).State != "ready" {
		return false
	}
	return worldDutyObserved(b.world, q, want)
}

// A rotating sample may omit the already-previewed session at dispatch. The
// exact roster, selected resource and current sample (if present) must agree;
// the Lua commit independently reads the target before its native effect.
func worldDutyStillValid(w *worldProjection, f *FrameworkSnapshot, roster []PlayerSession, q OperationRequest) bool {
	if w == nil || !w.observation.CharacterEnabled || !w.observation.VersionPinned || !slices.ContainsFunc(roster, func(p PlayerSession) bool { return p.ID == q.Target }) {
		return false
	}
	c := selectedCandidate(f)
	if c == nil || c.Serial != q.ResourceSerial || (c.ID != "qbcore" && c.ID != "qbox") {
		return false
	}
	for _, r := range w.rows {
		if r.Session == q.Target {
			return worldDutyObserved(w, q, q.ExpectedDuty)
		}
	}
	return true
}
func worldDutyObserved(w *worldProjection, q OperationRequest, want string) bool {
	if w == nil {
		return false
	}
	for _, r := range w.rows {
		c := r.Character
		if r.Session == q.Target && c != nil && c.DutyWritable && c.Character == q.Character && c.CharacterSerial == q.CharacterSerial && c.ResourceSerial == q.ResourceSerial && c.Job == q.Job && c.Duty == want {
			return true
		}
	}
	return false
}

func (s *Supervisor) QueueWorldDuty(q OperationRequest, authority func(context.Context) (bool, error)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.current == nil || s.snapshot.State != "running" || q.Effect != "framework.duty" {
		return ErrGenerationChanged
	}
	return s.current.bridge.enqueueAuthorized(q, time.Now(), authority)
}
