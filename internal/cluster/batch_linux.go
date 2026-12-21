package cluster

import (
	"strconv"
	"strings"
	"time"
)

const maxBatches = 64

// A batch snapshots explicit membership generations, never resolves a wildcard.
type BatchTarget struct {
	Node       string `json:"node"`
	Generation uint64 `json:"generation"`
	Command    string `json:"command,omitempty"`
	State      string `json:"state"`
}
type Batch struct {
	ID             string        `json:"id"`
	Effect         string        `json:"effect"`
	Policy         string        `json:"policy,omitempty"`
	PolicyRevision uint64        `json:"policyRevision,omitempty"`
	Targets        []BatchTarget `json:"targets"`
	Created        int64         `json:"created"`
	Expires        int64         `json:"expires"`
	Cancelled      bool          `json:"cancelled"`
}

func BatchTargets(raw string) ([]string, error) {
	nodes := strings.Split(raw, ",")
	seen := map[string]bool{}
	if len(nodes) < 1 || len(nodes) > 8 {
		return nil, ErrDenied
	}
	for _, n := range nodes {
		if !validHex(n, 16) || seen[n] {
			return nil, ErrDenied
		}
		seen[n] = true
	}
	return nodes, nil
}
func findBatch(c *Control, id string) *Batch {
	for i := range c.Batches {
		if c.Batches[i].ID == id {
			return &c.Batches[i]
		}
	}
	return nil
}
func newCommandID() (string, error) {
	raw, e := randomID(16)
	if e != nil {
		return "", e
	}
	return raw[:8] + "-" + raw[8:12] + "-" + raw[12:16] + "-" + raw[16:20] + "-" + raw[20:], nil
}
func ReviewBatch(v View, nodes []string) bool {
	if v.Role != "primary" || len(nodes) < 1 || len(nodes) > 8 {
		return false
	}
	seen := map[string]bool{}
	for _, n := range nodes {
		if seen[n] {
			return false
		}
		seen[n] = true
		ok := false
		for _, m := range v.Members {
			if m.Node == n && !m.Revoked {
				ok = true
			}
		}
		if !ok {
			return false
		}
	}
	return true
}
func StartBatch(c *Control, v View, id, effect string, nodes []string, policy string, revision uint64, now time.Time) error {
	if !commandID.MatchString(id) || effect != "backup.application" && effect != "update.check" || !ReviewBatch(v, nodes) || findBatch(c, id) != nil || len(c.Batches) >= maxBatches {
		return ErrDenied
	}
	if policy != "" && (!commandID.MatchString(policy) || revision == 0) {
		return ErrDenied
	}
	b := Batch{ID: id, Effect: effect, Policy: policy, PolicyRevision: revision, Created: now.Unix(), Expires: now.Add(2 * time.Minute).Unix()}
	for _, n := range nodes {
		for _, m := range v.Members {
			if m.Node == n {
				b.Targets = append(b.Targets, BatchTarget{Node: n, Generation: m.Generation, State: "offline"})
			}
		}
	}
	c.Batches = append(c.Batches, b)
	return RetryBatch(c, v, id, now)
}
func RetryBatch(c *Control, v View, id string, now time.Time) error {
	b := findBatch(c, id)
	if v.Role != "primary" || b == nil || b.Cancelled {
		return ErrDenied
	}
	refreshBatch(c, b)
	b.Expires = now.Add(2 * time.Minute).Unix()
	for i := range b.Targets {
		t := &b.Targets[i]
		if t.State != "offline" && t.State != "busy" {
			continue
		}
		active := false
		for _, m := range v.Members {
			if m.Node == t.Node && m.Generation == t.Generation && !m.Revoked {
				active = true
			}
		}
		if !active {
			t.State = "revoked"
			continue
		}
		o := observation(*c, t.Node)
		if o == nil || now.Unix()-o.Seen > 15 || o.Seen > now.Unix() || o.Generation != t.Generation {
			t.State = "offline"
			continue
		}
		id, e := newCommandID()
		if e != nil {
			return e
		}
		q := Command{ID: id, Node: t.Node, MemberGeneration: t.Generation, Epoch: o.Snapshot.Epoch, Generation: o.Snapshot.Generation, Effect: b.Effect, Expires: b.Expires}
		if appendCommand(c, q, now) != nil {
			t.State = "busy"
			continue
		}
		t.Command = id
		t.State = "queued"
	}
	return nil
}
func refreshBatch(c *Control, b *Batch) {
	for i := range b.Targets {
		t := &b.Targets[i]
		if t.Command != "" {
			if q := findCommand(c, t.Command); q != nil {
				t.State = q.State
			}
		}
	}
}
func CancelBatch(c *Control, v View, id string, now time.Time) error {
	b := findBatch(c, id)
	if v.Role != "primary" || b == nil {
		return ErrDenied
	}
	b.Cancelled = true
	for i := range b.Targets {
		t := &b.Targets[i]
		if t.Command != "" {
			_ = CancelCommand(c, v, t.Command, now)
		} else {
			t.State = "cancelled"
		}
	}
	refreshBatch(c, b)
	return nil
}
func (s *Store) CheckBatches(now time.Time, allowed func(string, uint64) bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, e := s.load()
	if e != nil || v.Role != "primary" {
		return e
	}
	c, e := s.control(v)
	if e != nil {
		return e
	}
	old := cloneControl(c)
	changed := false
	for i := range c.Batches {
		b := &c.Batches[i]
		if !b.Cancelled && b.Policy != "" && !allowed(b.Policy, b.PolicyRevision) {
			_ = CancelBatch(&c, view(v, now), b.ID, now)
			changed = true
		}
	}
	if !changed {
		return nil
	}
	auditChanges(&c, old, now)
	c.Revision++
	return s.saveControl(c)
}
func (s *Store) StartApprovedBatch(id, effect string, nodes []string, policy string, revision uint64, now time.Time, expected string, allow func() bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, e := s.load()
	if e != nil {
		return e
	}
	c, e := s.control(v)
	if e != nil || expected == "" || ReviewFingerprint(view(v, now), nodes) != expected || allow == nil || !allow() {
		return ErrDenied
	}
	before := cloneControl(c)
	if e = StartBatch(&c, view(v, now), id, effect, nodes, policy, revision, now); e != nil {
		return e
	}
	auditChanges(&c, before, now)
	record(&c, "batch", id, "queued", now)
	c.Revision++
	return s.saveControl(c)
}

func ReviewFingerprint(v View, nodes []string) string {
	if !ReviewBatch(v, nodes) {
		return ""
	}
	var parts []string
	for _, n := range nodes {
		for _, m := range v.Members {
			if m.Node == n {
				parts = append(parts, n+":"+strconv.FormatUint(m.Generation, 10))
			}
		}
	}
	return strings.Join(parts, ",")
}
