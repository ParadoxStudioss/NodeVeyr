package cluster

import (
	"encoding/json"
	"errors"
	"io"
	"math"
	"nodeveyr.local/core/internal/vault"
	"os"
	"path/filepath"
	"regexp"
	"syscall"
	"time"
)

const maxControl = 4 << 20
const maxCommands = 256

var commandID = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
var personID = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

type ResourceView struct {
	Name      string `json:"name"`
	Serial    uint64 `json:"serial"`
	Protected bool   `json:"protected"`
	State     string `json:"state"`
}
type NodeSnapshot struct {
	Epoch            string         `json:"epoch"`
	Generation       uint64         `json:"generation"`
	Boot             string         `json:"boot,omitempty"`
	Runtime          string         `json:"runtime"`
	Players          *int           `json:"players,omitempty"`
	CPUUsedCores     *float64       `json:"cpuUsedCores,omitempty"`
	MemoryBytes      *uint64        `json:"memoryBytes,omitempty"`
	MemoryLimitBytes *uint64        `json:"memoryLimitBytes,omitempty"`
	MetricsAt        int64          `json:"metricsAt,omitempty"`
	Ready            bool           `json:"ready"`
	Active           string         `json:"active"`
	Candidate        string         `json:"candidate,omitempty"`
	UpdateMode       string         `json:"updateMode,omitempty"`
	UpdatePhase      string         `json:"updatePhase"`
	Resources        []ResourceView `json:"resources,omitempty"`
	Console          []string       `json:"console,omitempty"`
	ConsoleCursor    uint64         `json:"consoleCursor,omitempty"`
	ConsoleGap       bool           `json:"consoleGap,omitempty"`
}
type NodeObservation struct {
	Node       string       `json:"node"`
	Generation uint64       `json:"membershipGeneration"`
	Seen       int64        `json:"seen"`
	Snapshot   NodeSnapshot `json:"snapshot"`
}
type Command struct {
	ID               string `json:"id"`
	Node             string `json:"node"`
	MemberGeneration uint64 `json:"memberGeneration"`
	Epoch            string `json:"epoch"`
	Generation       uint64 `json:"generation"`
	Boot             string `json:"boot,omitempty"`
	Effect           string `json:"effect"`
	Target           string `json:"target,omitempty"`
	Serial           uint64 `json:"serial,omitempty"`
	Expires          int64  `json:"expires"`
	State            string `json:"state"`
	Updated          int64  `json:"updated"`
}
type SharedPolicy struct {
	ID          string   `json:"id"`
	Subject     string   `json:"subject"`
	Kind        string   `json:"kind"`
	Expires     int64    `json:"expires"`
	Permissions []string `json:"permissions,omitempty"`
}
type PolicyMapping struct {
	Subject string `json:"subject"`
	Person  string `json:"person,omitempty"`
	Staff   string `json:"staff,omitempty"`
}
type PolicyDocument struct {
	Revision uint64         `json:"revision"`
	Rules    []SharedPolicy `json:"rules"`
}
type Rollout struct {
	ID          string   `json:"id"`
	Digest      string   `json:"digest"`
	Nodes       []string `json:"nodes"`
	Generations []uint64 `json:"generations"`
	Index       int      `json:"index"`
	State       string   `json:"state"`
	Command     string   `json:"command,omitempty"`
	Updated     int64    `json:"updated"`
}
type Control struct {
	Batches      []Batch           `json:"batches,omitempty"`
	AuditCursor  uint64            `json:"auditCursor,omitempty"`
	AuditHead    string            `json:"auditHead,omitempty"`
	Audit        []AuditEvent      `json:"audit,omitempty"`
	RemoteAudit  []RemoteAudit     `json:"remoteAudit,omitempty"`
	Cluster      string            `json:"cluster"`
	Node         string            `json:"node"`
	Revision     uint64            `json:"revision"`
	Observations []NodeObservation `json:"observations"`
	Commands     []Command         `json:"commands"`
	Policy       PolicyDocument    `json:"policy"`
	Mappings     []PolicyMapping   `json:"mappings"`
	PolicyUntil  int64             `json:"policyUntil"`
	ShareConsole bool              `json:"shareConsole"`
	Rollout      *Rollout          `json:"rollout,omitempty"`
	Permit       string            `json:"permit,omitempty"`
	LastSync     int64             `json:"lastSync"`
}

func (s *Store) controlPath() string { return filepath.Join(filepath.Dir(s.path), "control.json") }
func (s *Store) control(v state) (Control, error) {
	c := Control{Cluster: v.Cluster, Node: v.Node, Revision: 1, Policy: PolicyDocument{Revision: 1}, Observations: []NodeObservation{}, Commands: []Command{}, Mappings: []PolicyMapping{}}
	fd, e := syscall.Open(s.controlPath(), syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if errors.Is(e, os.ErrNotExist) {
		return c, nil
	}
	if e != nil {
		return c, e
	}
	f := os.NewFile(uintptr(fd), s.controlPath())
	defer f.Close()
	i, e := f.Stat()
	if e != nil || !i.Mode().IsRegular() || i.Mode().Perm()&077 != 0 || i.Size() > maxControl || i.Sys().(*syscall.Stat_t).Nlink != 1 || int(i.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return c, ErrDenied
	}
	b, e := io.ReadAll(io.LimitReader(f, maxControl+1))
	if e != nil {
		return c, e
	}
	var d Control
	if strict(b, &d) != nil || d.Revision == 0 || len(d.Commands) > maxCommands || len(d.Observations) > maxMembers || len(d.Mappings) > 256 || len(d.Policy.Rules) > 256 || len(d.Audit) > maxAudit || len(d.RemoteAudit) > maxMembers || len(d.Batches) > maxBatches {
		return c, ErrDenied
	}
	if d.Cluster != v.Cluster || d.Node != v.Node {
		return c, nil
	}
	return d, nil
}
func (s *Store) saveControl(c Control) error {
	for i := range c.Batches {
		refreshBatch(&c, &c.Batches[i])
	}
	b, e := json.Marshal(c)
	if e != nil || len(b) > maxControl {
		return ErrDenied
	}
	return vault.WriteJSON(s.controlPath(), c)
}
func (s *Store) ControlView() (Control, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, e := s.load()
	if e != nil {
		return Control{}, e
	}
	return s.control(v)
}
func activeMember(v state, node string, g uint64) bool {
	for _, m := range v.Members {
		if m.Node == node && m.Generation == g && !m.Revoked {
			return true
		}
	}
	return false
}
func observation(c Control, node string) *NodeObservation {
	for i := range c.Observations {
		if c.Observations[i].Node == node {
			return &c.Observations[i]
		}
	}
	return nil
}
func findCommand(c *Control, id string) *Command {
	for i := range c.Commands {
		if c.Commands[i].ID == id {
			return &c.Commands[i]
		}
	}
	return nil
}
func terminal(s string) bool {
	return s == "confirmed" || s == "rejected" || s == "unknown" || s == "expired" || s == "dispatched" || s == "cancelled"
}
func validSnapshot(s NodeSnapshot) bool {
	if s.CPUUsedCores != nil && (math.IsNaN(*s.CPUUsedCores) || math.IsInf(*s.CPUUsedCores, 0) || *s.CPUUsedCores < 0 || *s.CPUUsedCores > 65536) || s.MetricsAt < 0 || !validHex(s.Epoch, 16) || s.Generation >= 1<<53 || len(s.Boot) > 128 || len(s.Runtime) > 32 || len(s.Active) > 100 || len(s.UpdatePhase) > 32 || len(s.UpdateMode) > 16 || len(s.Resources) > 128 || len(s.Console) > 16 || s.Candidate != "" && !validHex(s.Candidate, 32) || s.Players != nil && (*s.Players < 0 || *s.Players > 2048) {
		return false
	}
	for _, r := range s.Resources {
		if len(r.Name) > 96 || len(r.State) > 32 || r.Serial >= 1<<53 {
			return false
		}
	}
	for _, l := range s.Console {
		if len(l) > 256 {
			return false
		}
	}
	return true
}
func validCommand(q Command) bool {
	if !commandID.MatchString(q.ID) || !validHex(q.Node, 16) || !validHex(q.Epoch, 16) || q.MemberGeneration == 0 || q.Generation >= 1<<53 || len(q.Boot) > 128 {
		return false
	}
	switch q.Effect {
	case "command":
		return len(q.Target) > 0 && len(q.Target) <= 140 && q.Serial == 0
	case "start", "stop", "restart", "update.check", "backup.application":
		return q.Target == "" && q.Serial == 0
	case "resource.start", "resource.stop", "resource.restart":
		return q.Target != "" && len(q.Target) <= 96 && q.Serial > 0 && q.Boot != ""
	case "update.approve":
		return validHex(q.Target, 32) && q.Serial == 0
	default:
		return false
	}
}
func (s *Store) MutateControl(rev uint64, now time.Time, allow func() bool, fn func(*Control, View) error) (Control, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, e := s.load()
	if e != nil {
		return Control{}, e
	}
	c, e := s.control(v)
	if e != nil || c.Revision != rev || allow == nil || !allow() || now.Unix() < v.LastTime {
		return Control{}, ErrDenied
	}
	before := cloneControl(c)
	if e = fn(&c, view(v, now)); e != nil {
		return Control{}, e
	}
	auditChanges(&c, before, now)
	record(&c, "owner_change", c.Node, "committed", now)
	c.Revision++
	return c, s.saveControl(c)
}
func appendCommand(c *Control, q Command, now time.Time) error {
	if !validCommand(q) || findCommand(c, q.ID) != nil || q.Expires <= now.Unix() || q.Expires > now.Add(10*time.Minute).Unix() {
		return ErrDenied
	}
	for _, old := range c.Commands {
		if old.Node == q.Node && !terminal(old.State) {
			return ErrDenied
		}
	}
	if len(c.Commands) >= maxCommands {
		return ErrDenied
	}
	q.State = "queued"
	q.Updated = now.Unix()
	c.Commands = append(c.Commands, q)
	return nil
}
func Queue(c *Control, v View, q Command, now time.Time) error {
	if v.Role != "primary" {
		return ErrDenied
	}
	o := observation(*c, q.Node)
	if o == nil || now.Unix()-o.Seen > 15 || o.Seen > now.Unix() || o.Generation != q.MemberGeneration || o.Snapshot.Epoch != q.Epoch || o.Snapshot.Generation != q.Generation {
		return ErrDenied
	}
	found := false
	for _, m := range v.Members {
		if m.Node == q.Node && m.Generation == q.MemberGeneration && !m.Revoked {
			found = true
		}
	}
	if !found {
		return ErrDenied
	}
	if q.Effect == "update.approve" {
		return ErrDenied
	}
	return appendCommand(c, q, now)
}
func SetPolicy(c *Control, v View, rules []SharedPolicy, now time.Time) error {
	if v.Role != "primary" || len(rules) > 256 {
		return ErrDenied
	}
	seen := map[string]bool{}
	for _, r := range rules {
		if !validHex(r.ID, 16) || !validHex(r.Subject, 16) || (r.Kind != "ban" && r.Kind != "allow" && r.Kind != "staff") || r.Expires <= now.Unix() || r.Expires > now.Add(30*24*time.Hour).Unix() || seen[r.ID] {
			return ErrDenied
		}
		if r.Kind == "staff" {
			if len(r.Permissions) > 8 {
				return ErrDenied
			}
			perm := map[string]bool{}
			for _, p := range r.Permissions {
				if !staffPermission(p) || perm[p] {
					return ErrDenied
				}
				perm[p] = true
			}
		} else if len(r.Permissions) != 0 {
			return ErrDenied
		}
		seen[r.ID] = true
	}
	c.Policy = PolicyDocument{Revision: c.Policy.Revision + 1, Rules: rules}
	return nil
}
func SetMappings(c *Control, v View, m []PolicyMapping) error {
	if v.Role != "member" || len(m) > 256 {
		return ErrDenied
	}
	a, b := map[string]bool{}, map[string]bool{}
	for _, x := range m {
		target := x.Person
		if x.Staff != "" {
			target = x.Staff
		}
		if !validHex(x.Subject, 16) || a[x.Subject] || b[target] || !((x.Staff == "" && personID.MatchString(x.Person)) || (x.Person == "" && commandID.MatchString(x.Staff))) {
			return ErrDenied
		}
		a[x.Subject] = true
		b[target] = true
	}
	c.Mappings = m
	return nil
}

// Shared bans are a deny-only overlay; shared allow evidence never overrides local bans/allowlist.
func (s *Store) SharedDeny(person string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, e := s.load()
	if e != nil || v.Role != "member" {
		return false
	}
	c, e := s.control(v)
	if e != nil || now.Unix() >= c.PolicyUntil || now.Unix() < c.LastSync {
		return false
	}
	for _, m := range c.Mappings {
		if m.Person == person {
			for _, r := range c.Policy.Rules {
				if r.Subject == m.Subject && r.Kind == "ban" && r.Expires > now.Unix() {
					return true
				}
			}
		}
	}
	return false
}
func (s *Store) Begin(id string, now time.Time, allow func() bool) (Command, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, e := s.load()
	if e != nil || v.Role != "member" || v.PendingPrivate != "" {
		return Command{}, ErrDenied
	}
	c, e := s.control(v)
	if e != nil || now.Unix()-c.LastSync > 15 || now.Unix() < c.LastSync || allow == nil || !allow() {
		return Command{}, ErrDenied
	}
	q := findCommand(&c, id)
	if q == nil || q.State != "accepted" || q.Expires <= now.Unix() || !memberCommandValid(v, *q, now) {
		return Command{}, ErrDenied
	}
	q.State = "executing"
	q.Updated = now.Unix()
	record(&c, "command", q.ID, q.State, now)
	c.Revision++
	return *q, s.saveControl(c)
}
func (s *Store) Finish(id, result string, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, e := s.load()
	if e != nil {
		return e
	}
	c, e := s.control(v)
	if e != nil {
		return e
	}
	q := findCommand(&c, id)
	if q == nil || q.State != "executing" || !terminal(result) {
		return ErrDenied
	}
	q.State = result
	q.Updated = now.Unix()
	record(&c, "command", q.ID, q.State, now)
	c.Revision++
	return s.saveControl(c)
}
func (s *Store) RecoverControl(now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, e := s.load()
	if e != nil {
		return e
	}
	c, e := s.control(v)
	if e != nil {
		return e
	}
	for i := range c.Commands {
		if c.Commands[i].State == "executing" {
			c.Commands[i].State = "unknown"
			c.Commands[i].Updated = now.Unix()
		}
	}
	c.LastSync = 0
	c.PolicyUntil = 0
	c.Revision++
	return s.saveControl(c)
}
func StartRollout(c *Control, v View, id, digest string, nodes []string, now time.Time) error {
	if v.Role != "primary" || !commandID.MatchString(id) || !validHex(digest, 32) || len(nodes) < 2 || len(nodes) > maxMembers || c.Rollout != nil && c.Rollout.State != "complete" && c.Rollout.State != "cancelled" {
		return ErrDenied
	}
	seen := map[string]bool{}
	generations := []uint64{}
	for _, n := range nodes {
		o := observation(*c, n)
		if seen[n] || o == nil || now.Unix()-o.Seen > 15 || o.Seen > now.Unix() || !o.Snapshot.Ready || o.Snapshot.UpdateMode != "manual" || o.Snapshot.Candidate != digest {
			return ErrDenied
		}
		active := false
		for _, m := range v.Members {
			if m.Node == n && !m.Revoked && m.Generation == o.Generation {
				active = true
			}
		}
		if !active {
			return ErrDenied
		}
		generations = append(generations, o.Generation)
		seen[n] = true
	}
	c.Rollout = &Rollout{ID: id, Digest: digest, Nodes: nodes, Generations: generations, State: "running", Updated: now.Unix()}
	advanceRollout(c, v, now)
	return nil
}
func advanceRollout(c *Control, v View, now time.Time) {
	r := c.Rollout
	if r == nil || r.State != "running" {
		return
	}
	if r.Index >= len(r.Nodes) {
		r.State = "complete"
		return
	}
	if len(r.Generations) != len(r.Nodes) {
		r.State = "paused"
		return
	}
	for idx, n := range r.Nodes {
		o := observation(*c, n)
		active := false
		for _, m := range v.Members {
			if m.Node == n && !m.Revoked && m.Generation == r.Generations[idx] {
				active = true
			}
		}
		if !active || o == nil || o.Generation != r.Generations[idx] || o.Seen > now.Unix() || now.Unix()-o.Seen > 15 {
			r.State = "paused"
			return
		}
	}
	o := observation(*c, r.Nodes[r.Index])
	if r.Command != "" {
		q := findCommand(c, r.Command)
		if q == nil || q.State == "unknown" || q.State == "rejected" || q.State == "expired" || q.State == "cancelled" || o.Snapshot.UpdatePhase == "ROLLED_BACK" || o.Snapshot.UpdatePhase == "QUARANTINED" {
			r.State = "paused"
			return
		}
		if q.State != "confirmed" || o.Snapshot.Active != r.Digest || !o.Snapshot.Ready {
			if q.Expires <= now.Unix() {
				r.State = "paused"
			}
			return
		}
		r.Index++
		r.Command = ""
		r.Updated = now.Unix()
		if r.Index >= len(r.Nodes) {
			r.State = "complete"
			return
		}
		o = observation(*c, r.Nodes[r.Index])
	}
	if o.Snapshot.Candidate != r.Digest || o.Snapshot.UpdateMode != "manual" || !o.Snapshot.Ready {
		r.State = "paused"
		return
	}
	raw, e := randomID(16)
	if e != nil {
		r.State = "paused"
		return
	}
	id := raw[:8] + "-" + raw[8:12] + "-" + raw[12:16] + "-" + raw[16:20] + "-" + raw[20:]
	q := Command{ID: id, Node: o.Node, MemberGeneration: o.Generation, Epoch: o.Snapshot.Epoch, Generation: o.Snapshot.Generation, Effect: "update.approve", Target: r.Digest, Expires: now.Add(10 * time.Minute).Unix()}
	if appendCommand(c, q, now) != nil {
		r.State = "paused"
		return
	}
	r.Command = id
	r.Updated = now.Unix()
}

// Fresh is checked after domain admission and immediately before dispatch.
func (s *Store) Fresh(id string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, e := s.load()
	if e != nil || v.Role != "member" || v.PendingPrivate != "" {
		return false
	}
	c, e := s.control(v)
	if e != nil || now.Unix()-c.LastSync > 15 || now.Unix() < c.LastSync {
		return false
	}
	q := findCommand(&c, id)
	return q != nil && q.State == "executing" && q.Expires > now.Unix() && memberCommandValid(v, *q, now)
}
func (s *Store) SharedDecision(person string, now time.Time) (ban, allow bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, e := s.load()
	if e != nil || v.Role != "member" {
		return
	}
	c, e := s.control(v)
	if e != nil || now.Unix() >= c.PolicyUntil || now.Unix() < c.LastSync {
		return
	}
	for _, m := range c.Mappings {
		if m.Person == person {
			for _, r := range c.Policy.Rules {
				if r.Subject == m.Subject && r.Expires > now.Unix() {
					ban = ban || r.Kind == "ban"
					allow = allow || r.Kind == "allow"
				}
			}
		}
	}
	return ban, allow && !ban
}
func CancelCommand(c *Control, v View, id string, now time.Time) error {
	if v.Role != "primary" {
		return ErrDenied
	}
	q := findCommand(c, id)
	if q == nil || q.State != "queued" && q.State != "offered" && q.State != "accepted" {
		return ErrDenied
	}
	if q.State == "queued" {
		q.State = "cancelled"
	} else {
		q.State = "cancel_requested"
	}
	q.Updated = now.Unix()
	return nil
}
func PauseRollout(c *Control, v View, now time.Time) error {
	if v.Role != "primary" || c.Rollout == nil || c.Rollout.State != "running" && c.Rollout.State != "paused" {
		return ErrDenied
	}
	c.Rollout.State = "cancelled"
	if q := findCommand(c, c.Rollout.Command); q != nil && (q.State == "queued" || q.State == "offered" || q.State == "accepted") {
		if q.State == "queued" {
			q.State = "cancelled"
		} else {
			q.State = "cancel_requested"
		}
		q.Updated = now.Unix()
	}
	return nil
}

// Hold prevents new activation permits without pretending an in-flight effect was cancelled.
func HoldRollout(c *Control, v View, now time.Time) error {
	if v.Role != "primary" || c.Rollout == nil || c.Rollout.State != "running" {
		return ErrDenied
	}
	c.Rollout.State = "paused"
	c.Rollout.Updated = now.Unix()
	return nil
}
func ResumeRollout(c *Control, v View, now time.Time) error {
	if v.Role != "primary" || c.Rollout == nil || c.Rollout.State != "paused" {
		return ErrDenied
	}
	c.Rollout.State = "running"
	advanceRollout(c, v, now)
	if c.Rollout.State == "paused" {
		return ErrDenied
	}
	return nil
}

// Primary will send an exact, short-lived activation permit only for its
// current rollout member. Local updater checks it independently at activation.
func (s *Store) RolloutPermit(digest string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, e := s.load()
	if e != nil {
		return false
	}
	if v.Role != "member" {
		return true
	}
	c, e := s.control(v)
	if e != nil {
		return false
	}
	for i := len(c.Commands) - 1; i >= 0; i-- {
		q := c.Commands[i]
		if q.Effect == "update.approve" && q.Target == digest {
			return (q.State == "executing" || q.State == "confirmed") && memberCommandValid(v, q, now) && c.LastSync <= now.Unix() && now.Unix()-c.LastSync <= 15 && c.Permit == q.ID && q.Expires > now.Unix()
		}
	}
	return true
}

func sameCommand(a, b Command) bool {
	a.State = ""
	b.State = ""
	a.Updated = 0
	b.Updated = 0
	return a == b
}
func (s *Store) Sweep(now time.Time) error {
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
	before, _ := json.Marshal(c)
	for i := range c.Commands {
		q := &c.Commands[i]
		if !terminal(q.State) && (q.Expires <= now.Unix() || !activeMember(v, q.Node, q.MemberGeneration)) {
			if q.State == "queued" {
				q.State = "expired"
			} else {
				q.State = "unknown"
			}
			q.Updated = now.Unix()
		}
	}
	advanceRollout(&c, view(v, now), now)
	after, _ := json.Marshal(c)
	if string(before) == string(after) {
		return nil
	}
	auditChanges(&c, old, now)
	c.Revision++
	return s.saveControl(c)
}

func staffPermission(p string) bool {
	switch p {
	case "profiles.read", "profiles.note", "moderation.propose", "moderation.approve", "watch.manage", "affairs.review", "duty.manage", "community.review":
		return true
	}
	return false
}

func cloneControl(c Control) Control {
	b, _ := json.Marshal(c)
	var out Control
	_ = json.Unmarshal(b, &out)
	return out
}

func memberCommandValid(v state, q Command, now time.Time) bool {
	c, e := Verify(v.Membership, v.PrimaryKey, now)
	return e == nil && c.Kind == "membership" && c.Node == v.Node && c.Cluster == v.Cluster && c.Audience == v.Origin && c.Key == pub(v) && c.Generation == q.MemberGeneration && q.Node == v.Node
}
