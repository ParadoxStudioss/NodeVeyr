package intelligence

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"nodeveyr.local/core/internal/vault"
)

const MaxPolicies = 16
const MaxRuns = 128
const ApprovalLifetime = 2 * time.Minute
const PendingLifetime = 24 * time.Hour
const maxAttempts = 3

type Policy struct {
	ID          string    `json:"id"`
	Revision    uint64    `json:"revision"`
	Workflow    Workflow  `json:"workflow"`
	Digest      string    `json:"digest"`
	Enabled     bool      `json:"enabled"`
	Updated     time.Time `json:"updated"`
	LastSlot    int64     `json:"lastSlot"`
	LastAnchor  time.Time `json:"lastAnchor"`
	LastTrigger time.Time `json:"lastTrigger"`
	Day         string    `json:"day"`
	Count       int       `json:"count"`
}
type StepReceipt struct {
	Node         string    `json:"node"`
	Action       Action    `json:"action"`
	State        string    `json:"state"`
	OperationID  string    `json:"operationId,omitempty"`
	Attempts     int       `json:"attempts"`
	DispatchedAt time.Time `json:"dispatchedAt,omitempty"`
	FinishedAt   time.Time `json:"finishedAt,omitempty"`
	NextAttempt  time.Time `json:"nextAttempt,omitempty"`
	Result       string    `json:"result,omitempty"`
	Reference    string    `json:"reference,omitempty"`
}
type Run struct {
	ID             string        `json:"id"`
	Revision       uint64        `json:"revision"`
	PolicyID       string        `json:"policyId"`
	PolicyRevision uint64        `json:"policyRevision"`
	Name           string        `json:"name"`
	Trigger        string        `json:"trigger"`
	Created        time.Time     `json:"created"`
	Finished       time.Time     `json:"finished,omitempty"`
	State          string        `json:"state"`
	Preview        Preview       `json:"preview"`
	Steps          []StepReceipt `json:"steps"`
	ApprovalID     string        `json:"approvalId,omitempty"`
	ApprovalUntil  time.Time     `json:"approvalUntil,omitempty"`
	Reason         string        `json:"reason,omitempty"`
}
type AutomationState struct {
	Revision   uint64    `json:"revision"`
	Paused     bool      `json:"paused"`
	Policies   []Policy  `json:"policies"`
	Runs       []Run     `json:"runs"`
	LastTick   time.Time `json:"lastTick"`
	Suppressed uint64    `json:"suppressed"`
}
type AutomationStore struct {
	mu   sync.Mutex
	path string
}

func OpenAutomationStore(s *Store) (*AutomationStore, error) {
	if s == nil {
		return nil, ErrState
	}
	a := &AutomationStore{path: filepath.Join(filepath.Dir(s.path), "automation.json")}
	if _, e := a.load(); e != nil {
		return nil, e
	}
	return a, nil
}
func (a *AutomationStore) load() (AutomationState, error) {
	v := AutomationState{Revision: 1, Paused: true, Policies: []Policy{}, Runs: []Run{}}
	fd, e := syscall.Open(a.path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if errors.Is(e, os.ErrNotExist) {
		return v, nil
	}
	if e != nil {
		return AutomationState{}, ErrState
	}
	f := os.NewFile(uintptr(fd), a.path)
	defer f.Close()
	i, e := f.Stat()
	if e != nil || !i.Mode().IsRegular() || i.Mode().Perm()&077 != 0 || i.Size() > 2<<20 || i.Sys().(*syscall.Stat_t).Nlink != 1 || int(i.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return AutomationState{}, ErrState
	}
	d := json.NewDecoder(io.LimitReader(f, 2<<20))
	d.DisallowUnknownFields()
	var extra any
	if d.Decode(&v) != nil || d.Decode(&extra) != io.EOF || v.Revision < 1 || v.Revision > 1<<53-2 || len(v.Policies) > MaxPolicies || len(v.Runs) > MaxRuns {
		return AutomationState{}, ErrState
	}
	seen := map[string]bool{}
	for _, p := range v.Policies {
		dig, e := Compile(p.Workflow)
		if e != nil || dig != p.Digest || !vault.ValidID(p.ID) || seen[p.ID] || p.Revision == 0 || p.Revision >= 1<<53 || p.Count < 0 || p.Count > 24 {
			return AutomationState{}, ErrState
		}
		seen[p.ID] = true
	}
	clear(seen)
	for _, r := range v.Runs {
		if !vault.ValidID(r.ID) || !vault.ValidID(r.PolicyID) || seen[r.ID] || r.Revision == 0 || r.Revision >= 1<<53 || len(r.Steps) > 4 || len(r.Preview.Steps) > 4 || !shaID.MatchString(r.Preview.GraphDigest) {
			return AutomationState{}, ErrState
		}
		seen[r.ID] = true
		for _, s := range r.Steps {
			if !workflowID.MatchString(s.Node) || !s.Action.valid() || s.Attempts < 0 || s.Attempts > maxAttempts || (s.OperationID != "" && !vault.ValidID(s.OperationID)) {
				return AutomationState{}, ErrState
			}
		}
	}
	return v, nil
}
func (a *AutomationStore) Read() (AutomationState, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.load()
}
func (a *AutomationStore) change(f func(*AutomationState) (bool, error)) (AutomationState, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	v, e := a.load()
	if e != nil {
		return v, e
	}
	changed, e := f(&v)
	if e != nil {
		return v, e
	}
	if changed {
		if e = vault.WriteJSON(a.path, v); e != nil {
			return AutomationState{}, e
		}
	}
	return v, nil
}
func findPolicy(v *AutomationState, id string) *Policy {
	for i := range v.Policies {
		if v.Policies[i].ID == id {
			return &v.Policies[i]
		}
	}
	return nil
}
func findRun(v *AutomationState, id string) *Run {
	for i := range v.Runs {
		if v.Runs[i].ID == id {
			return &v.Runs[i]
		}
	}
	return nil
}
func terminal(state string) bool {
	switch state {
	case "pending_approval", "approved", "running":
		return false
	}
	return true
}
func anchor(r Report, rule string) time.Time {
	var at time.Time
	for _, f := range r.Findings {
		if f.Rule == rule {
			for _, p := range f.Evidence {
				if p.At.After(at) {
					at = p.At
				}
			}
		}
	}
	return at
}
func slot(w Workflow, now time.Time) int64 {
	if w.Trigger.Kind != "interval" {
		return 0
	}
	return now.Unix() / int64(w.Trigger.IntervalMinutes*60)
}
func baseline(p *Policy, now time.Time, r Report) {
	p.LastSlot = slot(p.Workflow, now)
	p.LastAnchor = anchor(r, p.Workflow.Trigger.Rule)
	p.Updated = now.UTC()
}
func closeRun(r *Run, state, reason string, now time.Time) {
	r.State = state
	r.Reason = reason
	r.Finished = now.UTC()
	r.Revision++
	for i := range r.Steps {
		if r.Steps[i].State == "pending" || r.Steps[i].State == "retry_wait" {
			r.Steps[i].State = "skipped"
			r.Steps[i].FinishedAt = now.UTC()
		}
	}
}
func cancelPending(v *AutomationState, id, reason string, now time.Time) {
	for i := range v.Runs {
		r := &v.Runs[i]
		if (id == "" || r.PolicyID == id) && (r.State == "pending_approval" || r.State == "approved") {
			closeRun(r, "revoked", reason, now)
		}
	}
}
func (a *AutomationStore) Save(revision uint64, id string, w Workflow, enabled bool, now time.Time, r Report, authorize func() bool) (AutomationState, error) {
	dig, e := Compile(w)
	if e != nil {
		return AutomationState{}, e
	}
	return a.change(func(v *AutomationState) (bool, error) {
		if revision != v.Revision || !authorize() {
			return false, ErrRevision
		}
		p := findPolicy(v, id)
		if id == "" {
			if len(v.Policies) >= MaxPolicies {
				return false, ErrState
			}
			v.Policies = append(v.Policies, Policy{ID: vault.NewID(), Revision: 1})
			p = &v.Policies[len(v.Policies)-1]
		} else {
			if p == nil {
				return false, ErrState
			}
			p.Revision++
			cancelPending(v, id, "workflow_changed", now)
		}
		p.Workflow = w
		p.Digest = dig
		p.Enabled = enabled
		baseline(p, now, r)
		v.Revision++
		return true, nil
	})
}
func (a *AutomationStore) Revoke(id string, now time.Time, authorize func() bool) (AutomationState, error) {
	return a.change(func(v *AutomationState) (bool, error) {
		if !authorize() {
			return false, ErrState
		}
		p := findPolicy(v, id)
		if p == nil {
			return false, ErrState
		}
		p.Enabled = false
		p.Revision++
		p.Updated = now.UTC()
		cancelPending(v, id, "workflow_revoked", now)
		v.Revision++
		return true, nil
	})
}
func (a *AutomationStore) Pause(now time.Time, authorize func() bool) (AutomationState, error) {
	return a.change(func(v *AutomationState) (bool, error) {
		if !authorize() {
			return false, ErrState
		}
		v.Paused = true
		for i := range v.Policies {
			v.Policies[i].Revision++
		}
		cancelPending(v, "", "automation_paused", now)
		v.Revision++
		return true, nil
	})
}
func (a *AutomationStore) Resume(revision uint64, now time.Time, r Report, authorize func() bool) (AutomationState, error) {
	return a.change(func(v *AutomationState) (bool, error) {
		if v.Revision != revision || !authorize() {
			return false, ErrRevision
		}
		if !v.Paused || now.Before(v.LastTick) {
			return false, ErrState
		}
		v.Paused = false
		for i := range v.Policies {
			baseline(&v.Policies[i], now, r)
		}
		v.LastTick = now.UTC()
		v.Revision++
		return true, nil
	})
}
func reserveRun(v *AutomationState) bool {
	if len(v.Runs) < MaxRuns {
		return true
	}
	for i, r := range v.Runs {
		if terminal(r.State) {
			v.Runs = append(v.Runs[:i], v.Runs[i+1:]...)
			return true
		}
	}
	return false
}

// Tick uses only local, committed diagnostic evidence and UTC slots. It never
// dispatches a mutating action. Pure local alerts are durably committed here;
// other paths create a reviewable run requiring current owner authorization.
func (a *AutomationStore) Tick(now time.Time, r Report, inspect func(Action) (bool, string)) (AutomationState, error) {
	// Domain read models may take their own locks. Never inspect them while
	// holding the automation journal lock: Studio commit takes the reverse
	// order when it rechecks the run's authorization.
	type availability struct {
		ok     bool
		reason string
	}
	checked := map[Action]availability{}
	if inspect != nil {
		state, err := a.Read()
		if err != nil {
			return state, err
		}
		if state.Paused {
			return state, nil
		}
		for _, p := range state.Policies {
			if p.Enabled {
				for _, n := range p.Workflow.Nodes {
					if n.Action != nil && n.Action.Kind != "alert.local" {
						if _, exists := checked[*n.Action]; !exists {
							ok, reason := inspect(*n.Action)
							checked[*n.Action] = availability{ok, reason}
						}
					}
				}
			}
		}
		inspect = func(action Action) (bool, string) {
			v, ok := checked[action]
			if !ok {
				return false, "Domain preview changed; refresh required"
			}
			return v.ok, v.reason
		}
	}
	return a.change(func(v *AutomationState) (bool, error) {
		if v.Paused || now.Before(v.LastTick) {
			return false, nil
		}
		changed := false
		for i := range v.Runs {
			p := &v.Runs[i]
			if p.State == "pending_approval" && now.Sub(p.Created) >= PendingLifetime {
				closeRun(p, "expired", "review_window_expired", now)
				changed = true
			}
		}
		for i := range v.Policies {
			p := &v.Policies[i]
			if !p.Enabled {
				continue
			}
			due := false
			source := ""
			if p.Workflow.Trigger.Kind == "interval" {
				s := slot(p.Workflow, now)
				if s > p.LastSlot {
					p.LastSlot = s
					due = true
					source = "utc_interval"
				}
			} else {
				at := anchor(r, p.Workflow.Trigger.Rule)
				if !at.IsZero() && at.After(p.LastAnchor) && !at.After(now) {
					p.LastAnchor = at
					due = true
					source = "diagnostic_finding"
				}
			}
			if !due {
				continue
			}
			changed = true
			day := now.UTC().Format("2006-01-02")
			if p.Day > day {
				v.Suppressed++
				continue
			}
			if p.Day != day {
				p.Day = day
				p.Count = 0
			}
			if p.Count >= p.Workflow.DailyBudget || (!p.LastTrigger.IsZero() && now.Sub(p.LastTrigger) < time.Duration(p.Workflow.CooldownSeconds)*time.Second) {
				v.Suppressed++
				continue
			}
			preview, e := PreviewGraph(p.Workflow, r, inspect)
			if e != nil || len(preview.Steps) == 0 || preview.State == "insufficient_evidence" || preview.State == "trigger_not_observed" {
				v.Suppressed++
				continue
			}
			if !reserveRun(v) {
				v.Suppressed++
				continue
			}
			p.Count++
			p.LastTrigger = now.UTC()
			run := Run{ID: vault.NewID(), Revision: 1, PolicyID: p.ID, PolicyRevision: p.Revision, Name: p.Workflow.Name, Trigger: source, Created: now.UTC(), State: "pending_approval", Preview: preview, Steps: []StepReceipt{}}
			localOnly := preview.State == "preview_ready"
			for _, s := range preview.Steps {
				if s.ApprovalRequired {
					localOnly = false
				}
				run.Steps = append(run.Steps, StepReceipt{Node: s.Node, Action: s.Action, State: "pending"})
			}
			if localOnly {
				for i := range run.Steps {
					run.Steps[i].State = "confirmed"
					run.Steps[i].Result = "local_alert_recorded"
					run.Steps[i].FinishedAt = now.UTC()
				}
				run.State = "completed"
				run.Finished = now.UTC()
			}
			v.Runs = append(v.Runs, run)
		}
		if changed || v.LastTick.IsZero() || now.Sub(v.LastTick) >= time.Minute {
			v.LastTick = now.UTC()
			return true, nil
		}
		return false, nil
	})
}
func (a *AutomationStore) RunPolicy(id string) (Run, Policy, error) {
	v, e := a.Read()
	if e != nil {
		return Run{}, Policy{}, e
	}
	r := findRun(&v, id)
	if r == nil {
		return Run{}, Policy{}, ErrState
	}
	p := findPolicy(&v, r.PolicyID)
	if p == nil || !p.Enabled || p.Revision != r.PolicyRevision || p.Digest != r.Preview.GraphDigest {
		return *r, Policy{}, ErrRevision
	}
	return *r, *p, nil
}
func (a *AutomationStore) Approve(id string, revision uint64, preview Preview, approvalID string, now time.Time, authorize func() bool) (Run, error) {
	var result Run
	_, e := a.change(func(v *AutomationState) (bool, error) {
		r := findRun(v, id)
		if v.Paused || r == nil || r.State != "pending_approval" || r.Revision != revision || now.Sub(r.Created) >= PendingLifetime || now.Before(r.Created) || !vault.ValidID(approvalID) || !authorize() {
			return false, ErrRevision
		}
		for _, other := range v.Runs {
			if other.State == "approved" || other.State == "running" || other.ApprovalID == approvalID {
				return false, ErrState
			}
		}
		p := findPolicy(v, r.PolicyID)
		if p == nil || !p.Enabled || p.Revision != r.PolicyRevision || p.Digest != preview.GraphDigest || preview.State != "preview_ready" || len(preview.Steps) == 0 || !shaID.MatchString(preview.PlanDigest) {
			return false, ErrRevision
		}
		r.Preview = preview
		r.Steps = []StepReceipt{}
		for _, s := range preview.Steps {
			if !s.Available {
				return false, ErrState
			}
			r.Steps = append(r.Steps, StepReceipt{Node: s.Node, Action: s.Action, State: "pending"})
		}
		r.State = "approved"
		r.ApprovalID = approvalID
		r.ApprovalUntil = now.Add(ApprovalLifetime).UTC()
		r.Revision++
		result = *r
		return true, nil
	})
	return result, e
}
func allowed(v *AutomationState, r *Run, now time.Time) bool {
	if v.Paused || r == nil || (r.State != "approved" && r.State != "running") || now.Before(r.Created) || now.Before(r.ApprovalUntil.Add(-ApprovalLifetime)) || !now.Before(r.ApprovalUntil) {
		return false
	}
	p := findPolicy(v, r.PolicyID)
	return p != nil && p.Enabled && p.Revision == r.PolicyRevision && p.Digest == r.Preview.GraphDigest
}
func (a *AutomationStore) Allowed(id string, now time.Time) bool {
	v, e := a.Read()
	return e == nil && allowed(&v, findRun(&v, id), now)
}

// Claim persists the operation ID and dispatching state BEFORE crossing any
// domain boundary. A crash at this point is ambiguous and never auto-replayed.
func (a *AutomationStore) Claim(id string, index int, now time.Time) (StepReceipt, error) {
	var result StepReceipt
	_, e := a.change(func(v *AutomationState) (bool, error) {
		r := findRun(v, id)
		if !allowed(v, r, now) || index < 0 || index >= len(r.Steps) {
			return false, ErrState
		}
		for i := 0; i < index; i++ {
			if r.Steps[i].State != "confirmed" {
				return false, ErrState
			}
		}
		s := &r.Steps[index]
		if (s.State != "pending" && s.State != "retry_wait") || s.Attempts >= maxAttempts || now.Before(s.NextAttempt) {
			return false, ErrState
		}
		if s.OperationID == "" {
			s.OperationID = vault.NewID()
		}
		s.Attempts++
		s.State = "dispatching"
		s.DispatchedAt = now.UTC()
		r.State = "running"
		r.Revision++
		result = *s
		return true, nil
	})
	return result, e
}

type Outcome struct {
	State     string
	Result    string
	Reference string
}

func (a *AutomationStore) Finish(id string, index int, operation string, out Outcome, now time.Time) (Run, error) {
	var result Run
	_, e := a.change(func(v *AutomationState) (bool, error) {
		r := findRun(v, id)
		if r == nil || r.State != "running" || index < 0 || index >= len(r.Steps) {
			return false, ErrState
		}
		s := &r.Steps[index]
		if s.State != "dispatching" || s.OperationID != operation {
			return false, ErrRevision
		}
		s.Result = out.Result
		s.Reference = out.Reference
		s.FinishedAt = now.UTC()
		r.Revision++
		switch out.State {
		case "retry_safe":
			if s.Attempts < maxAttempts && allowed(v, r, now) {
				s.State = "retry_wait"
				jitter := time.Duration(int(operation[0])%3) * time.Second
				s.NextAttempt = now.Add(time.Duration(s.Attempts)*5*time.Second + jitter).UTC()
			} else {
				s.State = "refused"
				closeRun(r, "dead_letter", "safe_retry_budget_or_authority_exhausted", now)
			}
		case "confirmed":
			s.State = "confirmed"
			if index == len(r.Steps)-1 {
				closeRun(r, "completed", "", now)
			}
		case "queued_unconfirmed", "unknown":
			s.State = out.State
			closeRun(r, "needs_review", "domain_outcome_not_confirmed", now)
		default:
			s.State = "refused"
			state := "blocked"
			if index > 0 {
				state = "partial"
			}
			closeRun(r, state, "domain_operation_refused", now)
		}
		result = *r
		return true, nil
	})
	return result, e
}
func (a *AutomationStore) Stop(id, reason string, now time.Time) error {
	_, e := a.change(func(v *AutomationState) (bool, error) {
		r := findRun(v, id)
		if r == nil || terminal(r.State) {
			return false, nil
		}
		state := "blocked"
		for i := range r.Steps {
			s := &r.Steps[i]
			if s.State == "confirmed" {
				state = "partial"
			}
			if s.State == "dispatching" {
				state = "needs_review"
				s.State = "unknown"
				s.FinishedAt = now.UTC()
				break
			}
		}
		closeRun(r, state, reason, now)
		return true, nil
	})
	return e
}

// Session credentials are never saved. An interrupted approved job cannot
// silently regain authorization. Reconcile only explicit matching receipts;
// ambiguous effects retain their operation IDs for operator review.
func (a *AutomationStore) Recover(now time.Time, reconcile func(StepReceipt) bool) error {
	_, e := a.change(func(v *AutomationState) (bool, error) {
		changed := false
		for i := range v.Runs {
			r := &v.Runs[i]
			if r.State != "approved" && r.State != "running" {
				continue
			}
			changed = true
			state := "interrupted"
			all := len(r.Steps) > 0
			for j := range r.Steps {
				s := &r.Steps[j]
				if s.State == "dispatching" {
					if reconcile != nil && reconcile(*s) {
						s.State = "confirmed"
						s.Result = "matching_receipt_recovered"
					} else {
						s.State = "unknown"
						s.Result = "interrupted_dispatch"
						state = "needs_review"
					}
					s.FinishedAt = now.UTC()
				}
				if s.State != "confirmed" {
					all = false
				} else if state != "needs_review" {
					state = "partial"
				}
			}
			if all {
				state = "completed"
			}
			closeRun(r, state, "process_restart_fresh_authorization_required", now)
		}
		return changed, nil
	})
	return e
}
