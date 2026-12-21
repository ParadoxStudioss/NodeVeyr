package intelligence

import (
	"context"
	"time"
)

// Execute advances one durable approved run. Credentials are only in the
// caller's memory. A claimed step is never replayed after an ambiguous effect.
func (a *AutomationStore) Execute(ctx context.Context, id string, authorize func(Run, Policy) bool, dispatch func(context.Context, StepReceipt, func() bool) Outcome) error {
	for {
		run, policy, e := a.RunPolicy(id)
		if e != nil {
			return a.Stop(id, "policy_changed", time.Now())
		}
		if terminal(run.State) {
			return nil
		}
		allowed := func() bool { return ctx.Err() == nil && a.Allowed(id, time.Now()) && authorize(run, policy) }
		if !allowed() {
			return a.Stop(id, "approval_or_evidence_expired", time.Now())
		}
		index := -1
		for i, s := range run.Steps {
			if s.State != "confirmed" {
				index = i
				break
			}
		}
		if index < 0 {
			return a.Stop(id, "invalid_run_state", time.Now())
		}
		if wait := time.Until(run.Steps[index].NextAttempt); wait > 0 {
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return a.Stop(id, "execution_cancelled", time.Now())
			case <-timer.C:
			}
			continue
		}
		step, e := a.Claim(id, index, time.Now())
		if e != nil {
			return a.Stop(id, "claim_refused", time.Now())
		}
		out := Outcome{State: "refused", Result: "authorization_expired_before_dispatch"}
		if allowed() {
			out = dispatch(ctx, step, allowed)
		}
		if _, e = a.Finish(id, index, step.OperationID, out, time.Now()); e != nil {
			return e
		}
	}
}
