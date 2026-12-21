package cluster

import (
	"encoding/json"
	"time"
)

const maxAudit = 256

// Audit contains only cluster IDs, type, status and time; no credentials,
// player IDs, console text, staff mapping or arbitrary action payload.
type AuditEvent struct {
	Cursor   uint64 `json:"cursor"`
	At       int64  `json:"at"`
	Kind     string `json:"kind"`
	Ref      string `json:"ref"`
	State    string `json:"state"`
	Previous string `json:"previous"`
	Digest   string `json:"digest"`
}
type RemoteAudit struct {
	Node   string       `json:"node"`
	Cursor uint64       `json:"cursor"`
	Digest string       `json:"digest"`
	Gap    bool         `json:"gap"`
	Events []AuditEvent `json:"events"`
}

func eventDigest(a AuditEvent) string {
	a.Digest = ""
	b, _ := json.Marshal(a)
	return digest(string(b))
}
func record(c *Control, kind, ref, status string, now time.Time) {
	c.AuditCursor++
	a := AuditEvent{Cursor: c.AuditCursor, At: now.Unix(), Kind: kind, Ref: ref, State: status, Previous: c.AuditHead}
	a.Digest = eventDigest(a)
	c.AuditHead = a.Digest
	c.Audit = append(c.Audit, a)
	if len(c.Audit) > maxAudit {
		c.Audit = c.Audit[len(c.Audit)-maxAudit:]
	}
}
func auditChanges(c *Control, before Control, now time.Time) {
	for _, q := range c.Commands {
		old := findCommand(&before, q.ID)
		if old == nil || old.State != q.State {
			record(c, "command", q.ID, q.State, now)
		}
	}
	if c.Policy.Revision != before.Policy.Revision {
		record(c, "policy", c.Cluster, "revision_changed", now)
	}
	if c.Rollout != nil && (before.Rollout == nil || before.Rollout.State != c.Rollout.State || before.Rollout.Index != c.Rollout.Index) {
		record(c, "rollout", c.Rollout.ID, c.Rollout.State, now)
	}
}
func mergeAudit(c *Control, node string, events []AuditEvent) error {
	if len(events) > 64 {
		return ErrDenied
	}
	var r *RemoteAudit
	for i := range c.RemoteAudit {
		if c.RemoteAudit[i].Node == node {
			r = &c.RemoteAudit[i]
		}
	}
	if r == nil {
		if len(c.RemoteAudit) >= maxMembers {
			return ErrDenied
		}
		c.RemoteAudit = append(c.RemoteAudit, RemoteAudit{Node: node})
		r = &c.RemoteAudit[len(c.RemoteAudit)-1]
	}
	for i, a := range events {
		if a.Cursor == 0 || a.At <= 0 || !validAudit(a) || eventDigest(a) != a.Digest || i > 0 && (a.Cursor != events[i-1].Cursor+1 || a.Previous != events[i-1].Digest) {
			return ErrDenied
		}
		if a.Cursor <= r.Cursor {
			if a.Cursor == r.Cursor && a.Digest != r.Digest {
				return ErrDenied
			}
			continue
		}
		if a.Cursor != r.Cursor+1 {
			r.Gap = true
		} else if a.Previous != r.Digest {
			return ErrDenied
		}
		r.Events = append(r.Events, a)
		r.Cursor = a.Cursor
		r.Digest = a.Digest
	}
	if len(r.Events) > 32 {
		r.Events = r.Events[len(r.Events)-32:]
	}
	return nil
}

func validAudit(a AuditEvent) bool {
	switch a.Kind {
	case "command":
		return commandID.MatchString(a.Ref) && (terminal(a.State) || a.State == "queued" || a.State == "offered" || a.State == "accepted" || a.State == "executing" || a.State == "cancel_requested")
	case "policy":
		return validHex(a.Ref, 16) && a.State == "revision_changed"
	case "owner_change":
		return validHex(a.Ref, 16) && a.State == "committed"
	case "rollout":
		return commandID.MatchString(a.Ref) && (a.State == "running" || a.State == "paused" || a.State == "complete" || a.State == "cancelled")
	case "batch":
		return commandID.MatchString(a.Ref) && a.State == "queued"
	}
	return false
}
