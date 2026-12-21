package fxserver

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

type AdminAuthority func(context.Context, map[string]any) (map[string]any, error)
type adminRequest struct {
	Source   int            `json:"source"`
	Serial   uint64         `json:"serial"`
	Epoch    int64          `json:"epoch"`
	Identity string         `json:"identity"`
	Op       string         `json:"op"`
	Target   string         `json:"target,omitempty"`
	Args     map[string]any `json:"args,omitempty"`
}

func (b *runtimeBridge) adminActor(q adminRequest, now time.Time) (PlayerSession, bool) {
	if b.statusLocked(now).State != "ready" || b.capability != operationsCapability || q.Source < 1 || q.Serial == 0 || q.Epoch != b.epoch || len(q.Identity) != 40 || len(b.personKey) != 32 {
		return PlayerSession{}, false
	}
	raw, e := hex.DecodeString(q.Identity)
	if e != nil {
		return PlayerSession{}, false
	}
	id := b.boot + "." + strconv.FormatInt(b.epoch, 36) + "." + strconv.FormatUint(q.Serial, 36)
	i := slices.IndexFunc(b.roster, func(p PlayerSession) bool {
		return p.ID == id && p.Source == q.Source && p.PersonID == personIdentity(b.personKey, raw)
	})
	if i < 0 {
		return PlayerSession{}, false
	}
	return b.roster[i], true
}
func adminTargetOp(op string) bool {
	switch op {
	case "profile", "moderate", "note", "teleport", "bring", "bring_return", "freeze", "unfreeze", "heal", "revive", "spectate", "world_detail":
		return true
	}
	return false
}
func adminResourceOp(op string) bool {
	switch op {
	case "resource.start", "resource.stop", "resource.restart", "resource.refresh":
		return true
	}
	return false
}
func adminNativeOp(op string) bool {
	switch op {
	case "teleport", "bring", "bring_return", "return", "freeze", "unfreeze", "heal", "revive", "spectate", "noclip", "vehicle_lock", "vehicle_unlock", "revive_all", "world_set":
		return true
	}
	return false
}
func (b *runtimeBridge) handleAdmin(w http.ResponseWriter, r *http.Request) {
	var q adminRequest
	reader := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	reader.DisallowUnknownFields()
	if !decodeBridge(reader, &q) || len(q.Op) > 32 || len(q.Target) > 128 {
		w.WriteHeader(400)
		return
	}
	b.mu.Lock()
	actor, ok := b.adminActor(q, time.Now())
	authority := b.adminPolicy
	generation := b.generation
	boot := b.boot
	blocked := b.maintenance != ""
	b.mu.Unlock()
	if !ok || authority == nil {
		w.WriteHeader(403)
		return
	}
	if blocked && q.Op != "close" && q.Op != "receipt" && q.Op != "check" {
		w.WriteHeader(409)
		return
	}
	// The Panel receives only a server-authored session. It never trusts a client actor or raw identifier.
	op := q.Op
	if op == "roster" || op == "resources" || op == "world_detail" || op == "status" {
		op = "check"
	}
	if op == "resource_check" {
		w.WriteHeader(403)
		return
	}
	if adminTargetOp(q.Op) {
		b.mu.Lock()
		exists := slices.ContainsFunc(b.roster, func(p PlayerSession) bool { return p.ID == q.Target })
		b.mu.Unlock()
		if !exists {
			w.WriteHeader(409)
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 1250*time.Millisecond)
	defer cancel()
	response, e := authority(ctx, map[string]any{"op": op, "session": actor.ID, "target": q.Target, "args": q.Args})
	if e != nil || response == nil {
		w.WriteHeader(403)
		return
	}
	b.mu.Lock()
	current, valid := b.adminActor(q, time.Now())
	valid = valid && current.ID == actor.ID && b.generation == generation && b.boot == boot
	blocked = b.maintenance != ""
	if !valid || blocked && q.Op != "close" && q.Op != "receipt" && q.Op != "check" {
		b.mu.Unlock()
		w.WriteHeader(409)
		return
	}
	capabilities, _ := response["capabilities"].(map[string]any)
	if q.Op == "check" && blocked {
		b.mu.Unlock()
		w.WriteHeader(409)
		return
	}
	if q.Op == "roster" {
		if capabilities["profiles"] != true {
			b.mu.Unlock()
			w.WriteHeader(403)
			return
		}
		rows := make([]map[string]any, 0, len(b.roster))
		for _, p := range b.roster {
			rows = append(rows, map[string]any{"id": p.ID, "name": p.Name, "source": p.Source})
		}
		response["players"] = rows
	}
	if q.Op == "resources" {
		if capabilities["world"] != true {
			b.mu.Unlock()
			w.WriteHeader(403)
			return
		}
		response["resources"] = slices.Clone(b.resources)
		response["framework"] = b.framework
		response["operations"] = b.history.snapshot().Operations
	}
	if q.Op == "status" {
		response["bridge"] = b.statusLocked(time.Now())
		response["framework"] = b.framework
	}
	if q.Op == "world_detail" {
		if capabilities["world"] != true {
			b.mu.Unlock()
			w.WriteHeader(403)
			return
		}
		response["state"] = "unavailable"
		if b.world != nil && time.Since(b.world.at) <= worldTTL {
			for _, row := range b.world.rows {
				if row.Session == q.Target {
					response["state"] = "sampled"
					response["row"] = row
					response["nearby"] = adminNearby(row, b.world.rows)
					response["observedAt"] = b.world.at
					response["provenance"] = "bounded sampled players and occupied vehicles, not a full entity census"
					break
				}
			}
		}
	}
	if adminNativeOp(q.Op) {
		if response["status"] != "authorized" {
			b.mu.Unlock()
			w.WriteHeader(403)
			return
		}
		if q.Op == "revive_all" {
			if len(b.roster) > 128 {
				b.mu.Unlock()
				w.WriteHeader(409)
				return
			}
			targets := make([]map[string]any, 0, len(b.roster))
			for _, p := range b.roster {
				parts := strings.Split(p.ID, ".")
				serial, err := strconv.ParseUint(parts[len(parts)-1], 36, 64)
				if err != nil {
					b.mu.Unlock()
					w.WriteHeader(409)
					return
				}
				targets = append(targets, map[string]any{"source": p.Source, "serial": serial})
			}
			response["targets"] = targets
		}
		if adminTargetOp(q.Op) {
			i := slices.IndexFunc(b.roster, func(p PlayerSession) bool { return p.ID == q.Target })
			if i < 0 {
				b.mu.Unlock()
				w.WriteHeader(409)
				return
			}
			p := b.roster[i]
			parts := strings.Split(p.ID, ".")
			serial, err := strconv.ParseUint(parts[len(parts)-1], 36, 64)
			if err != nil {
				b.mu.Unlock()
				w.WriteHeader(409)
				return
			}
			response["targetSource"] = p.Source
			response["targetSerial"] = serial
		}
	}
	b.mu.Unlock()
	if adminResourceOp(q.Op) {
		id, _ := response["id"].(string)
		if !operationID.MatchString(id) || response["status"] != "authorized" {
			w.WriteHeader(403)
			return
		}
		serial := uint64(0)
		if q.Op != "resource.refresh" {
			v, ok := q.Args["serial"].(float64)
			if !ok || v < 1 || v > 1<<53-1 || float64(uint64(v)) != v {
				w.WriteHeader(400)
				return
			}
			serial = uint64(v)
		}
		req := OperationRequest{ID: id, Effect: q.Op, Boot: boot, Generation: generation, Target: q.Target, Serial: serial}
		err := b.enqueueAuthorized(req, time.Now(), func(ctx context.Context) (bool, error) {
			res, e := authority(ctx, map[string]any{"op": "resource_check", "session": actor.ID})
			return e == nil && res["status"] == "authorized", e
		}, actor.ID)
		state := "queued"
		if err != nil {
			state = "rejected"
		}
		_, _ = authority(ctx, map[string]any{"op": "receipt", "session": actor.ID, "args": map[string]any{"id": id, "state": state}})
		if err != nil {
			w.WriteHeader(409)
			return
		}
		response = map[string]any{"status": "queued", "id": id}
	}
	data, e := json.Marshal(response)
	if e != nil || len(data) > 1024*1024 {
		w.WriteHeader(503)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(data)
}
func (s *Supervisor) SetAdminPolicy(policy AdminAuthority) error {
	s.op.Lock()
	defer s.op.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.current != nil {
		return errors.New("admin policy requires stopped runtime")
	}
	s.adminPolicy = policy
	return nil
}

// Only the opt-in world projection is used: never enumerate the unrestricted game world.
func adminNearby(origin WorldRow, rows []WorldRow) []map[string]any {
	out := []map[string]any{}
	if origin.Position == nil || origin.Position.Bucket == nil {
		return out
	}
	for _, row := range rows {
		if row.Session == origin.Session || row.Position == nil || row.Position.Bucket == nil || *row.Position.Bucket != *origin.Position.Bucket {
			continue
		}
		a, b := origin.Position, row.Position
		d := math.Sqrt((a.X-b.X)*(a.X-b.X) + (a.Y-b.Y)*(a.Y-b.Y) + (a.Z-b.Z)*(a.Z-b.Z))
		if math.IsNaN(d) || math.IsInf(d, 0) || d > 100 {
			continue
		}
		out = append(out, map[string]any{"name": row.Name, "session": row.Session, "distance": math.Round(d), "vehicle": row.Vehicle})
		if len(out) == 16 {
			break
		}
	}
	return out
}
