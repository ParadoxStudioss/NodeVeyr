package fxserver

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	gameassets "nodeveyr.local/core/game"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	bridgeVersion    = 1
	bridgeCapability = "runtime.snapshot"
	rosterCapability = "player.snapshot"
	bridgeLeaseTTL   = 12 * time.Second
	bridgeResource   = "nodeveyr_bridge"
)

//go:embed bridge/fxmanifest.lua bridge/server.lua
var bridgeSource embed.FS

// BridgeStatus contains only redacted transport health for the local operator.
type BridgeStatus struct {
	State      string     `json:"state"`
	Version    int        `json:"version,omitempty"`
	Boot       string     `json:"boot,omitempty"`
	Generation uint64     `json:"generation,omitempty"`
	Sequence   uint64     `json:"sequence,omitempty"`
	ObservedAt *time.Time `json:"observedAt,omitempty"`
	Players    *int       `json:"players,omitempty"`
}

type bridgeHello struct {
	Version    int    `json:"version"`
	Epoch      int64  `json:"epoch"`
	Capability string `json:"capability"`
}

type bridgePoll struct {
	Version           int                 `json:"version"`
	Boot              string              `json:"boot"`
	Lease             string              `json:"lease"`
	Sequence          uint64              `json:"sequence"`
	Players           *int                `json:"players"`
	Sessions          []bridgePlayer      `json:"sessions"`
	Resources         []Resource          `json:"resources,omitempty"`
	Result            *actionResult       `json:"result,omitempty"`
	MaintenanceAck    string              `json:"maintenanceAck,omitempty"`
	PendingAdmissions *int                `json:"pendingAdmissions,omitempty"`
	Framework         *FrameworkDiscovery `json:"framework,omitempty"`
	World             *WorldObservation   `json:"world,omitempty"`
}

type bridgeReceipt struct {
	FrameworkSchema int           `json:"frameworkSchema,omitempty"`
	WorldSchema     int           `json:"worldSchema,omitempty"`
	Version         int           `json:"version"`
	Capability      string        `json:"capability,omitempty"`
	Boot            string        `json:"boot"`
	Lease           string        `json:"lease"`
	Ack             uint64        `json:"ack"`
	Action          *bridgeAction `json:"action,omitempty"`
	Maintenance     string        `json:"maintenance,omitempty"`
}

type runtimeBridge struct {
	server     *http.Server
	address    string
	credential string
	boot       string
	maxPlayers int
	personKey  []byte

	mu                sync.Mutex
	capability        string
	lease             string
	epoch             int64
	generation        uint64
	observed          time.Time
	expires           time.Time
	sequence          uint64
	players           int
	roster            []PlayerSession
	lastPoll          [sha256.Size]byte
	history           *historyStore
	resources         []Resource
	framework         *FrameworkSnapshot
	world             *worldProjection
	worldRequest      *OperationRequest
	worldAuthority    func(context.Context) (bool, error)
	worldCommitted    bool
	active            *OperationRecord
	queuedAction      *bridgeAction
	lastAction        *bridgeAction
	actionDeadline    time.Time
	actionSequence    uint64
	maintenance       string
	maintenanceAck    string
	pendingAdmissions *int
	admissionPolicy   func(context.Context, string) (bool, error)
	moderationPolicy  func(context.Context, string) (bool, error)
	adminPolicy       AdminAuthority
	resourceAuthority func(context.Context) (bool, error)
	resourceActor     string
}

func installBridge(directory string) error {
	// The enclosing private game directory is verified by validateRecipe.
	resources := filepath.Join(directory, "resources")
	if err := ownedDirectory(resources); err != nil {
		return err
	}
	group := filepath.Join(resources, "[nodeveyr-managed]")
	destination := filepath.Join(group, bridgeResource)
	for _, path := range []string{group, destination} {
		if err := os.Mkdir(path, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
		if err := ownedDirectory(path); err != nil {
			return err
		}
	}
	for _, name := range []string{"server.lua", "fxmanifest.lua"} {
		body, err := bridgeSource.ReadFile("bridge/" + name)
		if err != nil {
			return err
		}
		if err := atomicFile(filepath.Join(destination, name), body); err != nil {
			return err
		}
	}
	admin := filepath.Join(group, "nodeveyr_admin")
	for _, dir := range []string{admin, filepath.Join(admin, "ui")} {
		if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
		if err := ownedDirectory(dir); err != nil {
			return err
		}
	}
	for _, name := range []string{"fxmanifest.lua", "server.lua", "client.lua", "gameplay.lua", "gameplay-client.lua", "ui/index.html", "ui/style.css", "ui/app.js", "ui/mark.svg"} {
		body, err := gameassets.Admin.ReadFile("nodeveyr_admin/" + name)
		if err != nil {
			return err
		}
		if err = atomicFile(filepath.Join(admin, name), body); err != nil {
			return err
		}
	}
	return nil
}

func newRuntimeBridge(maxPlayers int, personKey []byte) (*runtimeBridge, error) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, errors.New("could not open private FXServer Bridge listener")
	}
	b := &runtimeBridge{
		address: listener.Addr().String(), credential: base64.RawURLEncoding.EncodeToString(randBytes()),
		boot: base64.RawURLEncoding.EncodeToString(randBytes()), maxPlayers: maxPlayers, personKey: personKey, history: &historyStore{},
	}
	b.server = &http.Server{
		Handler: http.HandlerFunc(b.handle), ReadHeaderTimeout: time.Second, ReadTimeout: 2 * time.Second,
		WriteTimeout: 2 * time.Second, MaxHeaderBytes: 2048, ErrorLog: log.New(io.Discard, "", 0),
	}
	b.server.SetKeepAlivesEnabled(false)
	go func() { _ = b.server.Serve(listener) }()
	return b, nil
}

func randBytes() []byte {
	value := make([]byte, 32)
	_, _ = rand.Read(value)
	return value
}

func (b *runtimeBridge) close() {
	_ = b.server.Close()
	b.mu.Lock()
	defer b.mu.Unlock()
	b.resetOperations(time.Now())
	if b.history != nil {
		_ = b.history.interrupt(b.roster)
	}
	b.expires = time.Time{}
}

func (b *runtimeBridge) status(now time.Time) BridgeStatus {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.statusLocked(now)
}

func (b *runtimeBridge) statusLocked(now time.Time) BridgeStatus {
	status := BridgeStatus{State: "waiting", Version: bridgeVersion, Boot: b.boot, Generation: b.generation, Sequence: b.sequence}
	if b.generation == 0 {
		return status
	}
	if !b.observed.IsZero() {
		observed := b.observed.UTC()
		status.ObservedAt = &observed
	}
	switch {
	case !now.Before(b.expires):
		status.State = "stale"
	case status.ObservedAt != nil:
		status.State = "ready"
		players := b.players
		status.Players = &players
	}
	return status
}

func (b *runtimeBridge) handle(w http.ResponseWriter, r *http.Request) {
	remote, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || remote != "127.0.0.1" || r.Host != b.address || r.Header.Get("Origin") != "" ||
		r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if values := r.Header.Values("Authorization"); len(values) != 1 ||
		subtle.ConstantTimeCompare([]byte(values[0]), []byte("Bearer "+b.credential)) != 1 {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	w.Header().Set("Cache-Control", "no-store")
	if r.URL.Path == "/v1/bridge/admin" {
		b.handleAdmin(w, r)
		return
	}
	limit := int64(2048)
	if r.URL.Path == "/v1/bridge/poll" {
		// 128 bytes of display name can become up to 768 bytes of escaped JSON.
		limit += int64(b.maxPlayers)*1024 + 2<<20
	}
	reader := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	reader.DisallowUnknownFields()
	if r.URL.Path == "/v1/bridge/admission" {
		var q struct {
			Identity string `json:"identity"`
		}
		if !decodeBridge(reader, &q) || len(q.Identity) != 40 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		identity, e := hex.DecodeString(q.Identity)
		if e != nil || len(b.personKey) != 32 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		b.mu.Lock()
		maintenance := b.maintenance != ""
		policy := b.admissionPolicy
		b.mu.Unlock()
		if maintenance {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]bool{"allow": false})
			return
		}
		if policy == nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 900*time.Millisecond)
		defer cancel()
		allow, e := policy(ctx, personIdentity(b.personKey, identity))
		if e != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		b.mu.Lock()
		allow = allow && b.maintenance == ""
		b.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]bool{"allow": allow})
		return
	}
	if r.URL.Path == "/v1/bridge/world-commit" {
		var q struct {
			ID    string `json:"id"`
			Boot  string `json:"boot"`
			Lease string `json:"lease"`
		}
		if !decodeBridge(reader, &q) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		b.mu.Lock()
		defer b.mu.Unlock()
		now := time.Now()
		allow := false
		if q.Boot == b.boot && q.Lease == b.lease && b.active != nil && b.active.ID == q.ID && b.active.Effect == "framework.duty" && b.lastAction != nil && b.worldRequest != nil && b.worldAuthority != nil && !b.worldCommitted && b.maintenance == "" && now.Before(b.actionDeadline) && b.world != nil && now.Sub(b.world.at) <= worldTTL && b.statusLocked(now).State == "ready" && worldDutyStillValid(b.world, b.framework, b.roster, *b.worldRequest) {
			check, cancel := context.WithTimeout(r.Context(), 750*time.Millisecond)
			ok, e := b.worldAuthority(check)
			cancel()
			allow = ok && e == nil
			if allow {
				b.worldCommitted = true
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]bool{"allow": allow})
		return
	}
	var receipt bridgeReceipt
	var status int
	switch r.URL.Path {
	case "/v1/bridge/hello":
		var message bridgeHello
		if !decodeBridge(reader, &message) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		receipt, status = b.hello(r.Context(), message)
	case "/v1/bridge/poll":
		var message bridgePoll
		if !decodeBridge(reader, &message) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		receipt, status = b.poll(r.Context(), message)
	default:
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if status != http.StatusOK {
		w.WriteHeader(status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(receipt)
}

func decodeBridge(reader *json.Decoder, target any) bool {
	return reader.Decode(target) == nil && reader.Decode(new(json.RawMessage)) == io.EOF
}

func (b *runtimeBridge) hello(ctx context.Context, message bridgeHello) (bridgeReceipt, int) {
	if message.Version != bridgeVersion || (message.Capability != bridgeCapability &&
		((message.Capability != rosterCapability && message.Capability != operationsCapability) || len(b.personKey) != 32)) {
		return bridgeReceipt{}, http.StatusUnprocessableEntity
	}
	if message.Epoch < 1 {
		return bridgeReceipt{}, http.StatusBadRequest
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	if ctx.Err() != nil || message.Epoch < b.epoch {
		return bridgeReceipt{}, http.StatusConflict
	}
	if message.Epoch > b.epoch || !now.Before(b.expires) {
		if b.history != nil {
			if err := b.history.interrupt(b.roster); err != nil {
				return bridgeReceipt{}, http.StatusServiceUnavailable
			}
		}
		b.resetOperations(now)
		b.epoch = message.Epoch
		b.capability = message.Capability
		b.lease = base64.RawURLEncoding.EncodeToString(randBytes())
		b.generation++
		b.observed = time.Time{}
		b.expires = now.Add(bridgeLeaseTTL)
		b.sequence = 0
		// Do not treat a gap as proof of disconnect. The first fresh
		// snapshot may restore the same epoch sessions.
		b.roster = nil
		b.framework = nil
		b.world = nil
		b.maintenanceAck = ""
		b.pendingAdmissions = nil
	} else if b.capability != message.Capability {
		return bridgeReceipt{}, http.StatusConflict
	}
	return b.receipt(), http.StatusOK
}

func (b *runtimeBridge) poll(ctx context.Context, message bridgePoll) (bridgeReceipt, int) {
	if message.Version != bridgeVersion {
		return bridgeReceipt{}, http.StatusUnprocessableEntity
	}
	if message.Sequence == 0 || message.Sequence > (1<<53)-1 || message.Players == nil ||
		*message.Players < 0 || *message.Players > b.maxPlayers || len(message.Sessions) > b.maxPlayers {
		return bridgeReceipt{}, http.StatusBadRequest
	}
	if len(message.MaintenanceAck) > 64 || (message.PendingAdmissions != nil && (*message.PendingAdmissions < 0 || *message.PendingAdmissions > 65535)) {
		return bridgeReceipt{}, http.StatusBadRequest
	}
	payload, err := json.Marshal(message)
	if err != nil {
		return bridgeReceipt{}, http.StatusBadRequest
	}
	fingerprint := sha256.Sum256(payload)
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	if ctx.Err() != nil || message.Boot != b.boot || b.lease == "" || message.Lease != b.lease || !now.Before(b.expires) {
		return bridgeReceipt{}, http.StatusConflict
	}
	if message.Sequence == b.sequence && fingerprint == b.lastPoll {
		return b.receipt(), http.StatusOK
	}
	if message.Sequence != b.sequence+1 {
		return bridgeReceipt{}, http.StatusConflict
	}
	if b.capability == rosterCapability || b.capability == operationsCapability {
		roster, valid := b.playerSessions(message.Sessions, *message.Players)
		if !valid {
			return bridgeReceipt{}, http.StatusBadRequest
		}
		if b.capability == operationsCapability {
			if !validResources(message.Resources) {
				return bridgeReceipt{}, http.StatusBadRequest
			}
			framework := deriveFramework(message.Framework, message.Resources, now)
			world := projectWorld(message.World, framework, roster, message.Sessions, b.personKey, now, b.world)
			if message.Result != nil {
				if message.Result.State != "confirmed" && message.Result.State != "rejected" && message.Result.State != "unknown" && message.Result.State != "notified" {
					return bridgeReceipt{}, http.StatusBadRequest
				}
				if b.active == nil || message.Result.ID != b.active.ID {
					if !b.history.has(message.Result.ID) {
						return bridgeReceipt{}, http.StatusConflict
					}
				} else {
					if b.lastAction == nil || message.Result.ID != b.active.ID {
						return bridgeReceipt{}, http.StatusConflict
					}
					if !now.Before(b.actionDeadline) || (message.Result.State == "notified" && b.active.Effect != "player.warn") || (message.Result.State == "confirmed" && ((b.active.Effect == "framework.duty" && (!b.worldCommitted || b.worldRequest == nil || !worldDutyObserved(world, *b.worldRequest, b.worldRequest.Duty))) || (b.active.Effect != "framework.duty" && !b.confirmedBySnapshot(roster, message.Resources)))) {
						message.Result.State = "unknown"
					}
					if err := b.finishAction(message.Result.State, now); err != nil {
						return bridgeReceipt{}, http.StatusServiceUnavailable
					}
				}
			}
			if err := b.history.observe(b.roster, roster, now.UTC()); err != nil {
				return bridgeReceipt{}, http.StatusServiceUnavailable
			}
			for i := range message.Resources {
				message.Resources[i].Protected = message.Resources[i].Protected || protectedResources[message.Resources[i].Name]
			}
			b.resources = slices.Clone(message.Resources)
			b.framework = framework
			b.world = world
			for i := range b.resources {
				b.resources[i].Dependencies = slices.Clone(b.resources[i].Dependencies)
			}
			b.expireAction(now)
			if b.active != nil && now.Before(b.actionDeadline) && b.lastAction == nil && b.active.Moderated {
				// Recheck the actor and policy before releasing the native action.
				authorized := false
				if b.moderationPolicy != nil {
					check, cancel := context.WithTimeout(ctx, 750*time.Millisecond)
					allowed, e := b.moderationPolicy(check, b.active.ID)
					cancel()
					authorized = e == nil && allowed
				}
				if !authorized {
					if err := b.finishAction("rejected", now); err != nil {
						return bridgeReceipt{}, http.StatusServiceUnavailable
					}
				}
			}
			if b.active != nil && now.Before(b.actionDeadline) && b.lastAction == nil && b.active.Effect == "framework.duty" {
				allowed := false
				if b.worldRequest != nil && b.worldAuthority != nil && worldDutyStillValid(world, framework, roster, *b.worldRequest) {
					check, cancel := context.WithTimeout(ctx, 750*time.Millisecond)
					ok, e := b.worldAuthority(check)
					cancel()
					allowed = ok && e == nil
				}
				if !allowed {
					if err := b.finishAction("rejected", now); err != nil {
						return bridgeReceipt{}, http.StatusServiceUnavailable
					}
				}
			}
			if b.active != nil && now.Before(b.actionDeadline) && b.lastAction == nil && b.resourceAuthority != nil {
				check, cancel := context.WithTimeout(ctx, 750*time.Millisecond)
				ok, e := b.resourceAuthority(check)
				cancel()
				if e != nil || !ok || (b.resourceActor != "" && !slices.ContainsFunc(roster, func(p PlayerSession) bool { return p.ID == b.resourceActor })) {
					if err := b.finishAction("rejected", now); err != nil {
						return bridgeReceipt{}, http.StatusServiceUnavailable
					}
				}
			}
			if b.active != nil && now.Before(b.actionDeadline) && b.lastAction == nil {
				record := *b.active
				record.State = "dispatched"
				if err := b.history.set(record); err != nil {
					return bridgeReceipt{}, http.StatusServiceUnavailable
				}
				b.active = &record
				b.lastAction = b.queuedAction
				b.actionSequence = message.Sequence
			}
		} else if len(message.Resources) > 0 || message.Result != nil || message.Framework != nil || message.World != nil {
			return bridgeReceipt{}, http.StatusBadRequest
		}
		b.roster = roster
	} else if len(message.Sessions) != 0 || len(message.Resources) != 0 || message.Result != nil || message.Framework != nil || message.World != nil {
		return bridgeReceipt{}, http.StatusBadRequest
	}
	b.sequence = message.Sequence
	b.lastPoll = fingerprint
	b.players = *message.Players
	b.maintenanceAck = message.MaintenanceAck
	b.pendingAdmissions = message.PendingAdmissions
	b.observed = now
	b.expires = now.Add(bridgeLeaseTTL)
	return b.receipt(), http.StatusOK
}

func (b *runtimeBridge) receipt() bridgeReceipt {
	receipt := bridgeReceipt{Version: bridgeVersion, Capability: b.capability, Boot: b.boot, Lease: b.lease, Ack: b.sequence, Maintenance: b.maintenance}
	if b.capability == operationsCapability {
		receipt.FrameworkSchema = 1
		receipt.WorldSchema = 1
	}
	if b.actionSequence == b.sequence && time.Now().Before(b.actionDeadline) {
		receipt.Action = b.lastAction
	}
	return receipt
}

func (b *runtimeBridge) port() string {
	return strings.TrimPrefix(b.address, "127.0.0.1:")
}
