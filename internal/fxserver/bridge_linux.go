package fxserver

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	bridgeVersion    = 1
	bridgeCapability = "runtime.snapshot"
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
	Version  int    `json:"version"`
	Boot     string `json:"boot"`
	Lease    string `json:"lease"`
	Sequence uint64 `json:"sequence"`
	Players  *int   `json:"players"`
}

type bridgeReceipt struct {
	Version    int    `json:"version"`
	Capability string `json:"capability,omitempty"`
	Boot       string `json:"boot"`
	Lease      string `json:"lease"`
	Ack        uint64 `json:"ack"`
}

type runtimeBridge struct {
	server     *http.Server
	address    string
	credential string
	boot       string
	maxPlayers int

	mu         sync.Mutex
	lease      string
	epoch      int64
	generation uint64
	observed   time.Time
	expires    time.Time
	sequence   uint64
	players    int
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
	return nil
}

func newRuntimeBridge(maxPlayers int) (*runtimeBridge, error) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, errors.New("could not open private FXServer Bridge listener")
	}
	b := &runtimeBridge{
		address: listener.Addr().String(), credential: base64.RawURLEncoding.EncodeToString(randBytes()),
		boot: base64.RawURLEncoding.EncodeToString(randBytes()), maxPlayers: maxPlayers,
	}
	b.server = &http.Server{
		Handler: http.HandlerFunc(b.handle), ReadHeaderTimeout: time.Second, ReadTimeout: 2 * time.Second,
		WriteTimeout: 2 * time.Second, MaxHeaderBytes: 2048, ErrorLog: nil,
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
}

func (b *runtimeBridge) status(now time.Time) BridgeStatus {
	b.mu.Lock()
	defer b.mu.Unlock()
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
	reader := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048))
	reader.DisallowUnknownFields()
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
	if message.Version != bridgeVersion || message.Capability != bridgeCapability {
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
		b.epoch = message.Epoch
		b.lease = base64.RawURLEncoding.EncodeToString(randBytes())
		b.generation++
		b.observed = time.Time{}
		b.expires = now.Add(bridgeLeaseTTL)
		b.sequence = 0
	}
	return b.receipt(), http.StatusOK
}

func (b *runtimeBridge) poll(ctx context.Context, message bridgePoll) (bridgeReceipt, int) {
	if message.Version != bridgeVersion {
		return bridgeReceipt{}, http.StatusUnprocessableEntity
	}
	if message.Sequence == 0 || message.Sequence > (1<<53)-1 || message.Players == nil ||
		*message.Players < 0 || *message.Players > b.maxPlayers {
		return bridgeReceipt{}, http.StatusBadRequest
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	if ctx.Err() != nil || message.Boot != b.boot || b.lease == "" || message.Lease != b.lease || !now.Before(b.expires) {
		return bridgeReceipt{}, http.StatusConflict
	}
	if message.Sequence == b.sequence && *message.Players == b.players {
		return b.receipt(), http.StatusOK
	}
	if message.Sequence != b.sequence+1 {
		return bridgeReceipt{}, http.StatusConflict
	}
	b.sequence = message.Sequence
	b.players = *message.Players
	b.observed = now
	b.expires = now.Add(bridgeLeaseTTL)
	return b.receipt(), http.StatusOK
}

func (b *runtimeBridge) receipt() bridgeReceipt {
	return bridgeReceipt{Version: bridgeVersion, Capability: bridgeCapability, Boot: b.boot, Lease: b.lease, Ack: b.sequence}
}

func (b *runtimeBridge) port() string {
	return strings.TrimPrefix(b.address, "127.0.0.1:")
}
