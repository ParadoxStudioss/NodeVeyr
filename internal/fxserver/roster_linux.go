package fxserver

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

type bridgePlayer struct {
	Source   int    `json:"source"`
	Serial   uint64 `json:"serial"`
	JoinedMS int64  `json:"joinedMs"`
	Name     string `json:"name"`
	Identity string `json:"identity"`
}

type PlayerSession struct {
	ID       string `json:"id"`
	PersonID string `json:"personId,omitempty"`
	Source   int    `json:"source"`
	Name     string `json:"name"`
	JoinedMS int64  `json:"joinedMs"`
}

type RosterSnapshot struct {
	Bridge   BridgeStatus    `json:"bridge"`
	Sessions []PlayerSession `json:"sessions"`
}

func loadPersonKey(directory string) ([]byte, error) {
	filename := filepath.Join(directory, ".nodeveyr-player-key")
	key, err := readPrivate(filename)
	if errors.Is(err, os.ErrNotExist) {
		key = randBytes()
		if err = atomicFile(filename, key); err != nil {
			return nil, err
		}
	}
	if err != nil || len(key) != 32 {
		return nil, errors.New("invalid player identity key")
	}
	return key, nil
}

// playerSessions runs under the bridge lock. Provider identifiers are converted
// immediately and discarded with the incoming message.
func (b *runtimeBridge) playerSessions(players []bridgePlayer, count int) ([]PlayerSession, bool) {
	if len(players) != count {
		return nil, false
	}
	roster := make([]PlayerSession, 0, count)
	sources := make(map[int]struct{}, count)
	serials := make(map[uint64]struct{}, count)
	prefix := b.boot + "." + strconv.FormatInt(b.epoch, 36) + "."
	for _, player := range players {
		if player.Source < 1 || player.Source >= 65535 || player.Serial < 1 || player.Serial > (1<<53)-1 ||
			player.JoinedMS < 0 || len(player.Name) > 384 {
			return nil, false
		}
		if _, exists := sources[player.Source]; exists {
			return nil, false
		}
		if _, exists := serials[player.Serial]; exists {
			return nil, false
		}
		sources[player.Source] = struct{}{}
		serials[player.Serial] = struct{}{}
		person := ""
		if player.Identity != "" {
			if len(player.Identity) != 40 {
				return nil, false
			}
			identity, err := hex.DecodeString(player.Identity)
			if err != nil {
				return nil, false
			}
			person = personIdentity(b.personKey, identity)
		}
		name := strings.TrimSpace(strings.Map(func(r rune) rune {
			if unicode.IsControl(r) || unicode.In(r, unicode.Cf) {
				return -1
			}
			return r
		}, player.Name))
		roster = append(roster, PlayerSession{ID: prefix + strconv.FormatUint(player.Serial, 36), PersonID: person,
			Source: player.Source, Name: name, JoinedMS: player.JoinedMS})
	}
	return roster, true
}

func (s *Supervisor) Roster() RosterSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.current == nil || s.snapshot.State != "running" {
		return RosterSnapshot{Bridge: BridgeStatus{State: "offline"}}
	}
	b := s.current.bridge
	b.mu.Lock()
	defer b.mu.Unlock()
	status := b.statusLocked(time.Now())
	if status.State == "ready" && b.capability != rosterCapability && b.capability != operationsCapability {
		status.State = "unsupported"
	}
	snapshot := RosterSnapshot{Bridge: status}
	if status.State == "ready" {
		snapshot.Sessions = slices.Clone(b.roster)
	}
	return snapshot
}

// Derive the exact Stage 4 identity for admission and migration compatibility.
func personIdentity(key, identity []byte) string {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("nodeveyr / player / rockstar online services / v1\x00"))
	_, _ = mac.Write(identity)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
