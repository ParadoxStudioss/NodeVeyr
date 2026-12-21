package updater

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// Host is implemented by the stable Core, never by a replaceable release.
// Stop must wait until the Panel and all its database writers have exited.
type Host interface {
	StopPanel() error
	StartPanel(context.Context, string) error
	CheckPanel(context.Context, string) error
}

// SchemaHost reads the actual migration history using the trusted runtime,
// never by executing code supplied outside the signed candidate.
type SchemaHost interface {
	MigrationHistory(context.Context) ([]string, error)
}

// GameHost serializes game maintenance with other lifecycle operations. The
// callback must start and verify the prior runtime before commit.
type GameHost interface {
	WithGameMaintenance(context.Context, func(func() error) error) error
}

func (s *Store) database() string {
	return filepath.Join(filepath.Dir(filepath.Dir(s.Root)), "data", "app", "app.sqlite")
}

type snapshotMarker struct {
	Exists bool   `json:"exists"`
	Size   int64  `json:"size,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
}

func (s *Store) snapshot(st *State) error {
	p := s.database()
	dir := filepath.Join(s.Root, "transactions", st.Transaction)
	if e := os.Mkdir(dir, 0700); e != nil {
		return e
	}
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if _, e := os.Lstat(p + suffix); !errors.Is(e, os.ErrNotExist) {
			return errors.New("database did not quiesce cleanly")
		}
	}
	i, e := os.Lstat(p)
	marker := snapshotMarker{Exists: e == nil}
	if e == nil {
		if !i.Mode().IsRegular() || i.Mode().Perm()&0077 != 0 {
			return errors.New("unsafe database snapshot")
		}
		target := filepath.Join(dir, "app.sqlite")
		if e = copyDurable(p, target); e != nil {
			return e
		}
		marker.Size = i.Size()
		marker.SHA256, e = fileDigest(target)
		if e != nil {
			return e
		}
		original, e := fileDigest(p)
		if e != nil || original != marker.SHA256 {
			return errors.New("database snapshot changed during copy")
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	if e = atomicJSON(filepath.Join(dir, "snapshot.json"), marker); e != nil {
		return e
	}
	return syncDir(filepath.Dir(dir))
}
func (s *Store) restore(st *State) error {
	dir := filepath.Join(s.Root, "transactions", st.Transaction)
	var marker snapshotMarker
	if e := readJSON(filepath.Join(dir, "snapshot.json"), &marker); e != nil {
		return e
	}
	p := s.database()
	// Verify the retained snapshot BEFORE touching the current database/sidecars.
	if marker.Exists {
		snapshot := filepath.Join(dir, "app.sqlite")
		info, e := os.Lstat(snapshot)
		if e != nil || !info.Mode().IsRegular() || info.Size() != marker.Size || !digestPattern.MatchString(marker.SHA256) {
			return errors.New("missing or invalid database snapshot")
		}
		digest, e := fileDigest(snapshot)
		if e != nil || digest != marker.SHA256 {
			return errors.New("database snapshot digest mismatch")
		}
	}
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if e := os.Remove(p + suffix); e != nil && !errors.Is(e, os.ErrNotExist) {
			return e
		}
	}
	if marker.Exists {
		f, e := os.CreateTemp(filepath.Dir(p), ".restore-")
		if e != nil {
			return e
		}
		tmp := f.Name()
		f.Close()
		os.Remove(tmp)
		defer os.Remove(tmp)
		if e = copyDurable(filepath.Join(dir, "app.sqlite"), tmp); e != nil {
			return e
		}
		if e = os.Rename(tmp, p); e != nil {
			return e
		}
	} else if e := os.Remove(p); e != nil && !errors.Is(e, os.ErrNotExist) {
		return e
	}
	if _, e := os.Stat(filepath.Dir(p)); errors.Is(e, os.ErrNotExist) && !marker.Exists {
		return nil
	}
	return syncDir(filepath.Dir(p))
}

// Recover is called before the Panel starts, while Core holds the instance lock.
// PREPARED, SWITCHED and HEALTHY never admit writes from the browser. Roll back
// to the pre-update snapshot on all interrupted transactions, including HEALTHY.
func (s *Store) Recover(st *State) error {
	switch st.Phase {
	case "PREPARED", "SWITCHED", "HEALTHY":
		if !validRelease(st.Previous) || !digestPattern.MatchString(st.Transaction) {
			return errors.New("invalid recovery journal")
		}
		if e := s.VerifyRelease(st.Previous); e != nil {
			return e
		}
		if e := s.restore(st); e != nil {
			return e
		}
		st.Active = st.Previous
		if st.PreviousSchema > 0 {
			st.ActiveSchema = st.PreviousSchema
		}
		st.Approved = false
		return s.Save(st, "ROLLED_BACK", "interrupted activation recovered")
	case "QUARANTINED":
		return errors.New("update recovery quarantined; local repair required")
	case "DISCOVERED":
		if e := s.VerifyRelease(st.Active); e != nil {
			return e
		}
		return s.Save(st, "IDLE", "interrupted staging; rediscovery required")
	default:
		return s.VerifyRelease(st.Active)
	}
}

// Only an operator holding the stopped installation's exclusive lock may call
// this path. A stale digest cannot authorize restoring another transaction.
func (s *Store) RecoverQuarantine(st *State, expected string) error {
	if st.Phase != "QUARANTINED" || expected != st.Transaction || !digestPattern.MatchString(expected) || !validRelease(st.Previous) || st.PreviousSchema < 1 {
		return errors.New("quarantined recovery target mismatch")
	}
	if err := s.VerifyRelease(st.Previous); err != nil {
		return err
	}
	if err := s.restore(st); err != nil {
		return err
	}
	st.Active = st.Previous
	st.ActiveSchema = st.PreviousSchema
	st.Approved = false
	return s.Save(st, "ROLLED_BACK", "explicit offline quarantine recovery")
}

func (s *Store) preflightActivation(st State) error {
	if err := s.VerifyRelease(st.Active); err != nil {
		return err
	}
	if err := s.VerifyRelease(st.Candidate.SHA256); err != nil {
		return err
	}
	c, err := CompareVersion(st.Candidate.Version, st.Floor)
	if err != nil || c <= 0 {
		return errors.New("activation version floor rejected")
	}
	// Verify the exact executable against the immutable provider-installed Core.
	next, err := s.ReleasePath(st.Candidate.SHA256)
	if err != nil {
		return err
	}
	base, err := fileDigest(filepath.Join(s.Base, "nodeveyr"))
	if err != nil {
		return err
	}
	candidate, err := fileDigest(filepath.Join(next, "nodeveyr"))
	if err != nil || candidate != base {
		return errors.New("provider Core maintenance required")
	}
	var fs syscall.Statfs_t
	if err = syscall.Statfs(s.Root, &fs); err != nil {
		return err
	}
	bytes := uint64(64 << 20)
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		info, e := os.Lstat(s.database() + suffix)
		if errors.Is(e, os.ErrNotExist) {
			continue
		}
		if e != nil {
			return e
		}
		if !info.Mode().IsRegular() || info.Size() < 0 || uint64(info.Size()) > (1<<60) {
			return errors.New("unsafe database storage preflight")
		}
		bytes += uint64(info.Size()) * 2
	}
	if fs.Bavail*uint64(fs.Bsize) < bytes {
		return errors.New("insufficient update snapshot storage")
	}
	return nil
}

func (s *Store) Activate(ctx context.Context, st *State, host Host) error {
	if st.Candidate == nil || (st.Phase != "READY" && st.Phase != "WINDOW_WAIT") {
		return errors.New("no ready update")
	}
	if _, err := st.Candidate.TargetSchema(st.ActiveSchema); err != nil {
		return err
	}
	if e := s.preflightActivation(*st); e != nil {
		return e
	}
	if st.Candidate.Impact == PanelOnly {
		return s.activate(ctx, st, host, func() error { return nil })
	}
	game, ok := host.(GameHost)
	if !ok {
		return errors.New("game maintenance capability unavailable")
	}
	return game.WithGameMaintenance(ctx, func(verifyGame func() error) error { return s.activate(ctx, st, host, verifyGame) })
}

func (s *Store) activate(ctx context.Context, st *State, host Host, verifyGame func() error) error {
	if st.Candidate == nil || (st.Phase != "READY" && st.Phase != "WINDOW_WAIT") {
		return errors.New("no ready update")
	}
	m := *st.Candidate
	targetSchema, err := m.TargetSchema(st.ActiveSchema)
	if err != nil {
		return err
	}
	schemaHost, hasSchema := host.(SchemaHost)
	if !hasSchema {
		return errors.New("trusted schema inspection unavailable")
	}
	if e := s.VerifyRelease(m.SHA256); e != nil {
		return e
	}
	if e := s.VerifyRelease(st.Active); e != nil {
		return e
	}
	if c, e := CompareVersion(m.Version, st.Floor); e != nil || c <= 0 {
		return errors.New("activation version floor rejected")
	}
	old, _ := s.ReleasePath(st.Active)
	next, _ := s.ReleasePath(m.SHA256)
	st.Previous = st.Active
	st.PreviousSchema = st.ActiveSchema
	st.Transaction = m.SHA256
	// A leftover snapshot before PREPARED was never used to mutate the DB.
	if e := os.RemoveAll(filepath.Join(s.Root, "transactions", st.Transaction)); e != nil {
		return e
	}
	st.LastOccurrence = st.Window.ID
	st.Approved = false
	if e := host.StopPanel(); e != nil {
		return e
	}
	restartOld := func(cause error) error {
		// Use independent bounded recovery even when the update context was canceled.
		recoveryCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		return errors.Join(cause, host.StartPanel(recoveryCtx, old))
	}
	if e := s.snapshot(st); e != nil {
		return restartOld(e)
	}
	before, e := schemaHost.MigrationHistory(ctx)
	if e != nil || len(before) != st.ActiveSchema {
		return restartOld(errors.Join(errors.New("unexpected pre-update schema"), e))
	}
	if e := s.Save(st, "PREPARED", ""); e != nil {
		return restartOld(e)
	}
	st.Active = m.SHA256
	st.Floor = m.Version
	fail := func(cause error) error {
		if e := host.StopPanel(); e != nil {
			_ = s.Save(st, "QUARANTINED", "candidate could not be stopped")
			return errors.Join(cause, e)
		}
		if e := s.restore(st); e != nil {
			_ = s.Save(st, "QUARANTINED", "snapshot restore failed")
			return errors.Join(cause, e)
		}
		st.Active = st.Previous
		st.ActiveSchema = st.PreviousSchema
		if e := s.Save(st, "ROLLED_BACK", "candidate failed health or activation"); e != nil {
			return errors.Join(cause, e)
		}
		recoveryCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if e := host.StartPanel(recoveryCtx, old); e != nil {
			return errors.Join(cause, e)
		}
		return cause
	}
	if e := s.Save(st, "SWITCHED", ""); e != nil {
		return fail(e)
	}
	if e := host.StartPanel(ctx, next); e != nil {
		return fail(e)
	}
	if e := host.CheckPanel(ctx, next); e != nil {
		return fail(e)
	}
	after, e := schemaHost.MigrationHistory(ctx)
	if e != nil {
		return fail(e)
	}
	if e = m.CheckMigrationHistory(before, after); e != nil {
		return fail(e)
	}
	st.ActiveSchema = targetSchema
	if e = verifyGame(); e != nil {
		return fail(e)
	}
	if e := s.Save(st, "HEALTHY", ""); e != nil {
		return fail(e)
	}
	if e := s.Save(st, "COMMITTED", ""); e != nil {
		return fail(e)
	}
	return nil
}

// Keep current, previous and pending release. Transaction snapshots are retained
// for interrupted recovery only, not for reverting committed application writes.
func (s *Store) Prune(st State) error {
	if st.Phase == "PREPARED" || st.Phase == "SWITCHED" || st.Phase == "HEALTHY" || st.Phase == "QUARANTINED" {
		return nil
	}
	keep := map[string]bool{st.Active: true, st.Previous: true}
	if st.Candidate != nil {
		keep[st.Candidate.SHA256] = true
	}
	dir := filepath.Join(s.Root, "releases")
	entries, e := os.ReadDir(dir)
	if e != nil {
		return e
	}
	for _, ent := range entries {
		if !ent.IsDir() || keep[ent.Name()] || !digestPattern.MatchString(ent.Name()) {
			continue
		}
		if e = os.RemoveAll(filepath.Join(dir, ent.Name())); e != nil {
			return e
		}
	}
	if e = syncDir(dir); e != nil {
		return e
	}
	tx := filepath.Join(s.Root, "transactions")
	entries, e = os.ReadDir(tx)
	if e != nil {
		return e
	}
	for _, ent := range entries {
		if ent.IsDir() && digestPattern.MatchString(ent.Name()) {
			if e = os.RemoveAll(filepath.Join(tx, ent.Name())); e != nil {
				return e
			}
		}
	}
	return syncDir(tx)
}
func (s *Store) Evaluate(st *State, c Settings, now time.Time, obs Observation) (string, error) {
	if st.Candidate == nil || (st.Phase != "READY" && st.Phase != "WINDOW_WAIT") {
		if strings.HasPrefix(st.Reason, "provider_") {
			return st.Reason, nil
		}
		return "no_candidate", nil
	}
	if st.Candidate.Channel != c.Channel {
		return "channel_changed", nil
	}
	if st.Window.ID == "" || st.Window.Zone != c.Zone || !strings.HasSuffix(st.Window.ID, fmt.Sprintf("/%02d:%02d", c.Hour, c.Minute)) {
		w, e := NextWindow(now, c.Zone, c.Hour, c.Minute)
		if e != nil {
			return "", e
		}
		st.Window = w
		st.Approved = false
		if e = s.Save(st, "WINDOW_WAIT", "maintenance scheduled"); e != nil {
			return "", e
		}
	}
	if now.Before(st.NotBefore) {
		return "postponed", nil
	}
	decision := Decision(now, st.Window, 15*time.Minute, st.LastOccurrence, Policy{Mode: c.Mode, Approved: st.Approved}, st.Candidate.Impact, obs)
	if decision == "missed_window" || decision == "already_consumed" {
		w, e := NextWindow(now, c.Zone, c.Hour, c.Minute)
		if e != nil {
			return "", e
		}
		st.Window = w
		st.Approved = false
		return decision, s.Save(st, "WINDOW_WAIT", decision)
	}
	return decision, nil
}

// RollbackCommitted preserves all writes made since the completed update. Only
// same-schema releases can be manually reverted after COMMITTED. Migrated data requires a separately approved forward repair or disaster recovery.
func (s *Store) RollbackCommitted(st *State, expected string) error {
	if st.Phase != "COMMITTED" || st.Active != expected || st.Previous == "" || st.Previous == st.Active {
		return errors.New("no matching committed rollback target")
	}
	if st.PreviousSchema != 0 && st.PreviousSchema != st.ActiveSchema {
		return errors.New("committed migration cannot be rolled back without a separate approved data recovery")
	}
	if st.Candidate != nil && len(st.Candidate.Migrations) > 0 {
		return errors.New("committed migration requires forward repair")
	}
	if e := s.VerifyRelease(st.Previous); e != nil {
		return e
	}
	st.Active = st.Previous
	st.Previous = ""
	st.Approved = false
	return s.Save(st, "ROLLED_BACK", "local operator rolled back committed Panel; current database retained")
}
