package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
)

// SeedReceipt binds the provider image's immutable package to a TUF-verified
// release. On subsequent offline boots, no network fetch is needed. The image
// and independent trust anchor remain the provider's responsibility.
type SeedReceipt struct {
	Version    string `json:"version"`
	RootHash   string `json:"rootHash"`
	TreeHash   string `json:"treeHash"`
	TargetHash string `json:"targetHash"`
}

func seedTreeHash(dir string) (string, error) {
	if e := verifyWeb(dir); e != nil {
		return "", e
	}
	names := append([]string(nil), requiredFiles...)
	e := filepath.WalkDir(filepath.Join(dir, "public", "assets"), func(p string, d os.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if d.IsDir() {
			return nil
		}
		n, e := filepath.Rel(dir, p)
		if e != nil || !assetPattern.MatchString(n) || !d.Type().IsRegular() {
			return errors.New("unsafe seed asset")
		}
		names = append(names, n)
		return nil
	})
	if e != nil {
		return "", e
	}
	sort.Strings(names)
	h := sha256.New()
	for _, n := range names {
		p := filepath.Join(dir, n)
		i, e := os.Lstat(p)
		if e != nil || !i.Mode().IsRegular() {
			return "", errors.New("unsafe seed file")
		}
		v, e := fileDigest(p)
		if e != nil {
			return "", e
		}
		fmt.Fprintf(h, "%s\x00%s\n", n, v)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (s *Store) VerifyInitialSeed(ctx context.Context, c Settings, anchor Anchor) error {
	return s.verifyInitialSeed(ctx, c, anchor, s.fetch)
}

// The production fetcher is TUF-only. Tests inject an already-authenticated
// target to exercise the local install/receipt transaction independently.
type seedFetch func(context.Context, *State, Settings, Anchor, bool, string) (*Manifest, string, func(), error)

func (s *Store) verifyInitialSeed(ctx context.Context, c Settings, anchor Anchor, fetch seedFetch) error {
	if e := c.Validate(); e != nil {
		return e
	}
	if !filepath.IsAbs(anchor.File) || !digestPattern.MatchString(anchor.SHA256) {
		return errors.New("provider trust anchor required")
	}
	i, e := os.Lstat(anchor.File)
	if e != nil || !i.Mode().IsRegular() || i.Size() < 1 || i.Size() > 512<<10 {
		return errors.New("invalid provider trust anchor")
	}
	hash, e := fileDigest(anchor.File)
	if e != nil || hash != anchor.SHA256 {
		return errors.New("provider trust anchor digest mismatch")
	}
	tree, e := seedTreeHash(s.Base)
	if e != nil {
		return e
	}
	receiptPath := filepath.Join(s.Root, "provider-seed.json")
	var r SeedReceipt
	if info, e := os.Lstat(receiptPath); e == nil && !info.Mode().IsRegular() {
		return errors.New("unsafe provider seed receipt")
	}
	if e = readJSON(receiptPath, &r); e == nil {
		if r.Version != s.Installed || r.RootHash != anchor.SHA256 || r.TreeHash != tree || !digestPattern.MatchString(r.TargetHash) {
			return errors.New("provider seed changed; explicit provider repair required")
		}
		return nil
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	// The immutable provider image is built from a stable release; its exact
	// signed version must exist on the selected repository, regardless of update channel.
	seedSettings := c
	seedSettings.Channel = "stable"
	seedSettings.Mode = "manual"
	st := State{Floor: "0.0.0"}
	m, p, cleanup, e := fetch(ctx, &st, seedSettings, anchor, false, s.Installed)
	if cleanup != nil {
		defer cleanup()
	}
	if e != nil {
		return e
	}
	if m == nil || m.Version != s.Installed {
		return errors.New("signed provider seed release is unavailable")
	}
	if e = m.Validate(); e != nil {
		return e
	}
	if e = checkPayload(p, *m); e != nil {
		return e
	}
	tmp, e := os.MkdirTemp(s.Root, ".seed-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(tmp)
	if e = extractPanel(ctx, p, tmp); e != nil {
		return e
	}
	remote, e := seedTreeHash(tmp)
	if e != nil || remote != tree {
		return errors.New("signed seed does not match provider image")
	}
	return atomicJSON(receiptPath, SeedReceipt{s.Installed, anchor.SHA256, tree, m.SHA256})
}
