package updater

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"time"
)

//go:embed tuf.cjs
var tufScript []byte

type Anchor struct {
	File   string
	SHA256 string
}

func (s *Store) Discover(ctx context.Context, st *State, c Settings, anchor Anchor) error {
	if e := c.Validate(); e != nil {
		return e
	}
	if c.Mode == "disabled" {
		return nil
	}
	if !filepath.IsAbs(anchor.File) || !digestPattern.MatchString(anchor.SHA256) {
		return errors.New("trusted release root not configured")
	}
	if st.Phase == "PREPARED" || st.Phase == "SWITCHED" || st.Phase == "HEALTHY" || st.Phase == "QUARANTINED" {
		return errors.New("unfinished recovery must be resolved")
	}
	if st.Phase == "READY" || st.Phase == "WINDOW_WAIT" {
		return nil
	}
	m, payload, cleanup, e := s.fetch(ctx, st, c, anchor, false, "")
	if cleanup != nil {
		defer cleanup()
	}
	if e != nil {
		return e
	}
	if m == nil {
		return nil
	}
	return s.stageVerified(ctx, st, *m, payload)
}

// Revalidate the exact candidate against fresh signed metadata immediately before
// activating. Offline discovery never causes an update using stale trust.
func (s *Store) Revalidate(ctx context.Context, st *State, c Settings, anchor Anchor) error {
	if st.Candidate == nil {
		return errors.New("no candidate")
	}
	m, _, cleanup, e := s.fetch(ctx, st, c, anchor, true, "")
	if cleanup != nil {
		defer cleanup()
	}
	if e != nil {
		return e
	}
	if m == nil || !reflect.DeepEqual(*m, *st.Candidate) {
		return errors.New("candidate is no longer authorized")
	}
	return nil
}
func (s *Store) fetch(ctx context.Context, st *State, c Settings, anchor Anchor, pending bool, expected string) (*Manifest, string, func(), error) {
	if e := c.Validate(); e != nil {
		return nil, "", nil, e
	}
	if !filepath.IsAbs(anchor.File) || !digestPattern.MatchString(anchor.SHA256) {
		return nil, "", nil, errors.New("trusted release root not configured")
	}
	dir, e := os.MkdirTemp(s.Root, ".fetch-")
	if e != nil {
		return nil, "", nil, e
	}
	cleanup := func() { os.RemoveAll(dir) }
	fail := func(e error) (*Manifest, string, func(), error) { return nil, "", cleanup, e }
	script := filepath.Join(dir, "client.cjs")
	if e = os.WriteFile(script, tufScript, 0400); e != nil {
		return fail(e)
	}
	params := map[string]string{"repo": c.Repo, "channel": c.Channel, "floor": st.Floor, "rootFile": anchor.File, "rootHash": anchor.SHA256, "cache": filepath.Join(s.Root, "trust"), "out": dir}
	if expected != "" {
		params["expected"] = expected
	}
	payload := filepath.Join(dir, "payload.tar")
	if pending {
		params["expected"] = st.Candidate.Version
		payload = filepath.Join(s.Root, "releases", st.Candidate.SHA256, "payload.tar")
		params["cachedPayload"] = payload
	}
	settings, _ := json.Marshal(params)
	run, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(run, "node", script, string(settings))
	cmd.Env = []string{"NODE_ENV=production", "TZ=UTC", "TMPDIR=" + dir}
	output, e := cmd.Output()
	if e != nil {
		return fail(errors.New("trusted release discovery failed; existing release unchanged"))
	}
	var result struct {
		Found bool `json:"found"`
	}
	if e = json.Unmarshal(output, &result); e != nil {
		return fail(e)
	}
	if !result.Found {
		return nil, "", cleanup, nil
	}
	f, e := os.Open(filepath.Join(dir, "manifest.json"))
	if e != nil {
		return fail(e)
	}
	m, e := DecodeManifest(f)
	f.Close()
	if e != nil {
		return fail(e)
	}
	if m.Channel != c.Channel {
		return fail(errors.New("candidate channel mismatch"))
	}
	return &m, payload, cleanup, nil
}
