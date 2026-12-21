package updater

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"regexp"
	"strconv"
	"strings"
)

const MaxPayload = int64(2 << 30)

var digestPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)
var revisionPattern = regexp.MustCompile(`^(?:[a-f0-9]{40}|[a-f0-9]{64})$`)
var semverPattern = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$`)
var migrationPattern = regexp.MustCompile(`^[1-9][0-9]{0,14}\.[a-f0-9]{64}$`)

type Compatibility struct {
	AppABI     int `json:"appABI"`
	BridgeABI  int `json:"bridgeABI"`
	RuntimeABI int `json:"runtimeABI"`
	SchemaMin  int `json:"schemaMin"`
	SchemaMax  int `json:"schemaMax"`
}
type Manifest struct {
	Format        int           `json:"format"`
	Version       string        `json:"version"`
	Channel       string        `json:"channel"`
	Platform      string        `json:"platform"`
	Target        string        `json:"target"`
	Size          int64         `json:"size"`
	SHA256        string        `json:"sha256"`
	Impact        Impact        `json:"impact"`
	Compatibility Compatibility `json:"compatibility"`
	Migrations    []string      `json:"migrations"`
	Provenance    struct {
		SourceRevision string `json:"sourceRevision"`
	} `json:"provenance"`
}

func parseVersion(v string) []string {
	if len(v) > 100 {
		return nil
	}
	m := semverPattern.FindStringSubmatch(v)
	if m == nil {
		return nil
	}
	for _, p := range strings.Split(m[4], ".") {
		if len(p) > 1 && p[0] == '0' && numeric(p) {
			return nil
		}
	}
	return m[1:]
}
func numeric(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
func cmpNum(a, b string) int {
	var x, y big.Int
	x.SetString(a, 10)
	y.SetString(b, 10)
	return x.Cmp(&y)
}
func CompareVersion(a, b string) (int, error) {
	x, y := parseVersion(a), parseVersion(b)
	if x == nil || y == nil {
		return 0, errors.New("invalid semantic version")
	}
	for i := 0; i < 3; i++ {
		if c := cmpNum(x[i], y[i]); c != 0 {
			return c, nil
		}
	}
	if x[3] == y[3] {
		return 0, nil
	}
	if x[3] == "" {
		return 1, nil
	}
	if y[3] == "" {
		return -1, nil
	}
	xx, yy := strings.Split(x[3], "."), strings.Split(y[3], ".")
	for i := 0; i < len(xx) && i < len(yy); i++ {
		p, q := xx[i], yy[i]
		if p == q {
			continue
		}
		pn, qn := numeric(p), numeric(q)
		if pn && qn {
			return cmpNum(p, q), nil
		}
		if pn {
			return -1, nil
		}
		if qn {
			return 1, nil
		}
		return strings.Compare(p, q), nil
	}
	if len(xx) < len(yy) {
		return -1, nil
	}
	return 1, nil
}
func (m Manifest) Validate() error {
	v := parseVersion(m.Version)
	if v == nil || m.Format != 1 || m.Platform != "linux/amd64" || m.Target != "nodeveyr-linux-amd64.tar" || m.Size < 1 || m.Size > MaxPayload || !digestPattern.MatchString(m.SHA256) || !revisionPattern.MatchString(m.Provenance.SourceRevision) {
		return errors.New("invalid release manifest")
	}
	if (m.Channel != "stable" && m.Channel != "beta" && m.Channel != "nightly") || (m.Channel == "stable") != (v[3] == "") {
		return errors.New("channel/version mismatch")
	}
	switch m.Impact {
	case PanelOnly, BridgeReload, GameRestart, ProviderMaintenance:
	default:
		return errors.New("invalid impact")
	}
	c := m.Compatibility
	if c.AppABI < 1 || c.BridgeABI < 1 || c.RuntimeABI < 1 || c.SchemaMin < 1 || c.SchemaMax < c.SchemaMin || c.SchemaMax > 10000 || m.Migrations == nil || len(m.Migrations) > 128 {
		return errors.New("invalid compatibility")
	}
	seen := map[string]bool{}
	for _, p := range m.Migrations {
		if !migrationPattern.MatchString(p) || seen[p] {
			return errors.New("invalid migration list")
		}
		seen[p] = true
	}
	return nil
}
func DecodeManifest(r io.Reader) (Manifest, error) {
	var m Manifest
	d := json.NewDecoder(io.LimitReader(r, 65537))
	d.DisallowUnknownFields()
	if err := d.Decode(&m); err != nil {
		return m, err
	}
	if d.Decode(new(any)) != io.EOF {
		return m, errors.New("trailing manifest data")
	}
	return m, m.Validate()
}

// Migration identifiers bind an exact append-only database history entry to the
// signed manifest. The compatibility range covers both the input and result.
// A changed Core/Bridge ABI remains a provider boundary.
func (m Manifest) TargetSchema(schema int) (int, error) {
	if m.Impact == ProviderMaintenance {
		return 0, errors.New("provider maintenance required")
	}
	c := m.Compatibility
	if c.AppABI != 1 || c.BridgeABI != 1 || c.RuntimeABI != 1 || schema < c.SchemaMin || schema > c.SchemaMax {
		return 0, errors.New("incompatible release ABI or schema")
	}
	for i, id := range m.Migrations {
		parts := strings.Split(id, ".")
		if len(parts) != 2 || parts[0] != strconv.Itoa(schema+i+1) || !digestPattern.MatchString(parts[1]) {
			return 0, errors.New("migration must bind the next version and SQL digest")
		}
	}
	target := schema + len(m.Migrations)
	if target > c.SchemaMax {
		return 0, errors.New("migration exceeds declared compatibility range")
	}
	return target, nil
}

// CheckMigrationHistory protects existing history and requires exactly the signed
// append-only migration suffix; the candidate does not choose its own gate.
func (m Manifest) CheckMigrationHistory(before, after []string) error {
	target, err := m.TargetSchema(len(before))
	if err != nil {
		return err
	}
	if len(after) != target {
		return fmt.Errorf("unexpected candidate schema: %d, want %d", len(after), target)
	}
	for i, id := range after {
		if i < len(before) {
			if id != before[i] {
				return errors.New("candidate changed existing migration history")
			}
		} else if id != m.Migrations[i-len(before)] {
			return errors.New("candidate migration digest differs from signed manifest")
		}
	}
	return nil
}
