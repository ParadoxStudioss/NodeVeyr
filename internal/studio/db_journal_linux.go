package studio

import (
	"encoding/json"
	"errors"
	"time"
)

type DatabaseEvent struct {
	Operation string    `json:"operation"`
	Action    string    `json:"action"`
	State     string    `json:"state"`
	Backup    string    `json:"backup,omitempty"`
	At        time.Time `json:"at"`
	LatencyMS float64   `json:"latencyMs,omitempty"`
}

func (w *Workspace) dbHistory() ([]DatabaseEvent, error) {
	v := []DatabaseEvent{}
	b, e := readPackageAt(w.deployments, "db-history.json")
	if errors.Is(e, ErrMissing) {
		return v, nil
	}
	if e != nil {
		return nil, e
	}
	e = json.Unmarshal(b, &v)
	if len(v) > 256 {
		return nil, ErrLimit
	}
	return v, e
}
func (w *Workspace) DatabaseHistory() ([]DatabaseEvent, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.dbHistory()
}

// Do not retain SQL, query results, row keys or replacement values.
func (w *Workspace) RecordDatabase(v DatabaseEvent) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	rows, e := w.dbHistory()
	if e != nil {
		return e
	}
	v.At = time.Now().UTC()
	rows = append(rows, v)
	if len(rows) > 256 {
		rows = rows[len(rows)-256:]
	}
	b, e := json.Marshal(rows)
	if e != nil {
		return e
	}
	return atomicAt(w.deployments, "db-history.json", b)
}
