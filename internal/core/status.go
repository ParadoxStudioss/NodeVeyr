package core

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
)

const SchemaVersion = 1
const MaxReadinessBytes = 2048

type PanelReady struct {
	Version int    `json:"version"`
	Ready   bool   `json:"ready"`
	Node    string `json:"node"`
	SQLite  string `json:"sqlite"`
}

var versionPattern = regexp.MustCompile("^[0-9]+\\.[0-9]+\\.[0-9]+$")

func DecodePanelReady(body io.Reader) (PanelReady, error) {
	result := PanelReady{}
	data, err := io.ReadAll(io.LimitReader(body, MaxReadinessBytes+1))
	if err != nil || len(data) > MaxReadinessBytes {
		return result, errors.New("invalid readiness size")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	wire := struct {
		Version *int    `json:"version"`
		Ready   *bool   `json:"ready"`
		Node    *string `json:"node"`
		SQLite  *string `json:"sqlite"`
	}{}
	if err := decoder.Decode(&wire); err != nil || wire.Version == nil || *wire.Version != SchemaVersion ||
		wire.Ready == nil || wire.Node == nil || wire.SQLite == nil ||
		!versionPattern.MatchString(*wire.Node) || !versionPattern.MatchString(*wire.SQLite) {
		return result, errors.New("invalid readiness response")
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return result, errors.New("unexpected trailing readiness data")
	}
	return PanelReady{*wire.Version, *wire.Ready, *wire.Node, *wire.SQLite}, nil
}
