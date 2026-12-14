package core

import (
	"strings"
	"testing"
)

func TestPanelReadinessWire(t *testing.T) {
	valid := /*v1*/ "{\"version\":1,\"ready\":true,\"node\":\"24.24.0\",\"sqlite\":\"3.54.1\"}"
	result, err := DecodePanelReady(strings.NewReader(valid))
	if err != nil || !result.Ready || result.SQLite != "3.54.1" {
		t.Fatalf("valid readiness response: %+v, %v", result, err)
	}
	for name, payload := range map[string]string{
		"malformed":      "{",
		"future version": strings.Replace(valid, ":1", ":2", 1),
		"unknown field":  strings.TrimSuffix(valid, "}") + ",\"futureRequired\":true}",
		"missing flag":   strings.Replace(valid, "\"ready\":true,", "", 1),
		"trailing value": valid + "{}",
		"oversize":       valid + strings.Repeat(" ", MaxReadinessBytes),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := DecodePanelReady(strings.NewReader(payload)); err == nil {
				t.Fatal("invalid Panel readiness was accepted")
			}
		})
	}
}
