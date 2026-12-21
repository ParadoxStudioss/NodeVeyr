package fxserver

import (
	"context"
	"testing"
	"time"
)

func TestFrameworkSelection(t *testing.T) {
	now := time.Now()
	esx := Resource{Name: "es_extended", Serial: 1, State: "started"}
	qb := Resource{Name: "qb-core", Serial: 2, State: "started"}
	qbox := Resource{Name: "qbx_core", Serial: 3, State: "started"}
	stopped := esx
	stopped.State = "stopped"
	for _, c := range []struct {
		name, selection, state, selected string
		resources                        []Resource
	}{
		{"vanilla", "auto", "standalone", "standalone", nil},
		{"esx", "auto", "detected", "esx", []Resource{esx}},
		{"qbcore", "auto", "detected", "qbcore", []Resource{qb}},
		{"qbox", "auto", "detected", "qbox", []Resource{qbox}},
		{"shim ambiguous", "auto", "ambiguous", "", []Resource{qb, qbox}},
		{"explicit qbox", "qbox", "detected", "qbox", []Resource{qb, qbox}},
		{"missing explicit", "esx", "not_ready", "", []Resource{qbox}},
		{"stopped", "auto", "not_ready", "", []Resource{stopped}},
		{"opt out", "standalone", "standalone", "standalone", []Resource{esx, qb}},
		{"invalid", "other", "invalid_selection", "", []Resource{esx}},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := deriveFramework(&FrameworkDiscovery{Schema: 1, Selection: c.selection}, c.resources, now)
			if s == nil || s.State != c.state || s.Selected != c.selected || !s.ObservedAt.Equal(now) {
				t.Fatalf("unexpected projection: %+v", s)
			}
		})
	}
}

func TestFrameworkInvalidMetadata(t *testing.T) {
	now := time.Now()
	for _, f := range []*FrameworkDiscovery{nil, {Schema: 2, Selection: "auto"}, {Schema: 1, Selection: "auto", Versions: map[string]string{"evil": "1.0"}}, {Schema: 1, Selection: "auto", Versions: map[string]string{"esx": "bad\nvalue"}}} {
		if deriveFramework(f, nil, now) != nil {
			t.Fatalf("invalid observation accepted: %+v", f)
		}
	}
}

func TestFrameworkBridgeLifecycle(t *testing.T) {
	b, p := fixtureOperations(t)
	ctx := context.Background()
	p.Sequence++
	p.Resources = append(p.Resources, Resource{Name: "qbx_core", Serial: 6, State: "started"})
	p.Framework = &FrameworkDiscovery{Schema: 1, Selection: "auto", Versions: map[string]string{"qbox": "1.2.3"}}
	r, status := b.poll(ctx, p)
	if status != 200 || r.FrameworkSchema != 1 || b.framework == nil || b.framework.Selected != "qbox" || b.framework.Candidates[0].Serial != 6 || b.framework.Candidates[0].Version != "1.2.3" {
		t.Fatalf("unexpected snapshot %+v, status %d", b.framework, status)
	}
	old := b.framework.ObservedAt
	if _, status = b.poll(ctx, p); status != 200 || !b.framework.ObservedAt.Equal(old) {
		t.Fatal("retry changed observation freshness")
	}
	p.Sequence++
	p.Resources[len(p.Resources)-1].Serial = 7
	p.Resources[len(p.Resources)-1].State = "stopped"
	p.Framework.Versions = nil
	if _, status = b.poll(ctx, p); status != 200 || b.framework.State != "not_ready" || b.framework.Candidates[0].Serial != 7 {
		t.Fatalf("stale selection: %+v", b.framework)
	}
	p.Sequence++
	p.Framework.Schema = 2
	if _, status = b.poll(ctx, p); status != 200 || b.framework != nil || len(b.roster) != 1 {
		t.Fatal("unsupported metadata disrupted vanilla or retained framework")
	}
	p.Sequence++
	p.Framework.Schema = 1
	if _, status = b.poll(ctx, p); status != 200 || b.framework == nil {
		t.Fatal("failed recovery")
	}
	if _, status = b.hello(ctx, bridgeHello{Version: bridgeVersion, Epoch: 2, Capability: operationsCapability}); status != 200 || b.framework != nil {
		t.Fatal("old observation survived new bridge generation")
	}
}
