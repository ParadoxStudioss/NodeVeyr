package fxserver

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFrameworkOwnerConfiguration(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "owner.cfg")
	if err := os.MkdirAll(filepath.Join(dir, "resources", "[framework]", "qb-core"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "resources", "[framework]", "qb-core", "fxmanifest.lua"), []byte("version '1.2.3'"), 0600); err != nil {
		t.Fatal(err)
	}
	write := func(value string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	base := "sv_maxclients 32\nsv_enforceGameBuild 3751\n"
	write(base + "set nodeveyr_framework qbcore\nset nodeveyr_adapter_version 1.2.3\nset nodeveyr_character_read 1\nensure qb-core\n")
	c, e := loadOwnerConfig(dir, Allocation{TCP: "127.0.0.1:30120", UDP: "127.0.0.1:30120"})
	if e != nil || c.FrameworkSettings["nodeveyr_framework"] != "qbcore" || len(c.FrameworkResources) != 1 {
		t.Fatalf("config %+v %v", c, e)
	}
	b := &runtimeBridge{address: "127.0.0.1:32123", credential: "fixture"}
	f, e := launchConfig(c, []byte("fixture-license"), b)
	if e != nil {
		t.Fatal(e)
	}
	content, e := os.ReadFile(f)
	if e != nil || !strings.Contains(string(content), "set nodeveyr_framework \"qbcore\"\n") || strings.Index(string(content), "ensure qb-core\n") > strings.Index(string(content), "ensure nodeveyr_bridge\n") {
		t.Fatal("wrong launch order", e)
	}
	for _, bad := range []string{"set nodeveyr_bridge_credential bad\n", "setr nodeveyr_world_read 1\n", "ensure nodeveyr_bridge\n", "ensure qb-core\nensure qb-core\n", "set nodeveyr_world_read 1\nset nodeveyr_world_read 0\n", "exec other.cfg\n"} {
		write(base + bad)
		if _, e := loadOwnerConfig(dir, c.Allocation); e == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}
