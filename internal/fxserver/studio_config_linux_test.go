package fxserver

import (
	"strings"
	"testing"
)

func TestStudioConfigurationPatch(t *testing.T) {
	cfg := GameConfig{MaxClients: 8, GameBuild: 3751}
	old := []byte("sv_maxclients 8\nsv_enforceGameBuild 3751\nensure fixture\n")
	p, b, e := studioConfigPatch(old, "sv_maxclients 16", cfg)
	if e != nil || p.MaxClientsAfter != 16 || !strings.Contains(string(b), "ensure fixture") || p.ID == "" {
		t.Fatal(p, string(b), e)
	}
	for _, d := range []string{"exec bad.cfg", "sv_maxclients 9000", "sv_licenseKey fake", "sv_maxclients 8", "sv_maxclients 16\nsv_maxclients 17"} {
		if _, _, e = studioConfigPatch(old, d, cfg); e == nil {
			t.Fatal(d)
		}
	}
	if _, _, e = studioConfigPatch([]byte("sv_maxclients 9\n"), "sv_maxclients 16", cfg); e == nil {
		t.Fatal("drift accepted")
	}
}
