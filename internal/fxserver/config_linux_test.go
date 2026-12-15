package fxserver

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConfigPreviewResolvesNestedIncludesWithoutMutation(t *testing.T) {
	directory := t.TempDir()
	files := map[string]string{
		"server.cfg":           "exec includes/network.cfg\nexec owner.cfg\nensure chat\n",
		"includes/network.cfg": "endpoint_add_tcp \"127.0.0.1:30120\" # game TCP\nendpoint_add_udp \"127.0.0.1:30120\"\n",
		"owner.cfg":            "sv_maxclients 8\nsv_enforceGameBuild 3751\n",
	}
	if err := os.Mkdir(filepath.Join(directory, "includes"), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(directory, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	preview, err := PreviewImport(directory, "server.cfg")
	if err != nil || len(preview.Files) != 3 || preview.MaxClients != 8 || preview.GameBuild != 3751 || len(preview.Resources) != 1 {
		t.Fatalf("unexpected import plan: %+v %v", preview, err)
	}
	for name, body := range files {
		got, err := os.ReadFile(filepath.Join(directory, name))
		if err != nil || string(got) != body {
			t.Fatalf("import modified %s", name)
		}
	}
}

func TestAllocationAndConfigRejectUnsupportedInputs(t *testing.T) {
	for _, bad := range []struct {
		allocation Allocation
		want       string
	}{
		{Allocation{UDP: "127.0.0.1:30120"}, "TCP allocation is required"},
		{Allocation{TCP: "127.0.0.1:30120"}, "UDP allocation is required"},
		{Allocation{TCP: "127.0.0.1:30120", UDP: "127.0.0.1:30121"}, "same address and port"},
	} {
		if _, err := bad.allocation.address(); err == nil || !strings.Contains(err.Error(), bad.want) {
			t.Fatalf("invalid allocation not rejected: %v", err)
		}
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	bound := Allocation{TCP: listener.Addr().String(), UDP: listener.Addr().String()}
	if err := bound.probe(); err == nil || !strings.Contains(err.Error(), "already bound") {
		t.Fatalf("occupied allocation not rejected: %v", err)
	}
	directory := t.TempDir()
	owner := filepath.Join(directory, "owner.cfg")
	for _, body := range []string{"endpoint_add_tcp 127.0.0.1:30120", "ensure monetization", "sv_licenseKey placeholder", "exec ../../outside.cfg", "sv_maxclients 8;quit"} {
		if err := os.WriteFile(owner, []byte(body+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := previewConfig(directory, "owner.cfg", true); err == nil {
			t.Fatalf("unsupported owner config accepted: %s", body)
		}
	}
	if err := os.Chmod(directory, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := validateRecipe(directory, Runtime{}); err == nil || !strings.Contains(err.Error(), "owned by the workload") {
		t.Fatalf("unprotected directory accepted: %v", err)
	}
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := validateRecipe(directory, Runtime{}); err == nil || !strings.Contains(err.Error(), "vanilla resource is missing") {
		t.Fatalf("missing recipe resources accepted: %v", err)
	}
}
