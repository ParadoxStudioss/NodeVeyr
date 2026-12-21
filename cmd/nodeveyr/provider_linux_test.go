package main

import (
	"bytes"
	"context"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func envFixture(over map[string]string) func(string) string {
	m := map[string]string{"NODEVEYR_RELEASE_REPO": "example/releases", "NODEVEYR_PUBLIC_AUTHORITY": "panel.example.test:40120", "SERVER_PORT": "30120", "TZ": "Europe/Prague"}
	for k, v := range over {
		m[k] = v
	}
	return func(k string) string { return m[k] }
}
func TestProviderContract(t *testing.T) {
	p, e := readProviderConfig(envFixture(nil))
	if e != nil {
		t.Fatal(e)
	}
	if p.data != providerRoot || p.listen != "0.0.0.0:40120" || p.allocation.TCP != "0.0.0.0:30120" || p.allocation.TCP != p.allocation.UDP || p.settings.Zone != "Europe/Prague" || p.settings.Hour != 0 || p.settings.Mode != "scheduled" {
		t.Fatalf("unexpected provider contract %+v", p)
	}
	for _, x := range []map[string]string{{"NODEVEYR_PORT": "30120"}, {"SERVER_PORT": "0"}, {"SERVER_PORT": "1;id"}, {"NODEVEYR_PORT": "040120"}, {"NODEVEYR_PUBLIC_AUTHORITY": "https://evil.test:40120"}, {"NODEVEYR_PUBLIC_AUTHORITY": "127.0.0.1:40120"}, {"NODEVEYR_PUBLIC_AUTHORITY": "localhost:40120"}, {"NODEVEYR_RELEASE_REPO": "https://evil.test"}, {"NODEVEYR_TZ": "Mars/Olympus"}, {"FXSERVER_CHANNEL": "latest"}, {"FXSERVER_BUILD": "3"}, {"STARTUP": "/bin/sh -c id"}, {"NODEVEYR_DATA": "/tmp/unsafe"}, {"NODEVEYR_VERSION": "9.9.9"}, {"NODEVEYR_GAME_PUBLIC": "server.example.test:1234"}} {
		if _, e := readProviderConfig(envFixture(x)); e == nil {
			t.Fatalf("accepted invalid %v", x)
		}
	}
	p, e = readProviderConfig(envFixture(map[string]string{"NODEVEYR_PUBLIC_AUTHORITY": "panel.example.test:443", "NODEVEYR_TZ": "UTC", "FXSERVER_CHANNEL": "latest", "FXSERVER_BUILD": "1234", "FXSERVER_SHA256": strings.Repeat("a", 64)}))
	if e != nil || p.authority != "panel.example.test" || p.pin.Build != 1234 || p.settings.Zone != "UTC" {
		t.Fatalf("valid override rejected %+v %v", p, e)
	}
}
func TestProviderHostFence(t *testing.T) {
	for _, host := range []string{"localhost", "127.0.0.1:40120", "panel.example.test", "other.example.test:40120", "panel.example.test:40121"} {
		if allowedBrowserHost(host, "panel.example.test:40120") {
			t.Fatal("wrong host accepted", host)
		}
	}
	if !allowedBrowserHost("panel.example.test:40120", "panel.example.test:40120") || !allowedBrowserHost("127.0.0.1:1234", "") {
		t.Fatal("expected allowed host")
	}
}
func TestProviderKeyPreservedAndMissingRefused(t *testing.T) {
	dir := t.TempDir()
	if e := os.Mkdir(filepath.Join(dir, "state"), 0700); e != nil {
		t.Fatal(e)
	}
	p, e := providerAppKey(dir)
	if e != nil {
		t.Fatal(e)
	}
	old, e := os.ReadFile(p)
	if e != nil || len(old) != 32 {
		t.Fatal("key invalid", e)
	}
	again, e := providerAppKey(dir)
	if e != nil || again != p {
		t.Fatal(e)
	}
	next, _ := os.ReadFile(p)
	if !bytes.Equal(old, next) {
		t.Fatal("key replaced")
	}
	if e = os.Remove(p); e != nil {
		t.Fatal(e)
	}
	if e = os.MkdirAll(filepath.Join(dir, "data", "app"), 0700); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(dir, "data", "app", "app.sqlite"), []byte("fixture"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = providerAppKey(dir); e == nil {
		t.Fatal("regenerated missing key on existing DB")
	}
}
func TestProviderConsoleStopAndNoEcho(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var out bytes.Buffer
	providerConsole(ctx, cancel, t.TempDir(), strings.NewReader("untrusted-secret-value\nnodeveyr-stop\n"), &out)
	if ctx.Err() == nil || !strings.Contains(out.String(), "graceful shutdown requested") || strings.Contains(out.String(), "untrusted-secret-value") {
		t.Fatal(out.String())
	}
}

func TestProviderTLSReadiness(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "example.com:40120" || r.URL.Path != "/health/ready" {
			t.Error("unexpected authority", r.Host, r.URL.Path)
			w.WriteHeader(421)
			return
		}
		w.Write([]byte(`{"ready":true}`))
	}))
	defer srv.Close()
	cert := filepath.Join(t.TempDir(), "cert.pem")
	if e := os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600); e != nil {
		t.Fatal(e)
	}
	p := providerConfig{authority: "example.com:40120", certHost: "example.com", cert: cert, listen: srv.Listener.Addr().String()}
	if e := providerReady(context.Background(), p); e != nil {
		t.Fatal(e)
	}
}

func TestProviderMountContract(t *testing.T) {
	s := "1 0 0:1 / /home/container rw - ext4 /dev/fixture rw\n2 1 0:1 / /home/container-other rw - ext4 /dev/fixture rw\n"
	if !mountedAt(strings.NewReader(s), "/home/container") || mountedAt(strings.NewReader(s), "/home") || mountedAt(strings.NewReader(s), "/mnt/server") {
		t.Fatal("wrong mount identity")
	}
}
