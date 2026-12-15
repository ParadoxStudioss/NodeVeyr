package fxserver

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRestartWaitsWhenPlayersArePresentOrUnknown(t *testing.T) {
	for _, players := range []string{`[{"id":1}]`, `null`} {
		t.Run(players, func(t *testing.T) {
			host := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/info.json":
					_, _ = w.Write([]byte(`{"resources":["chat","mapmanager","spawnmanager","basic-gamemode","fivem-map-skater"]}`))
				case "/players.json":
					_, _ = w.Write([]byte(players))
				default:
					http.NotFound(w, r)
				}
			}))
			defer host.Close()
			allocation := host.Listener.Addr().String()
			dir := t.TempDir()
			game := NewSupervisor(Runtime{}, GameConfig{Directory: dir, Allocation: Allocation{TCP: allocation, UDP: allocation}}, time.Second)
			game.snapshot.State = "running"
			game.snapshot.Generation = 2
			now := time.Now().UTC()
			if err := game.saveRestartPlan(RestartPlan{State: "scheduled", Generation: 2, DueAt: now.Add(-time.Second), ExpiresAt: now.Add(time.Minute)}); err != nil {
				t.Fatal(err)
			}
			game.checkRestartPlan(context.Background(), now, func(context.Context) ([]byte, error) {
				t.Fatal("restart proceeded without verified empty roster")
				return nil, nil
			})
			if plan := game.RestartPlan(); plan.State != "waiting_for_empty" {
				t.Fatalf("unexpected plan: %+v", plan)
			}
			if restored := restoreRestartPlan(dir); restored.State != "stale" {
				t.Fatalf("restored pending plan can repeat after process restart: %+v", restored)
			}
		})
	}
}

func TestSupervisorSerializesLifecycleAndRedactsConsole(t *testing.T) {
	runtimeDir, data := t.TempDir(), t.TempDir()
	if err := os.Chmod(data, 0o700); err != nil {
		t.Fatal(err)
	}
	resources := append([]string(nil), vanillaResources...)
	for _, resource := range resources {
		putFixture(t, filepath.Join(data, "resources", resource, "fxmanifest.lua"), "fixture", 0o600)
	}
	putFixture(t, filepath.Join(runtimeDir, "alpine/opt/cfx-server/citizen/system_resources/chat/fxmanifest.lua"), "fixture", 0o600)
	loader := filepath.Join(runtimeDir, "alpine/opt/cfx-server/ld-musl-x86_64.so.1")
	secret := "cfxk_" + strings.Repeat("a", 24)
	putFixture(t, loader, "#!/bin/sh\nprintf '\\033[31mready\\033[0m %s\\n' "+secret+"\nwhile IFS= read -r line; do [ \"$line\" = quit ] && exit 0; printf '%s\\n' \"$line\"; done\n", 0o700)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	listener.Close()
	game := NewSupervisor(Runtime{Directory: runtimeDir}, GameConfig{Directory: data, Allocation: Allocation{TCP: address, UDP: address}, MaxClients: 8, GameBuild: 3751}, time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	t.Cleanup(func() { _ = game.Stop(context.Background()) })
	if err := game.Start(ctx, []byte(secret)); err != nil {
		t.Fatal(err)
	}
	first := game.State()
	if first.PID == 0 || first.Generation != 1 {
		t.Fatalf("unexpected first launch: %+v", first)
	}
	if err := game.Start(ctx, []byte(secret)); err != nil || game.State().PID != first.PID {
		t.Fatalf("second start created another process: %v", err)
	}
	if err := game.Command("say hello"); err != nil {
		t.Fatal(err)
	}
	if err := game.Command("quit"); err == nil {
		t.Fatal("raw lifecycle command accepted")
	}
	if err := game.Restart(ctx, []byte(secret)); err != nil || game.State().Generation != 2 {
		t.Fatalf("restart failed: %v", err)
	}
	if err := game.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	state := game.State()
	if state.State != "stopped" || state.PID != 0 || state.ExitCode == nil || *state.ExitCode != 0 {
		t.Fatalf("bad stop state: %+v", state)
	}
	var output strings.Builder
	for _, line := range game.Console(0).Lines {
		output.WriteString(line.Text + "\n")
	}
	if !strings.Contains(output.String(), "ready [redacted]") || !strings.Contains(output.String(), "say hello") || strings.Contains(output.String(), secret) || strings.ContainsRune(output.String(), 0x1b) {
		t.Fatalf("unexpected synthetic console: %s", output.String())
	}
	files, err := filepath.Glob(filepath.Join(data, ".nodeveyr-launch-*.cfg"))
	if err != nil || len(files) != 0 {
		t.Fatal("private launch config retained after stop")
	}
	for i := 0; i < consoleCapacity+3; i++ {
		game.record("fixture", "line")
	}
	page := game.Console(0)
	if !page.Gap || len(page.Lines) != consoleCapacity || page.Cursor != page.Lines[len(page.Lines)-1].Cursor {
		t.Fatalf("bad cursor state: %d lines, gap %v", len(page.Lines), page.Gap)
	}
}

func putFixture(t *testing.T, filename, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(filename), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filename, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}
