package fxserver

import (
	"bufio"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Run the compiled test binary on a disposable copy of the certified runtime and
// recipe. Feed the disposable license on stdin. The fixture never exposes a public port.
func TestLiveBridgeLifecycle(t *testing.T) {
	data := os.Getenv("NODEVEYR_BRIDGE_TEST_DATA")
	if data == "" {
		t.Skip("requires a disposable certified FXServer fixture and license on stdin")
	}
	runtime, err := Active(data)
	if err != nil {
		t.Fatal(err)
	}
	config, err := ReadConfig(data, runtime)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	listener.Close()
	config.Allocation = Allocation{TCP: address, UDP: address}
	reader := bufio.NewReaderSize(os.Stdin, 256)
	line, _, err := reader.ReadLine()
	if err != nil || !secretSyntax.Match(line) {
		t.Fatal("expected a disposable license on stdin")
	}
	license := append([]byte(nil), line...)
	clear(line)
	defer clear(license)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Second)
	defer cancel()
	game := NewSupervisor(runtime, config, 5*time.Second)
	t.Cleanup(func() {
		if err := game.Stop(context.Background()); err != nil {
			t.Error(err)
		}
	})
	if err := game.Start(ctx, license); err != nil {
		t.Fatal(err)
	}

	wait := func(phase string, match func(BridgeStatus) bool) BridgeStatus {
		t.Helper()
		deadline := time.Now().Add(22 * time.Second)
		for time.Now().Before(deadline) && ctx.Err() == nil {
			status := game.BridgeStatus()
			if match(status) && game.Observe(ctx).Ready {
				t.Logf("%s: build %d, Bridge %s, generation %d, sequence %d; vanilla server ready",
					phase, runtime.Receipt.Pin.Build, status.State, status.Generation, status.Sequence)
				return status
			}
			time.Sleep(250 * time.Millisecond)
		}
		t.Fatal("timed out during", phase, "with bridge state", game.BridgeStatus().State)
		return BridgeStatus{}
	}
	command := func(effect string) {
		t.Helper()
		// Isolated fixture console only. The product console catalogue stays unchanged.
		select {
		case game.current.tasks <- effect + " " + bridgeResource:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	first := wait("initial snapshot and heartbeat", func(s BridgeStatus) bool {
		return s.State == "ready" && s.Sequence >= 2 && s.Players != nil && *s.Players == 0
	})
	if roster := game.Roster(); roster.Bridge.State != "ready" || roster.Sessions == nil || len(roster.Sessions) != 0 {
		t.Fatal("empty live roster not distinguished from an unavailable roster")
	}
	command("stop")
	wait("stopped Bridge with the vanilla server still ready", func(s BridgeStatus) bool {
		return s.State == "stale" && s.Generation == first.Generation && s.Players == nil
	})
	command("start")
	second := wait("resource start and resync", func(s BridgeStatus) bool {
		return s.State == "ready" && s.Boot == first.Boot && s.Generation > first.Generation
	})
	path := filepath.Join(config.Directory, "resources", "[nodeveyr-managed]", bridgeResource, "server.lua")
	program, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	incompatible := strings.Replace(string(program), "local version = 1", "local version = 2", 1)
	if incompatible == string(program) || atomicFile(path, []byte(incompatible)) != nil {
		t.Fatal("could not install incompatible fixture version")
	}
	command("restart")
	wait("incompatible resource version failed closed", func(s BridgeStatus) bool {
		return s.State == "stale" && s.Generation == second.Generation
	})
	if err := atomicFile(path, program); err != nil {
		t.Fatal(err)
	}
	command("restart")
	third := wait("compatible resource restart and resync", func(s BridgeStatus) bool {
		return s.State == "ready" && s.Boot == second.Boot && s.Generation > second.Generation
	})
	game.current.bridge.close()
	wait("dead Bridge listener with the vanilla server still ready", func(s BridgeStatus) bool {
		return s.State == "stale" && s.Generation == third.Generation
	})
	if err := game.Restart(ctx, license); err != nil {
		t.Fatal(err)
	}
	wait("new FXServer boot", func(s BridgeStatus) bool {
		return s.State == "ready" && s.Boot != third.Boot && s.Generation == 1
	})
	if err := game.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob(filepath.Join(config.Directory, ".nodeveyr-launch-*.cfg"))
	if err != nil || len(files) != 0 {
		t.Fatal("private launch configuration retained after shutdown")
	}
	if status := game.BridgeStatus(); status.State != "offline" {
		t.Fatal(errors.New("stopped FXServer reported live Bridge health"))
	}
}
