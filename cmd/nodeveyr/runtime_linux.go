package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"nodeveyr.local/core/internal/bootstrap"
	"nodeveyr.local/core/internal/core"
	"nodeveyr.local/core/internal/fxserver"
)

type runtimeInspection struct {
	Process fxserver.Snapshot     `json:"process"`
	Console fxserver.ConsolePage  `json:"console"`
	Bridge  fxserver.BridgeStatus `json:"bridge"`
}

func runtimeStatusHandler(panel *core.Panel, authority string, game *fxserver.Supervisor) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Values("Origin")
		session := setupSession(r)
		if r.TLS == nil || r.Host != authority || r.URL.RawQuery != "" || len(origin) > 1 ||
			(len(origin) == 1 && origin[0] != "https://"+authority) || session == "" {
			reply(w, http.StatusForbidden, map[string]any{"code": "runtime_access_denied"})
			return
		}
		allowed, err := panel.CanReadRuntime(r.Context(), session, false)
		if err != nil {
			reply(w, http.StatusServiceUnavailable, map[string]any{"code": "runtime_status_unavailable"})
			return
		}
		if !allowed {
			reply(w, http.StatusForbidden, map[string]any{"code": "runtime_access_denied"})
			return
		}
		if game == nil {
			reply(w, http.StatusOK, map[string]any{"state": "inactive"})
			return
		}
		state := game.State()
		reply(w, http.StatusOK, map[string]any{"state": state.State, "build": state.Build, "changedAt": state.ChangedAt,
			"generation": state.Generation, "server": game.Observe(r.Context()), "restart": game.RestartPlan()})
	}
}

func runtimeInspectHandler(game *fxserver.Supervisor) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		after, err := strconv.ParseUint(r.URL.Query().Get("after"), 10, 64)
		if err != nil {
			reply(w, http.StatusBadRequest, map[string]any{"code": "invalid_console_cursor"})
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(runtimeInspection{Process: game.State(), Console: game.Console(after), Bridge: game.BridgeStatus()})
	}
}

func runRuntimeInspect(args []string) error {
	options := flag.NewFlagSet("runtime-inspect", flag.ContinueOnError)
	data := options.String("data", envOr("NODEVEYR_DATA", "/var/lib/nodeveyr"), "running instance data directory")
	after := options.Uint64("after", 0, "last observed FXServer console cursor")
	if err := options.Parse(args); err != nil {
		return err
	}
	if options.NArg() != 0 || !filepath.IsAbs(*data) {
		return errors.New("run nodeveyr runtime-inspect --help for usage")
	}
	client, err := localOperatorClient(*data, "runtime-inspect")
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	response, err := client.Get("http://operator.local/runtime-inspect?after=" + strconv.FormatUint(*after, 10))
	if err != nil {
		return errors.New("the local runtime operator is unavailable")
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotFound {
		return errors.New("the local instance did not start FXServer supervision")
	}
	var snapshot runtimeInspection
	if response.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(response.Body, 8<<20)).Decode(&snapshot) != nil {
		return errors.New("the local runtime inspection could not be read")
	}
	return json.NewEncoder(os.Stdout).Encode(snapshot)
}

func loadConfiguredGame(data string) (*fxserver.Supervisor, error) {
	runtime, err := fxserver.Active(data)
	if err != nil {
		return nil, err
	}
	config, err := fxserver.ReadConfig(data, runtime)
	if err != nil {
		return nil, err
	}
	return fxserver.NewSupervisor(runtime, config, 5*time.Second), nil
}

func startConfiguredGame(ctx context.Context, game *fxserver.Supervisor, panel *core.Panel) error {
	wait, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		if ready, err := panel.Ready(wait); err == nil && ready.Ready {
			break
		}
		select {
		case <-wait.Done():
			return errors.New("Panel did not become ready for FXServer launch")
		case <-ticker.C:
		}
	}
	license, err := panel.GameLicense(wait)
	if err != nil {
		return err
	}
	defer clear(license)
	return game.Start(ctx, license)
}

func runRuntimeInstall(args []string) error {
	options := flag.NewFlagSet("runtime-install", flag.ContinueOnError)
	data := options.String("data", envOr("NODEVEYR_DATA", "/var/lib/nodeveyr"), "existing data volume directory")
	pin := fxserver.CertifiedLegacy()
	options.StringVar(&pin.Channel, "channel", pin.Channel, "Legacy Linux publisher channel")
	options.IntVar(&pin.Build, "build", pin.Build, "approved FXServer build")
	options.StringVar(&pin.SHA256, "sha256", pin.SHA256, "approved archive SHA-256")
	if err := options.Parse(args); err != nil {
		return err
	}
	if options.NArg() != 0 {
		return errors.New("runtime-install takes only named options")
	}
	instance, err := bootstrap.Open(*data, envOr("TZ", "UTC"), defaultReserve)
	if err != nil {
		return err
	}
	defer instance.Close()
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()
	started := time.Now()
	runtime, err := fxserver.Install(ctx, instance.Root, pin, func(stage string, received int64) {
		fmt.Fprintf(os.Stderr, "FXServer installation %s (%d bytes, %s elapsed)\n", stage, received, time.Since(started).Round(time.Millisecond))
	})
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(runtime)
}

func runRuntimeConfigure(args []string) error {
	options := flag.NewFlagSet("runtime-configure", flag.ContinueOnError)
	data := options.String("data", envOr("NODEVEYR_DATA", "/var/lib/nodeveyr"), "existing data volume directory")
	var allocation fxserver.Allocation
	options.StringVar(&allocation.TCP, "tcp", "", "authorized game TCP address and port")
	options.StringVar(&allocation.UDP, "udp", "", "authorized game UDP address and port")
	if err := options.Parse(args); err != nil {
		return err
	}
	if options.NArg() != 0 {
		return errors.New("runtime-configure takes only named options")
	}
	instance, err := bootstrap.Open(*data, envOr("TZ", "UTC"), defaultReserve)
	if err != nil {
		return err
	}
	defer instance.Close()
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()
	config, err := fxserver.Configure(ctx, instance.Root, allocation)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(config)
}

func runConfigPreview(args []string) error {
	options := flag.NewFlagSet("config-preview", flag.ContinueOnError)
	directory := options.String("from", "", "copy of the existing server configuration directory")
	entry := options.String("entry", "server.cfg", "relative entry config in the copied directory")
	against := options.String("against-data", "", "optional NodeVeyr data directory for a read-only comparison")
	if err := options.Parse(args); err != nil {
		return err
	}
	if *directory == "" || options.NArg() != 0 {
		return errors.New("config-preview needs the copied configuration directory")
	}
	preview, err := fxserver.PreviewImport(*directory, *entry)
	if err != nil {
		return err
	}
	if *against != "" {
		runtime, err := fxserver.Active(*against)
		if err != nil {
			return err
		}
		current, err := fxserver.ReadConfig(*against, runtime)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(struct {
			Current  fxserver.GameConfig    `json:"current"`
			Proposed fxserver.ConfigPreview `json:"proposed"`
		}{current, preview})
	}
	return json.NewEncoder(os.Stdout).Encode(preview)
}
