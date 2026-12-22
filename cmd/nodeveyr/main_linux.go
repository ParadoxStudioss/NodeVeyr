package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"syscall"
	"time"

	"nodeveyr.local/core/internal/bootstrap"
	"nodeveyr.local/core/internal/cluster"
	"nodeveyr.local/core/internal/connect"
	"nodeveyr.local/core/internal/core"
	"nodeveyr.local/core/internal/fxserver"
	"nodeveyr.local/core/internal/intelligence"
	"nodeveyr.local/core/internal/studio"
	"nodeveyr.local/core/internal/updater"
	"nodeveyr.local/core/internal/vault"
)

const defaultReserve = 64 * 1024 * 1024

var staticAsset = regexp.MustCompile("^assets/[a-zA-Z0-9._-]+\\.(js|css|svg|ico)$")

func main() {
	if err := run(os.Args[1:]); err != nil {
		var failure bootstrap.Failure
		if errors.As(err, &failure) {
			_ = json.NewEncoder(os.Stderr).Encode(map[string]any{"ready": false, "code": failure.Code, "message": failure.Message})
		} else {
			fmt.Fprintln(os.Stderr, err)
		}
		os.Exit(1)
	}
}

func run(args []string) error {
	const usage = "usage: nodeveyr {provider-serve|provider-preload|serve|doctor|setup-claim|setup-recover-owner|runtime-install|runtime-configure|runtime-inspect|config-preview|update-status|update-configure|update-configure-offline|update-check|update-approve|update-postpone|update-recover|update-rollback}"
	if len(args) == 0 {
		return errors.New(usage)
	}
	var provider *providerConfig
	if args[0] == "provider-serve" {
		if len(args) != 1 {
			return errors.New("provider-serve uses validated environment variables only")
		}
		p, e := readProviderConfig(os.Getenv)
		if e != nil {
			return e
		}
		if e = p.readAnchor(); e != nil {
			return e
		}
		provider = &p
		if e = providerDirectory(p.data); e != nil {
			return e
		}
		args = []string{"serve", "--data", p.data, "--listen", p.listen, "--tls-cert", p.cert, "--tls-key", p.key, "--update-root", p.anchor.File, "--update-root-sha256", p.anchor.SHA256}
	}
	switch args[0] {
	case "provider-preload":
		if len(args) != 1 {
			return errors.New("provider-preload uses validated environment variables only")
		}
		ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
		defer cancel()
		return providerPreload(ctx)
	case "setup-claim", "setup-recover-owner":
		return runSetupOperator(args[0], args[1:])
	case "runtime-install":
		return runRuntimeInstall(args[1:])
	case "runtime-configure":
		return runRuntimeConfigure(args[1:])
	case "runtime-inspect":
		return runRuntimeInspect(args[1:])
	case "config-preview":
		return runConfigPreview(args[1:])
	case "update-status", "update-configure", "update-configure-offline", "update-check", "update-approve", "update-postpone", "update-recover", "update-rollback":
		return runUpdateOperator(args[0], args[1:])
	case "vault-list", "vault-backup", "vault-verify", "vault-restore", "vault-reactivate", "vault-clone", "vault-fetch":
		return runVaultOperator(args[0], args[1:])
	case "serve", "doctor":
	default:
		return errors.New(usage)
	}
	executable, err := os.Executable()
	if err != nil {
		return errors.New("cannot identify the runtime package directory")
	}
	runtimeDir := filepath.Dir(executable)
	options := flag.NewFlagSet(args[0], flag.ContinueOnError)
	data := options.String("data", envOr("NODEVEYR_DATA", "/var/lib/nodeveyr"), "existing data volume directory")
	listen := options.String("listen", "127.0.0.1:8080", "loopback-only browser listener")
	certPath := options.String("tls-cert", "", "PEM certificate for the loopback HTTPS listener")
	keyPath := options.String("tls-key", "", "PEM key for the loopback HTTPS listener")
	appKeyPath := options.String("app-key-file", "", "32-byte app credential key readable only by the workload user")
	startGame := options.Bool("start-game", false, "start the installed and configured FXServer with the staged license")
	trustRoot := options.String("update-root", "", "provider-provisioned trusted TUF root file")
	trustHash := options.String("update-root-sha256", "", "independently pinned SHA-256 of root")
	minFree := options.Uint64("min-free-bytes", defaultReserve, "required bytes available on the data volume")
	if err := options.Parse(args[1:]); err != nil {
		return err
	}
	host, _, err := net.SplitHostPort(*listen)
	if err != nil || (provider == nil && !net.ParseIP(host).IsLoopback()) {
		return bootstrap.Failure{Code: "LISTEN_INVALID", Message: "Use a literal loopback address and port."}
	}
	var tlsConfig *tls.Config
	if *certPath != "" || *keyPath != "" {
		if provider != nil {
			if e := providerTLSFiles(*certPath, *keyPath); e != nil {
				return e
			}
		}
		certificate, err := tls.LoadX509KeyPair(*certPath, *keyPath)
		certHost := host
		if provider != nil {
			certHost = provider.certHost
		}
		if err != nil || certificate.Leaf == nil || certificate.Leaf.VerifyHostname(certHost) != nil {
			return bootstrap.Failure{Code: "TLS_INVALID", Message: "Provide a matching TLS certificate and key for the configured HTTPS listener."}
		}
		tlsConfig = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{certificate}}
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	zone := envOr("TZ", "UTC")
	if provider != nil {
		zone = provider.settings.Zone
	}
	instance, err := bootstrap.Open(*data, zone, *minFree)
	if err != nil {
		return err
	}
	defer instance.Close()
	vaultDir, e := vault.OpenStore(instance.Root)
	if e != nil {
		return e
	}
	if e = vault.RecoverRestore(instance.Root, vaultDir); e != nil {
		return e
	}
	if provider != nil {
		go providerConsole(ctx, stop, instance.Root, os.Stdin, os.Stdout)
	}

	store, err := updater.NewStore(instance.Root, runtimeDir, installedVersion)
	if err != nil {
		return err
	}
	if provider != nil {
		key, e := providerAppKey(instance.Root)
		if e != nil {
			return e
		}
		*appKeyPath = key
		if e = provider.provision(ctx, store); e != nil {
			if ctx.Err() != nil {
				return nil
			}
			return e
		}
	}
	state, err := store.Load()
	if err != nil {
		return err
	}
	if err = store.Recover(&state); err != nil {
		return err
	}
	if err = store.VerifyRelease(state.Active); err != nil {
		return err
	}
	activeDir, err := store.ReleasePath(state.Active)
	if err != nil {
		return err
	}
	manager := &updateManager{store: store, anchor: updater.Anchor{File: *trustRoot, SHA256: *trustHash}}
	manager.initialize(state)
	entry := filepath.Join(activeDir, "panel.cjs")
	probe, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	process := exec.CommandContext(probe, "node", entry, "--probe")
	process.Env = []string{"NODE_ENV=production", "TZ=UTC"}
	stdout, err := process.StdoutPipe()
	if err != nil || process.Start() != nil {
		return bootstrap.Failure{Code: "PANEL_RUNTIME", Message: "Run the packaged Node and Panel runtime."}
	}
	version, decodeErr := core.DecodePanelReady(stdout)
	if decodeErr != nil {
		_ = process.Process.Kill()
	}
	if err := process.Wait(); err != nil || decodeErr != nil || !version.Ready {
		return bootstrap.Failure{Code: "PANEL_RUNTIME", Message: "Run the pinned Linux amd64 Node and SQLite package."}
	}
	if args[0] == "doctor" {
		return json.NewEncoder(os.Stdout).Encode(map[string]any{
			"ready": true, "dataFormat": bootstrap.DataFormat, "instanceId": instance.ID,
			"node": version.Node, "sqlite": version.SQLite,
		})
	}

	listener, err := net.Listen("tcp", *listen)
	if err != nil {
		return bootstrap.Failure{Code: "LISTEN_UNAVAILABLE", Message: "Choose an unused authorized address and port."}
	}
	defer listener.Close()
	panel, err := core.StartPanel(instance.Root, instance.ID, entry, *appKeyPath, os.Stderr)
	if err != nil {
		return bootstrap.Failure{Code: "PANEL_START", Message: "Check that the package can launch and its data path fits a Unix socket."}
	}
	defer panel.Close()
	// A recovered database must agree with the committed schema before game start.
	if history, checkErr := readAppSchema(ctx, instance.Root); checkErr != nil || len(history) != state.ActiveSchema {
		return bootstrap.Failure{Code: "APP_SCHEMA_INVALID", Message: "Panel database does not match the active release; use local recovery."}
	}
	manager.studio, _ = studio.Open(instance.Root)
	if manager.studio != nil {
		defer manager.studio.Close()
	}
	game, gameErr := loadConfiguredGame(instance.Root)
	if (*startGame || provider != nil) && gameErr != nil {
		return gameErr
	}
	if managed := os.Getenv("NODEVEYR_STUDIO_LIVE_RESOURCE"); managed != "" {
		if game == nil || manager.studio == nil || !studio.ManagedResource(managed) {
			return errors.New("invalid provider Studio runtime resource")
		}
		pkg, e := manager.studio.ProductionPackage(managed)
		if e != nil {
			return e
		}
		if e = game.ConfigureStudio(managed, pkg.Resource != "", func() error { return studio.MaterializeRuntime(instance.Root, managed, pkg) }); e != nil {
			return e
		}
	}
	manager.cluster, _ = cluster.Open(instance.Root, instance.ID)
	manager.connect, _ = connect.Open(instance.Root, instance.ID)
	manager.clusterEpoch = clusterEpoch()
	if manager.cluster != nil && manager.cluster.RecoverControl(time.Now()) != nil {
		manager.cluster = nil
	}
	if game != nil {
		game.SetAdmissionPolicy(clusterAdmission(panel, manager.cluster))
		game.SetModerationPolicy(moderationAuthorize(panel))
		if err := game.SetAdminPolicy(func(ctx context.Context, input map[string]any) (map[string]any, error) {
			var result map[string]any
			err := moderationCall(ctx, panel, "game-admin", input, &result)
			return result, err
		}); err != nil {
			return err
		}
		moderationCtx, stopModeration := context.WithCancel(ctx)
		defer stopModeration()
		go runModeration(moderationCtx, panel, game)
	}
	if *startGame {
		if err := startConfiguredGame(ctx, game, panel); err != nil {
			return err
		}
	}
	if game != nil {
		restartContext, stopRestartScheduler := context.WithCancel(ctx)
		go game.RunRestartSchedule(restartContext, panel.GameLicense)
		game.SetPanelPID(panel.TelemetryPID)
		observationCtx, stopObservation := context.WithCancel(context.Background())
		observationDone := make(chan struct{})
		go func() { defer close(observationDone); game.RunTelemetry(observationCtx) }()
		defer func() {
			stopRestartScheduler()
			shutdown, cancel := context.WithTimeout(context.Background(), 12*time.Second)
			defer cancel()
			if err := game.Stop(shutdown); err != nil {
				fmt.Fprintln(os.Stderr, "FXServer shutdown did not finish cleanly.")
			}
			stopObservation()
			select {
			case <-observationDone:
			case <-time.After(2 * time.Second):
				fmt.Fprintln(os.Stderr, "Observation journal flush did not finish.")
			}
		}()
		if provider != nil {
			autoCtx, cancelAuto := context.WithCancel(ctx)
			autoDone := make(chan struct{})
			go func() { defer close(autoDone); providerAutoGame(autoCtx, game, panel) }()
			defer func() { cancelAuto(); <-autoDone }()
		}
	}

	var authority string
	if tlsConfig != nil {
		authority = listener.Addr().String()
		if tcp := listener.Addr().(*net.TCPAddr); tcp.Port == 443 {
			authority = tcp.IP.String()
			if tcp.IP.To4() == nil {
				authority = "[" + authority + "]"
			}
		}
		if provider != nil {
			authority = provider.authority
		}
		operator, err := startSetupOperator(instance.Root, panel, game, manager)
		if err != nil {
			return bootstrap.Failure{Code: "OPERATOR_UNAVAILABLE", Message: "Check the private operator socket and data directory permissions."}
		}
		defer operator.Close()
	}

	manager.vault = newVaultManager(instance.Root, instance.ID, *appKeyPath, panel, game, manager)
	manager.intelligence, _ = intelligence.OpenStore(instance.Root)
	manager.automation, _ = intelligence.OpenAutomationStore(manager.intelligence)
	// Recover before HTTP admission and any worker can start a new run.
	if manager.automation != nil && manager.automation.Recover(time.Now(), func(step intelligence.StepReceipt) bool { return manager.automationReceipt(game, step) }) != nil {
		manager.automation = nil
	}
	handler, err := browserHandler(filepath.Join(activeDir, "public"), panel, authority, game, manager)
	if err != nil {
		return bootstrap.Failure{Code: "ASSETS_INVALID", Message: "Restore the packaged browser assets and manifest."}
	}
	live := &handlerSwitch{}
	live.set(handler)
	manager.host = &updateHost{panel: panel, live: live, authority: authority, game: game, manager: manager, data: instance.Root}
	updateCtx, stopUpdates := context.WithCancel(ctx)
	updateDone := make(chan struct{})
	go func() { defer close(updateDone); manager.run(updateCtx) }()
	connectDone := make(chan struct{})
	go func() { defer close(connectDone); manager.runConnect(updateCtx, game) }()
	defer func() { stopUpdates(); <-connectDone }()
	clusterDone := make(chan struct{})
	go func() { defer close(clusterDone); manager.runCluster(updateCtx, game) }()
	defer func() { stopUpdates(); <-clusterDone }()
	grantDone := make(chan struct{})
	go func() { defer close(grantDone); manager.runClusterGrants(updateCtx, panel, game) }()
	defer func() { stopUpdates(); <-grantDone }()
	vaultDone := make(chan struct{})
	go func() { defer close(vaultDone); manager.vault.run(updateCtx) }()
	automationDone := make(chan struct{})
	go func() { defer close(automationDone); manager.runAutomation(updateCtx, game) }()
	defer func() { stopUpdates(); <-automationDone }()
	defer func() { stopUpdates(); <-vaultDone }()
	defer func() { stopUpdates(); <-updateDone }()
	server := &http.Server{
		Handler: live, ReadHeaderTimeout: time.Second * 4, ReadTimeout: time.Second * 10,
		WriteTimeout: time.Second * 10, IdleTimeout: time.Second * 15, MaxHeaderBytes: 16 << 10,
		TLSConfig: tlsConfig,
	}
	errorChannel := make(chan error, 1)
	go func() {
		if tlsConfig != nil {
			errorChannel <- server.ServeTLS(listener, "", "")
		} else {
			errorChannel <- server.Serve(listener)
		}
	}()
	if tlsConfig != nil {
		fmt.Fprintf(os.Stderr, "NodeVeyr listening on https://%s\n", authority)
	} else {
		fmt.Fprintf(os.Stderr, "NodeVeyr listening on %s\n", listener.Addr())
	}
	if provider != nil {
		fmt.Fprintf(os.Stdout, "NODEVEYR: Panel HTTPS https://%s; game allocation %s; published game %s\n", authority, provider.allocation.TCP, provider.publishedGame)
		if e := providerReady(ctx, *provider); e != nil {
			_ = server.Close()
			return e
		}
		fmt.Fprintln(os.Stdout, "NODEVEYR_PROVIDER_READY")
	}
	select {
	case err := <-errorChannel:
		if !errors.Is(err, http.ErrServerClosed) {
			return bootstrap.Failure{Code: "LISTEN_UNAVAILABLE", Message: "The loopback service stopped unexpectedly."}
		}
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdown); err != nil {
			_ = server.Close()
		}
	}
	return nil
}

func browserHandler(public string, panel *core.Panel, setupAuthority string, game *fxserver.Supervisor, manager *updateManager) (http.Handler, error) {
	data, err := os.ReadFile(filepath.Join(public, "asset-manifest.json"))
	if err != nil {
		return nil, err
	}
	assets := map[string]string{}
	if err := json.Unmarshal(data, &assets); err != nil || assets["index.html"] == "" {
		return nil, errors.New("missing HTML entrypoint")
	}
	for name := range assets {
		if name != "index.html" && !staticAsset.MatchString(name) {
			return nil, errors.New("unexpected browser asset path")
		}
	}
	mux := http.NewServeMux()
	if setupAuthority != "" {
		registerSetupRoutes(mux, panel, setupAuthority)
		registerModerationRoutes(mux, panel, setupAuthority)
		registerCommunityRoutes(mux, panel, setupAuthority)
		if manager != nil {
			registerConnect(mux, panel, setupAuthority, manager, game)
			registerClusterRoutes(mux, panel, setupAuthority, manager.cluster)
			registerClusterControl(mux, panel, setupAuthority, manager, game)
			if manager.studio != nil {
				registerStudioRoutes(mux, panel, setupAuthority, manager)
			}
			if manager.vault != nil {
				mux.HandleFunc("GET /api/vault", func(w http.ResponseWriter, r *http.Request) { manager.vault.status(w, r, panel, setupAuthority) })
				mux.HandleFunc("POST /api/vault/{action}", func(w http.ResponseWriter, r *http.Request) { manager.vault.action(w, r, panel, setupAuthority) })
			}
			mux.HandleFunc("GET /api/updates", manager.browserStatus(panel, setupAuthority))
			mux.HandleFunc("POST /api/updates/{action}", manager.browserAction(panel, setupAuthority))
		}
		mux.HandleFunc("GET /api/runtime/telemetry", telemetryHandler(panel, setupAuthority, game))
		mux.HandleFunc("GET /api/intelligence", intelligenceHandler(panel, setupAuthority, game, manager))
		registerIntelligenceSettings(mux, panel, setupAuthority, game, manager)
		mux.HandleFunc("POST /api/automation/preview", automationPreviewHandler(panel, setupAuthority, game, manager))
		registerAutomationState(mux, panel, setupAuthority, game, manager)
		mux.HandleFunc("GET /api/runtime/evidence", evidenceHandler(panel, setupAuthority, game))
		mux.HandleFunc("GET /api/runtime/incidents", incidentHandler(panel, setupAuthority, game))
		mux.HandleFunc("GET /api/runtime/incidents/{id}", incidentHandler(panel, setupAuthority, game))
		mux.HandleFunc("GET /api/runtime/dependencies", dependencyHandler(panel, setupAuthority, game))
		mux.HandleFunc("POST /api/runtime/observability/action", observabilityActionHandler(panel, setupAuthority, game))
		mux.HandleFunc("GET /api/runtime/status", runtimeStatusHandler(panel, setupAuthority, game))
		mux.HandleFunc("GET /api/runtime/players", runtimePlayersHandler(panel, setupAuthority, game))
		mux.HandleFunc("GET /api/runtime/console", runtimeConsoleHandler(panel, setupAuthority, game))
		mux.HandleFunc("POST /api/runtime/effect", runtimeEffectHandler(panel, setupAuthority, game))
		mux.HandleFunc("GET /api/world/{view}", worldReadHandler(panel, setupAuthority, game))
		mux.HandleFunc("POST /api/world/duty", worldDutyHandler(panel, setupAuthority, game))
		registerAlertRoutes(mux, panel, setupAuthority, game)
		mux.HandleFunc("GET /api/runtime/operations", runtimeOperationsHandler(panel, setupAuthority, game))
		mux.HandleFunc("POST /api/runtime/action", runtimeActionHandler(panel, setupAuthority, game))
		mux.HandleFunc("GET /api/runtime/events", runtimeEventsHandler(panel, setupAuthority))
	}
	mux.HandleFunc("GET /health/live", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, http.StatusOK, map[string]any{"version": core.SchemaVersion, "live": true})
	})
	mux.HandleFunc("GET /health/ready", func(w http.ResponseWriter, r *http.Request) {
		ready, err := panel.Ready(r.Context())
		if err != nil || !ready.Ready {
			reply(w, http.StatusServiceUnavailable, map[string]any{
				"version": core.SchemaVersion, "ready": false, "dataFormat": bootstrap.DataFormat, "code": "PANEL_UNAVAILABLE",
			})
			return
		}
		reply(w, http.StatusOK, map[string]any{
			"version": core.SchemaVersion, "ready": true, "dataFormat": bootstrap.DataFormat, "code": "READY",
			"node": ready.Node, "sqlite": ready.SQLite,
		})
	})
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Path[1:]
		switch name {
		case "", "runtime", "preferences", "updates", "portal", "status":
			w.Header().Set("Cache-Control", "no-cache")
			http.ServeFile(w, r, filepath.Join(public, "index.html"))
		default:
			if name == "index.html" || assets[name] == "" {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			http.ServeFile(w, r, filepath.Join(public, name))
		}
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !allowedBrowserHost(r.Host, setupAuthority) {
			http.Error(w, "Unrecognized loopback host", http.StatusMisdirectedRequest)
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		mux.ServeHTTP(w, r)
	}), nil
}

func reply(w http.ResponseWriter, status int, body map[string]any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func envOr(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}
