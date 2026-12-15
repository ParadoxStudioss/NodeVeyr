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
	"nodeveyr.local/core/internal/core"
	"nodeveyr.local/core/internal/fxserver"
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
	const usage = "usage: nodeveyr {serve|doctor|setup-claim|setup-recover-owner|runtime-install|runtime-configure|runtime-inspect|config-preview}"
	if len(args) == 0 {
		return errors.New(usage)
	}
	switch args[0] {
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
	minFree := options.Uint64("min-free-bytes", defaultReserve, "required bytes available on the data volume")
	if err := options.Parse(args[1:]); err != nil {
		return err
	}
	host, _, err := net.SplitHostPort(*listen)
	if err != nil || !net.ParseIP(host).IsLoopback() {
		return bootstrap.Failure{Code: "LISTEN_INVALID", Message: "Use a literal loopback address and port."}
	}
	var tlsConfig *tls.Config
	if *certPath != "" || *keyPath != "" {
		certificate, err := tls.LoadX509KeyPair(*certPath, *keyPath)
		if err != nil || certificate.Leaf == nil || certificate.Leaf.VerifyHostname(host) != nil {
			return bootstrap.Failure{Code: "TLS_INVALID", Message: "Provide a matching TLS certificate and key for the loopback listener."}
		}
		tlsConfig = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{certificate}}
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	instance, err := bootstrap.Open(*data, envOr("TZ", "UTC"), *minFree)
	if err != nil {
		return err
	}
	defer instance.Close()

	entry := filepath.Join(runtimeDir, "panel.cjs")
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
		return bootstrap.Failure{Code: "LISTEN_UNAVAILABLE", Message: "Choose an unused loopback address and port."}
	}
	defer listener.Close()
	panel, err := core.StartPanel(instance.Root, instance.ID, entry, *appKeyPath, os.Stderr)
	if err != nil {
		return bootstrap.Failure{Code: "PANEL_START", Message: "Check that the package can launch and its data path fits a Unix socket."}
	}
	defer panel.Close()
	game, gameErr := loadConfiguredGame(instance.Root)
	if *startGame && gameErr != nil {
		return gameErr
	}
	if *startGame {
		if err := startConfiguredGame(ctx, game, panel); err != nil {
			return err
		}
	}
	if game != nil {
		restartContext, stopRestartScheduler := context.WithCancel(ctx)
		go game.RunRestartSchedule(restartContext, panel.GameLicense)
		defer func() {
			stopRestartScheduler()
			shutdown, cancel := context.WithTimeout(context.Background(), 12*time.Second)
			defer cancel()
			if err := game.Stop(shutdown); err != nil {
				fmt.Fprintln(os.Stderr, "FXServer shutdown did not finish cleanly.")
			}
		}()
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
		operator, err := startSetupOperator(instance.Root, panel, game)
		if err != nil {
			return bootstrap.Failure{Code: "OPERATOR_UNAVAILABLE", Message: "Check the private operator socket and data directory permissions."}
		}
		defer operator.Close()
	}
	handler, err := browserHandler(filepath.Join(runtimeDir, "public"), panel, authority, game)
	if err != nil {
		return bootstrap.Failure{Code: "ASSETS_INVALID", Message: "Restore the packaged browser assets and manifest."}
	}
	server := &http.Server{
		Handler: handler, ReadHeaderTimeout: time.Second * 4, ReadTimeout: time.Second * 10,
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

func browserHandler(public string, panel *core.Panel, setupAuthority string, game *fxserver.Supervisor) (http.Handler, error) {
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
		mux.HandleFunc("GET /api/runtime/status", runtimeStatusHandler(panel, setupAuthority, game))
		mux.HandleFunc("GET /api/runtime/players", runtimePlayersHandler(panel, setupAuthority, game))
		mux.HandleFunc("GET /api/runtime/console", runtimeConsoleHandler(panel, setupAuthority, game))
		mux.HandleFunc("POST /api/runtime/effect", runtimeEffectHandler(panel, setupAuthority, game))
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
		case "", "runtime", "preferences":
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
		host, _, err := net.SplitHostPort(r.Host)
		if err != nil {
			host = r.Host
		}
		if host != "localhost" && !net.ParseIP(host).IsLoopback() {
			http.Error(w, "Unrecognized loopback host", http.StatusMisdirectedRequest)
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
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
