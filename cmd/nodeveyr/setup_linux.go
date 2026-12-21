package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"nodeveyr.local/core/internal/core"
	"nodeveyr.local/core/internal/fxserver"
)

const (
	setupBodyLimit     = 2048
	setupSessionCookie = "__Host-NodeVeyr-Setup"
	staffSessionCookie = "__Host-NodeVeyr-StageStaff"
)

var setupToken = regexp.MustCompile(`^[a-f0-9]{64}$`)
var recoveredUsername = regexp.MustCompile(`^[a-z0-9._-]{3,32}$`)
var recoveredPassword = regexp.MustCompile(`^[A-Za-z0-9_-]{32}$`)
var setupIdempotencyKey = regexp.MustCompile(`^[A-Za-z0-9._-]{8,128}$`)

func registerSetupRoutes(mux *http.ServeMux, panel *core.Panel, authority string) {
	openStreams := make(chan struct{}, 4)
	mux.HandleFunc("GET /api/setup/staff/events", func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Values("Origin")
		if r.TLS == nil || r.Host != authority || r.URL.RawQuery != "" ||
			len(origin) != 1 || origin[0] != "https://"+authority {
			reply(w, http.StatusForbidden, map[string]any{"code": "setup_origin"})
			return
		}
		token := setupSessionFromCookie(r, staffSessionCookie)
		if token == "" {
			reply(w, http.StatusForbidden, map[string]any{"code": "staff_session_required"})
			return
		}
		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") ||
			!containsHTTPToken(r.Header.Values("Connection"), "upgrade") || r.ContentLength != 0 {
			reply(w, http.StatusBadRequest, map[string]any{"code": "websocket_upgrade_required"})
			return
		}
		panel.StaffEvents(w, r, token)
	})
	mux.HandleFunc("GET /api/setup/events", func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Values("Origin")
		if r.TLS == nil || r.Host != authority || r.URL.RawQuery != "" || len(origin) > 1 ||
			(len(origin) == 1 && origin[0] != "https://"+authority) {
			reply(w, http.StatusForbidden, map[string]any{"code": "setup_origin"})
			return
		}
		token := setupSession(r)
		if token == "" {
			reply(w, http.StatusForbidden, map[string]any{"code": "setup_session_required"})
			return
		}
		select {
		case openStreams <- struct{}{}:
			defer func() { <-openStreams }()
		default:
			reply(w, http.StatusTooManyRequests, map[string]any{"code": "busy"})
			return
		}
		streamSetupEvents(w, r, panel, token)
	})
	mux.HandleFunc("GET /api/setup", func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.Host != authority || r.URL.RawQuery != "" {
			reply(w, http.StatusForbidden, map[string]any{"code": "setup_origin"})
			return
		}
		response, err := panel.SetupPhase(r.Context(), setupSession(r))
		writeSetupResponse(w, response, err)
	})
	registerSetupSubmission := func(path string, issuesSession bool) {
		mux.HandleFunc("POST /api"+path, func(w http.ResponseWriter, r *http.Request) {
			origin := r.Header.Values("Origin")
			if r.TLS == nil || r.Host != authority || r.URL.RawQuery != "" ||
				len(origin) != 1 || origin[0] != "https://"+authority {
				reply(w, http.StatusForbidden, map[string]any{"code": "setup_origin"})
				return
			}
			contentType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if err != nil || contentType != "application/json" {
				reply(w, http.StatusUnsupportedMediaType, map[string]any{"code": "setup_content_type"})
				return
			}
			body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, setupBodyLimit))
			if err != nil {
				reply(w, http.StatusBadRequest, map[string]any{"code": "invalid_request"})
				return
			}
			defer clear(body)
			key := ""
			journaled := path == "/setup/defer" || path == "/setup/license" || path == "/setup/owner-credentials" ||
				path == "/setup/staff/invite" || path == "/setup/staff/revoke" || path == "/setup/privacy"
			if keys := r.Header.Values("Idempotency-Key"); journaled && len(keys) > 0 {
				if len(keys) != 1 || !setupIdempotencyKey.MatchString(keys[0]) {
					reply(w, http.StatusBadRequest, map[string]any{"code": "invalid_idempotency_key"})
					return
				}
				key = keys[0]
			}
			sessionCookie := setupSessionCookie
			if path == "/setup/staff/snapshot" || path == "/setup/staff/accept" {
				sessionCookie = staffSessionCookie
			}
			response, err := panel.SubmitSetup(r.Context(), path, setupSessionFromCookie(r, sessionCookie), key, bytes.NewReader(body))
			if issuesSession && err == nil && response.StatusCode == http.StatusCreated {
				session := response.Header.Get("X-NodeVeyr-Setup-Session")
				if !setupToken.MatchString(session) {
					response.Body.Close()
					reply(w, http.StatusServiceUnavailable, map[string]any{"code": "setup_unavailable"})
					return
				}
				http.SetCookie(w, &http.Cookie{
					Name: sessionCookie, Value: session, Path: "/",
					Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
				})
			}
			if (path == "/setup/logout" || path == "/setup/owner-credentials") &&
				err == nil && response.StatusCode == http.StatusOK {
				http.SetCookie(w, &http.Cookie{
					Name: setupSessionCookie, Path: "/", MaxAge: -1,
					Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
				})
			}
			if path == "/setup/audit/export" || path == "/setup/privacy" {
				w.Header().Set("Cache-Control", "no-store")
			}
			writeSetupResponse(w, response, err)
		})
	}
	registerSetupSubmission("/setup/claim", true)
	registerSetupSubmission("/setup/resume", true)
	registerSetupSubmission("/setup/mfa/begin", false)
	registerSetupSubmission("/setup/mfa/confirm", true)
	registerSetupSubmission("/setup/mfa/step-up", true)
	registerSetupSubmission("/setup/recovery-codes", false)
	registerSetupSubmission("/setup/owner-credentials", false)
	registerSetupSubmission("/setup/license", false)
	registerSetupSubmission("/setup/audit", false)
	registerSetupSubmission("/setup/audit/verify", false)
	registerSetupSubmission("/setup/audit/export", false)
	registerSetupSubmission("/setup/privacy", false)
	registerSetupSubmission("/setup/staff/invite", false)
	registerSetupSubmission("/setup/staff/accept", true)
	registerSetupSubmission("/setup/staff/snapshot", false)
	registerSetupSubmission("/setup/staff/revoke", false)
	registerSetupSubmission("/setup/defer", false)
	registerSetupSubmission("/setup/logout", false)
}

func containsHTTPToken(values []string, token string) bool {
	for _, value := range values {
		for part := range strings.SplitSeq(value, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}

func streamSetupEvents(w http.ResponseWriter, r *http.Request, panel *core.Panel, token string) {
	// Leave time for the response to close before the listener's write deadline.
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	controller := http.NewResponseController(w)
	var previous string
	for {
		state, status := setupEventSnapshot(ctx, panel, token)
		if status != http.StatusOK {
			if previous == "" {
				code := "setup_unavailable"
				if status == http.StatusForbidden {
					code = "setup_session_required"
				}
				reply(w, status, map[string]any{"code": code})
			}
			return
		}
		if state != previous {
			if previous == "" {
				w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
				w.Header().Set("Cache-Control", "no-store")
			}
			if _, err := fmt.Fprintf(w, "event: setup\ndata: %s\n\n", state); err != nil {
				return
			}
			if err := controller.Flush(); err != nil {
				return
			}
			previous = state
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func setupEventSnapshot(ctx context.Context, panel *core.Panel, token string) (string, int) {
	response, err := panel.SetupPhase(ctx, token)
	if err != nil {
		return "", http.StatusServiceUnavailable
	}
	defer response.Body.Close()
	var snapshot struct {
		Phase             string `json:"phase"`
		LicenseConfigured bool   `json:"licenseConfigured"`
		CanResume         bool   `json:"canResume"`
	}
	if response.StatusCode != http.StatusOK ||
		json.NewDecoder(io.LimitReader(response.Body, setupBodyLimit)).Decode(&snapshot) != nil {
		return "", http.StatusServiceUnavailable
	}
	if !snapshot.CanResume || snapshot.Phase == "" {
		return "", http.StatusForbidden
	}
	state, err := json.Marshal(snapshot)
	if err != nil {
		return "", http.StatusServiceUnavailable
	}
	return string(state), http.StatusOK
}

func setupSession(r *http.Request) string {
	return setupSessionFromCookie(r, setupSessionCookie)
}

func setupSessionFromCookie(r *http.Request, cookie string) string {
	cookies := r.CookiesNamed(cookie)
	if len(cookies) == 1 && setupToken.MatchString(cookies[0].Value) {
		return cookies[0].Value
	}
	return ""
}

func operatorPath(data string) string {
	return filepath.Join(data, "run", "operator", "setup.sock")
}

func startSetupOperator(data string, panel *core.Panel, game *fxserver.Supervisor, manager *updateManager) (*http.Server, error) {
	path := operatorPath(data)
	directory := filepath.Dir(path)
	if err := os.Mkdir(directory, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	info, err := os.Lstat(directory)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 ||
		int(info.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return nil, errors.New("unsafe operator directory")
	}
	// Instance ownership is held by the caller, so any prior socket belongs to a stopped generation.
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 || int(info.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
			return nil, errors.New("unsafe operator socket")
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	listener, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		listener.Close()
		return nil, err
	}
	mux := http.NewServeMux()
	if manager != nil {
		manager.registerOperator(mux)
	}
	mux.HandleFunc("POST /claim", func(w http.ResponseWriter, r *http.Request) {
		response, err := panel.IssueClaim(r.Context())
		writeSetupResponse(w, response, err)
	})
	mux.HandleFunc("POST /recover-owner", func(w http.ResponseWriter, r *http.Request) {
		response, err := panel.RecoverOwner(r.Context())
		writeSetupResponse(w, response, err)
	})
	if game != nil {
		mux.HandleFunc("GET /runtime-inspect", runtimeInspectHandler(game))
	}
	// This socket is private to the workload UID; the Panel independently authorizes every browser stream frame.
	mux.HandleFunc("GET /runtime-events", func(w http.ResponseWriter, r *http.Request) {
		after, err := strconv.ParseUint(r.URL.Query().Get("after"), 10, 64)
		if err != nil {
			reply(w, 400, map[string]any{"code": "invalid_console_cursor"})
			return
		}
		frame := map[string]any{"roster": fxserver.RosterSnapshot{Bridge: fxserver.BridgeStatus{State: "offline"}}, "operations": fxserver.OperationsSnapshot{Bridge: fxserver.BridgeStatus{State: "offline"}}, "console": fxserver.ConsolePage{}}
		if game != nil {
			snapshot := game.LiveFrame(after)
			frame["roster"] = snapshot.Roster
			frame["operations"] = snapshot.Operations
			frame["console"] = snapshot.Console
		}
		reply(w, 200, frame)
	})
	server := &http.Server{
		Handler: mux, ReadHeaderTimeout: time.Second, ReadTimeout: time.Second,
		WriteTimeout: 2 * time.Second, MaxHeaderBytes: 2048,
	}
	// Track the listener before returning so an immediate shutdown also closes its socket.
	go func() {
		defer listener.Close()
		_ = server.Serve(listener)
	}()
	return server, nil
}

func writeSetupResponse(w http.ResponseWriter, response *http.Response, err error) {
	if err == nil {
		defer response.Body.Close()
		body, readErr := io.ReadAll(io.LimitReader(response.Body, setupBodyLimit+1))
		if readErr == nil && len(body) <= setupBodyLimit && json.Valid(body) {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(response.StatusCode)
			_, _ = w.Write(body)
			return
		}
	}
	reply(w, http.StatusServiceUnavailable, map[string]any{"code": "setup_unavailable"})
}

func runSetupOperator(command string, args []string) error {
	options := flag.NewFlagSet(command, flag.ContinueOnError)
	data := options.String("data", envOr("NODEVEYR_DATA", "/var/lib/nodeveyr"), "running instance data directory")
	endpoint := "claim"
	confirm := false
	if command == "setup-recover-owner" {
		endpoint = "recover-owner"
		options.BoolVar(&confirm, "confirm", false, "replace the owner password and require fresh MFA enrollment")
	}
	if err := options.Parse(args); err != nil {
		return err
	}
	if options.NArg() != 0 || !filepath.IsAbs(*data) {
		return fmt.Errorf("run nodeveyr %s --help for usage", command)
	}
	if endpoint == "recover-owner" && !confirm {
		return errors.New("setup-recover-owner requires --confirm to revoke the owner's existing credentials")
	}
	client, err := localOperatorClient(*data, command)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	response, err := client.Post("http://operator.local/"+endpoint, "", nil)
	if err != nil {
		return errors.New("the local setup operator is unavailable")
	}
	defer response.Body.Close()
	if endpoint == "recover-owner" {
		return printRecoveredOwner(response)
	}
	if response.StatusCode == http.StatusConflict {
		return errors.New("this installation already has an owner")
	}
	var claim struct {
		Token     string `json:"token"`
		ExpiresAt int64  `json:"expiresAt"`
	}
	if response.StatusCode != http.StatusCreated ||
		json.NewDecoder(io.LimitReader(response.Body, setupBodyLimit)).Decode(&claim) != nil ||
		!setupToken.MatchString(claim.Token) || claim.ExpiresAt <= time.Now().UnixMilli() {
		return errors.New("the local setup operator could not issue a claim")
	}
	return json.NewEncoder(os.Stdout).Encode(claim)
}

func localOperatorClient(data, command string) (*http.Client, error) {
	path := operatorPath(data)
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0o600 ||
		os.Geteuid() == 0 || int(info.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return nil, fmt.Errorf("run %s as the workload UID while the HTTPS instance is ready", command)
	}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", path)
		},
	}
	return &http.Client{Transport: transport, Timeout: 2 * time.Second}, nil
}

func printRecoveredOwner(response *http.Response) error {
	var owner struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if response.StatusCode != http.StatusCreated ||
		json.NewDecoder(io.LimitReader(response.Body, setupBodyLimit)).Decode(&owner) != nil ||
		!recoveredUsername.MatchString(owner.Username) || !recoveredPassword.MatchString(owner.Password) {
		return errors.New("owner recovery could not be confirmed; check that the owner and app credential key are configured")
	}
	return json.NewEncoder(os.Stdout).Encode(owner)
}
