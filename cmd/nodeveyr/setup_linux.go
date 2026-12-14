package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"mime"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"syscall"
	"time"

	"nodeveyr.local/core/internal/core"
)

const setupBodyLimit = 2048

var setupToken = regexp.MustCompile(`^[a-f0-9]{64}$`)

func registerSetupRoutes(mux *http.ServeMux, panel *core.Panel, authority string) {
	mux.HandleFunc("GET /api/setup", func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.Host != authority || r.URL.RawQuery != "" {
			reply(w, http.StatusForbidden, map[string]any{"code": "setup_origin"})
			return
		}
		response, err := panel.SetupPhase(r.Context())
		writeSetupResponse(w, response, err)
	})
	mux.HandleFunc("POST /api/setup/claim", func(w http.ResponseWriter, r *http.Request) {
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
		response, err := panel.ClaimOwner(r.Context(), bytes.NewReader(body))
		writeSetupResponse(w, response, err)
	})
}

func operatorPath(data string) string {
	return filepath.Join(data, "run", "operator", "setup.sock")
}

func startSetupOperator(data string, panel *core.Panel) (*http.Server, error) {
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
	mux.HandleFunc("POST /claim", func(w http.ResponseWriter, r *http.Request) {
		response, err := panel.IssueClaim(r.Context())
		writeSetupResponse(w, response, err)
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

func printSetupClaim(args []string) error {
	options := flag.NewFlagSet("setup-claim", flag.ContinueOnError)
	data := options.String("data", envOr("NODEVEYR_DATA", "/var/lib/nodeveyr"), "running instance data directory")
	if err := options.Parse(args); err != nil {
		return err
	}
	if options.NArg() != 0 || !filepath.IsAbs(*data) {
		return errors.New("usage: nodeveyr setup-claim [--data absolute-path]")
	}
	path := operatorPath(*data)
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0o600 ||
		os.Geteuid() == 0 || int(info.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return errors.New("run setup-claim as the workload UID while the HTTPS instance is ready")
	}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", path)
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 2 * time.Second}
	response, err := client.Post("http://operator.local/claim", "", nil)
	if err != nil {
		return errors.New("the local setup operator is unavailable")
	}
	defer response.Body.Close()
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
