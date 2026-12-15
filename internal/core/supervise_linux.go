package core

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

type Panel struct {
	cmd       *exec.Cmd
	socket    string
	token     string
	exited    chan struct{}
	client    *http.Client
	transport *http.Transport
}

func StartPanel(dataRoot, instanceID, entry, appKeyPath string, log io.Writer) (*Panel, error) {
	key := make([]byte, 32)
	rand.Read(key)
	socket := filepath.Join(dataRoot, "run", hex.EncodeToString(key[:8])+".sock")
	if len(socket) > 107 {
		return nil, errors.New("data path is too long for the Panel socket")
	}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		},
		MaxIdleConnsPerHost: 2,
		IdleConnTimeout:     5 * time.Second,
	}
	p := &Panel{
		socket: socket, token: hex.EncodeToString(key), exited: make(chan struct{}),
		client: &http.Client{Transport: transport, Timeout: time.Second}, transport: transport,
	}
	p.cmd = exec.Command("node", entry)
	p.cmd.Env = []string{
		"NODE_ENV=production", "TZ=UTC", "NODEVEYR_PANEL_SOCKET=" + socket,
		"NODEVEYR_PANEL_TOKEN=" + p.token, "NODEVEYR_PANEL_DATA=" + dataRoot,
		"NODEVEYR_PANEL_INSTANCE=" + instanceID,
	}
	if appKeyPath != "" {
		p.cmd.Env = append(p.cmd.Env, "NODEVEYR_PANEL_APP_KEY="+appKeyPath)
	}
	p.cmd.Dir = filepath.Dir(entry)
	p.cmd.Stdout, p.cmd.Stderr = log, log
	p.cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if err := p.cmd.Start(); err != nil {
		return nil, err
	}
	go func() {
		defer close(p.exited)
		if err := p.cmd.Wait(); err != nil {
			fmt.Fprintln(log, "Panel process exited.")
		}
	}()
	return p, nil
}

func (p *Panel) Ready(ctx context.Context) (PanelReady, error) {
	response, err := p.request(ctx, http.MethodGet, "/ready", nil)
	if err != nil {
		return PanelReady{}, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return PanelReady{}, errors.New("Panel did not report readiness")
	}
	return DecodePanelReady(response.Body)
}

func (p *Panel) SetupPhase(ctx context.Context, session string) (*http.Response, error) {
	return p.setupRequest(ctx, http.MethodGet, "/setup", session, "", nil)
}

func (p *Panel) SubmitSetup(ctx context.Context, path, session, idempotencyKey string, body io.Reader) (*http.Response, error) {
	return p.setupRequest(ctx, http.MethodPost, path, session, idempotencyKey, body)
}

func (p *Panel) StaffEvents(w http.ResponseWriter, r *http.Request, session string) {
	proxy := &httputil.ReverseProxy{
		Transport: p.transport,
		Rewrite: func(req *httputil.ProxyRequest) {
			req.Out.URL.Scheme = "http"
			req.Out.URL.Host = "panel.local"
			req.Out.URL.Path = "/setup/staff/events"
			req.Out.URL.RawPath = ""
			req.Out.Host = "panel.local"
			req.Out.Header = http.Header{
				"Connection":               {"Upgrade"},
				"Upgrade":                  {"websocket"},
				"Sec-Websocket-Key":        {req.In.Header.Get("Sec-WebSocket-Key")},
				"Sec-Websocket-Version":    {req.In.Header.Get("Sec-WebSocket-Version")},
				"Authorization":            {"Bearer " + p.token},
				"X-Nodeveyr-Setup-Session": {session},
			}
		},
	}
	proxy.ServeHTTP(w, r)
}

func (p *Panel) setupRequest(ctx context.Context, method, path, session, idempotencyKey string, body io.Reader) (*http.Response, error) {
	request, err := p.newRequest(ctx, method, path, body)
	if err != nil {
		return nil, err
	}
	if session != "" {
		request.Header.Set("X-NodeVeyr-Setup-Session", session)
	}
	if idempotencyKey != "" {
		request.Header.Set("Idempotency-Key", idempotencyKey)
	}
	return p.client.Do(request)
}

func (p *Panel) IssueClaim(ctx context.Context) (*http.Response, error) {
	return p.request(ctx, http.MethodPost, "/operator/setup-claim", nil)
}

func (p *Panel) RecoverOwner(ctx context.Context) (*http.Response, error) {
	return p.request(ctx, http.MethodPost, "/operator/setup-recover-owner", nil)
}

func (p *Panel) GameLicense(ctx context.Context) ([]byte, error) {
	response, err := p.request(ctx, http.MethodGet, "/operator/game-license", nil)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || response.Header.Get("Content-Type") != "application/octet-stream" {
		return nil, errors.New("stage the Cfx license through protected owner setup")
	}
	license, err := io.ReadAll(io.LimitReader(response.Body, 129))
	if err != nil || len(license) > 128 {
		clear(license)
		return nil, errors.New("the staged Cfx license could not be read")
	}
	return license, nil
}

func (p *Panel) CanReadRuntime(ctx context.Context, session string, console bool) (bool, error) {
	endpoint := "/operator/runtime-status"
	if console {
		endpoint = "/operator/runtime-console"
	}
	return p.canReadRuntime(ctx, endpoint, session)
}

func (p *Panel) CanReadPlayerRoster(ctx context.Context, session string) (bool, error) {
	return p.canReadRuntime(ctx, "/operator/runtime-players", session)
}

func (p *Panel) canReadRuntime(ctx context.Context, endpoint, session string) (bool, error) {
	response, err := p.setupRequest(ctx, http.MethodGet, endpoint, session, "", nil)
	if err != nil {
		return false, err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusForbidden {
		return false, nil
	}
	if response.StatusCode != http.StatusNoContent {
		return false, errors.New("the runtime authorization response was unavailable")
	}
	return true, nil
}

func (p *Panel) AdmitRuntimeEffect(ctx context.Context, session string, body io.Reader) (int, string, error) {
	response, err := p.setupRequest(ctx, http.MethodPost, "/operator/runtime-admit", session, "", body)
	if err != nil {
		return 0, "", err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNoContent {
		return response.StatusCode, "", nil
	}
	var denied struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 512)).Decode(&denied); err != nil {
		return 0, "", err
	}
	return response.StatusCode, denied.Code, nil
}

func (p *Panel) request(ctx context.Context, method, path string, body io.Reader) (*http.Response, error) {
	request, err := p.newRequest(ctx, method, path, body)
	if err != nil {
		return nil, err
	}
	return p.client.Do(request)
}

func (p *Panel) newRequest(ctx context.Context, method, path string, body io.Reader) (*http.Request, error) {
	request, err := http.NewRequestWithContext(ctx, method, "http://panel.local"+path, body)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Authorization", "Bearer "+p.token)
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	return request, nil
}

func (p *Panel) Close() {
	p.transport.CloseIdleConnections()
	defer os.Remove(p.socket)
	_ = p.cmd.Process.Signal(syscall.SIGTERM)
	timer := time.NewTimer(4 * time.Second)
	defer timer.Stop()
	select {
	case <-p.exited:
	case <-timer.C:
		_ = p.cmd.Process.Kill()
		select {
		case <-p.exited:
		case <-time.After(time.Second):
		}
	}
}
