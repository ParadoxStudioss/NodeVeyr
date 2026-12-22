package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"nodeveyr.local/core/internal/bootstrap"
	"nodeveyr.local/core/internal/core"
	"nodeveyr.local/core/internal/fxserver"
	"nodeveyr.local/core/internal/updater"
)

const providerRoot = "/home/container/nodeveyr"
const providerTrust = "/opt/nodeveyr-trust"

var dnsLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
var hashPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)

type providerConfig struct {
	data, listen, authority, certHost, cert, key string
	anchor                                       updater.Anchor
	settings                                     updater.Settings
	allocation                                   fxserver.Allocation
	pin                                          fxserver.Pin
	publishedGame                                string
}

func providerPort(s string) (string, error) {
	n, e := strconv.Atoi(s)
	if e != nil || n < 1024 || n > 65535 || strconv.Itoa(n) != s {
		return "", errors.New("provider ports must be canonical integers from 1024 to 65535")
	}
	return s, nil
}
func publicAuthority(s string) (string, string, error) {
	host, port, e := net.SplitHostPort(s)
	if e != nil || host == "" || host == "localhost" || len(host) > 253 || host != strings.ToLower(host) {
		return "", "", errors.New("set a lowercase public HTTPS hostname:port")
	}
	n, e := strconv.Atoi(port)
	if e != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
		return "", "", errors.New("invalid public HTTPS port")
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() {
			return "", "", errors.New("use a routable published HTTPS name or IP")
		}
	} else {
		for _, part := range strings.Split(host, ".") {
			if !dnsLabel.MatchString(part) {
				return "", "", errors.New("invalid public HTTPS hostname")
			}
		}
	}
	authority := net.JoinHostPort(host, port)
	if port == "443" {
		authority = host
		if strings.Contains(host, ":") {
			authority = "[" + host + "]"
		}
	}
	return authority, host, nil
}
func readProviderConfig(get func(string) string) (providerConfig, error) {
	var p providerConfig
	val := func(k, d string) string {
		if x := get(k); x != "" {
			return x
		}
		return d
	}
	if v := get("NODEVEYR_DATA"); v != "" && v != providerRoot {
		return p, errors.New("provider data root is fixed at /home/container/nodeveyr")
	}
	if v := get("NODEVEYR_VERSION"); v != "" && v != installedVersion {
		return p, errors.New("provider seed version must match the immutable image version")
	}
	if v := get("STARTUP"); v != "" && v != "/opt/nodeveyr/nodeveyr provider-serve" {
		return p, errors.New("unsupported provider STARTUP; use the exact NodeVeyr egg startup")
	}
	game, e := providerPort(val("SERVER_PORT", "30120"))
	if e != nil {
		return p, e
	}
	web, e := providerPort(val("NODEVEYR_PORT", "40120"))
	if e != nil || web == game {
		return p, errors.New("allocate distinct game TCP/UDP and web TCP ports")
	}
	p.authority, p.certHost, e = publicAuthority(get("NODEVEYR_PUBLIC_AUTHORITY"))
	if e != nil {
		return p, e
	}
	p.data = providerRoot
	p.listen = net.JoinHostPort("0.0.0.0", web)
	p.cert = filepath.Join(p.data, "tls", "cert.pem")
	p.key = filepath.Join(p.data, "tls", "key.pem")
	p.publishedGame = val("NODEVEYR_GAME_PUBLIC", "not configured")
	if p.publishedGame != "not configured" {
		h, port, e := net.SplitHostPort(p.publishedGame)
		if e != nil || h == "" || strings.ContainsAny(h, " \r\n\t") || port != game {
			return p, errors.New("published game address must identify the allocated game port")
		}
	}
	p.allocation = fxserver.Allocation{TCP: net.JoinHostPort("0.0.0.0", game), UDP: net.JoinHostPort("0.0.0.0", game)}
	p.settings = updater.Settings{Repo: get("NODEVEYR_RELEASE_REPO"), Channel: val("NODEVEYR_CHANNEL", "stable"), Zone: val("NODEVEYR_TZ", val("TZ", "UTC")), Mode: "scheduled"}
	if e = p.settings.Validate(); e != nil {
		return p, e
	}
	p.pin = fxserver.CertifiedLegacy()
	p.pin.Channel = val("FXSERVER_CHANNEL", p.pin.Channel)
	build := get("FXSERVER_BUILD")
	digest := get("FXSERVER_SHA256")
	if (build == "") != (digest == "") {
		return p, errors.New("FXServer build and independently approved SHA-256 must be supplied together")
	}
	if build != "" {
		n, e := strconv.Atoi(build)
		if e != nil || n < 1 || !hashPattern.MatchString(digest) {
			return p, errors.New("invalid approved FXServer artifact pin")
		}
		p.pin.Build = n
		p.pin.SHA256 = digest
	}
	if p.pin.Channel != "recommended" && p.pin.Channel != "latest" {
		return p, errors.New("unsupported FXServer channel")
	}
	if p.pin.Channel == "latest" && build == "" {
		return p, errors.New("latest channel requires an approved build and digest")
	}
	return p, nil
}
func (p *providerConfig) readAnchor() error {
	path := filepath.Join(providerTrust, "root.sha256")
	info, e := os.Lstat(path)
	if e != nil || !info.Mode().IsRegular() || info.Size() > 128 {
		return errors.New("invalid provider trust digest file")
	}
	b, e := os.ReadFile(path)
	if e != nil || !hashPattern.MatchString(strings.TrimSpace(string(b))) {
		return errors.New("provider image has no independently pinned trust root")
	}
	p.anchor = updater.Anchor{File: filepath.Join(providerTrust, "root.json"), SHA256: strings.TrimSpace(string(b))}
	return nil
}
func mountedAt(input io.Reader, mount string) bool {
	scan := bufio.NewScanner(input)
	scan.Buffer(make([]byte, 4096), 1<<20)
	for scan.Scan() {
		f := strings.Fields(scan.Text())
		if len(f) >= 10 && f[4] == mount {
			return true
		}
	}
	return false
}
func providerDirectory(p string) error {
	if os.Geteuid() == 0 {
		return errors.New("provider runtime must run as the workload non-root UID")
	}
	mounts, e := os.Open("/proc/self/mountinfo")
	if e != nil {
		return errors.New("cannot inspect provider volume mount")
	}
	mounted := mountedAt(mounts, filepath.Dir(p))
	mounts.Close()
	if !mounted {
		return fmt.Errorf("mount a persistent volume at %s before running provider mode", filepath.Dir(p))
	}
	if real, e := filepath.EvalSymlinks(filepath.Dir(p)); e != nil || real != filepath.Dir(p) {
		return errors.New("provider mount must be canonical and available")
	}
	if e := os.Mkdir(p, 0700); e != nil && !errors.Is(e, os.ErrExist) {
		return e
	}
	i, e := os.Lstat(p)
	if e != nil || !i.IsDir() || i.Mode().Perm()&0077 != 0 || i.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return errors.New("provider data directory must be private and workload-owned; ask the provider to fix the mount handoff")
	}
	return nil
}

// Verify the signed package while Wings has the volume mounted for installation.
// The runtime verifies the same receipt and immutable package when it starts.
func providerPreload(ctx context.Context) error {
	p, err := readProviderConfig(os.Getenv)
	if err != nil {
		return err
	}
	if err = p.readAnchor(); err != nil {
		return err
	}
	const data = "/mnt/server/nodeveyr"
	if err = providerDirectory(data); err != nil {
		return err
	}
	instance, err := bootstrap.Open(data, p.settings.Zone, defaultReserve)
	if err != nil {
		return err
	}
	defer instance.Close()

	executable, err := os.Executable()
	if err != nil {
		return err
	}
	store, err := updater.NewStore(instance.Root, filepath.Dir(executable), installedVersion)
	if err != nil {
		return err
	}
	if err = store.VerifyInitialSeed(ctx, p.settings, p.anchor); err != nil {
		return fmt.Errorf("could not preload the signed NodeVeyr package: %w", err)
	}
	fmt.Println("NodeVeyr package verified and ready for first start.")
	return nil
}
func providerWrite(p string, b []byte, replace bool) error {
	f, e := os.CreateTemp(filepath.Dir(p), ".provider-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	_, e = f.Write(b)
	if e == nil {
		e = f.Sync()
	}
	e = errors.Join(e, f.Close())
	if e != nil {
		return e
	}
	if !replace {
		if _, e = os.Lstat(p); !errors.Is(e, os.ErrNotExist) {
			return errors.New("provider state file already exists or is inaccessible")
		}
	}
	e = os.Rename(f.Name(), p)
	if e != nil {
		return e
	}
	d, e := os.Open(filepath.Dir(p))
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}
func providerAppKey(data string) (string, error) {
	p := filepath.Join(data, "state", "provider-app.key")
	i, e := os.Lstat(p)
	if e == nil {
		if !i.Mode().IsRegular() || i.Mode().Perm() != 0600 || i.Size() != 32 || i.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) || i.Sys().(*syscall.Stat_t).Nlink != 1 {
			return "", errors.New("restore the private application key")
		}
		return p, nil
	}
	if !errors.Is(e, os.ErrNotExist) {
		return "", e
	}
	if _, e = os.Lstat(filepath.Join(data, "data", "app", "app.sqlite")); !errors.Is(e, os.ErrNotExist) {
		return "", errors.New("existing application database requires its original application key")
	}
	var b [32]byte
	if _, e = rand.Read(b[:]); e != nil {
		return "", e
	}
	defer clear(b[:])
	if e = providerWrite(p, b[:], false); e != nil {
		return "", e
	}
	return p, nil
}
func (p providerConfig) provision(ctx context.Context, store *updater.Store) error {
	if e := store.VerifyInitialSeed(ctx, p.settings, p.anchor); e != nil {
		return fmt.Errorf("trusted first install: %w", e)
	}
	old, e := store.Settings()
	if errors.Is(e, os.ErrNotExist) {
		if e = store.Configure(p.settings); e != nil {
			return e
		}
	} else if e != nil {
		return e
	} else if old.Repo != p.settings.Repo || old.Channel != p.settings.Channel { // provider changes release source, not policy or trust
		old.Repo = p.settings.Repo
		old.Channel = p.settings.Channel
		if e = store.Configure(old); e != nil {
			return e
		}
	}
	runtime, e := fxserver.Active(p.data)
	if errors.Is(e, os.ErrNotExist) {
		fmt.Fprintln(os.Stdout, "NODEVEYR: provisioning approved FXServer artifact")
		runtime, e = fxserver.Install(ctx, p.data, p.pin, func(stage string, n int64) { fmt.Fprintf(os.Stdout, "NODEVEYR: FXServer %s (%d bytes)\n", stage, n) })
	}
	if e != nil {
		return e
	}
	if runtime.Receipt.Pin.Build != p.pin.Build || runtime.Receipt.Pin.SHA256 != p.pin.SHA256 {
		return errors.New("existing FXServer differs from configured pin; use offline provider maintenance, not automatic replacement")
	}
	conf, e := fxserver.ReadConfig(p.data, runtime)
	if errors.Is(e, os.ErrNotExist) {
		_, e = fxserver.Configure(ctx, p.data, p.allocation)
		return e
	}
	if e != nil {
		return e
	}
	if conf.Allocation != p.allocation {
		return errors.New("saved game allocation differs; stop and use runtime-configure explicitly")
	}
	return nil
}
func providerClaim(data string) error {
	client, e := localOperatorClient(data, "setup-claim")
	if e != nil {
		return e
	}
	defer client.CloseIdleConnections()
	res, e := client.Post("http://operator.local/claim", "", nil)
	if e != nil {
		return e
	}
	defer res.Body.Close()
	var v struct {
		Token     string `json:"token"`
		ExpiresAt int64  `json:"expiresAt"`
	}
	if res.StatusCode != 201 || json.NewDecoder(io.LimitReader(res.Body, 2048)).Decode(&v) != nil || !setupToken.MatchString(v.Token) || v.ExpiresAt <= time.Now().UnixMilli() {
		return errors.New("claim not available")
	}
	b, e := json.Marshal(v)
	if e != nil {
		return e
	}
	defer clear(b)
	return providerWrite(filepath.Join(data, "state", "owner-claim.json"), b, true)
}
func providerConsole(ctx context.Context, stop context.CancelFunc, data string, input io.Reader, output io.Writer) {
	scan := bufio.NewScanner(input)
	scan.Buffer(make([]byte, 1024), 4096)
	for scan.Scan() {
		if ctx.Err() != nil {
			return
		}
		switch strings.TrimSpace(scan.Text()) {
		case "nodeveyr-stop":
			fmt.Fprintln(output, "NODEVEYR: graceful shutdown requested")
			stop()
			return
		case "nodeveyr-claim":
			if providerClaim(data) != nil {
				fmt.Fprintln(output, "NODEVEYR: claim unavailable (setup not ready or owner already exists)")
			} else {
				fmt.Fprintln(output, "NODEVEYR: temporary claim written to nodeveyr/state/owner-claim.json; read privately via authorized SFTP and delete after use")
			}
		default:
			fmt.Fprintln(output, "NODEVEYR: use the authenticated Panel for game commands")
		}
	}
}
func providerAutoGame(ctx context.Context, game *fxserver.Supervisor, panel *core.Panel) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	waiting := false
	for {
		if ctx.Err() != nil {
			return
		}
		if game.State().Generation != 0 || game.State().State == "running" {
			return
		}
		attempt, cancel := context.WithTimeout(ctx, 2*time.Second)
		license, e := panel.GameLicense(attempt)
		cancel()
		if e == nil {
			defer clear(license)
			if e = game.Apply(ctx, "start", 0, "", func(context.Context) ([]byte, error) { return license, nil }); e != nil {
				fmt.Fprintln(os.Stderr, "NODEVEYR: automatic game start failed; use authenticated runtime controls to retry")
			}
			return
		}
		if !waiting {
			fmt.Fprintln(os.Stdout, "NODEVEYR: waiting for protected owner setup and Cfx.re license; use nodeveyr-claim if this is a fresh installation")
			waiting = true
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// A configured public authority accepts only that exact Host, including during
// candidate publication. Local mode retains the earlier loopback health path.
func allowedBrowserHost(host, authority string) bool {
	if authority != "" && host == authority {
		return true
	}
	bare := func(s string) string {
		h, _, e := net.SplitHostPort(s)
		if e == nil {
			return h
		}
		return strings.Trim(s, "[]")
	}
	a := bare(authority)
	if authority != "" && a != "localhost" && !net.ParseIP(a).IsLoopback() {
		return false
	}
	h := bare(host)
	return h == "localhost" || net.ParseIP(h).IsLoopback()
}

func providerTLSFiles(cert, key string) error {
	if real, e := filepath.EvalSymlinks(filepath.Dir(cert)); e != nil || real != filepath.Dir(cert) {
		return errors.New("TLS directory must exist and must not traverse symlinks")
	}
	for _, p := range []string{cert, key} {
		info, e := os.Lstat(p)
		if e != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > 1<<20 {
			return errors.New("provision tls/cert.pem and tls/key.pem for the configured public HTTPS name before start")
		}
		if p == key && (info.Mode().Perm()&0077 != 0 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) || info.Sys().(*syscall.Stat_t).Nlink != 1) {
			return errors.New("TLS private key must be readable by the workload UID and mode 0600 or 0400")
		}
	}
	return nil
}

// Confirm the actual TLS listener and the current Panel health before emitting the
// provider startup marker. Trust the configured certificate chain for this local
// probe only; external clients still require a normally trusted certificate.
func providerReady(ctx context.Context, p providerConfig) error {
	cert, e := os.ReadFile(p.cert)
	if e != nil {
		return e
	}
	roots, e := x509.SystemCertPool()
	if e != nil {
		return e
	}
	if !roots.AppendCertsFromPEM(cert) {
		return errors.New("invalid provider certificate chain")
	}
	_, port, e := net.SplitHostPort(p.listen)
	if e != nil {
		return e
	}
	dialer := net.Dialer{Timeout: time.Second}
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: p.certHost, MinVersion: tls.VersionTLS12}, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return dialer.DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", port))
	}}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("unexpected provider health redirect") }}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		req, e := http.NewRequestWithContext(ctx, "GET", "https://"+p.authority+"/health/ready", nil)
		if e != nil {
			return e
		}
		res, e := client.Do(req)
		if e == nil {
			var status struct {
				Ready bool `json:"ready"`
			}
			decode := json.NewDecoder(io.LimitReader(res.Body, 4096)).Decode(&status)
			res.Body.Close()
			if res.StatusCode == 200 && decode == nil && status.Ready {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return errors.New("provider TLS readiness failed; check the certificate, allocated listener and Panel health")
		case <-tick.C:
		}
	}
}
