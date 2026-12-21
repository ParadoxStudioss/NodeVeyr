package intelligence

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"
)

const AIDailyLimit = 10
const AITokenLimit = 512

var modelPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,119}$`)
var providerHostPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.-]{1,251}[a-zA-Z0-9]$`)
var aiPathPattern = regexp.MustCompile(`^/[A-Za-z0-9/_-]{1,180}$`)
var ErrAI = errors.New("diagnostic_assistant_refused_or_unavailable")

type Provider struct {
	Endpoint       string `json:"endpoint"`
	Model          string `json:"model"`
	CredentialFile string `json:"credentialFile"`
}
type ProviderInfo struct {
	Configured  bool   `json:"configured"`
	Destination string `json:"destination,omitempty"`
	Model       string `json:"model,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	DailyLimit  int    `json:"dailyLimit"`
	TokenLimit  int    `json:"tokenLimit"`
}

func (p Provider) Info() (ProviderInfo, error) {
	u, e := url.Parse(p.Endpoint)
	if e != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Port() != "" || !providerHostPattern.MatchString(u.Hostname()) || !strings.Contains(u.Hostname(), ".") || net.ParseIP(u.Hostname()) != nil || !aiPathPattern.MatchString(u.EscapedPath()) || !strings.HasSuffix(u.Path, "/chat/completions") || !modelPattern.MatchString(p.Model) {
		return ProviderInfo{}, ErrAI
	}
	// The public consent fingerprint binds the actual destination and model. No
	// credential bytes, paths, evidence or user identifiers are included.
	h := sha256.Sum256([]byte(p.Endpoint + "\x00" + p.Model + "\x00diagnostic-summary-v1"))
	return ProviderInfo{true, p.Endpoint, p.Model, hex.EncodeToString(h[:]), AIDailyLimit, AITokenLimit}, nil
}
func readProviderPrivate(path, root string, max int64) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == root || strings.HasPrefix(path, root+string(os.PathSeparator)) {
		return nil, ErrAI
	}
	resolved, e := filepath.EvalSymlinks(path)
	if e != nil || resolved != path {
		return nil, ErrAI
	}
	fd, e := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if e != nil {
		return nil, ErrAI
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	i, e := f.Stat()
	if e != nil || !i.Mode().IsRegular() || i.Mode().Perm()&077 != 0 || i.Size() < 1 || i.Size() > max || i.Sys().(*syscall.Stat_t).Nlink != 1 || int(i.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return nil, ErrAI
	}
	b, e := io.ReadAll(io.LimitReader(f, max+1))
	if e != nil || int64(len(b)) > max {
		return nil, ErrAI
	}
	return b, nil
}
func LoadProvider(path, root string) (Provider, error) {
	var p Provider
	b, e := readProviderPrivate(path, root, 4096)
	if e != nil {
		return p, e
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	var extra any
	if d.Decode(&p) != nil || d.Decode(&extra) != io.EOF {
		return Provider{}, ErrAI
	}
	if _, e = p.Info(); e != nil {
		return Provider{}, e
	}
	return p, nil
}
func (p Provider) credential(root string) (string, error) {
	b, e := readProviderPrivate(p.CredentialFile, root, 4096)
	if e != nil {
		return "", e
	}
	defer clear(b)
	v := strings.TrimSpace(string(b))
	if len(v) < 8 || len(v) > 2048 || strings.ContainsAny(v, "\r\n\x00 \t") {
		return "", ErrAI
	}
	return v, nil
}

var forbidden = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2001::/23"), netip.MustParsePrefix("2002::/16")}

func publicAddress(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
		return false
	}
	if ip.Is6() && !netip.MustParsePrefix("2000::/3").Contains(ip) {
		return false
	}
	for _, p := range forbidden {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}
func providerClient(p Provider) *http.Client {
	u, _ := url.Parse(p.Endpoint)
	host := u.Hostname()
	tr := &http.Transport{Proxy: nil, DisableKeepAlives: true, TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 8 * time.Second, MaxResponseHeaderBytes: 16 << 10, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		h, port, e := net.SplitHostPort(addr)
		if e != nil || h != host || port != "443" {
			return nil, ErrAI
		}
		ips, e := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if e != nil || len(ips) == 0 || len(ips) > 32 {
			return nil, ErrAI
		}
		for _, ip := range ips {
			if !publicAddress(ip) {
				return nil, ErrAI
			}
		}
		dial := net.Dialer{Timeout: 4 * time.Second}
		for _, ip := range ips {
			if c, e := dial.DialContext(ctx, network, net.JoinHostPort(ip.String(), port)); e == nil {
				return c, nil
			}
		}
		return nil, ErrAI
	}}
	return &http.Client{Transport: tr, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return ErrAI }}
}

// Data projection intentionally strips ALL log text, resource names, hostnames,
// player IDs, raw timestamps, correlation IDs and journal cursor values.
// Evidence pointers are held locally and are not interpreted as provider output.
var allowedRules = map[string]bool{"memory-growth": true, "endpoint-latency": true, "cpu-pressure": true, "hitch-burst": true, "script-errors": true, "departures": true, "process-exit": true, "endpoint-failures": true, "db-latency-database-schema": true, "db-latency-database-rows": true, "deployment-correlation": true}
var allowedMetrics = map[string]bool{"memory_mib": true, "local_http_ms": true, "cpu_quota_fraction": true, "reported_hitch_ms": true, "reported_script_error": true, "sessions_no_longer_observed": true, "unexpected_process_exit": true, "endpoint_failure_observation": true, "database-schema_ms": true, "database-rows_ms": true, "live_deployment": true}

type redactedValue struct {
	Metric string  `json:"metric"`
	Value  float64 `json:"value"`
}
type redactedFinding struct {
	Rule       string          `json:"rule"`
	Confidence string          `json:"confidence"`
	Baseline   *float64        `json:"baseline,omitempty"`
	Values     []redactedValue `json:"values"`
}

func redact(report Report) ([]redactedFinding, []Pointer) {
	rows := []redactedFinding{}
	refs := []Pointer{}
	for _, f := range report.Findings {
		if !allowedRules[f.Rule] || len(rows) >= 12 {
			continue
		}
		c := "limited"
		if f.Confidence == "supported_observation" {
			c = f.Confidence
		}
		r := redactedFinding{Rule: f.Rule, Confidence: c, Values: []redactedValue{}}
		if f.Baseline != nil && validNumber(*f.Baseline) {
			r.Baseline = f.Baseline
		}
		for _, e := range f.Evidence {
			if len(r.Values) >= 12 {
				break
			}
			if allowedMetrics[e.Metric] && validNumber(e.Value) {
				r.Values = append(r.Values, redactedValue{e.Metric, e.Value})
				refs = append(refs, e)
			}
		}
		rows = append(rows, r)
	}
	return rows, refs
}

type Explanation struct {
	Text        string    `json:"text"`
	Destination string    `json:"destination"`
	Model       string    `json:"model"`
	Evidence    []Pointer `json:"evidence"`
	Warning     string    `json:"warning"`
}

func explain(ctx context.Context, p Provider, key string, report Report, client *http.Client) (Explanation, error) {
	info, e := p.Info()
	if e != nil {
		return Explanation{}, e
	}
	rows, refs := redact(report)
	if len(rows) == 0 {
		return Explanation{}, ErrAI
	}
	b, e := json.Marshal(rows)
	if e != nil || len(b) > 16<<10 {
		return Explanation{}, ErrAI
	}
	body, e := json.Marshal(map[string]any{"model": p.Model, "max_tokens": AITokenLimit, "messages": []map[string]string{{"role": "system", "content": "Explain the provided operational observations conservatively. Do not assert causes, execute actions, or request credentials. Return plain text only. Clearly distinguish observations from possible explanations."}, {"role": "user", "content": string(b)}}})
	if e != nil {
		return Explanation{}, ErrAI
	}
	req, e := http.NewRequestWithContext(ctx, "POST", p.Endpoint, bytes.NewReader(body))
	if e != nil {
		return Explanation{}, ErrAI
	}
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", "application/json")
	resp, e := client.Do(req)
	if e != nil {
		return Explanation{}, ErrAI
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return Explanation{}, ErrAI
	}
	raw, e := io.ReadAll(io.LimitReader(resp.Body, 65537))
	if e != nil || len(raw) > 65536 {
		return Explanation{}, ErrAI
	}
	var result struct {
		Choices []struct {
			Message struct {
				Content      string          `json:"content"`
				ToolCalls    json.RawMessage `json:"tool_calls"`
				FunctionCall json.RawMessage `json:"function_call"`
			} `json:"message"`
		} `json:"choices"`
	}
	if json.Unmarshal(raw, &result) != nil || len(result.Choices) != 1 {
		return Explanation{}, ErrAI
	}
	msg := result.Choices[0].Message
	text := strings.TrimSpace(msg.Content)
	if len(text) == 0 || len(text) > 8192 || !utf8.ValidString(text) || strings.ContainsRune(text, 0) || (len(msg.ToolCalls) > 0 && string(msg.ToolCalls) != "null" && string(msg.ToolCalls) != "[]") || (len(msg.FunctionCall) > 0 && string(msg.FunctionCall) != "null") {
		return Explanation{}, ErrAI
	}
	return Explanation{Text: text, Destination: info.Destination, Model: info.Model, Evidence: refs, Warning: "Untrusted provider-generated explanation. Evidence references are local input context, not independently verified citations. No operations are authorized."}, nil
}

// Assistant keeps one cancellable in-flight request per installation. Consent
// and budgets are durable. Revocation cannot retract data already transmitted.
type Assistant struct {
	mu     sync.Mutex
	cancel context.CancelFunc
}

func (a *Assistant) Cancel() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cancel != nil {
		a.cancel()
	}
}
func (a *Assistant) Analyze(ctx context.Context, store *Store, p Provider, root string, report Report, revision uint64, authorize func() bool) (Explanation, error) {
	if _, e := p.Info(); e != nil {
		return Explanation{}, e
	}
	return a.analyze(ctx, store, p, root, report, revision, authorize, providerClient(p))
}
func (a *Assistant) analyze(ctx context.Context, store *Store, p Provider, root string, report Report, revision uint64, authorize func() bool, client *http.Client) (Explanation, error) {
	info, e := p.Info()
	if e != nil {
		return Explanation{}, ErrAI
	}
	if len(report.Findings) == 0 {
		return Explanation{}, ErrAI
	}
	key, e := p.credential(root)
	if e != nil {
		return Explanation{}, ErrAI
	}
	a.mu.Lock()
	if a.cancel != nil {
		a.mu.Unlock()
		return Explanation{}, ErrAI
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	a.cancel = cancel
	a.mu.Unlock()
	defer func() { cancel(); a.mu.Lock(); a.cancel = nil; a.mu.Unlock() }()
	day := time.Now().UTC().Format("2006-01-02")
	_, e = store.Change(revision, func(s *Settings) error {
		if s.AIConsent != info.Fingerprint || !authorize() || ctx.Err() != nil {
			return ErrAI
		}
		if s.AIUsageDay > day {
			return ErrAI
		}
		if s.AIUsageDay != day {
			s.AIUsageDay = day
			s.AIRequests = 0
		}
		if s.AIRequests >= AIDailyLimit {
			return ErrAI
		}
		s.AIRequests++
		return nil
	})
	if e != nil {
		return Explanation{}, e
	}
	current, e := store.Read()
	if e != nil || current.AIConsent != info.Fingerprint || ctx.Err() != nil || !authorize() {
		return Explanation{}, ErrAI
	}
	return explain(ctx, p, key, report, client)
}
