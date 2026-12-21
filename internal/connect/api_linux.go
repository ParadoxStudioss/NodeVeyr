package connect

import (
	"context"
	"crypto/sha1"
	_ "embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed openapi.json
var OpenAPI []byte

const Prefix = "/connect/v1/"

type API struct {
	Store     *Store
	Authority string
	Facts     func() Facts
	Incidents func() []Incident
	mu        sync.Mutex
	streams   int
}

func response(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}
func (a *API) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || r.Host != a.Authority || r.Method != "GET" || r.Header.Get("Origin") != "" || a.Store == nil {
		response(w, 403, map[string]string{"code": "denied"})
		return
	}
	route := strings.TrimPrefix(r.URL.Path, Prefix)
	scope := map[string]string{"capabilities": "discover", "health": "health:read", "events": "events:read", "stream": "events:read", "incidents": "incidents:read", "peer": "peer:read", "openapi.json": "discover"}[route]
	if scope == "" {
		response(w, 404, map[string]string{"code": "unsupported_endpoint_or_version"})
		return
	}
	q, queryErr := url.ParseQuery(r.URL.RawQuery)
	if queryErr != nil {
		response(w, 400, map[string]string{"code": "invalid_query"})
		return
	}
	if len(q["server"]) != 1 || len(r.Header.Values("Authorization")) != 1 || !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
		response(w, 403, map[string]string{"code": "denied"})
		return
	}
	server := q.Get("server")
	raw := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	now := time.Now()
	t, e := a.Store.Auth(raw, server, scope, now, true)
	if e != nil {
		response(w, 403, map[string]string{"code": "denied_or_rate_limited"})
		return
	}
	allowed := map[string]bool{"server": true}
	if route == "events" || route == "stream" || route == "incidents" {
		allowed["after"] = true
		allowed["limit"] = true
	}
	if route == "peer" {
		allowed["nonce"] = true
		allowed["at"] = true
	}
	for k, v := range q {
		if !allowed[k] || len(v) != 1 {
			response(w, 400, map[string]string{"code": "invalid_query"})
			return
		}
	}
	after, limit := uint64(0), 50
	if q.Has("after") {
		after, e = strconv.ParseUint(q.Get("after"), 10, 64)
		if e != nil {
			response(w, 400, map[string]string{"code": "invalid_cursor"})
			return
		}
	}
	if q.Has("limit") {
		limit, e = strconv.Atoi(q.Get("limit"))
		if e != nil || limit < 1 || limit > 100 {
			response(w, 400, map[string]string{"code": "invalid_limit"})
			return
		}
	}
	switch route {
	case "capabilities":
		response(w, 200, map[string]any{"version": 1, "server": server, "scopes": t.Scope, "eventTTLSeconds": 86400, "maxPage": 100, "streamTTLSeconds": 60, "maxEvents": maxEvents, "mutations": false})
	case "openapi.json":
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.Write(OpenAPI)
	case "health":
		response(w, 200, map[string]any{"version": 1, "server": server, "at": now.Unix(), "facts": a.Facts()})
	case "events":
		events, cursor, gap := a.Store.Events(after, limit, now)
		response(w, 200, map[string]any{"version": 1, "events": events, "cursor": cursor, "gap": gap})
	case "incidents":
		out := []Incident{}
		cursor := after
		for _, v := range a.Incidents() {
			if v.ID > after && len(out) < limit {
				out = append(out, v)
				if v.ID > cursor {
					cursor = v.ID
				}
			}
		}
		response(w, 200, map[string]any{"version": 1, "server": server, "incidents": out, "cursor": cursor})
	case "peer":
		stamp, e := strconv.ParseInt(q.Get("at"), 10, 64)
		nonce := q.Get("nonce")
		if e != nil || stamp < now.Unix()-30 || stamp > now.Unix()+30 || !a.Store.Nonce(t.ID, nonce, now) {
			response(w, 403, map[string]string{"code": "invalid_or_replayed_challenge"})
			return
		}
		inc := a.Incidents()
		if len(inc) > 16 {
			inc = inc[len(inc)-16:]
		}
		b, _ := json.Marshal(PeerFacts{1, server, nonce, now.Unix(), a.Facts(), inc, []string{"health", "players", "versions", "maintenance", "updates", "incidents"}})
		w.Header().Set("X-NodeVeyr-Signature", Sign(raw, b))
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.Write(b)
	case "stream":
		a.stream(w, r, raw, server, after, limit)
	}
}
func (a *API) stream(w http.ResponseWriter, r *http.Request, raw, server string, after uint64, limit int) {
	key := r.Header.Get("Sec-WebSocket-Key")
	kb, e := base64.StdEncoding.DecodeString(key)
	if e != nil || len(kb) != 16 || !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") || !strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade") || r.Header.Get("Sec-WebSocket-Version") != "13" || r.Header.Get("Sec-WebSocket-Extensions") != "" {
		response(w, 400, map[string]string{"code": "invalid_upgrade"})
		return
	}
	a.mu.Lock()
	if a.streams >= 16 {
		a.mu.Unlock()
		response(w, 429, map[string]string{"code": "stream_limit"})
		return
	}
	a.streams++
	a.mu.Unlock()
	defer func() { a.mu.Lock(); a.streams--; a.mu.Unlock() }()
	h, ok := w.(http.Hijacker)
	if !ok {
		response(w, 503, map[string]string{"code": "stream_unavailable"})
		return
	}
	c, rw, e := h.Hijack()
	if e != nil {
		return
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(60 * time.Second))
	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", base64.StdEncoding.EncodeToString(sum[:]))
	if rw.Flush() != nil {
		return
	}
	done := make(chan struct{})
	pings := make(chan []byte, 1)
	go func() {
		defer close(done)
		for {
			var hdr [2]byte
			if _, e := io.ReadFull(rw, hdr[:]); e != nil {
				return
			}
			n := int(hdr[1] & 127)
			if hdr[1]&128 == 0 || hdr[0] != 0x88 && hdr[0] != 0x89 && hdr[0] != 0x8a || n > 125 {
				return
			}
			var mask [4]byte
			if _, e := io.ReadFull(rw, mask[:]); e != nil {
				return
			}
			b := make([]byte, n)
			if _, e := io.ReadFull(rw, b); e != nil {
				return
			}
			for i := range b {
				b[i] ^= mask[i%4]
			}
			if hdr[0] == 0x88 {
				return
			}
			if hdr[0] == 0x89 {
				select {
				case pings <- b:
				default:
					return
				}
			}
		}
	}()
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		if _, e := a.Store.Auth(raw, server, "events:read", time.Now(), false); e != nil {
			writeFrame(c, 0x88, []byte{0x03, 0xf0})
			return
		}
		events, cursor, gap := a.Store.Events(after, limit, time.Now())
		b, _ := json.Marshal(map[string]any{"version": 1, "events": events, "cursor": cursor, "gap": gap})
		if writeFrame(c, 0x81, b) != nil {
			return
		}
		after = cursor
		select {
		case <-done:
			return
		case <-tick.C:
		case b := <-pings:
			if writeFrame(c, 0x8a, b) != nil {
				return
			}
		}
	}
}
func writeFrame(w io.Writer, op byte, b []byte) error {
	h := []byte{op}
	n := len(b)
	switch {
	case n < 126:
		h = append(h, byte(n))
	case n <= 65535:
		h = append(h, 126, byte(n>>8), byte(n))
	default:
		h = append(h, 127)
		h = binary.BigEndian.AppendUint64(h, uint64(n))
	}
	frame := append(h, b...)
	nWritten, e := w.Write(frame)
	if e == nil && nWritten != len(frame) {
		return io.ErrShortWrite
	}
	return e
}

type PeerFacts struct {
	Version      int        `json:"version"`
	Server       string     `json:"server"`
	Nonce        string     `json:"nonce"`
	At           int64      `json:"at"`
	Facts        Facts      `json:"facts"`
	Incidents    []Incident `json:"incidents"`
	Capabilities []string   `json:"capabilities"`
}

// Credentials are provided by the host in an installation-private file, never returned to the browser.
func ReadCredential(path string) (string, error) {
	if path == "" {
		return "", ErrDenied
	}
	b, e := privateRead(path)
	if e != nil || len(b) > 512 {
		return "", ErrDenied
	}
	v := strings.TrimSpace(string(b))
	if v == "" || strings.ContainsAny(v, "\r\n\x00") {
		return "", ErrDenied
	}
	return v, nil
}
func FetchPeer(ctx context.Context, client *http.Client, origin, server, credential string, now time.Time) (PeerFacts, error) {
	if !ApprovedOrigin(origin) || !nameRE.MatchString(server) || !strings.HasPrefix(credential, "nv1_") {
		return PeerFacts{}, ErrDenied
	}
	nonce, e := random(24)
	if e != nil {
		return PeerFacts{}, e
	}
	u := strings.TrimSuffix(origin, "/") + Prefix + "peer?server=" + server + "&nonce=" + nonce + "&at=" + strconv.FormatInt(now.Unix(), 10)
	r, e := http.NewRequestWithContext(ctx, "GET", u, nil)
	if e != nil {
		return PeerFacts{}, ErrDenied
	}
	r.Header.Set("Authorization", "Bearer "+credential)
	res, e := client.Do(r)
	if e != nil {
		return PeerFacts{}, ErrDenied
	}
	defer res.Body.Close()
	b, e := io.ReadAll(io.LimitReader(res.Body, 65537))
	var v PeerFacts
	if e != nil || len(b) > 65536 || res.StatusCode != 200 || !Verify(credential, b, res.Header.Get("X-NodeVeyr-Signature")) || json.Unmarshal(b, &v) != nil || v.Version != 1 || v.Server != server || v.Nonce != nonce || v.At < now.Unix()-30 || v.At > now.Unix()+30 || len(v.Incidents) > 16 || strings.Join(v.Capabilities, ",") != "health,players,versions,maintenance,updates,incidents" {
		return PeerFacts{}, ErrDenied
	}
	return v, nil
}

type ProviderFacts struct {
	State                string               `json:"state"`
	Suspended            bool                 `json:"suspended"`
	Memory               int64                `json:"memoryBytes"`
	Disk                 int64                `json:"diskBytes"`
	CPU                  float64              `json:"cpuAbsolute"`
	At                   int64                `json:"at"`
	Capabilities         []string             `json:"capabilities"`
	Allocations          []ProviderAllocation `json:"allocations,omitempty"`
	AllocationsAvailable bool                 `json:"allocationsAvailable"`
}

func FetchProvider(ctx context.Context, client *http.Client, origin, server, credential string, now time.Time) (ProviderFacts, error) {
	if !ApprovedOrigin(origin) || !nameRE.MatchString(server) || credential == "" {
		return ProviderFacts{}, ErrDenied
	}
	u := strings.TrimSuffix(origin, "/") + "/api/client/servers/" + server + "/resources"
	r, e := http.NewRequestWithContext(ctx, "GET", u, nil)
	if e != nil {
		return ProviderFacts{}, ErrDenied
	}
	r.Header.Set("Authorization", "Bearer "+credential)
	r.Header.Set("Accept", "Application/vnd.pterodactyl.v1+json")
	res, e := client.Do(r)
	if e != nil {
		return ProviderFacts{}, ErrDenied
	}
	defer res.Body.Close()
	b, e := io.ReadAll(io.LimitReader(res.Body, 65537))
	var v struct {
		Object     string `json:"object"`
		Attributes struct {
			State     string `json:"current_state"`
			Suspended bool   `json:"is_suspended"`
			Resources struct {
				Memory int64   `json:"memory_bytes"`
				Disk   int64   `json:"disk_bytes"`
				CPU    float64 `json:"cpu_absolute"`
			} `json:"resources"`
		} `json:"attributes"`
	}
	if e != nil || len(b) > 65536 || res.StatusCode != 200 || json.Unmarshal(b, &v) != nil || v.Object != "stats" || !map[string]bool{"running": true, "starting": true, "stopping": true, "offline": true}[v.Attributes.State] || v.Attributes.Resources.Memory < 0 || v.Attributes.Resources.Disk < 0 || v.Attributes.Resources.CPU < 0 {
		return ProviderFacts{}, ErrDenied
	}
	out := ProviderFacts{State: v.Attributes.State, Suspended: v.Attributes.Suspended, Memory: v.Attributes.Resources.Memory, Disk: v.Attributes.Resources.Disk, CPU: v.Attributes.Resources.CPU, At: now.Unix(), Capabilities: []string{"resources:read"}}
	if alloc, e := providerAllocations(ctx, client, origin, server, credential); e == nil {
		out.Allocations = alloc
		out.AllocationsAvailable = true
		out.Capabilities = append(out.Capabilities, "allocations:read")
	}
	return out, nil
}
func CredentialFromEnv(key string) (string, error) { return ReadCredential(os.Getenv(key)) }

// Optional allocation probe. Failure does not widen scope or affect the local runtime.
type ProviderAllocation struct {
	Port    int  `json:"port"`
	Default bool `json:"default"`
}

func providerAllocations(ctx context.Context, client *http.Client, origin, server, credential string) ([]ProviderAllocation, error) {
	r, e := http.NewRequestWithContext(ctx, "GET", strings.TrimSuffix(origin, "/")+"/api/client/servers/"+server+"?include=allocations", nil)
	if e != nil {
		return nil, ErrDenied
	}
	r.Header.Set("Authorization", "Bearer "+credential)
	r.Header.Set("Accept", "Application/vnd.pterodactyl.v1+json")
	res, e := client.Do(r)
	if e != nil {
		return nil, ErrDenied
	}
	defer res.Body.Close()
	b, e := io.ReadAll(io.LimitReader(res.Body, 65537))
	var v struct {
		Object     string `json:"object"`
		Attributes struct {
			Identifier    string `json:"identifier"`
			UUID          string `json:"uuid"`
			Relationships struct {
				Allocations struct {
					Data []struct {
						Object     string `json:"object"`
						Attributes struct {
							Port    int  `json:"port"`
							Default bool `json:"is_default"`
						} `json:"attributes"`
					} `json:"data"`
				} `json:"allocations"`
			} `json:"relationships"`
		} `json:"attributes"`
	}
	if e != nil || len(b) > 65536 || res.StatusCode != 200 || json.Unmarshal(b, &v) != nil || v.Object != "server" || (v.Attributes.Identifier != server && v.Attributes.UUID != server) || v.Attributes.Relationships.Allocations.Data == nil || len(v.Attributes.Relationships.Allocations.Data) > 64 {
		return nil, ErrDenied
	}
	out := []ProviderAllocation{}
	for _, a := range v.Attributes.Relationships.Allocations.Data {
		if a.Object != "allocation" || a.Attributes.Port < 1 || a.Attributes.Port > 65535 {
			return nil, ErrDenied
		}
		out = append(out, ProviderAllocation{a.Attributes.Port, a.Attributes.Default})
	}
	return out, nil
}
