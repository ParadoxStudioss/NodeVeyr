package connect

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func yes() bool { return true }
func testStore(t *testing.T, server string) *Store {
	t.Helper()
	s, e := Open(t.TempDir(), server)
	if e != nil {
		t.Fatal(e)
	}
	return s
}
func issue(t *testing.T, s *Store, scope ...string) (Token, string) {
	t.Helper()
	v, k, e := s.Issue("fixture", scope, 3600, time.Now(), yes)
	if e != nil {
		t.Fatal(e)
	}
	return v, k
}
func testAPI(t *testing.T, s *Store) (*httptest.Server, *API) {
	t.Helper()
	v := &API{Store: s, Facts: func() Facts {
		n := 3
		return Facts{Health: "running", Ready: true, Players: &n, Product: "1.0.0", Runtime: 123}
	}, Incidents: func() []Incident { return []Incident{{ID: 1, Severity: "error"}, {ID: 2, Severity: "warning"}} }}
	srv := httptest.NewTLSServer(v)
	u, _ := url.Parse(srv.URL)
	v.Authority = u.Host
	t.Cleanup(srv.Close)
	return srv, v
}
func get(t *testing.T, srv *httptest.Server, path, key string, status int) []byte {
	t.Helper()
	r, _ := http.NewRequest("GET", srv.URL+path, nil)
	r.Header.Set("Authorization", "Bearer "+key)
	res, e := srv.Client().Do(r)
	if e != nil {
		t.Fatal(e)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	if res.StatusCode != status {
		t.Fatalf("status %d expected %d: %s", res.StatusCode, status, b)
	}
	return b
}
func TestTokensTenantScopePersistence(t *testing.T) {
	root := t.TempDir()
	a, e := Open(root, "tenant-a")
	if e != nil {
		t.Fatal(e)
	}
	b := testStore(t, "tenant-b")
	v, k := issue(t, a, "health:read")
	now := time.Now()
	if _, e = a.Auth(k, "tenant-a", "health:read", now, true); e != nil {
		t.Fatal(e)
	}
	for _, tc := range []struct {
		s           *Store
		node, scope string
	}{{a, "tenant-b", "health:read"}, {a, "tenant-a", "events:read"}, {b, "tenant-b", "health:read"}} {
		if _, e = tc.s.Auth(k, tc.node, tc.scope, now, true); e == nil {
			t.Fatal("scope leakage")
		}
	}
	file, _ := os.ReadFile(a.path)
	if strings.Contains(string(file), k) {
		t.Fatal("raw token persisted")
	}
	if a.View().Tokens[0].Digest != "" {
		t.Fatal("digest exposed")
	}
	a, e = Open(root, "tenant-a")
	if e != nil || a.View().Tokens[0].Uses != 1 {
		t.Fatal("lost provenance")
	}
	if _, e = a.Auth(k, "tenant-a", "health:read", now.Add(time.Hour), false); e == nil {
		t.Fatal("expired token accepted")
	}
	if e = a.Revoke(v.ID, now, yes); e != nil {
		t.Fatal(e)
	}
	if _, e = a.Auth(k, "tenant-a", "health:read", now, false); e == nil {
		t.Fatal("revoked token accepted")
	}
	if _, e = Open(root, "tenant-b"); e == nil {
		t.Fatal("identity mismatch")
	}
}
func TestHTTPPaginationAndSignedPeer(t *testing.T) {
	s := testStore(t, "alpha")
	_, key := issue(t, s, "health:read", "events:read", "incidents:read", "peer:read")
	srv, _ := testAPI(t, s)
	now := time.Now()
	for i := 0; i < 5; i++ {
		if e := s.Observe(Facts{Runtime: i}, now.Add(time.Duration(i)*time.Second)); e != nil {
			t.Fatal(e)
		}
	}
	get(t, srv, Prefix+"health?server=alpha", key, 200)
	get(t, srv, Prefix+"health?server=beta", key, 403)
	get(t, srv, Prefix+"events?server=alpha&limit=2", key, 200)
	get(t, srv, Prefix+"events?server=alpha&limit=101", key, 400)
	get(t, srv, Prefix+"incidents?server=alpha&after=1&limit=1", key, 200)
	events, cursor, gap := s.Events(0, 2, now)
	if len(events) != 2 || cursor != 2 || gap {
		t.Fatal(events, cursor, gap)
	}
	events, _, gap = s.Events(0, 2, now.Add(25*time.Hour))
	if len(events) != 0 || !gap {
		t.Fatal("expired history")
	}
	v, e := FetchPeer(context.Background(), srv.Client(), srv.URL, "alpha", key, now)
	if e != nil || v.Facts.Players == nil || *v.Facts.Players != 3 {
		t.Fatal(v, e)
	}
	nonce, _ := random(24)
	p := Prefix + "peer?server=alpha&nonce=" + nonce + "&at=" + strconv.FormatInt(now.Unix(), 10)
	get(t, srv, p, key, 200)
	get(t, srv, p, key, 403)
	get(t, srv, "/connect/v2/health?server=alpha", key, 404)
}
func TestWSSRevocation(t *testing.T) {
	s := testStore(t, "alpha")
	tok, key := issue(t, s, "events:read")
	srv, _ := testAPI(t, s)
	u, _ := url.Parse(srv.URL)
	tr := srv.Client().Transport.(*http.Transport)
	c, e := tls.Dial("tcp", u.Host, tr.TLSClientConfig.Clone())
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(8 * time.Second))
	fmt.Fprintf(c, "GET %sstream?server=alpha HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\nSec-WebSocket-Version: 13\r\n\r\n", Prefix, u.Host, key)
	br := bufio.NewReader(c)
	line, e := br.ReadString('\n')
	if e != nil || !strings.Contains(line, "101") {
		t.Fatal(line, e)
	}
	for {
		line, e = br.ReadString('\n')
		if e != nil {
			t.Fatal(e)
		}
		if line == "\r\n" {
			break
		}
	}
	frame := func() (byte, []byte) {
		var h [2]byte
		if _, e = io.ReadFull(br, h[:]); e != nil {
			t.Fatal(e)
		}
		n := int(h[1])
		if n == 126 {
			var b [2]byte
			io.ReadFull(br, b[:])
			n = int(binary.BigEndian.Uint16(b[:]))
		}
		b := make([]byte, n)
		if _, e = io.ReadFull(br, b); e != nil {
			t.Fatal(e)
		}
		return h[0], b
	}
	op, _ := frame()
	if op != 0x81 {
		t.Fatal(op)
	}
	if e = s.Revoke(tok.ID, time.Now(), yes); e != nil {
		t.Fatal(e)
	}
	op, _ = frame()
	if op != 0x88 {
		t.Fatal("stream remained authorized")
	}
}
func TestSignedWebhookRetriesAndDisable(t *testing.T) {
	s := testStore(t, "alpha")
	now := time.Now()
	var secret string
	calls := 0
	var delivery string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		b, _ := io.ReadAll(r.Body)
		id := r.Header.Get("X-NodeVeyr-Delivery")
		if !Verify(secret, append([]byte(r.Header.Get("X-NodeVeyr-Timestamp")+"."+id+"."), b...), r.Header.Get("X-NodeVeyr-Signature")) {
			t.Error("signature invalid")
		}
		if delivery != "" && delivery != id {
			t.Error("id changed")
		}
		delivery = id
		if calls == 1 {
			w.WriteHeader(503)
		} else {
			w.WriteHeader(204)
		}
	}))
	defer srv.Close()
	h, k, e := s.AddHook("fixture", srv.URL, srv.URL, true, now, yes)
	secret = k
	if e != nil {
		t.Fatal(e)
	}
	if e = s.Observe(Facts{Health: "running"}, now); e != nil {
		t.Fatal(e)
	}
	if e = s.Deliver(context.Background(), srv.Client(), srv.URL, now); e != nil {
		t.Fatal(e)
	}
	if s.View().Deliveries[0].Status != "pending" {
		t.Fatal("retry not queued")
	}
	if e = s.Deliver(context.Background(), srv.Client(), srv.URL, now.Add(61*time.Second)); e != nil {
		t.Fatal(e)
	}
	if s.View().Deliveries[0].Status != "delivered" || calls != 2 {
		t.Fatal("not delivered")
	}
	if e = s.Observe(Facts{Health: "stopped"}, now.Add(62*time.Second)); e != nil {
		t.Fatal(e)
	}
	if e = s.DisableHook(h.ID, now, yes); e != nil {
		t.Fatal(e)
	}
	if s.View().Deliveries[1].Status != "cancelled" || s.View().Hooks[0].Secret != "" {
		t.Fatal("not cancelled")
	}
	if e = s.Deliver(context.Background(), srv.Client(), srv.URL, now.Add(120*time.Second)); e != nil || calls != 2 {
		t.Fatal("disabled delivery")
	}
}
func signedPackage(priv ed25519.PrivateKey, version string, wasm []byte, permissions []string) Package {
	h := sha256.Sum256(wasm)
	m := Manifest{"7e7353e0-e302-4d93-a15a-d849bc98f260", version, "fixture", 1, permissions, hex.EncodeToString(h[:])}
	b, _ := json.Marshal(m)
	return Package{m, base64.StdEncoding.EncodeToString(wasm), base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, b))}
}
func signedCatalog(priv ed25519.PrivateKey, now time.Time, seq uint64, entries ...CatalogEntry) Catalog {
	c := Catalog{1, seq, now.Add(time.Hour).Unix(), entries, []string{}, ""}
	c.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, catalogBytes(c)))
	return c
}
func wasm(hexstr string) []byte { b, _ := hex.DecodeString(hexstr); return b }

var reference = wasm("0061736d01000000010a026000017f60017f017f021301026e760c706c617965725f636f756e740000030201010707010372756e00010a0601040010000b")
var constant = wasm("0061736d0100000001060160017f017f030201000707010372756e00000a06010400412a0b")
var infinite = wasm("0061736d0100000001060160017f017f030201000707010372756e00000a0b01090003400c000b41000b")

func TestSignedExtensionLifecycle(t *testing.T) {
	s := testStore(t, "alpha")
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	root := base64.RawURLEncoding.EncodeToString(pub)
	now := time.Now()
	p := signedPackage(priv, "1.0.0", reference, []string{"health.player_count"})
	p2 := signedPackage(priv, "2.0.0", constant, []string{})
	c := signedCatalog(priv, now, 1, CatalogEntry{p.Manifest, false}, CatalogEntry{p2.Manifest, false})
	if e := s.Catalog(c, root, now, yes); e != nil {
		t.Fatal(e)
	}
	if e := s.Install(context.Background(), p, root, nil, now, yes); e == nil {
		t.Fatal("unapproved permission")
	}
	bad := p
	bad.Signature = "bad"
	if e := s.Install(context.Background(), bad, root, p.Manifest.Permissions, now, yes); e == nil {
		t.Fatal("bad signature")
	}
	if e := s.Install(context.Background(), p, root, p.Manifest.Permissions, now, yes); e != nil {
		t.Fatal(e)
	}
	id := p.Manifest.ID
	if e := s.PluginAction(id, "enable", root, now, yes); e != nil {
		t.Fatal(e)
	}
	players := 17
	v, e := s.Run(context.Background(), id, root, &players, now, yes)
	if e != nil || v != 17 {
		t.Fatal(v, e)
	}
	if s.View().Plugins[0].Current.Module != "" {
		t.Fatal("module leaked")
	}
	if e = s.Install(context.Background(), p2, root, p2.Manifest.Permissions, now, yes); e != nil {
		t.Fatal(e)
	}
	if s.View().Plugins[0].Enabled {
		t.Fatal("update auto-enabled")
	}
	if e = s.PluginAction(id, "enable", root, now, yes); e != nil {
		t.Fatal(e)
	}
	v, e = s.Run(context.Background(), id, root, nil, now.Add(6*time.Second), yes)
	if e != nil || v != 42 {
		t.Fatal(v, e)
	}
	if e = s.PluginAction(id, "rollback", root, now, yes); e != nil {
		t.Fatal(e)
	}
	if s.View().Plugins[0].State != 17 {
		t.Fatal("state rollback lost")
	}
	c2 := signedCatalog(priv, now, 2, CatalogEntry{p.Manifest, false})
	c2.RevokedPublishers = []string{p.Manifest.Publisher}
	c2.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, catalogBytes(c2)))
	if e = s.Catalog(c2, root, now, yes); e != nil {
		t.Fatal(e)
	}
	if !s.View().Plugins[0].Quarantined || s.PluginAction(id, "enable", root, now, yes) == nil {
		t.Fatal("revocation ignored")
	}
	if s.Catalog(c, root, now, yes) == nil {
		t.Fatal("catalog rollback")
	}
	if e = s.PluginAction(id, "remove", root, now, yes); e != nil || len(s.View().Plugins) != 0 {
		t.Fatal(e)
	}
}
func TestWorkerDeniedAndRunaway(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	p := signedPackage(priv, "1.0.0", reference, []string{})
	if _, e := runWorker(context.Background(), p, 0, nil, true); e == nil {
		t.Fatal("unapproved import")
	}
	p = signedPackage(priv, "1.0.0", infinite, []string{})
	if _, e := runWorker(context.Background(), p, 0, nil, true); e != nil {
		t.Fatal("loop fixture invalid", e)
	}
	start := time.Now()
	if _, e := runWorker(context.Background(), p, 0, nil, false); e == nil || time.Since(start) > 4*time.Second {
		t.Fatal("runaway not killed")
	}
	big := wasm("0061736d0100000001060160017f017f030201000504010100410707010372756e00000a06010400412a0b")
	p = signedPackage(priv, "1.0.0", big, []string{})
	if _, e := runWorker(context.Background(), p, 0, nil, true); e == nil {
		t.Fatal("oversized memory")
	}
}
func TestHostedCatalogAndPackage(t *testing.T) {
	s := testStore(t, "alpha")
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	root := base64.RawURLEncoding.EncodeToString(pub)
	now := time.Now()
	p := signedPackage(priv, "1.0.0", constant, []string{})
	c := signedCatalog(priv, now, 1, CatalogEntry{p.Manifest, false})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/catalog":
			json.NewEncoder(w).Encode(c)
		case "/packages/" + p.Manifest.SHA256 + ".json":
			json.NewEncoder(w).Encode(p)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	got, e := FetchCatalog(context.Background(), srv.Client(), srv.URL+"/catalog")
	if e != nil || s.Catalog(got, root, now, yes) != nil {
		t.Fatal(e)
	}
	if e = s.FetchInstall(context.Background(), srv.Client(), srv.URL, p.Manifest.ID, p.Manifest.Version, p.Manifest.SHA256, root, []string{}, now, yes); e != nil {
		t.Fatal(e)
	}
	if e = s.PluginAction(p.Manifest.ID, "enable", root, now.Add(2*time.Hour), yes); e == nil {
		t.Fatal("expired catalog accepted")
	}
}
func TestProviderFixedServerAndPeerTamper(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/client/servers/alpha/resources" && r.Header.Get("Authorization") == "Bearer fixture-a" {
			io.WriteString(w, `{"object":"stats","attributes":{"current_state":"running","resources":{"memory_bytes":10,"disk_bytes":20,"cpu_absolute":5}}}`)
			return
		}
		w.WriteHeader(403)
	}))
	defer srv.Close()
	v, e := FetchProvider(context.Background(), srv.Client(), srv.URL, "alpha", "fixture-a", time.Now())
	if e != nil || v.Memory != 10 {
		t.Fatal(v, e)
	}
	if _, e = FetchProvider(context.Background(), srv.Client(), srv.URL, "beta", "fixture-a", time.Now()); e == nil {
		t.Fatal("wrong server accepted")
	}
	if _, e = FetchProvider(context.Background(), srv.Client(), srv.URL, "alpha/../beta", "fixture-a", time.Now()); e == nil {
		t.Fatal("path injection")
	}
	tampered := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-NodeVeyr-Signature", "invalid")
		io.WriteString(w, `{"version":1}`)
	}))
	defer tampered.Close()
	if _, e = FetchPeer(context.Background(), tampered.Client(), tampered.URL, "alpha", "nv1_fixture", time.Now()); e == nil {
		t.Fatal("peer tamper accepted")
	}
}
func TestGeneratedSDKOverTLS(t *testing.T) {
	root := os.Getenv("NODEVEYR_CONNECT_TEST_ROOT")
	if root == "" {
		root = filepath.Join("..", "..")
	}
	sdk, e := filepath.Abs(filepath.Join(root, "packages/sdk/connect.mjs"))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(sdk); e != nil {
		t.Fatal(e)
	}
	s := testStore(t, "alpha")
	_, k := issue(t, s, "health:read", "events:read", "incidents:read")
	srv, _ := testAPI(t, s)
	cert := filepath.Join(t.TempDir(), "ca.crt")
	if e = os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600); e != nil {
		t.Fatal(e)
	}
	script := `import {ConnectClient} from ` + strconv.Quote("file://"+sdk) + `; const c=new ConnectClient({origin:process.env.TEST_ORIGIN,server:'alpha',token:process.env.TEST_TOKEN}); const v=await c.capabilities();const h=await c.health();const e=await c.events();if(v.version!==1||h.facts.players!==3||!Array.isArray(e.events))process.exit(2);`
	cmd := exec.Command("node", "--input-type=module", "-e", script)
	cmd.Env = append(os.Environ(), "NODE_EXTRA_CA_CERTS="+cert, "TEST_ORIGIN="+srv.URL, "TEST_TOKEN="+k)
	if b, e := cmd.CombinedOutput(); e != nil {
		t.Fatalf("SDK failure: %v %s", e, b)
	}
}
func TestDurableRateAndReplay(t *testing.T) {
	root := t.TempDir()
	s, e := Open(root, "alpha")
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	tok, key := issue(t, s, "peer:read")
	nonce, _ := random(24)
	if !s.Nonce(tok.ID, nonce, now) {
		t.Fatal("first nonce")
	}
	for i := 0; i < 60; i++ {
		if _, e = s.Auth(key, "alpha", "peer:read", now, true); e != nil {
			t.Fatal(e)
		}
	}
	s, e = Open(root, "alpha")
	if e != nil {
		t.Fatal(e)
	}
	if s.Nonce(tok.ID, nonce, now) {
		t.Fatal("replay after restart")
	}
	if _, e = s.Auth(key, "alpha", "peer:read", now, true); e == nil {
		t.Fatal("rate reset after restart")
	}
	if _, e = s.Auth(key, "alpha", "peer:read", now.Add(-time.Minute), false); e == nil {
		t.Fatal("backward clock accepted")
	}
}
func TestProviderAllocationProjectionTwoScopes(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, id := range []string{"alpha", "beta"} {
			if r.Header.Get("Authorization") != "Bearer fixture-"+id {
				continue
			}
			if r.URL.Path == "/api/client/servers/"+id+"/resources" {
				io.WriteString(w, `{"object":"stats","attributes":{"current_state":"running","resources":{"memory_bytes":10,"disk_bytes":20,"cpu_absolute":5}}}`)
				return
			}
			if r.URL.Path == "/api/client/servers/"+id {
				fmt.Fprintf(w, `{"object":"server","attributes":{"identifier":%q,"relationships":{"allocations":{"data":[{"object":"allocation","attributes":{"port":30120,"is_default":true,"ip":"private"}}]}}}}`, id)
				return
			}
		}
		w.WriteHeader(403)
	}))
	defer srv.Close()
	for _, id := range []string{"alpha", "beta"} {
		v, e := FetchProvider(context.Background(), srv.Client(), srv.URL, id, "fixture-"+id, time.Now())
		if e != nil || !v.AllocationsAvailable || len(v.Allocations) != 1 || v.Allocations[0].Port != 30120 {
			t.Fatal(v, e)
		}
		b, _ := json.Marshal(v)
		if strings.Contains(string(b), "private") {
			t.Fatal("provider data leaked")
		}
	}
	if _, e := FetchProvider(context.Background(), srv.Client(), srv.URL, "beta", "fixture-alpha", time.Now()); e == nil {
		t.Fatal("cross-scope credentials accepted")
	}
}
