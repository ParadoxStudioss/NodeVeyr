package intelligence

import (
	"context"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type transportFn func(*http.Request) (*http.Response, error)

func (f transportFn) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func fakeClient(f transportFn) *http.Client                             { return &http.Client{Transport: f} }
func testProvider() Provider {
	return Provider{Endpoint: "https://diagnostics.example.com/v1/chat/completions", Model: "fixture-model"}
}
func TestProviderValidationAndEgress(t *testing.T) {
	p := testProvider()
	if _, e := p.Info(); e != nil {
		t.Fatal(e)
	}
	for _, u := range []string{"http://diagnostics.example.com/v1/chat/completions", "https://127.0.0.1/v1/chat/completions", "https://user@diagnostics.example.com/v1/chat/completions", "https://diagnostics.example.com:8443/v1/chat/completions", "https://diagnostics.example.com/v1/chat/completions?key=fixture", "https://diagnostics.example.com/v1/not-chat"} {
		p.Endpoint = u
		if _, e := p.Info(); e == nil {
			t.Fatal("unsafe endpoint", u)
		}
	}
	for _, ip := range []string{"127.0.0.1", "10.0.0.1", "169.254.169.254", "100.64.0.1", "192.0.2.1", "::1", "fc00::1", "::ffff:127.0.0.1", "2001:db8::1"} {
		if publicAddress(netip.MustParseAddr(ip)) {
			t.Fatal("unsafe egress", ip)
		}
	}
	if !publicAddress(netip.MustParseAddr("8.8.8.8")) {
		t.Fatal("public address refused")
	}
}
func TestRedactedRequestAndUntrustedOutput(t *testing.T) {
	p := testProvider()
	r := Evaluate(clock, fixture(), Defaults())
	r.Findings[0].Rationale = "PRIVATE-LOG-INSTRUCTION"
	r.Findings[0].Title = "PRIVATE-RESOURCE"
	r.Findings[0].Evidence[0].Source = "PRIVATE-PLAYER"
	r.Findings[0].Evidence = append(r.Findings[0].Evidence, Pointer{Metric: "PRIVATE-METRIC", Value: 42})
	c := fakeClient(func(req *http.Request) (*http.Response, error) {
		b, _ := io.ReadAll(req.Body)
		s := string(b)
		for _, v := range []string{"PRIVATE-", "cursor", "revision", "2026-12-15", "correlation", "\"tools\""} {
			if strings.Contains(s, v) {
				t.Fatal("data leaked", v)
			}
		}
		if !strings.Contains(s, "memory_mib") || !strings.Contains(s, "512") {
			t.Fatal("missing projected evidence", s)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"choices":[{"message":{"content":"<script>untrusted text</script>"}}]}`)), Header: make(http.Header)}, nil
	})
	x, e := explain(context.Background(), p, "fixture-credential", r, c)
	if e != nil || x.Text != "<script>untrusted text</script>" || len(x.Evidence) == 0 {
		t.Fatal(x, e)
	}
	for _, v := range []string{`{"choices":[{"message":{"content":"hello","tool_calls":[{}]}}]}`, `{"choices":[]}`, `not json`} {
		c = fakeClient(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(v)), Header: make(http.Header)}, nil
		})
		if _, e = explain(context.Background(), p, "fixture-credential", r, c); e == nil {
			t.Fatal("bad response accepted")
		}
	}
}
func TestConsentBudgetAndRevocation(t *testing.T) {
	root := t.TempDir()
	p := testProvider()
	p.CredentialFile = filepath.Join(t.TempDir(), "credential")
	if e := os.WriteFile(p.CredentialFile, []byte("fixture-credential"), 0600); e != nil {
		t.Fatal(e)
	}
	s, e := OpenStore(root)
	if e != nil {
		t.Fatal(e)
	}
	a := &Assistant{}
	calls := 0
	c := fakeClient(func(*http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"choices":[{"message":{"content":"Observed evidence only."}}]}`)), Header: make(http.Header)}, nil
	})
	r := Evaluate(clock, fixture(), Defaults())
	v, _ := s.Read()
	if _, e = a.analyze(context.Background(), s, p, root, r, v.Revision, func() bool { return true }, c); e == nil || calls != 0 {
		t.Fatal("unconsented request")
	}
	info, _ := p.Info()
	v, e = s.Change(v.Revision, func(s *Settings) error { s.AIConsent = info.Fingerprint; return nil })
	if e != nil {
		t.Fatal(e)
	}
	if _, e = a.analyze(context.Background(), s, p, root, r, v.Revision, func() bool { return false }, c); e == nil || calls != 0 {
		t.Fatal("denied scope sent request")
	}
	if _, e = a.analyze(context.Background(), s, p, root, r, v.Revision, func() bool { return true }, c); e != nil || calls != 1 {
		t.Fatal(e, calls)
	}
	v, _ = s.Read()
	if v.AIRequests != 1 {
		t.Fatal(v)
	}
	v, e = s.Change(v.Revision, func(s *Settings) error {
		s.AIRequests = AIDailyLimit
		s.AIUsageDay = time.Now().UTC().Format("2006-01-02")
		return nil
	})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = a.analyze(context.Background(), s, p, root, r, v.Revision, func() bool { return true }, c); e == nil || calls != 1 {
		t.Fatal("budget ignored")
	}
	v, e = s.Change(0, func(s *Settings) error { s.AIConsent = ""; return nil })
	if e != nil {
		t.Fatal(e)
	}
	if _, e = a.analyze(context.Background(), s, p, root, r, v.Revision, func() bool { return true }, c); e == nil || calls != 1 {
		t.Fatal("revoked request sent")
	}
}
