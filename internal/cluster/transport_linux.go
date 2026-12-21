package cluster

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

const EnrollmentPath = "/cluster/v1/enroll"

// Only the explicitly approved primary origin is reachable. No redirects,
// proxy-derived authorities, or insecure TLS fallback. Provider root CAs are
// the normal system trust store; fixtures can supply an independent client.
func Client() *http.Client {
	return &http.Client{Timeout: 8 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, DisableKeepAlives: true, MaxResponseHeaderBytes: 16 << 10}, CheckRedirect: func(*http.Request, []*http.Request) error { return ErrDenied }}
}
func Join(ctx context.Context, s *Store, client *http.Client, approved string, rev uint64, i Invitation, allow func() bool) (View, error) {
	if !Origin(approved) || i.Origin != approved || client == nil {
		return View{}, ErrDenied
	}
	now := time.Now()
	q, e := s.Prepare(rev, i, now, allow)
	if e != nil {
		return View{}, e
	}
	b, _ := json.Marshal(q)
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, approved+EnrollmentPath, bytes.NewReader(b))
	if e != nil {
		return View{}, e
	}
	req.Header.Set("Content-Type", "application/json")
	res, e := client.Do(req)
	if e != nil {
		return View{}, ErrDenied
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK || res.Request.URL.String() != approved+EnrollmentPath {
		return View{}, ErrDenied
	}
	raw, e := io.ReadAll(io.LimitReader(res.Body, 8193))
	var out struct {
		Membership string `json:"membership"`
	}
	if e != nil || len(raw) > 8192 || strict(raw, &out) != nil {
		return View{}, ErrDenied
	}
	return s.Accept(rev, i, q, out.Membership, time.Now(), allow)
}
func EnrollmentHandler(s *Store, origin string) http.HandlerFunc {
	// A bounded global enrollment budget avoids an unbounded IP-address map.
	var mu sync.Mutex
	var window time.Time
	attempts := 0
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		deny := func() {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"code":"cluster_enrollment_refused"}`))
		}
		if s == nil || !Origin(origin) || r.TLS == nil || r.Method != http.MethodPost || "https://"+r.Host != origin || r.URL.Path != EnrollmentPath || r.URL.RawQuery != "" || r.Header.Get("Origin") != "" || r.Header.Get("Content-Type") != "application/json" {
			deny()
			return
		}
		mu.Lock()
		now := time.Now()
		if window.IsZero() || now.Sub(window) >= time.Minute {
			window = now
			attempts = 0
		}
		if attempts >= 64 {
			mu.Unlock()
			w.Header().Set("Retry-After", "60")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		attempts++
		mu.Unlock()
		b, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 8192))
		var q Enrollment
		if e != nil || strict(b, &q) != nil || strings.TrimSpace(q.Token) != q.Token {
			deny()
			return
		}
		token, e := s.Enroll(q, origin, time.Now())
		if e != nil {
			deny()
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"membership": token})
	}
}
