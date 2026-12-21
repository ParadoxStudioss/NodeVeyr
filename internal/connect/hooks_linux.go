package connect

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

type Hook struct {
	ID      string `json:"id"`
	Label   string `json:"label"`
	URL     string `json:"url"`
	Secret  string `json:"secret,omitempty"`
	Enabled bool   `json:"enabled"`
}
type Delivery struct {
	ID       string `json:"id"`
	Hook     string `json:"hook"`
	Event    Event  `json:"event"`
	Status   string `json:"status"`
	Attempts int    `json:"attempts"`
	Next     int64  `json:"next"`
}

func ApprovedURL(v string) bool {
	u, e := url.Parse(v)
	return e == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Fragment == "" && u.RawQuery == "" && u.Opaque == "" && len(v) <= 512
}
func Client() *http.Client {
	return &http.Client{Timeout: 8 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, MaxResponseHeaderBytes: 16 << 10, DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return ErrDenied }}
}
func Sign(secret string, b []byte) string {
	h := hmac.New(sha256.New, []byte(secret))
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}
func Verify(secret string, b []byte, sig string) bool {
	return hmac.Equal([]byte(Sign(secret, b)), []byte(sig))
}
func (s *Store) AddHook(label, destination, approved string, consent bool, now time.Time, allow func() bool) (Hook, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !consent || !nameRE.MatchString(label) || destination != approved || !ApprovedURL(approved) || len(s.state.Hooks) >= 8 || !allow() {
		return Hook{}, "", ErrDenied
	}
	id, e := random(12)
	if e != nil {
		return Hook{}, "", e
	}
	secret, e := random(32)
	if e != nil {
		return Hook{}, "", e
	}
	h := Hook{id, label, destination, secret, true}
	v := s.copy()
	v.Hooks = append(v.Hooks, h)
	audit(&v, "hook.enable", id, now)
	if e = s.save(v); e != nil {
		return Hook{}, "", e
	}
	h.Secret = ""
	return h, secret, nil
}
func (s *Store) DisableHook(id string, now time.Time, allow func() bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !allow() {
		return ErrDenied
	}
	v := s.copy()
	for i := range v.Hooks {
		if v.Hooks[i].ID == id {
			v.Hooks[i].Enabled = false
			v.Hooks[i].Secret = ""
			for j := range v.Deliveries {
				if v.Deliveries[j].Hook == id && v.Deliveries[j].Status == "pending" {
					v.Deliveries[j].Status = "cancelled"
				}
			}
			audit(&v, "hook.disable", id, now)
			return s.save(v)
		}
	}
	return ErrDenied
}
func enqueue(v *State, e Event) {
	for _, h := range v.Hooks {
		if !h.Enabled {
			continue
		}
		if len(v.Deliveries) >= 256 {
			for i, d := range v.Deliveries {
				if d.Status != "pending" && d.Status != "sending" {
					v.Deliveries = append(v.Deliveries[:i], v.Deliveries[i+1:]...)
					break
				}
			}
		}
		if len(v.Deliveries) >= 256 {
			audit(v, "hook.queue_full", h.ID, time.Unix(e.At, 0))
			continue
		}
		v.Deliveries = append(v.Deliveries, Delivery{ID: h.ID + "-" + strconv.FormatUint(e.ID, 10), Hook: h.ID, Event: e, Status: "pending", Next: e.At})
	}
}

// Requests are admitted once under the state lock; a disable after admission cannot unsend an in-flight HTTP request.
func (s *Store) Deliver(ctx context.Context, client *http.Client, approved string, now time.Time) error {
	s.mu.Lock()
	v := s.copy()
	idx := -1
	var hook Hook
	for i, d := range v.Deliveries {
		if d.Status != "pending" || d.Next > now.Unix() {
			continue
		}
		for _, h := range v.Hooks {
			if h.ID == d.Hook && h.Enabled && h.URL == approved && ApprovedURL(approved) {
				idx = i
				hook = h
				break
			}
		}
		if idx >= 0 {
			break
		}
	}
	if idx < 0 {
		s.mu.Unlock()
		return nil
	}
	d := v.Deliveries[idx]
	if now.Unix()-d.Event.At > 86400 {
		v.Deliveries[idx].Status = "expired"
		e := s.save(v)
		s.mu.Unlock()
		return e
	}
	v.Deliveries[idx].Status = "sending"
	v.Deliveries[idx].Attempts++
	if e := s.save(v); e != nil {
		s.mu.Unlock()
		return e
	}
	s.mu.Unlock()
	b, _ := json.Marshal(d.Event)
	stamp := strconv.FormatInt(now.Unix(), 10)
	payload := append([]byte(stamp+"."+d.ID+"."), b...)
	req, e := http.NewRequestWithContext(ctx, "POST", hook.URL, bytes.NewReader(b))
	status := 0
	if e == nil {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-NodeVeyr-Timestamp", stamp)
		req.Header.Set("X-NodeVeyr-Delivery", d.ID)
		req.Header.Set("Idempotency-Key", d.ID)
		req.Header.Set("X-NodeVeyr-Signature", Sign(hook.Secret, payload))
		var r *http.Response
		r, e = client.Do(req)
		if e == nil {
			status = r.StatusCode
			_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 4096))
			r.Body.Close()
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	v = s.copy()
	for i := range v.Deliveries {
		p := &v.Deliveries[i]
		if p.ID != d.ID || p.Status != "sending" {
			continue
		}
		enabled := false
		for _, h := range v.Hooks {
			if h.ID == p.Hook && h.Enabled {
				enabled = true
			}
		}
		switch {
		case status >= 200 && status < 300:
			p.Status = "delivered"
		case !enabled:
			p.Status = "unknown"
		case e != nil:
			p.Status = "unknown"
		case (status == 429 || status >= 500) && p.Attempts < 5:
			p.Status = "pending"
			p.Next = now.Unix() + int64(30*(1<<p.Attempts))
		default:
			p.Status = "failed"
		}
		return s.save(v)
	}
	return ErrDenied
}

func ApprovedOrigin(v string) bool {
	if !ApprovedURL(v) {
		return false
	}
	u, e := url.Parse(v)
	return e == nil && (u.Path == "" || u.Path == "/") && u.RawPath == ""
}
