package fxserver

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"time"
)

// Only the configured local FXServer HTTP edge is measured. Never follow
// redirects or operator-provided URLs, and do not retain the endpoint body.
type NetworkProbe struct {
	State      string    `json:"state"`
	Edge       string    `json:"edge"`
	At         time.Time `json:"at"`
	HTTPStatus int       `json:"httpStatus,omitempty"`
	ElapsedMS  *int64    `json:"elapsedMs,omitempty"`
	Generation uint64    `json:"generation"`
}

func probeLocalGame(ctx context.Context, allocation Allocation, generation uint64) NetworkProbe {
	result := NetworkProbe{State: "unsupported_binding", Edge: "Core → local FXServer /info.json", At: time.Now().UTC(), Generation: generation}
	addr, e := allocation.address()
	if e != nil || (!addr.Addr().IsUnspecified() && !addr.Addr().IsLoopback()) {
		return result
	}
	endpoint := net.JoinHostPort("127.0.0.1", strconv.Itoa(int(addr.Port())))
	if addr.Addr().IsLoopback() {
		endpoint = netip.AddrPortFrom(addr.Addr(), addr.Port()).String()
	}
	transport := &http.Transport{Proxy: nil, DisableKeepAlives: true, DialContext: (&net.Dialer{Timeout: 500 * time.Millisecond}).DialContext, ResponseHeaderTimeout: 650 * time.Millisecond}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 900 * time.Millisecond, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+endpoint+"/info.json", nil)
	if err != nil {
		result.State = "unavailable"
		return result
	}
	started := time.Now()
	res, err := client.Do(req)
	elapsed := time.Since(started).Milliseconds()
	result.ElapsedMS = &elapsed
	result.At = time.Now().UTC()
	if err != nil {
		result.State = "connection_failed"
		return result
	}
	defer res.Body.Close()
	result.HTTPStatus = res.StatusCode
	if res.StatusCode != 200 {
		result.State = "http_error"
		return result
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, 65537))
	var info map[string]json.RawMessage
	if err != nil || len(body) > 65536 || json.Unmarshal(body, &info) != nil || info == nil {
		result.State = "invalid_response"
		return result
	}
	result.State = "responded"
	return result
}
func (s *Supervisor) ProbeNetwork(ctx context.Context) NetworkProbe {
	s.networkMu.Lock()
	defer s.networkMu.Unlock()
	state := s.State()
	if state.State != "running" {
		return NetworkProbe{State: "offline", Edge: "Core → local FXServer /info.json", At: time.Now().UTC(), Generation: state.Generation}
	}
	if s.networkProbe.Generation == state.Generation && !s.networkProbe.At.IsZero() && time.Since(s.networkProbe.At) < 3*time.Second {
		return s.networkProbe
	}
	p := probeLocalGame(ctx, s.config.Allocation, state.Generation)
	after := s.State()
	if after.Generation != state.Generation || after.State != "running" {
		return NetworkProbe{State: "generation_changed", Edge: p.Edge, At: time.Now().UTC(), Generation: after.Generation}
	}
	s.networkProbe = p
	return p
}
