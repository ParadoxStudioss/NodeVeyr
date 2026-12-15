package fxserver

import (
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestBridgeNegotiationAndSnapshotFences(t *testing.T) {
	b, err := newRuntimeBridge(8, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.close)
	addr, err := net.ResolveTCPAddr("tcp4", b.address)
	if err != nil || !addr.IP.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatal("bridge must listen only on IPv4 loopback")
	}
	client := &http.Client{Timeout: time.Second}
	post := func(route, body, credential, origin string, expected int) bridgeReceipt {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, "http://"+b.address+"/v1/bridge/"+route, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+credential)
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != expected {
			t.Fatalf("%s returned %d, want %d", route, res.StatusCode, expected)
		}
		var receipt bridgeReceipt
		if res.StatusCode == http.StatusOK && json.NewDecoder(res.Body).Decode(&receipt) != nil {
			t.Fatal("invalid receipt")
		}
		return receipt
	}

	const hello = `{"version":1,"epoch":1,"capability":"runtime.snapshot"}`
	post("hello", hello, "invalid", "", http.StatusUnauthorized)
	post("hello", hello, b.credential, "https://panel.invalid", http.StatusForbidden)
	post("hello", hello+strings.Repeat(" ", 2048), b.credential, "", http.StatusBadRequest)
	post("hello", strings.Replace(hello, `"version":1`, `"version":2`, 1), b.credential, "", http.StatusUnprocessableEntity)
	first := post("hello", hello, b.credential, "", http.StatusOK)
	if repeat := post("hello", hello, b.credential, "", http.StatusOK); repeat != first || first.Ack != 0 {
		t.Fatal("hello retry did not retain the current lease")
	}
	count := 2
	poll := bridgePoll{Version: bridgeVersion, Boot: first.Boot, Lease: first.Lease, Sequence: 1, Players: &count}
	publish := func(message bridgePoll, expected int) bridgeReceipt {
		t.Helper()
		body, err := json.Marshal(message)
		if err != nil {
			t.Fatal(err)
		}
		return post("poll", string(body), b.credential, "", expected)
	}
	if ack := publish(poll, http.StatusOK); ack.Ack != 1 {
		t.Fatal("snapshot was not acknowledged")
	}
	observed := b.status(time.Now())
	publish(poll, http.StatusOK)
	duplicate := b.status(time.Now())
	if observed.State != "ready" || observed.Players == nil || *observed.Players != count ||
		observed.ObservedAt == nil || duplicate.ObservedAt == nil || !observed.ObservedAt.Equal(*duplicate.ObservedAt) {
		t.Fatal("duplicate observation changed freshness or lost the snapshot")
	}

	wrong := poll
	wrong.Boot = "old-boot"
	publish(wrong, http.StatusConflict)
	wrong = poll
	wrong.Sequence = 3
	publish(wrong, http.StatusConflict)
	wrong = poll
	changed := 3
	wrong.Players = &changed
	publish(wrong, http.StatusConflict)
	second := post("hello", strings.Replace(hello, `"epoch":1`, `"epoch":2`, 1), b.credential, "", http.StatusOK)
	publish(poll, http.StatusConflict)
	post("hello", hello, b.credential, "", http.StatusConflict)
	if second.Lease == first.Lease || b.status(time.Now()).State != "waiting" {
		t.Fatal("replacement Bridge inherited the prior snapshot")
	}
	poll.Lease = second.Lease
	publish(poll, http.StatusOK)
	if stale := b.status(time.Now().Add(bridgeLeaseTTL)); stale.State != "stale" || stale.Players != nil {
		t.Fatal("stale snapshot appeared current")
	}
	b.mu.Lock()
	b.expires = time.Now().Add(-time.Second)
	b.mu.Unlock()
	publish(poll, http.StatusConflict)
	third := post("hello", strings.Replace(hello, `"epoch":1`, `"epoch":2`, 1), b.credential, "", http.StatusOK)
	if third.Lease == second.Lease || third.Ack != 0 {
		t.Fatal("expired lease was renewed without a new snapshot")
	}
}
