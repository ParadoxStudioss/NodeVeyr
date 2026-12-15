package fxserver

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ulikunitz/xz"
)

const fixtureURL = "https://cfx-downloads.akamaized.net/prod/01a23105-a67f-78e3-9b08-b9484342f464/fx.tar.xz"

type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return fn(req) }

func fixtureClient(body []byte, expectedLength int64) *http.Client {
	return publicClient(roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.String() == legacyPublisher {
			selection := `{"recommended":"77","latest":"78","recommended_download":"` + fixtureURL + `","latest_download":"` + fixtureURL + `"}`
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(selection)), ContentLength: int64(len(selection))}, nil
		}
		if req.URL.String() != fixtureURL {
			return nil, errors.New("unexpected fixture URL")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(body)), ContentLength: expectedLength}, nil
	}))
}

func approvedFixture(t *testing.T) ([]byte, Pin) {
	t.Helper()
	var buffer bytes.Buffer
	decoded, err := xz.NewWriter(&buffer)
	if err != nil {
		t.Fatal(err)
	}
	archive := tar.NewWriter(decoded)
	for _, directory := range []string{"alpine/opt/cfx-server/citizen", "alpine/lib", "alpine/usr/lib"} {
		if err := archive.WriteHeader(&tar.Header{Name: directory + "/", Typeflag: tar.TypeDir, Mode: 0o755}); err != nil {
			t.Fatal(err)
		}
	}
	for _, file := range []string{"alpine/opt/cfx-server/FXServer", "alpine/opt/cfx-server/ld-musl-x86_64.so.1"} {
		if err := archive.WriteHeader(&tar.Header{Name: file, Typeflag: tar.TypeReg, Mode: 0o755, Size: 1}); err != nil {
			t.Fatal(err)
		}
		if _, err := archive.Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(archive.Close(), decoded.Close()); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(buffer.Bytes())
	return buffer.Bytes(), Pin{Channel: "recommended", Build: 77, SHA256: hex.EncodeToString(sum[:])}
}

func TestInstallRecoversAcrossPointerSwitchAndRunsOffline(t *testing.T) {
	data := t.TempDir()
	store := storeDirectory(data)
	ctx := context.Background()
	body, pin := approvedFixture(t)
	offline := publicClient(roundTripFunc(func(_ *http.Request) (*http.Response, error) {
		t.Error("known-good release unexpectedly accessed the network")
		return nil, errors.New("offline")
	}))
	unusedReserve := func(_ string) error { t.Fatal("cached release unexpectedly checked install capacity"); return nil }
	if err := verifyStore(data, store, true); err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(store, releaseName(pin))
	if _, err := stageRelease(ctx, store, destination, fixtureClient(body, int64(len(body))), pin, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := Active(data); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("release selected before the atomic switch: %v", err)
	}
	for i := 0; i < 2; i++ {
		installed, err := install(ctx, data, pin, offline, unusedReserve, nil)
		if err != nil || installed.Directory != destination {
			t.Fatalf("offline install %d: %+v %v", i, installed, err)
		}
	}
	active, err := Active(data)
	if err != nil || active.Receipt.Pin != pin {
		t.Fatalf("wrong activated artifact: %+v %v", active, err)
	}
}

func TestInstallPreservesActiveReleaseOnFailedReplacement(t *testing.T) {
	data := t.TempDir()
	body, pin := approvedFixture(t)
	ctx := context.Background()
	space := func(string) error { return nil }
	client := fixtureClient(body, int64(len(body)))
	if _, err := install(ctx, data, pin, client, space, nil); err != nil {
		t.Fatal(err)
	}
	replacement := pin
	replacement.Build, replacement.Channel = 78, "latest"
	for _, scenario := range []struct {
		name    string
		pin     Pin
		client  *http.Client
		reserve func(string) error
	}{
		{"missing approval", Pin{Channel: "latest", Build: 78}, client, space},
		{"disk full", replacement, client, func(string) error { return errors.New("simulated low disk") }},
		{"partial download", replacement, fixtureClient(body[:len(body)/2], int64(len(body))), space},
		{"unapproved bytes", replacement, fixtureClient([]byte("changed"), 7), space},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			if _, err := install(ctx, data, scenario.pin, scenario.client, scenario.reserve, nil); err == nil {
				t.Fatal("replacement unexpectedly installed")
			}
			active, err := Active(data)
			if err != nil || active.Receipt.Pin != pin {
				t.Fatalf("known-good release lost: %+v %v", active, err)
			}
		})
	}
}

func TestArchiveLinkConfinement(t *testing.T) {
	if got, err := confinedLink("alpine/bin/sh", "/bin/busybox"); err != nil || got != "busybox" {
		t.Fatalf("rebased root-relative link: %q, %v", got, err)
	}
	if _, err := confinedLink("alpine/bin/sh", "../../../outside"); err == nil {
		t.Fatal("external target accepted")
	}
	var buffer bytes.Buffer
	archive := tar.NewWriter(&buffer)
	if err := errors.Join(archive.WriteHeader(&tar.Header{Name: "unexpected", Mode: 0o600}), archive.Close()); err != nil {
		t.Fatal(err)
	}
	if err := extractArchive(context.Background(), &buffer, t.TempDir()); err == nil {
		t.Fatal("unexpected archive root accepted")
	}
}
