package fxserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"time"
)

const (
	legacyPublisher    = "https://changelogs-live.fivem.net/api/changelog/versions/linux/server"
	artifactHost       = "cfx-downloads.akamaized.net"
	maxPublisherBytes  = 64 << 10
	maxCompressedBytes = 256 << 20
)

var (
	artifactPath = regexp.MustCompile(`^/prod/[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}/fx\.tar\.xz$`)
	sha256Pin    = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

type Pin struct {
	Channel string `json:"channel"`
	Build   int    `json:"build"`
	SHA256  string `json:"sha256"`
}

func CertifiedLegacy() Pin {
	return Pin{Channel: "recommended", Build: 38435, SHA256: "1b58507f68086ca3578c187f31e7b4a2259b7192d76b0c80cfc1af682fdf2be9"}
}

func (p Pin) validate() error {
	if p.Channel != "recommended" && p.Channel != "latest" {
		return errors.New("unsupported channel for Legacy Linux amd64")
	}
	if p.Build <= 0 || !sha256Pin.MatchString(p.SHA256) {
		return errors.New("provide the approved build number and SHA-256 pin")
	}
	return nil
}

type selection struct {
	Recommended    int    `json:"recommended,string"`
	RecommendedURL string `json:"recommended_download"`
	Latest         int    `json:"latest,string"`
	LatestURL      string `json:"latest_download"`
}

func publicClient(transport http.RoundTripper) *http.Client {
	return &http.Client{Transport: transport, Timeout: 3 * time.Minute, CheckRedirect: func(req *http.Request, previous []*http.Request) error {
		if len(previous) > 3 || previous[0].URL.Host != artifactHost || !allowedArchiveURL(req.URL) {
			return errors.New("unexpected artifact redirect")
		}
		return nil
	}}
}

func allowedArchiveURL(u *url.URL) bool {
	return u.Scheme == "https" && u.Host == artifactHost && u.User == nil && u.RawQuery == "" &&
		u.Fragment == "" && u.RawPath == "" && artifactPath.MatchString(u.Path)
}

func resolveArtifact(ctx context.Context, client *http.Client, pin Pin) (string, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, legacyPublisher, nil)
	if err != nil {
		return "", err
	}
	response, err := client.Do(request)
	if err != nil {
		return "", fmt.Errorf("read publisher metadata: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("publisher metadata returned HTTP %d", response.StatusCode)
	}
	metadata, err := io.ReadAll(io.LimitReader(response.Body, maxPublisherBytes+1))
	if err != nil || len(metadata) > maxPublisherBytes {
		return "", errors.New("publisher metadata could not be read within its byte limit")
	}
	var release selection
	if err := json.Unmarshal(metadata, &release); err != nil {
		return "", errors.New("publisher metadata is invalid")
	}
	build, address := release.Recommended, release.RecommendedURL
	if pin.Channel == "latest" {
		build, address = release.Latest, release.LatestURL
	}
	if build != pin.Build {
		return "", fmt.Errorf("publisher %s build is %d, approved build is %d", pin.Channel, build, pin.Build)
	}
	parsed, err := url.Parse(address)
	if err != nil || !allowedArchiveURL(parsed) {
		return "", errors.New("publisher returned an unapproved artifact URL")
	}
	return parsed.String(), nil
}
