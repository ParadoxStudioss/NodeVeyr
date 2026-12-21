package vault

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

// A provider-owned configuration file is outside the data volume. A browser
// cannot choose a URL, bucket, prefix, credentials, or request method.
type S3Config struct {
	Endpoint     string `json:"endpoint"`
	Region       string `json:"region"`
	Bucket       string `json:"bucket"`
	Prefix       string `json:"prefix"`
	AccessKey    string `json:"accessKey"`
	SecretKey    string `json:"secretKey"`
	SessionToken string `json:"sessionToken,omitempty"`
}

var scopePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._/-]{0,127}$`)
var bucketPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)

func (c S3Config) valid() bool {
	u, e := url.Parse(c.Endpoint)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return false
	}
	if !scopePattern.MatchString(c.Region) || strings.Contains(c.Region, "/") || !bucketPattern.MatchString(c.Bucket) || !scopePattern.MatchString(c.Prefix) || strings.Contains(c.Prefix, "..") || strings.HasSuffix(c.Prefix, "/") || strings.Contains(c.Prefix, "//") {
		return false
	}
	for _, s := range []string{c.AccessKey, c.SecretKey, c.SessionToken} {
		if len(s) > 4096 || strings.ContainsAny(s, "\r\n\x00") {
			return false
		}
	}
	return c.AccessKey != "" && c.SecretKey != ""
}
func ReadS3(path, data string) (S3Config, error) {
	var c S3Config
	if !canonical(path) || path == data || strings.HasPrefix(path, data+string(os.PathSeparator)) {
		return c, errors.New("S3 configuration must be outside data volume")
	}
	f, e := openPrivate(path)
	if e != nil {
		return c, e
	}
	s, e := f.Stat()
	f.Close()
	if e != nil || s.Mode().Perm()&077 != 0 || s.Size() > 8192 {
		return c, errors.New("unsafe S3 configuration")
	}
	if e = readJSON(path, &c); e != nil || !c.valid() {
		return c, errors.New("invalid scoped S3 configuration")
	}
	return c, nil
}
func shaHex(p []byte) string { h := sha256.Sum256(p); return hex.EncodeToString(h[:]) }
func mac(key []byte, s string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(s))
	return h.Sum(nil)
}
func (c S3Config) request(ctx context.Context, method, id, digest string, size int64, body io.Reader, at time.Time) (*http.Request, error) {
	if !c.valid() || !ValidID(id) || (method != "PUT" && method != "GET") || !hashPattern.MatchString(digest) {
		return nil, errors.New("invalid scoped S3 request")
	}
	path := "/" + c.Bucket + "/" + c.Prefix + "/" + id + ".nvb"
	r, e := http.NewRequestWithContext(ctx, method, c.Endpoint+path, body)
	if e != nil {
		return nil, e
	}
	r.ContentLength = size
	t := at.UTC().Format("20060102T150405Z")
	d := t[:8]
	r.Header.Set("X-Amz-Date", t)
	r.Header.Set("X-Amz-Content-Sha256", digest)
	headers := "host:" + r.URL.Host + "\nx-amz-content-sha256:" + digest + "\nx-amz-date:" + t + "\n"
	signed := "host;x-amz-content-sha256;x-amz-date"
	if c.SessionToken != "" {
		r.Header.Set("X-Amz-Security-Token", c.SessionToken)
		headers += "x-amz-security-token:" + c.SessionToken + "\n"
		signed += ";x-amz-security-token"
	}
	canonical := method + "\n" + path + "\n\n" + headers + "\n" + signed + "\n" + digest
	scope := d + "/" + c.Region + "/s3/aws4_request"
	toSign := "AWS4-HMAC-SHA256\n" + t + "\n" + scope + "\n" + shaHex([]byte(canonical))
	key := mac(mac(mac(mac([]byte("AWS4"+c.SecretKey), d), c.Region), "s3"), "aws4_request")
	r.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+c.AccessKey+"/"+scope+", SignedHeaders="+signed+", Signature="+hex.EncodeToString(mac(key, toSign)))
	return r, nil
}

// Single PUT (not multipart) avoids orphaned multipart uploads. The ciphertext
// is read back and hashed; no remote success is inferred from HTTP PUT alone.
func (c S3Config) Upload(ctx context.Context, archive, id string) error {
	f, e := openPrivate(archive)
	if e != nil {
		return e
	}
	defer f.Close()
	h := sha256.New()
	size, e := io.Copy(h, io.LimitReader(f, MaxBytes+(40<<20)))
	if e != nil {
		return e
	}
	info, e := f.Stat()
	if e != nil || size != info.Size() {
		return errors.New("invalid encrypted object size")
	}
	digest := hex.EncodeToString(h.Sum(nil))
	client := &http.Client{Timeout: 10 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for attempt := 0; attempt < 3; attempt++ {
		if _, e = f.Seek(0, 0); e != nil {
			return e
		}
		r, e := c.request(ctx, "PUT", id, digest, size, io.NewSectionReader(f, 0, size), time.Now())
		if e != nil {
			return e
		}
		r.Header.Set("Content-Type", "application/octet-stream")
		res, e := client.Do(r)
		if e == nil {
			res.Body.Close()
			if res.StatusCode >= 200 && res.StatusCode < 300 {
				r, e = c.request(ctx, "GET", id, shaHex(nil), 0, nil, time.Now())
				if e != nil {
					return e
				}
				res, e = client.Do(r)
				if e == nil {
					v := sha256.New()
					n, ce := io.Copy(v, io.LimitReader(res.Body, size+1))
					res.Body.Close()
					if res.StatusCode == 200 && ce == nil && n == size && hex.EncodeToString(v.Sum(nil)) == digest {
						return nil
					}
					return errors.New("offsite readback verification failed")
				}
			} else if res.StatusCode == 401 || res.StatusCode == 403 || res.StatusCode == 404 || res.StatusCode == 301 || res.StatusCode == 307 {
				return errors.New("offsite authority or destination rejected")
			}
		}
		if attempt < 2 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(attempt+1) * time.Second):
			}
		}
	}
	return errors.New("offsite delivery unconfirmed; local backup retained")
}

// Fetch retrieves only an exact provider-scoped object. AEAD and SQLite checks
// run before it becomes a retained local backup. No remote object is deleted.
func (c S3Config) Fetch(ctx context.Context, dir, id string, key []byte) (Receipt, error) {
	r := Receipt{ID: id, State: "failed", Created: time.Now().UTC()}
	target, e := Archive(dir, id)
	if e != nil {
		return r, e
	}
	if _, e = os.Lstat(target); !os.IsNotExist(e) {
		return r, errors.New("local archive already exists")
	}
	if _, e = os.Lstat(target + ".trash"); !os.IsNotExist(e) {
		return r, errors.New("local retention copy already exists")
	}
	if existing, err := ReadReceipt(dir, id); err == nil && existing.State != "failed" && existing.State != "interrupted" {
		return r, errors.New("existing backup receipt requires explicit recovery")
	}
	if e = checkQuota(dir, MaxBytes); e != nil {
		return r, e
	}
	if e = freeSpace(dir, MaxBytes*2+(40<<20)); e != nil {
		return r, e
	}
	req, e := c.request(ctx, "GET", id, shaHex(nil), 0, nil, time.Now())
	if e != nil {
		return r, e
	}
	client := &http.Client{Timeout: 10 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, e := client.Do(req)
	if e != nil {
		return r, errors.New("offsite recovery request failed")
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return r, errors.New("offsite recovery rejected")
	}
	tmp, e := os.CreateTemp(dir, ".archive-fetch-")
	if e != nil {
		return r, e
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	limit := MaxBytes + (40 << 20)
	n, e := io.Copy(tmp, io.LimitReader(res.Body, limit+1))
	if e != nil || n > limit {
		return r, errors.New("offsite object exceeds limit or incomplete")
	}
	if e = tmp.Sync(); e != nil {
		return r, e
	}
	if e = tmp.Close(); e != nil {
		return r, e
	}
	m, e := Verify(ctx, tmp.Name(), key, "")
	if e != nil || m.ID != id {
		return r, errors.New("offsite authentication or identity failed")
	}
	r = Receipt{ID: id, Created: m.Created, Scope: m.Scope, State: "running", Protected: true, Remote: "verified"}
	if e = SaveReceipt(dir, r); e != nil {
		return r, e
	}
	if e = os.Link(tmp.Name(), target); e != nil {
		return r, e
	}
	if e = syncDir(dir); e != nil {
		return r, e
	}
	r = Receipt{ID: id, Created: m.Created, Scope: m.Scope, Finished: time.Now().UTC(), State: "verified", Bytes: n, Protected: true, Remote: "verified", VerifiedAt: time.Now().UTC()}
	return r, SaveReceipt(dir, r)
}
