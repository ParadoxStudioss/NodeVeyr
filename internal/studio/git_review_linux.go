package studio

import (
	"context"
	"errors"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

type GitRef struct {
	Name   string `json:"name"`
	Commit string `json:"commit"`
}
type GitReview struct {
	Refs    []GitRef `json:"refs"`
	History []string `json:"history"`
}

func gitRun(ctx context.Context, repo string, limit int, args ...string) ([]byte, error) {
	a := []string{"--git-dir=" + repo, "-c", "core.hooksPath=/dev/null", "-c", "http.followRedirects=false", "-c", "protocol.ext.allow=never", "-c", "credential.helper=", "-c", "fetch.fsckObjects=true", "-c", "transfer.fsckObjects=true", "-c", "fetch.unpackLimit=1", "-c", "gc.auto=0", "-c", "maintenance.auto=false"}
	a = append(a, args...)
	var cmd *exec.Cmd
	if len(args) > 0 && args[0] == "fetch" {
		cmd = exec.CommandContext(ctx, "/usr/bin/prlimit", append([]string{"--fsize=16777216:16777216", "--", "/usr/bin/git"}, a...)...)
	} else {
		cmd = exec.CommandContext(ctx, "/usr/bin/git", a...)
	}
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=/nonexistent", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_COUNT=0", "GIT_TERMINAL_PROMPT=0", "GIT_NO_REPLACE_OBJECTS=1", "GIT_OPTIONAL_LOCKS=0", "GIT_ALLOW_PROTOCOL=https"}
	out := &cappedOutput{limit: limit}
	cmd.Stdout = out
	cmd.Stderr = io.Discard
	if e := cmd.Run(); e != nil {
		return nil, errors.New("git_review_unavailable")
	}
	return out.buf.Bytes(), nil
}
func ReviewGit(ctx context.Context, repo, commit string) (GitReview, error) {
	r := GitReview{Refs: []GitRef{}, History: []string{}}
	if !filepath.IsAbs(repo) || filepath.Clean(repo) != repo {
		return r, ErrPath
	}
	p, e := filepath.EvalSymlinks(repo)
	if e != nil || p != repo {
		return r, ErrPath
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	b, e := gitRun(ctx, repo, 128, "rev-parse", "--is-bare-repository")
	if e != nil || strings.TrimSpace(string(b)) != "true" {
		return r, ErrPath
	}
	b, e = gitRun(ctx, repo, 32768, "for-each-ref", "--count=100", "--format=%(objectname) %(refname)", "refs/heads", "refs/tags")
	if e != nil {
		return r, e
	}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if line == "" {
			continue
		}
		f := strings.SplitN(line, " ", 2)
		if len(f) != 2 || !commitRE.MatchString(f[0]) || len(f[1]) > 256 {
			return r, ErrPath
		}
		r.Refs = append(r.Refs, GitRef{f[1], f[0]})
	}
	if commit != "" {
		if !commitRE.MatchString(commit) {
			return r, ErrPath
		}
		b, e = gitRun(ctx, repo, 8192, "rev-list", "--max-count=50", commit)
		if e != nil {
			return r, e
		}
		for _, v := range strings.Fields(string(b)) {
			if !commitRE.MatchString(v) {
				return r, ErrPath
			}
			r.History = append(r.History, v)
		}
	}
	return r, nil
}
func approvedOrigin(origin string) bool {
	u, e := url.Parse(origin)
	return e == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.RawQuery == "" && u.Fragment == "" && u.Port() == "" && u.Path != "" && u.RawPath == "" && !strings.ContainsAny(origin, "\r\n\t ")
}

// Network destination is immutable provider configuration, never a request
// field. Private origins use a separately provisioned local bare mirror.
func GitRemoteArchive(ctx context.Context, origin, commit string) ([]byte, error) {
	if !approvedOrigin(origin) || !commitRE.MatchString(commit) {
		return nil, ErrPath
	}
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	dir, e := os.MkdirTemp("", "nv-git-")
	if e != nil {
		return nil, e
	}
	defer os.RemoveAll(dir)
	if _, e = gitRun(ctx, dir, 8192, "init", "--bare", dir); e != nil {
		return nil, e
	}
	if _, e = gitRun(ctx, dir, 8192, "fetch", "--no-tags", "--depth=1", "--no-recurse-submodules", origin, commit); e != nil {
		return nil, e
	}
	return GitArchive(ctx, dir, commit)
}
