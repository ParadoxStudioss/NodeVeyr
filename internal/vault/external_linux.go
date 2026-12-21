package vault

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

type ExternalConfig struct {
	Driver                       string `json:"driver"`
	Database                     string `json:"database"`
	DefaultsFile                 string `json:"defaultsFile"`
	TransactionalTablesConfirmed bool   `json:"transactionalTablesConfirmed"`
}

var dbName = regexp.MustCompile(`^[A-Za-z0-9_]{1,64}$`)

func ReadExternal(path, data string) (ExternalConfig, error) {
	var c ExternalConfig
	if !canonical(path) || path == data || strings.HasPrefix(path, data+"/") {
		return c, errors.New("external database configuration must be outside data volume")
	}
	f, e := openPrivate(path)
	if e != nil {
		return c, e
	}
	s, e := f.Stat()
	f.Close()
	if e != nil || s.Mode().Perm()&077 != 0 || s.Size() > 8192 {
		return c, errors.New("unsafe external database configuration")
	}
	if e = readJSON(path, &c); e != nil {
		return c, e
	}
	if _, e = c.arguments(data); e != nil {
		return c, e
	}
	return c, nil
}
func (c ExternalConfig) arguments(data string) ([]string, error) {
	if (c.Driver != "mariadb-dump" && c.Driver != "mysqldump") || !dbName.MatchString(c.Database) || !c.TransactionalTablesConfirmed || !canonical(c.DefaultsFile) || c.DefaultsFile == data || strings.HasPrefix(c.DefaultsFile, data+"/") {
		return nil, errors.New("transactional database and scoped credential file required")
	}
	f, e := openPrivate(c.DefaultsFile)
	if e != nil {
		return nil, e
	}
	s, e := f.Stat()
	f.Close()
	if e != nil || s.Mode().Perm()&077 != 0 || s.Size() > 8192 {
		return nil, errors.New("unsafe database defaults file")
	}
	a := []string{"--defaults-extra-file=" + c.DefaultsFile, "--single-transaction", "--quick", "--skip-lock-tables", "--no-tablespaces", "--hex-blob", "--skip-triggers"}
	if c.Driver == "mysqldump" {
		a = append(a, "--set-gtid-purged=OFF")
	}
	return append(a, "--databases", c.Database), nil
}

// Caller must hold the offline instance lock or a drained game generation.
// This adapter is for transactional tables only: DDL and outside writers must
// be quiesced by the provider. No SQL import is executed automatically.
func (c ExternalConfig) Export(ctx context.Context, data, dir string) (string, error) {
	a, e := c.arguments(data)
	if e != nil {
		return "", e
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, c.Driver, a...)
	cmd.Env = []string{"TZ=UTC", "LANG=C", "HOME=/nonexistent"}
	stdout, e := cmd.StdoutPipe()
	if e != nil {
		return "", e
	}
	f, e := os.CreateTemp(dir, ".external-")
	if e != nil {
		return "", e
	}
	defer f.Close()
	ok := false
	defer func() {
		if !ok {
			os.Remove(f.Name())
		}
	}()
	if e = cmd.Start(); e != nil {
		return "", errors.New("external DB adapter unavailable")
	}
	n, e := io.Copy(f, io.LimitReader(stdout, MaxBytes+1))
	if e != nil || n > MaxBytes {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return "", errors.New("external export interrupted or too large")
	}
	if e = cmd.Wait(); e != nil || n == 0 {
		return "", errors.New("external database export failed")
	}
	if e = f.Sync(); e != nil {
		return "", e
	}
	if e = f.Close(); e != nil {
		return "", e
	}
	ok = true
	return f.Name(), nil
}
