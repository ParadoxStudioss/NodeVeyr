package studio

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

var identifier = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
var numberKey = regexp.MustCompile(`^(0|[1-9][0-9]{0,17})$`)

type DatabaseConfig struct {
	Driver              string   `json:"driver"`
	Database            string   `json:"database"`
	Table               string   `json:"table"`
	Key                 string   `json:"key"`
	Columns             []string `json:"columns"`
	ReadDefaults        string   `json:"readDefaults"`
	WriteDefaults       string   `json:"writeDefaults,omitempty"`
	readHash, writeHash string
}
type QueryResult struct {
	Columns   []string   `json:"columns"`
	Rows      [][]string `json:"rows"`
	LatencyMS float64    `json:"latencyMs"`
	Scope     string     `json:"scope"`
}
type RowChange struct {
	Column string `json:"column"`
	Key    string `json:"key"`
	Before string `json:"before"`
	After  string `json:"after"`
}

func privateConfig(path, data string) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == data || strings.HasPrefix(path, data+"/") {
		return nil, ErrPath
	}
	resolved, e := filepath.EvalSymlinks(path)
	if e != nil || resolved != path {
		return nil, ErrPath
	}
	fd, e := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Mode&0077 != 0 || st.Nlink != 1 || st.Uid != uint32(os.Geteuid()) || st.Size > 8192 {
		return nil, ErrPath
	}
	return io.ReadAll(io.LimitReader(f, 8193))
}
func ReadDatabaseConfig(path, data string) (DatabaseConfig, error) {
	var c DatabaseConfig
	b, e := privateConfig(path, data)
	if e != nil {
		return c, e
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	var extra any
	if d.Decode(&c) != nil || d.Decode(&extra) != io.EOF {
		return c, ErrPath
	}
	if !c.Valid() {
		return c, ErrPath
	}
	r, e := privateConfig(c.ReadDefaults, data)
	if e != nil {
		return c, e
	}
	c.readHash = digest(r)
	if c.WriteDefaults != "" {
		if c.WriteDefaults == c.ReadDefaults {
			return c, ErrPath
		}
		w, e := privateConfig(c.WriteDefaults, data)
		if e != nil {
			return c, e
		}
		c.writeHash = digest(w)
	}
	return c, nil
}
func (c DatabaseConfig) Valid() bool {
	if (c.Driver != "mysql" && c.Driver != "mariadb") || !identifier.MatchString(c.Database) || !identifier.MatchString(c.Table) || !identifier.MatchString(c.Key) || len(c.Columns) < 1 || len(c.Columns) > 12 {
		return false
	}
	seen := map[string]bool{strings.ToLower(c.Key): true}
	for _, col := range c.Columns {
		if !identifier.MatchString(col) || seen[strings.ToLower(col)] || secret.MatchString(col) || strings.Contains(strings.ToLower(col), "password") || strings.Contains(strings.ToLower(col), "token") || strings.Contains(strings.ToLower(col), "secret") {
			return false
		}
		seen[strings.ToLower(col)] = true
	}
	return true
}
func ident(s string) string { return "`" + s + "`" }
func literal(s string) string {
	return "CONVERT(X'" + hex.EncodeToString([]byte(s)) + "' USING utf8mb4)"
}
func (c DatabaseConfig) table() string { return ident(c.Database) + "." + ident(c.Table) }
func (c DatabaseConfig) ReadSQL(limit int) (string, error) {
	if !c.Valid() || limit < 1 || limit > 100 {
		return "", ErrPath
	}
	cols := []string{ident(c.Key)}
	for _, v := range c.Columns {
		cols = append(cols, ident(v))
	}
	return fmt.Sprintf("START TRANSACTION READ ONLY; SELECT %s FROM %s ORDER BY %s LIMIT %d; ROLLBACK;", strings.Join(cols, ","), c.table(), ident(c.Key), limit), nil
}
func (c DatabaseConfig) validChange(q RowChange) bool {
	if !c.Valid() || !numberKey.MatchString(q.Key) || q.Before == q.After || len(q.Before) > 1024 || len(q.After) > 1024 || !utf8.ValidString(q.Before) || !utf8.ValidString(q.After) || strings.ContainsRune(q.Before, 0) || strings.ContainsRune(q.After, 0) || secret.MatchString(q.After) || secret.MatchString(q.Before) {
		return false
	}
	for _, col := range c.Columns {
		if q.Column == col {
			return true
		}
	}
	return false
}

// All SQL is constructed from a provider allowlist and hex-encoded values.
// This is an intentionally narrow UPDATE class, not an arbitrary SQL console.
func (c DatabaseConfig) ChangeSQL(q RowChange) (string, error) {
	if !c.validChange(q) {
		return "", ErrPath
	}
	return fmt.Sprintf("SET SESSION sql_mode='STRICT_ALL_TABLES,NO_ENGINE_SUBSTITUTION'; START TRANSACTION; UPDATE %s SET %s=%s WHERE %s=%s AND BINARY %s=BINARY %s LIMIT 1; SELECT ROW_COUNT(); COMMIT;", c.table(), ident(q.Column), literal(q.After), ident(c.Key), q.Key, ident(q.Column), literal(q.Before)), nil
}
func (c DatabaseConfig) fingerprint(q RowChange) string {
	b, _ := json.Marshal(struct {
		Config              DatabaseConfig
		Change              RowChange
		ReadHash, WriteHash string
	}{c, q, c.readHash, c.writeHash})
	return digest(b)
}
func (c DatabaseConfig) Plan(q RowChange) (string, error) {
	if !c.validChange(q) || c.WriteDefaults == "" {
		return "", ErrPath
	}
	return c.fingerprint(q), nil
}
func (c DatabaseConfig) run(ctx context.Context, data, sql string, write bool) ([]byte, float64, error) {
	if !c.Valid() {
		return nil, 0, ErrPath
	}
	file := c.ReadDefaults
	if write {
		file = c.WriteDefaults
	}
	b, e := privateConfig(file, data)
	if e != nil {
		return nil, 0, e
	}
	expected := c.readHash
	if write {
		expected = c.writeHash
	}
	if expected == "" || digest(b) != expected {
		return nil, 0, ErrConflict
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	start := time.Now()
	cmd := exec.CommandContext(ctx, "/usr/bin/"+c.Driver, "--defaults-file="+file, "--batch", "--skip-column-names", "--binary-mode", "--local-infile=0", "--connect-timeout=3", "--default-character-set=utf8mb4", "--database="+c.Database)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=/nonexistent", "LANG=C.UTF-8", "TZ=UTC"}
	cmd.Stdin = strings.NewReader(sql)
	out := &cappedOutput{limit: 256 << 10}
	cmd.Stdout = out
	cmd.Stderr = io.Discard
	e = cmd.Run()
	ms := float64(time.Since(start).Microseconds()) / 1000
	if e != nil {
		return nil, ms, errors.New("external_database_unavailable_or_outcome_unknown")
	}
	return out.buf.Bytes(), ms, nil
}
func rows(raw []byte, cols int, max int) ([][]string, error) {
	result := [][]string{}
	if len(raw) == 0 {
		return result, nil
	}
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		v := strings.Split(line, "\t")
		if len(v) != cols || len(result) >= max {
			return nil, ErrLimit
		}
		result = append(result, v)
	}
	return result, nil
}
func (c DatabaseConfig) Schema(ctx context.Context, data string) (QueryResult, error) {
	var r QueryResult
	r.Scope = "approved_external_table"
	r.Columns = []string{"column", "type", "nullable", "key"}
	sql := "START TRANSACTION READ ONLY; SELECT COLUMN_NAME,DATA_TYPE,IS_NULLABLE,COLUMN_KEY FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=" + literal(c.Database) + " AND TABLE_NAME=" + literal(c.Table) + " ORDER BY ORDINAL_POSITION LIMIT 100; ROLLBACK;"
	b, ms, e := c.run(ctx, data, sql, false)
	r.LatencyMS = ms
	if e != nil {
		return r, e
	}
	r.Rows, e = rows(b, 4, 100)
	return r, e
}
func (c DatabaseConfig) Read(ctx context.Context, data string, limit int) (QueryResult, error) {
	var r QueryResult
	r.Scope = "approved_external_table"
	sql, e := c.ReadSQL(limit)
	if e != nil {
		return r, e
	}
	r.Columns = append([]string{c.Key}, c.Columns...)
	b, ms, e := c.run(ctx, data, sql, false)
	r.LatencyMS = ms
	if e != nil {
		return r, e
	}
	r.Rows, e = rows(b, len(r.Columns), limit)
	return r, e
}

// Confirm an InnoDB table with exactly one integer primary key and a text
// column, with no triggers. Provider must also ensure no concurrent DDL and
// grant SELECT/UPDATE only for the configured table/columns.
func (c DatabaseConfig) checkChange(ctx context.Context, data string, q RowChange) error {
	const identity = "START TRANSACTION READ ONLY; SELECT @@hostname,@@port,@@server_id,DATABASE(); ROLLBACK;"
	r, _, e := c.run(ctx, data, identity, false)
	if e != nil {
		return e
	}
	w, _, e := c.run(ctx, data, identity, true)
	if e != nil || len(r) == 0 || !bytes.Equal(r, w) {
		return errors.New("database_authority_mismatch")
	}

	sql := "SELECT COUNT(*) FROM information_schema.TABLES t WHERE t.TABLE_SCHEMA=" + literal(c.Database) + " AND t.TABLE_NAME=" + literal(c.Table) + " AND t.ENGINE='InnoDB' AND (SELECT COUNT(*) FROM information_schema.STATISTICS s WHERE s.TABLE_SCHEMA=t.TABLE_SCHEMA AND s.TABLE_NAME=t.TABLE_NAME AND s.INDEX_NAME='PRIMARY')=1 AND EXISTS(SELECT 1 FROM information_schema.COLUMNS x WHERE x.TABLE_SCHEMA=t.TABLE_SCHEMA AND x.TABLE_NAME=t.TABLE_NAME AND x.COLUMN_NAME=" + literal(c.Key) + " AND x.COLUMN_KEY='PRI' AND x.DATA_TYPE IN ('tinyint','smallint','mediumint','int','bigint')) AND EXISTS(SELECT 1 FROM information_schema.COLUMNS x WHERE x.TABLE_SCHEMA=t.TABLE_SCHEMA AND x.TABLE_NAME=t.TABLE_NAME AND x.COLUMN_NAME=" + literal(q.Column) + " AND x.DATA_TYPE IN ('varchar','text','tinytext','mediumtext','longtext') AND x.CHARACTER_SET_NAME='utf8mb4' AND x.EXTRA='') AND NOT EXISTS(SELECT 1 FROM information_schema.TRIGGERS x WHERE x.EVENT_OBJECT_SCHEMA=t.TABLE_SCHEMA AND x.EVENT_OBJECT_TABLE=t.TABLE_NAME);"
	b, _, e := c.run(ctx, data, sql, true)
	if e != nil || strings.TrimSpace(string(b)) != "1" {
		return errors.New("external_schema_not_approved")
	}
	sql = "START TRANSACTION READ ONLY; SELECT HEX(" + ident(q.Column) + ") FROM " + c.table() + " WHERE " + ident(c.Key) + "=" + q.Key + " LIMIT 2; ROLLBACK;"
	b, _, e = c.run(ctx, data, sql, true)
	if e != nil || strings.TrimSuffix(string(b), "\n") != strings.ToUpper(hex.EncodeToString([]byte(q.Before))) {
		return ErrConflict
	}
	return nil
}
func (c DatabaseConfig) Preview(ctx context.Context, data string, q RowChange) (string, error) {
	id, e := c.Plan(q)
	if e != nil {
		return "", e
	}
	if e = c.checkChange(ctx, data, q); e != nil {
		return "", e
	}
	return id, nil
}
func (c DatabaseConfig) Apply(ctx context.Context, data string, q RowChange, id string, backup func(context.Context, string) (string, error), authorize func() bool) (string, error) {
	expected, e := c.Plan(q)
	if e != nil || expected != id {
		return "", ErrConflict
	}
	if e = c.checkChange(ctx, data, q); e != nil {
		return "", e
	}
	if backup == nil || authorize == nil {
		return "", ErrPath
	}
	undo := RowChange{Column: q.Column, Key: q.Key, Before: q.After, After: q.Before}
	undoSQL, e := c.ChangeSQL(undo)
	if e != nil {
		return "", e
	}
	receipt, e := backup(ctx, undoSQL)
	if e != nil || receipt == "" {
		return "", errors.New("vault_backup_required")
	}
	if ctx.Err() != nil || !authorize() {
		return receipt, errors.New("authorization_expired")
	}
	if e = c.checkChange(ctx, data, q); e != nil {
		return receipt, e
	}
	if !authorize() {
		return receipt, errors.New("authorization_expired")
	}
	sql, _ := c.ChangeSQL(q)
	b, _, e := c.run(ctx, data, sql, true)
	if e != nil {
		return receipt, e
	}
	if strings.TrimSpace(string(b)) != "1" {
		return receipt, ErrConflict
	}
	return receipt, nil
}

// No raw application rows, secrets, or arbitrary query text are exposed.
func AppSchema(ctx context.Context, path string) (QueryResult, error) {
	r := QueryResult{Columns: []string{"type", "name"}, Rows: [][]string{}, Scope: "application_schema_projection"}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	start := time.Now()
	const script = `const {DatabaseSync}=require('node:sqlite');const d=new DatabaseSync(process.argv[1],{readOnly:true});try{d.exec('PRAGMA query_only=ON; PRAGMA trusted_schema=OFF');const rows=d.prepare("SELECT type,name FROM sqlite_schema WHERE type IN ('table','view') AND name NOT LIKE 'sqlite_%' ORDER BY name LIMIT 256").all();process.stdout.write(JSON.stringify(rows.map(r=>[r.type,r.name])))}finally{d.close()}`
	cmd := exec.CommandContext(ctx, "node", "-e", script, path)
	cmd.Env = []string{"TZ=UTC", "NODE_ENV=production"}
	out := &cappedOutput{limit: 128 << 10}
	cmd.Stdout = out
	cmd.Stderr = io.Discard
	e := cmd.Run()
	r.LatencyMS = float64(time.Since(start).Microseconds()) / 1000
	if e != nil {
		return r, errors.New("application_schema_unavailable")
	}
	e = json.Unmarshal(out.buf.Bytes(), &r.Rows)
	return r, e
}
