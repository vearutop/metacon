package metacon

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/vearutop/flatjsonl/flatjsonl"
)

// The service layer: web handlers and MCP tools are thin adapters over these methods.

// caseByRef resolves a case of the user by numeric id or exact name.
func (a *App) caseByRef(u User, ref string) (Case, error) {
	cases, err := a.store.Cases(u.ID)
	if err != nil {
		return Case{}, err
	}

	var found []Case

	for _, c := range cases {
		if strconv.FormatInt(c.ID, 10) == ref {
			return c, nil
		}

		if c.Name == ref {
			found = append(found, c)
		}
	}

	switch len(found) {
	case 0:
		return Case{}, fmt.Errorf("case %q not found", ref)
	case 1:
		return found[0], nil
	}

	return Case{}, fmt.Errorf("case name %q is ambiguous, use the numeric id", ref)
}

func (a *App) newCase(u User, name string) (Case, error) {
	name = strings.TrimSpace(name)
	if !nameRe.MatchString(name) {
		return Case{}, errors.New("case name must match " + nameRe.String())
	}

	base := a.cfg.expand(a.cfg.homeFormat, u.Login)
	if u.Home != "" {
		base = u.Home
	}

	dir := filepath.Join(base, name)
	if err := a.safeDir(dir); err != nil {
		return Case{}, err
	}

	// The case dir is removed with the case, so it must be new: an existing dir may hold somebody else's files.
	if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
		return Case{}, err
	}

	if err := os.Mkdir(dir, 0o700); err != nil {
		if os.IsExist(err) {
			return Case{}, fmt.Errorf("directory %s already exists, choose another case name", dir)
		}

		return Case{}, err
	}

	id, err := a.store.CreateCase(name, dir, u.ID)
	if err != nil {
		_ = os.Remove(dir) //nolint:errcheck // Empty, we have just created it.

		return Case{}, fmt.Errorf("create case (name taken?): %w", err)
	}

	return a.store.CaseByID(id)
}

// importFiles imports files with the config of a named preset (or the default config),
// keys, if any, replace the included keys of the preset.
func (a *App) importFiles(ctx context.Context, u User, c Case, table, preset string, files, keys []string) (int64, error) {
	var cfg flatjsonl.Config

	if preset != "" {
		var found bool

		for _, p := range a.presetsFor(c) {
			if p.Name == preset {
				cfg, found = p.Config, true
			}
		}

		if !found {
			return 0, fmt.Errorf("unknown preset %q", preset)
		}
	}

	if len(keys) > maxKeys {
		return 0, fmt.Errorf("too many keys, max %d", maxKeys)
	}

	if len(keys) > 0 {
		cfg.IncludeKeys = keys
	}

	b, _ := json.Marshal(cfg) //nolint:errcheck,errchkjson // Plain values always encode.
	cfgJSON := string(b)

	return a.importWith(ctx, u, c, table, preset, cfgJSON, files)
}

// importWith saves an import with an explicit config snapshot and queues its job.
func (a *App) importWith(ctx context.Context, u User, c Case, table, preset, cfgJSON string, files []string) (int64, error) {
	table = strings.TrimSpace(table)
	if !tableRe.MatchString(table) {
		return 0, errors.New("table name must match " + tableRe.String())
	}

	for _, f := range files {
		if _, err := a.caseFile(c, f); err != nil {
			return 0, err
		}
	}

	if a.hasActiveJob(c) { // Checked before saving, a rejected request must not rewrite the stored import.
		return 0, errors.New("case has an active job, wait for it to finish")
	}

	fj, _ := json.Marshal(files) //nolint:errcheck,errchkjson // Plain values always encode.

	id, err := a.store.SaveImport(Import{CaseID: c.ID, Table: table, Preset: preset, ConfigJSON: cfgJSON, FilesJSON: string(fj)})
	if err != nil {
		return 0, err
	}

	return a.enqueue(ctx, Job{CaseID: c.ID, ImportID: id, UserID: u.ID, Kind: kindImport, ParamsJSON: "{}"})
}

func (a *App) fetchFiles(ctx context.Context, u User, c Case, source string, params map[string]string) (int64, error) {
	src, ok := a.sources[source]
	if !ok {
		return 0, fmt.Errorf("unknown source %q", source)
	}

	clean := map[string]string{}

	for _, p := range src.Params() {
		v := strings.TrimSpace(params[p.Name])
		if err := checkParam(p, v); err != nil {
			return 0, err
		}

		clean[p.Name] = v
	}

	pj, _ := json.Marshal(clean) //nolint:errcheck,errchkjson // Plain values always encode.

	return a.enqueue(ctx, Job{CaseID: c.ID, UserID: u.ID, Kind: kindFetch, Source: source, ParamsJSON: string(pj)})
}

// checkParam validates a trimmed source param value.
func checkParam(p Param, v string) error {
	if p.Required && v == "" {
		return fmt.Errorf("%s is required", p.Name)
	}

	if len(p.Enum) > 0 && v != "" && !slices.Contains(p.Enum, v) {
		return fmt.Errorf("%s must be one of %s", p.Name, strings.Join(p.Enum, ", "))
	}

	if p.Type == "datetime" && v != "" {
		if _, err := time.Parse(time.RFC3339, v); err != nil {
			return fmt.Errorf("%s must be an RFC 3339 time, e.g. 2026-12-04T14:00:00Z", p.Name)
		}
	}

	return nil
}

func (a *App) publishReport(u User, c Case, file string) (Report, error) {
	m := htmlRe.FindStringSubmatch(file)
	if m == nil {
		return Report{}, errors.New("report must be an .html file in the reports dir")
	}

	path := filepath.Join(c.Dir, "reports", m[0])

	if _, err := resolveIn(c.Dir, "reports", m[0]); err != nil {
		return Report{}, errors.New("no such report file")
	}

	r := Report{CaseID: c.ID, Name: m[1], Token: randToken(), Path: path, CreatedBy: u.ID}

	return r, a.store.CreateReport(r)
}

func (a *App) hasActiveJob(c Case) bool {
	jobs, _ := a.store.Jobs(c.ID, 1) //nolint:errcheck // Best effort, the result is optional here.

	return len(jobs) > 0 && (jobs[0].Status == StatusQueued || jobs[0].Status == StatusRunning)
}

var errDBBusy = errors.New("the case DB is being changed by an import or index job, try again when it is done")

// dbBusy tells if an active job writes to the case DB. flatjsonl does not wait for locks, so readers (the console,
// agents, page rendering) stay away from the DB meanwhile.
func (a *App) dbBusy(c Case) bool {
	jobs, _ := a.store.Jobs(c.ID, 1) //nolint:errcheck // Best effort, the result is optional here.

	return len(jobs) > 0 && (jobs[0].Status == StatusQueued || jobs[0].Status == StatusRunning) &&
		(jobs[0].Kind == kindImport || jobs[0].Kind == kindIndex)
}

// --- Case DB inspection (read-only connection).

// Column describes a table column.
type Column struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

// TableInfo describes a table of the case DB.
type TableInfo struct {
	Name    string   `json:"name"`
	Rows    int64    `json:"rows"`
	Columns []Column `json:"columns"`
	Sample  [][]any  `json:"sample_rows"`
}

// IndexInfo describes an index of the case DB.
type IndexInfo struct {
	Name  string `json:"name"`
	Table string `json:"table"`
	SQL   string `json:"sql"`
}

// QueryResult is a capped query result.
type QueryResult struct {
	Columns   []string `json:"columns"`
	Rows      [][]any  `json:"rows"`
	Truncated bool     `json:"truncated"`
}

const (
	queryTimeout  = 30 * time.Second
	maxRows       = 5000
	maxResultSize = 256 << 10
	maxCellSize   = 500
)

func cell(v any) any {
	switch x := v.(type) {
	case []byte:
		v = string(x)
	case time.Time:
		return x.Format(time.RFC3339)
	}

	if s, ok := v.(string); ok && len(s) > maxCellSize {
		return s[:maxCellSize] + "…"
	}

	return v
}

// clampLimit applies the default row limit to out of range values.
func clampLimit(limit int) int {
	if limit <= 0 {
		return 1000
	}

	return min(limit, maxRows)
}

func (a *App) query(ctx context.Context, c Case, q string, limit int) (QueryResult, error) {
	if a.dbBusy(c) {
		return QueryResult{}, errDBBusy
	}

	db, err := a.gw.roDB(c)
	if err != nil {
		return QueryResult{}, err
	}

	limit = clampLimit(limit)

	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()

	rows, err := db.QueryContext(ctx, q)
	if err != nil {
		return QueryResult{}, err
	}

	defer rows.Close() //nolint:errcheck

	res := QueryResult{Rows: [][]any{}}

	if res.Columns, err = rows.Columns(); err != nil {
		return res, err
	}

	size := 0

	for rows.Next() {
		if len(res.Rows) >= limit || size > maxResultSize {
			res.Truncated = true

			break
		}

		vals, err := scanRow(rows, len(res.Columns))
		if err != nil {
			return res, err
		}

		for _, v := range vals {
			size += len(fmt.Sprint(v)) + 2
		}

		res.Rows = append(res.Rows, vals)
	}

	return res, rows.Err()
}

// scanRow reads the current row into capped cell values.
func scanRow(rows *sql.Rows, n int) ([]any, error) {
	vals := make([]any, n)
	ptrs := make([]any, n)

	for i := range vals {
		ptrs[i] = &vals[i]
	}

	if err := rows.Scan(ptrs...); err != nil {
		return nil, err
	}

	for i := range vals {
		vals[i] = cell(vals[i])
	}

	return vals, nil
}

func (a *App) explain(ctx context.Context, c Case, q string) (QueryResult, error) {
	q = strings.TrimRight(strings.TrimSpace(q), "; \n")

	return a.query(ctx, c, "EXPLAIN QUERY PLAN "+q, 200)
}

func (a *App) schema(ctx context.Context, c Case) ([]TableInfo, error) {
	names, err := a.query(ctx, c, `SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name`, 500)
	if err != nil {
		return nil, err
	}

	var res []TableInfo

	for _, r := range names.Rows {
		t := TableInfo{Name: fmt.Sprint(r[0])}

		cols, err := a.query(ctx, c, "PRAGMA table_info("+quoteIdent(t.Name)+")", 2000)
		if err != nil {
			return nil, err
		}

		for _, cr := range cols.Rows {
			t.Columns = append(t.Columns, Column{Name: fmt.Sprint(cr[1]), Type: fmt.Sprint(cr[2])})
		}

		// ponytail: count(*) scans the table, fine up to millions of rows, cache it if it gets slow.
		if n, err := a.query(ctx, c, "SELECT count(*) FROM "+quoteIdent(t.Name), 1); err == nil && len(n.Rows) == 1 {
			t.Rows, _ = n.Rows[0][0].(int64) //nolint:errcheck // Best effort, the result is optional here.
		}

		if s, err := a.query(ctx, c, "SELECT * FROM "+quoteIdent(t.Name)+" LIMIT 3", 3); err == nil {
			t.Sample = s.Rows
		}

		res = append(res, t)
	}

	return res, nil
}

func (a *App) indexes(ctx context.Context, c Case) ([]IndexInfo, error) {
	r, err := a.query(ctx, c, `SELECT name, tbl_name, sql FROM sqlite_master WHERE type='index' AND sql IS NOT NULL ORDER BY tbl_name, name`, 500)
	if err != nil {
		return nil, err
	}

	var res []IndexInfo
	for _, row := range r.Rows {
		res = append(res, IndexInfo{fmt.Sprint(row[0]), fmt.Sprint(row[1]), fmt.Sprint(row[2])})
	}

	return res, nil
}

// --- Index management.

var identRe = regexp.MustCompile(`[^A-Za-z0-9_]+`)

type indexParams struct {
	Name    string   `json:"name"`
	Table   string   `json:"table"`
	Columns []string `json:"columns"`
	Unique  bool     `json:"unique"`
}

// newIndex validates the request against the case DB schema and queues an index job.
func (a *App) newIndex(ctx context.Context, u User, c Case, table string, cols []string, unique bool) (string, int64, error) {
	if len(cols) == 0 {
		return "", 0, errors.New("columns are required")
	}

	schema, err := a.schema(ctx, c)
	if err != nil {
		return "", 0, err
	}

	if err := checkColumns(schema, table, cols); err != nil {
		return "", 0, err
	}

	name := "idx_" + identRe.ReplaceAllString(table+"_"+strings.Join(cols, "_"), "_")
	if len(name) > 120 {
		name = name[:120]
	}

	pj, _ := json.Marshal(indexParams{Name: name, Table: table, Columns: cols, Unique: unique}) //nolint:errcheck,errchkjson // Plain values always encode.

	id, err := a.enqueue(ctx, Job{CaseID: c.ID, UserID: u.ID, Kind: kindIndex, ParamsJSON: string(pj)})

	return name, id, err
}

// checkColumns makes sure the table and its columns exist in the schema.
func checkColumns(schema []TableInfo, table string, cols []string) error {
	i := slices.IndexFunc(schema, func(t TableInfo) bool { return t.Name == table })
	if i < 0 {
		return fmt.Errorf("unknown table %q", table)
	}

	for _, col := range cols {
		if !slices.ContainsFunc(schema[i].Columns, func(c Column) bool { return c.Name == col }) {
			return fmt.Errorf("table %s has no column %q", table, col)
		}
	}

	return nil
}

func (a *App) runIndex(ctx context.Context, c Case, j *Job) error {
	var p indexParams
	if err := json.Unmarshal([]byte(j.ParamsJSON), &p); err != nil {
		return err
	}

	q := make([]string, len(p.Columns))
	for i, col := range p.Columns {
		q[i] = quoteIdent(col)
	}

	stmt := "CREATE "
	if p.Unique {
		stmt += "UNIQUE "
	}

	stmt += "INDEX IF NOT EXISTS " + quoteIdent(p.Name) + " ON " + quoteIdent(p.Table) + "(" + strings.Join(q, ",") + ")"

	return a.writeDB(c, func(db *sql.DB) error {
		_, err := db.ExecContext(ctx, stmt)

		return err
	})
}

func (a *App) dropIndex(ctx context.Context, c Case, name string) error {
	if a.hasActiveJob(c) {
		return errors.New("case has an active job")
	}

	idx, err := a.indexes(ctx, c)
	if err != nil {
		return err
	}

	for _, i := range idx {
		if i.Name == name {
			return a.writeDB(c, func(db *sql.DB) error {
				_, err := db.ExecContext(ctx, "DROP INDEX "+quoteIdent(name))

				return err
			})
		}
	}

	return fmt.Errorf("unknown index %q", name)
}

// writeDB runs fn on a short-lived read-write connection, dbcon handle is closed meanwhile.
func (a *App) writeDB(c Case, fn func(db *sql.DB) error) error {
	a.gw.close(c.ID)

	dbPath, err := caseDBPath(c)
	if err != nil {
		return err
	}

	db, err := sql.Open("sqlite", dbPath+"?_pragma=busy_timeout(5000)")
	if err != nil {
		return err
	}

	defer db.Close() //nolint:errcheck

	return fn(db)
}

// --- API tokens.

// Token is a personal API token record.
type Token struct {
	ID         int64
	Name       string
	Scope      string // read or write.
	CreatedAt  int64
	LastUsedAt int64
	ExpiresAt  int64
}

func hashToken(t string) string {
	h := sha256.Sum256([]byte(t))

	return hex.EncodeToString(h[:])
}

// CreateToken makes a token, the plain value is only returned here.
func (s *Store) CreateToken(userID int64, name, scope string, expires int64) (string, error) {
	if scope != "read" && scope != "write" {
		return "", errors.New("scope must be read or write")
	}

	tok := "mc_" + randToken()
	_, err := s.db.ExecContext(s.ctx, `INSERT INTO api_tokens(user_id, name, token_hash, scope, created_at, expires_at) VALUES(?,?,?,?,?,?)`,
		userID, name, hashToken(tok), scope, now(), expires)

	return tok, err
}

// Tokens lists active tokens of a user.
func (s *Store) Tokens(userID int64) (res []Token, err error) {
	rows, err := s.db.QueryContext(s.ctx, `SELECT id, name, scope, created_at, last_used_at, expires_at FROM api_tokens WHERE user_id=? AND revoked_at=0 ORDER BY id`, userID)
	if err != nil {
		return nil, err
	}

	defer rows.Close() //nolint:errcheck

	for rows.Next() {
		var t Token
		if err := rows.Scan(&t.ID, &t.Name, &t.Scope, &t.CreatedAt, &t.LastUsedAt, &t.ExpiresAt); err != nil {
			return nil, err
		}

		res = append(res, t)
	}

	return res, rows.Err()
}

// RevokeToken disables a token of the user.
func (s *Store) RevokeToken(userID, id int64) error {
	_, err := s.db.ExecContext(s.ctx, `UPDATE api_tokens SET revoked_at=? WHERE id=? AND user_id=?`, now(), id, userID)

	return err
}

// VerifyToken finds the user and scope of an active token.
func (s *Store) VerifyToken(tok string) (u User, t Token, err error) {
	var uid int64

	err = s.db.QueryRowContext(s.ctx, `SELECT id, user_id, name, scope, created_at, last_used_at, expires_at FROM api_tokens
WHERE token_hash=? AND revoked_at=0 AND (expires_at=0 OR expires_at>?)`, hashToken(tok), now()).
		Scan(&t.ID, &uid, &t.Name, &t.Scope, &t.CreatedAt, &t.LastUsedAt, &t.ExpiresAt)
	if err != nil {
		return u, t, nf(err)
	}

	_, _ = s.db.ExecContext(s.ctx, `UPDATE api_tokens SET last_used_at=? WHERE id=?`, now(), t.ID) //nolint:errcheck // Usage stamp is best effort.

	if u, err = s.UserByID(uid); err == nil && u.Disabled {
		err = ErrNotFound
	}

	return u, t, err
}
