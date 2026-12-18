package metacon

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	_ "modernc.org/sqlite" // SQLite driver.
)

const schema = `
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, login TEXT NOT NULL UNIQUE, pass_hash TEXT NOT NULL,
  is_admin INTEGER NOT NULL DEFAULT 0, disabled INTEGER NOT NULL DEFAULT 0, external_id TEXT, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS cases(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, dir TEXT NOT NULL UNIQUE,
  owner_id INTEGER NOT NULL REFERENCES users(id),
  size_bytes INTEGER NOT NULL DEFAULT 0, size_at INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS case_members(
  case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  is_owner INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(case_id, user_id));
CREATE TABLE IF NOT EXISTS imports(
  id INTEGER PRIMARY KEY, case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  table_name TEXT NOT NULL, tables_json TEXT NOT NULL DEFAULT '[]', preset TEXT NOT NULL DEFAULT '',
  config_json TEXT NOT NULL DEFAULT '{}', files_json TEXT NOT NULL DEFAULT '[]',
  created_at INTEGER NOT NULL, UNIQUE(case_id, table_name));
CREATE TABLE IF NOT EXISTS jobs(
  id INTEGER PRIMARY KEY, case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  import_id INTEGER, user_id INTEGER NOT NULL, kind TEXT NOT NULL, source TEXT NOT NULL DEFAULT '',
  params_json TEXT NOT NULL DEFAULT '{}', status TEXT NOT NULL, done INTEGER NOT NULL DEFAULT 0,
  total INTEGER NOT NULL DEFAULT 0, message TEXT NOT NULL DEFAULT '', error TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL, started_at INTEGER NOT NULL DEFAULT 0, finished_at INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS api_tokens(
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE, scope TEXT NOT NULL,
  created_at INTEGER NOT NULL, last_used_at INTEGER NOT NULL DEFAULT 0,
  expires_at INTEGER NOT NULL DEFAULT 0, revoked_at INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS invites(
  id INTEGER PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE, is_admin INTEGER NOT NULL DEFAULT 0,
  created_by INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
  used_at INTEGER NOT NULL DEFAULT 0, used_by INTEGER NOT NULL DEFAULT 0, revoked_at INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS reports(
  id INTEGER PRIMARY KEY, case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  name TEXT NOT NULL, token TEXT NOT NULL UNIQUE, path TEXT NOT NULL, created_by INTEGER NOT NULL,
  created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL DEFAULT 0, revoked_at INTEGER NOT NULL DEFAULT 0);
`

// Store is the metadata DB.
// Store is the metadata DB. Its queries are short and are not tied to requests, so they use the background ctx.
type Store struct {
	db  *sql.DB
	ctx context.Context //nolint:containedctx // Background context for short queries, no request is involved.
}

type (
	// User of the app.
	User struct {
		ID       int64
		Login    string
		PassHash string
		IsAdmin  bool
		Disabled bool
		Home     string // Parent dir of the user's new cases, empty means home_pattern.
	}

	// Case is an investigation topic.
	Case struct {
		ID        int64
		Name      string
		Dir       string
		OwnerID   int64
		Owner     string
		SizeBytes int64
		SizeAt    int64
		CreatedAt int64
		// LastOpenedAt is when the user (for a user's list) or anyone (admin list) last opened the case, 0 if never.
		LastOpenedAt int64
		Job          *Job // Latest job, if any.
	}

	// Import is a dataset loaded into the case DB.
	Import struct {
		ID         int64
		CaseID     int64
		Table      string
		TablesJSON string
		Preset     string
		ConfigJSON string
		FilesJSON  string
		CreatedAt  int64
	}

	// Job is a background task.
	Job struct {
		ID         int64
		CaseID     int64
		ImportID   int64
		UserID     int64
		Kind       string
		Source     string
		ParamsJSON string
		Status     string
		Done       int64
		Total      int64
		Message    string
		Error      string
		CreatedAt  int64
		StartedAt  int64
		FinishedAt int64
	}

	// Report is a static HTML report shared by link.
	Report struct {
		ID        int64
		CaseID    int64
		Name      string
		Token     string
		Path      string
		CreatedBy int64
		CreatedAt int64
		ExpiresAt int64
		RevokedAt int64
	}
)

// Job statuses.
const (
	StatusQueued   = "queued"
	StatusRunning  = "running"
	StatusDone     = "done"
	StatusFailed   = "failed"
	StatusCanceled = "canceled"
)

func randToken() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)

	return base64.RawURLEncoding.EncodeToString(b)
}

func now() int64 { return time.Now().Unix() }

// OpenStore opens and migrates the metadata DB.
func OpenStore(dsn string) (*Store, error) {
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}

	db, err := sql.Open("sqlite", dsn+sep+"_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)")
	if err != nil {
		return nil, err
	}

	db.SetMaxOpenConns(1) // ponytail: single conn avoids SQLITE_BUSY, fine for an internal tool.

	if _, err := db.ExecContext(context.Background(), schema); err != nil {
		return nil, fmt.Errorf("migrate: %w", err)
	}

	// Older DBs lack the column, a duplicate column error means it is already there.
	_, _ = db.ExecContext(context.Background(), `ALTER TABLE users ADD COLUMN disabled INTEGER NOT NULL DEFAULT 0`)              //nolint:errcheck // Migration, fails if the column exists already.
	_, _ = db.ExecContext(context.Background(), `ALTER TABLE users ADD COLUMN home TEXT NOT NULL DEFAULT ''`)                    //nolint:errcheck // Migration, fails if the column exists already.
	_, _ = db.ExecContext(context.Background(), `ALTER TABLE case_members ADD COLUMN last_opened_at INTEGER NOT NULL DEFAULT 0`) //nolint:errcheck // Migration, fails if the column exists already.

	return &Store{db: db, ctx: context.Background()}, nil
}

// Close the store.
func (s *Store) Close() error { return s.db.Close() }

// ErrNotFound is returned for missing rows.
var ErrNotFound = errors.New("not found")

func nf(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}

	return err
}

// UserHomes lists custom homes of users.
func (s *Store) UserHomes() (res []string, err error) {
	rows, err := s.db.QueryContext(s.ctx, `SELECT home FROM users WHERE home<>''`)
	if err != nil {
		return nil, err
	}
	defer rows.Close() //nolint:errcheck // Best effort cleanup.

	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			return nil, err
		}

		res = append(res, h)
	}

	return res, rows.Err()
}

// CreateUser adds a user.
func (s *Store) CreateUser(login, hash string, admin bool) error {
	_, err := s.db.ExecContext(s.ctx, `INSERT INTO users(login, pass_hash, is_admin, created_at) VALUES(?,?,?,?)`, login, hash, admin, now())

	return err
}

// CreateFirstAdmin creates the admin only if there are no users, atomically.
func (s *Store) CreateFirstAdmin(login, hash string) error {
	res, err := s.db.ExecContext(s.ctx, `INSERT INTO users(login, pass_hash, is_admin, created_at) SELECT ?,?,1,? WHERE NOT EXISTS (SELECT 1 FROM users)`, login, hash, now())
	if err != nil {
		return err
	}

	if n, _ := res.RowsAffected(); n == 0 { //nolint:errcheck // SQLite always knows.
		return errSetupDone
	}

	return nil
}

// UserByLogin finds a user.
func (s *Store) UserByLogin(login string) (u User, err error) {
	err = s.db.QueryRowContext(s.ctx, `SELECT id, login, pass_hash, is_admin, disabled, home FROM users WHERE login=?`, login).
		Scan(&u.ID, &u.Login, &u.PassHash, &u.IsAdmin, &u.Disabled, &u.Home)

	return u, nf(err)
}

// UserByID finds a user.
func (s *Store) UserByID(id int64) (u User, err error) {
	err = s.db.QueryRowContext(s.ctx, `SELECT id, login, pass_hash, is_admin, disabled, home FROM users WHERE id=?`, id).
		Scan(&u.ID, &u.Login, &u.PassHash, &u.IsAdmin, &u.Disabled, &u.Home)

	return u, nf(err)
}

// CreateCase inserts a case with owner membership.
func (s *Store) CreateCase(name, dir string, owner int64) (int64, error) {
	tx, err := s.db.BeginTx(s.ctx, nil)
	if err != nil {
		return 0, err
	}

	defer tx.Rollback() //nolint:errcheck

	res, err := tx.ExecContext(s.ctx, `INSERT INTO cases(name, dir, owner_id, created_at) VALUES(?,?,?,?)`, name, dir, owner, now())
	if err != nil {
		return 0, err
	}

	id, _ := res.LastInsertId() //nolint:errcheck // SQLite supports it.

	if _, err := tx.ExecContext(s.ctx, `INSERT INTO case_members(case_id, user_id, is_owner) VALUES(?,?,1)`, id, owner); err != nil {
		return 0, err
	}

	return id, tx.Commit()
}

const caseCols = `c.id, c.name, c.dir, c.owner_id, u.login, c.size_bytes, c.size_at, c.created_at`

func scanCase(sc interface{ Scan(dest ...any) error }) (c Case, err error) {
	err = sc.Scan(&c.ID, &c.Name, &c.Dir, &c.OwnerID, &c.Owner, &c.SizeBytes, &c.SizeAt, &c.CreatedAt)

	return c, err
}

// CaseByID finds a case.
func (s *Store) CaseByID(id int64) (Case, error) {
	c, err := scanCase(s.db.QueryRowContext(s.ctx, `SELECT `+caseCols+` FROM cases c JOIN users u ON u.id=c.owner_id WHERE c.id=?`, id))

	return c, nf(err)
}

// TouchCase records that the member has just opened the case.
func (s *Store) TouchCase(caseID, userID int64) {
	_, _ = s.db.ExecContext(s.ctx, `UPDATE case_members SET last_opened_at=? WHERE case_id=? AND user_id=?`, now(), caseID, userID) //nolint:errcheck // Best effort timestamp.
}

// IsMember tells if user has access to the case.
func (s *Store) IsMember(caseID, userID int64) bool {
	var n int

	_ = s.db.QueryRowContext(s.ctx, `SELECT count(*) FROM case_members WHERE case_id=? AND user_id=?`, caseID, userID).Scan(&n) //nolint:errcheck // Best effort, the result is optional here.

	return n > 0
}

// scanCases reads all rows of the cases query and closes them.
func scanCases(rows *sql.Rows) ([]Case, error) {
	defer rows.Close() //nolint:errcheck

	var res []Case

	for rows.Next() {
		var c Case

		err := rows.Scan(&c.ID, &c.Name, &c.Dir, &c.OwnerID, &c.Owner, &c.SizeBytes, &c.SizeAt, &c.CreatedAt, &c.LastOpenedAt)
		if err != nil {
			return nil, err
		}

		res = append(res, c)
	}

	return res, rows.Err()
}

// Cases lists cases available to user, or all cases if userID is 0.
func (s *Store) Cases(userID int64) ([]Case, error) {
	// The last opening is the user's own, or the latest of all members for the admin list.
	q := `SELECT ` + caseCols + `, COALESCE((SELECT MAX(m.last_opened_at) FROM case_members m WHERE m.case_id=c.id AND (?=0 OR m.user_id=?)), 0)
FROM cases c JOIN users u ON u.id=c.owner_id `
	args := []any{userID, userID}

	if userID != 0 {
		q += `WHERE c.id IN (SELECT case_id FROM case_members WHERE user_id=?) `

		args = append(args, userID)
	}

	rows, err := s.db.QueryContext(s.ctx, q+`ORDER BY c.created_at DESC`, args...)
	if err != nil {
		return nil, err
	}

	res, err := scanCases(rows) // Closes the rows.
	if err != nil {
		return nil, err
	}

	for i := range res { // Single conn: query latest jobs after rows are closed.
		jobs, _ := s.Jobs(res[i].ID, 1) //nolint:errcheck // Best effort, the result is optional here.
		if len(jobs) > 0 {
			res[i].Job = &jobs[0]
		}
	}

	return res, nil
}

// Members lists member logins of a case.
func (s *Store) Members(caseID int64) (logins []string, err error) {
	rows, err := s.db.QueryContext(s.ctx, `SELECT u.login FROM case_members m JOIN users u ON u.id=m.user_id WHERE m.case_id=? ORDER BY m.is_owner DESC, u.login`, caseID)
	if err != nil {
		return nil, err
	}

	defer rows.Close() //nolint:errcheck

	for rows.Next() {
		var l string
		if err := rows.Scan(&l); err != nil {
			return nil, err
		}

		logins = append(logins, l)
	}

	return logins, rows.Err()
}

// AddMember shares a case with a user.
func (s *Store) AddMember(caseID int64, login string) error {
	u, err := s.UserByLogin(login)
	if err != nil {
		return err
	}

	_, err = s.db.ExecContext(s.ctx, `INSERT OR IGNORE INTO case_members(case_id, user_id) VALUES(?,?)`, caseID, u.ID)

	return err
}

// RemoveMember unshares a case, owner can not be removed.
func (s *Store) RemoveMember(caseID int64, login string) error {
	_, err := s.db.ExecContext(s.ctx, `DELETE FROM case_members WHERE case_id=? AND is_owner=0 AND user_id=(SELECT id FROM users WHERE login=?)`, caseID, login)

	return err
}

// DeleteCase removes the case rows (members, imports, jobs, reports cascade).
func (s *Store) DeleteCase(id int64) error {
	_, err := s.db.ExecContext(s.ctx, `DELETE FROM cases WHERE id=?`, id)

	return err
}

// SetCaseSize caches disk usage.
func (s *Store) SetCaseSize(id, size int64) error {
	_, err := s.db.ExecContext(s.ctx, `UPDATE cases SET size_bytes=?, size_at=? WHERE id=?`, size, now(), id)

	return err
}

// UserUsage is disk usage of cases owned by a user.
type UserUsage struct {
	ID       int64
	Login    string
	IsAdmin  bool
	Disabled bool
	Cases    int
	Bytes    int64
}

// Usage lists disk usage per owner, optionally for a single user.
func (s *Store) Usage(userID int64) ([]UserUsage, error) {
	q := `SELECT u.id, u.login, u.is_admin, u.disabled, count(c.id), coalesce(sum(c.size_bytes),0) FROM users u LEFT JOIN cases c ON c.owner_id=u.id `
	args := []any{}

	if userID != 0 {
		q += `WHERE u.id=? `

		args = append(args, userID)
	}

	rows, err := s.db.QueryContext(s.ctx, q+`GROUP BY u.id ORDER BY 6 DESC, u.login`, args...)
	if err != nil {
		return nil, err
	}

	defer rows.Close() //nolint:errcheck

	var res []UserUsage

	for rows.Next() {
		var u UserUsage
		if err := rows.Scan(&u.ID, &u.Login, &u.IsAdmin, &u.Disabled, &u.Cases, &u.Bytes); err != nil {
			return nil, err
		}

		res = append(res, u)
	}

	return res, rows.Err()
}

// SaveImport inserts or updates an import by (case, table), returning its id.
func (s *Store) SaveImport(i Import) (int64, error) {
	_, err := s.db.ExecContext(s.ctx, `INSERT INTO imports(case_id, table_name, preset, config_json, files_json, created_at) VALUES(?,?,?,?,?,?)
ON CONFLICT(case_id, table_name) DO UPDATE SET preset=excluded.preset, config_json=excluded.config_json, files_json=excluded.files_json`,
		i.CaseID, i.Table, i.Preset, i.ConfigJSON, i.FilesJSON, now())
	if err != nil {
		return 0, err
	}

	var id int64

	err = s.db.QueryRowContext(s.ctx, `SELECT id FROM imports WHERE case_id=? AND table_name=?`, i.CaseID, i.Table).Scan(&id)

	return id, err
}

// ImportByID finds an import.
func (s *Store) ImportByID(id int64) (i Import, err error) {
	err = s.db.QueryRowContext(s.ctx, `SELECT id, case_id, table_name, tables_json, preset, config_json, files_json, created_at FROM imports WHERE id=?`, id).
		Scan(&i.ID, &i.CaseID, &i.Table, &i.TablesJSON, &i.Preset, &i.ConfigJSON, &i.FilesJSON, &i.CreatedAt)

	return i, nf(err)
}

// Imports lists imports of a case.
func (s *Store) Imports(caseID int64) (res []Import, err error) {
	rows, err := s.db.QueryContext(s.ctx, `SELECT id, case_id, table_name, tables_json, preset, config_json, files_json, created_at FROM imports WHERE case_id=? ORDER BY id`, caseID)
	if err != nil {
		return nil, err
	}

	defer rows.Close() //nolint:errcheck

	for rows.Next() {
		var i Import
		if err := rows.Scan(&i.ID, &i.CaseID, &i.Table, &i.TablesJSON, &i.Preset, &i.ConfigJSON, &i.FilesJSON, &i.CreatedAt); err != nil {
			return nil, err
		}

		res = append(res, i)
	}

	return res, rows.Err()
}

// SetImportTables records tables created by the import.
func (s *Store) SetImportTables(id int64, tablesJSON string) error {
	_, err := s.db.ExecContext(s.ctx, `UPDATE imports SET tables_json=? WHERE id=?`, tablesJSON, id)

	return err
}

// DeleteImport removes an import row.
func (s *Store) DeleteImport(id int64) error {
	_, err := s.db.ExecContext(s.ctx, `DELETE FROM imports WHERE id=?`, id)

	return err
}

const jobCols = `id, case_id, import_id, user_id, kind, source, params_json, status, done, total, message, error, created_at, started_at, finished_at`

func scanJob(sc interface{ Scan(dest ...any) error }) (j Job, err error) {
	var imp sql.NullInt64

	err = sc.Scan(&j.ID, &j.CaseID, &imp, &j.UserID, &j.Kind, &j.Source, &j.ParamsJSON, &j.Status, &j.Done, &j.Total, &j.Message, &j.Error, &j.CreatedAt, &j.StartedAt, &j.FinishedAt)
	j.ImportID = imp.Int64

	return j, err
}

// CreateJob inserts a queued job, only one active job per case is allowed.
func (s *Store) CreateJob(j Job) (int64, error) {
	tx, err := s.db.BeginTx(s.ctx, nil)
	if err != nil {
		return 0, err
	}

	defer tx.Rollback() //nolint:errcheck

	var n int
	if err := tx.QueryRowContext(s.ctx, `SELECT count(*) FROM jobs WHERE case_id=? AND status IN ('queued','running')`, j.CaseID).Scan(&n); err != nil {
		return 0, err
	}

	if n > 0 {
		return 0, errors.New("case already has an active job")
	}

	var imp any
	if j.ImportID != 0 {
		imp = j.ImportID
	}

	res, err := tx.ExecContext(s.ctx, `INSERT INTO jobs(case_id, import_id, user_id, kind, source, params_json, status, created_at) VALUES(?,?,?,?,?,?,?,?)`,
		j.CaseID, imp, j.UserID, j.Kind, j.Source, j.ParamsJSON, StatusQueued, now())
	if err != nil {
		return 0, err
	}

	id, _ := res.LastInsertId() //nolint:errcheck // SQLite supports it.

	return id, tx.Commit()
}

// JobByID finds a job.
func (s *Store) JobByID(id int64) (Job, error) {
	j, err := scanJob(s.db.QueryRowContext(s.ctx, `SELECT `+jobCols+` FROM jobs WHERE id=?`, id))

	return j, nf(err)
}

// Jobs lists latest jobs of a case.
func (s *Store) Jobs(caseID int64, limit int) (res []Job, err error) {
	rows, err := s.db.QueryContext(s.ctx, `SELECT `+jobCols+` FROM jobs WHERE case_id=? ORDER BY id DESC LIMIT ?`, caseID, limit)
	if err != nil {
		return nil, err
	}

	defer rows.Close() //nolint:errcheck

	for rows.Next() {
		j, err := scanJob(rows)
		if err != nil {
			return nil, err
		}

		res = append(res, j)
	}

	return res, rows.Err()
}

// UpdateJob saves job state.
func (s *Store) UpdateJob(j Job) error {
	_, err := s.db.ExecContext(s.ctx, `UPDATE jobs SET status=?, done=?, total=?, message=?, error=?, started_at=?, finished_at=? WHERE id=?`,
		j.Status, j.Done, j.Total, j.Message, j.Error, j.StartedAt, j.FinishedAt, j.ID)

	return err
}

// RunningJobs counts jobs that are being executed now.
func (s *Store) RunningJobs() (n int, err error) {
	err = s.db.QueryRowContext(s.ctx, `SELECT count(*) FROM jobs WHERE status='running'`).Scan(&n)

	return n, err
}

// InterruptJobs marks jobs that were running during a restart as failed, queued jobs stay in the persistent queue.
func (s *Store) InterruptJobs() error {
	_, err := s.db.ExecContext(s.ctx, `UPDATE jobs SET status='failed', error='interrupted', finished_at=? WHERE status='running'`, now())

	return err
}

// QueuedJobs lists jobs that wait for a worker.
func (s *Store) QueuedJobs() (res []Job, err error) {
	rows, err := s.db.QueryContext(s.ctx, `SELECT `+jobCols+` FROM jobs WHERE status='queued' ORDER BY id`)
	if err != nil {
		return nil, err
	}

	defer rows.Close() //nolint:errcheck

	for rows.Next() {
		j, err := scanJob(rows)
		if err != nil {
			return nil, err
		}

		res = append(res, j)
	}

	return res, rows.Err()
}

// ClaimJob moves a queued job to running, false if somebody else did it already.
func (s *Store) ClaimJob(id int64) (bool, error) {
	res, err := s.db.ExecContext(s.ctx, `UPDATE jobs SET status='running', started_at=? WHERE id=? AND status='queued'`, now(), id)
	if err != nil {
		return false, err
	}

	n, err := res.RowsAffected()

	return n == 1, err
}

// CreateReport inserts a report link.
func (s *Store) CreateReport(r Report) error {
	_, err := s.db.ExecContext(s.ctx, `INSERT INTO reports(case_id, name, token, path, created_by, created_at, expires_at) VALUES(?,?,?,?,?,?,?)`,
		r.CaseID, r.Name, r.Token, r.Path, r.CreatedBy, now(), r.ExpiresAt)

	return err
}

// ReportByToken finds an active report.
func (s *Store) ReportByToken(token string) (r Report, err error) {
	err = s.db.QueryRowContext(s.ctx, `SELECT id, case_id, name, token, path, created_by, created_at, expires_at, revoked_at FROM reports
WHERE token=? AND revoked_at=0 AND (expires_at=0 OR expires_at>?)`, token, now()).
		Scan(&r.ID, &r.CaseID, &r.Name, &r.Token, &r.Path, &r.CreatedBy, &r.CreatedAt, &r.ExpiresAt, &r.RevokedAt)

	return r, nf(err)
}

// Reports lists active reports of a case.
func (s *Store) Reports(caseID int64) (res []Report, err error) {
	rows, err := s.db.QueryContext(s.ctx, `SELECT id, case_id, name, token, path, created_by, created_at, expires_at, revoked_at FROM reports WHERE case_id=? AND revoked_at=0 ORDER BY id`, caseID)
	if err != nil {
		return nil, err
	}

	defer rows.Close() //nolint:errcheck

	for rows.Next() {
		var r Report
		if err := rows.Scan(&r.ID, &r.CaseID, &r.Name, &r.Token, &r.Path, &r.CreatedBy, &r.CreatedAt, &r.ExpiresAt, &r.RevokedAt); err != nil {
			return nil, err
		}

		res = append(res, r)
	}

	return res, rows.Err()
}

// RevokeReport disables a link, caseID guards against cross-case ids.
func (s *Store) RevokeReport(caseID, id int64) error {
	_, err := s.db.ExecContext(s.ctx, `UPDATE reports SET revoked_at=? WHERE id=? AND case_id=?`, now(), id, caseID)

	return err
}

// RevokeCaseReports disables all links of a case.
func (s *Store) RevokeCaseReports(caseID int64) error {
	_, err := s.db.ExecContext(s.ctx, `UPDATE reports SET revoked_at=? WHERE case_id=? AND revoked_at=0`, now(), caseID)

	return err
}

// CountUsers returns the number of users.
func (s *Store) CountUsers() (n int, err error) {
	err = s.db.QueryRowContext(s.ctx, `SELECT count(*) FROM users`).Scan(&n)

	return n, err
}

// EnabledAdmins returns the number of enabled admins.
func (s *Store) EnabledAdmins() (n int, err error) {
	err = s.db.QueryRowContext(s.ctx, `SELECT count(*) FROM users WHERE is_admin=1 AND disabled=0`).Scan(&n)

	return n, err
}

// SetUserDisabled disables or enables a user.
func (s *Store) SetUserDisabled(id int64, disabled bool) error {
	_, err := s.db.ExecContext(s.ctx, `UPDATE users SET disabled=? WHERE id=?`, disabled, id)

	return err
}

// SetPassword replaces the password hash of a user.
func (s *Store) SetPassword(id int64, hash string) error {
	_, err := s.db.ExecContext(s.ctx, `UPDATE users SET pass_hash=? WHERE id=?`, hash, id)

	return err
}

// OwnedCases counts cases owned by a user.
func (s *Store) OwnedCases(id int64) (n int, err error) {
	err = s.db.QueryRowContext(s.ctx, `SELECT count(*) FROM cases WHERE owner_id=?`, id).Scan(&n)

	return n, err
}

// DeleteUser removes a user with memberships and tokens, the user must not own cases.
func (s *Store) DeleteUser(id int64) error {
	_, err := s.db.ExecContext(s.ctx, `DELETE FROM users WHERE id=?`, id)

	return err
}

// Settings returns admin-managed settings.
func (s *Store) Settings() (map[string]string, error) {
	rows, err := s.db.QueryContext(s.ctx, `SELECT key, value FROM settings`)
	if err != nil {
		return nil, err
	}
	defer rows.Close() //nolint:errcheck

	res := map[string]string{}

	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}

		res[k] = v
	}

	return res, rows.Err()
}

// SetSetting stores one setting.
func (s *Store) SetSetting(key, value string) error {
	_, err := s.db.ExecContext(s.ctx, `INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)

	return err
}

// SaveSettings stores non-empty values and removes empty ones (back to default).
func (s *Store) SaveSettings(vals map[string]string) error {
	for k, v := range vals {
		var err error
		if v == "" {
			_, err = s.db.ExecContext(s.ctx, `DELETE FROM settings WHERE key=?`, k)
		} else {
			err = s.SetSetting(k, v)
		}

		if err != nil {
			return err
		}
	}

	return nil
}
