package metacon

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"sort"
	"time"

	"github.com/vearutop/flatjsonl/flatjsonl"
)

const caseDBName = "db.sqlite"

func sqliteTables(ctx context.Context, db *sql.DB) (map[string]bool, error) {
	rows, err := db.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type='table'`)
	if err != nil {
		return nil, err
	}

	defer rows.Close() //nolint:errcheck

	res := map[string]bool{}

	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}

		res[n] = true
	}

	return res, rows.Err()
}

// quoteIdent quotes a SQLite identifier.
func quoteIdent(s string) string {
	b := []byte{'"'}

	for _, c := range []byte(s) {
		if c == '"' {
			b = append(b, '"')
		}

		b = append(b, c)
	}

	return string(append(b, '"'))
}

// runImport loads import files into the case DB with flatjsonl, replacing tables of the previous run.
// openCaseDB opens the case DB (a plain file, not a symlink) with the default driver for writing.
func openCaseDB(c Case) (*sql.DB, string, error) {
	p, err := caseDBPath(c)
	if err != nil {
		return nil, "", err
	}

	db, err := sql.Open("sqlite", p)

	return db, p, err
}

func (a *App) runImport(ctx context.Context, c Case, j *Job, p Progress) error {
	imp, err := a.store.ImportByID(j.ImportID)
	if err != nil {
		return err
	}

	inputs, cfg, old, err := a.importInputs(c, imp)
	if err != nil {
		return err
	}

	a.gw.close(c.ID) // Exclusive access to the case DB while importing.

	db, dbPath, err := openCaseDB(c)
	if err != nil {
		return err
	}

	defer db.Close() //nolint:errcheck

	if err := dropAll(ctx, db, old); err != nil {
		return err
	}

	before, err := sqliteTables(ctx, db)
	if err != nil {
		return err
	}

	proc, err := flatjsonl.NewProcessor(importFlags(dbPath, imp.Table), cfg, inputs...)
	if err != nil {
		return err
	}

	defer proc.Close() //nolint:errcheck

	defer reportProgress(proc, p)()

	// ponytail: flatjsonl Process has no context, so cancel only takes effect between jobs.
	if err := proc.Process(); err != nil {
		return err
	}

	after, err := sqliteTables(ctx, db)
	if err != nil {
		return err
	}

	b, err := json.Marshal(newTables(before, after))
	if err != nil {
		return err
	}

	p.Message("tables: " + string(b))

	return a.store.SetImportTables(imp.ID, string(b))
}

func importFlags(dbPath, table string) flatjsonl.Flags {
	return flatjsonl.Flags{
		SQLite:              dbPath,
		SQLTable:            table,
		ProgressInterval:    time.Second,
		ChildrenLimitObject: 100,
		SQLMaxCols:          2000,
		Concurrency:         2 * runtime.NumCPU(),
		MemLimit:            1000,
		BufSize:             1e7,
	}
}

// importInputs decodes the import and resolves its files in the case dir.
func (a *App) importInputs(c Case, imp Import) ([]flatjsonl.Input, flatjsonl.Config, []string, error) {
	var (
		files []string
		cfg   flatjsonl.Config
		old   []string
	)

	for v, s := range map[any]string{&files: imp.FilesJSON, &cfg: imp.ConfigJSON, &old: imp.TablesJSON} {
		if err := json.Unmarshal([]byte(s), v); err != nil {
			return nil, cfg, nil, fmt.Errorf("decode import: %w", err)
		}
	}

	var inputs []flatjsonl.Input

	for _, fn := range files {
		path, err := a.caseFile(c, fn)
		if err != nil {
			return nil, cfg, nil, err
		}

		inputs = append(inputs, flatjsonl.Input{FileName: path})
	}

	if len(inputs) == 0 {
		return nil, cfg, nil, errors.New("no files to import")
	}

	return inputs, cfg, old, nil
}

// reportProgress forwards processor status to p every second until the returned func is called.
func reportProgress(proc *flatjsonl.Processor, p Progress) (stop func()) {
	done := make(chan struct{})

	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()

		for {
			select {
			case <-done:
				return
			case <-t.C:
				if s, _ := proc.ProgressStatus(); s != "" {
					p.Message(s)
				}
			}
		}
	}()

	return func() { close(done) }
}

// dropTables removes tables from the case DB.
func (a *App) dropTables(ctx context.Context, c Case, tables []string) error {
	if len(tables) == 0 {
		return nil
	}

	a.gw.close(c.ID)

	dbPath, err := caseDBPath(c)
	if err != nil {
		return err
	}

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return err
	}

	defer db.Close() //nolint:errcheck

	return dropAll(ctx, db, tables)
}

func dropAll(ctx context.Context, db *sql.DB, tables []string) error {
	for _, t := range tables {
		if _, err := db.ExecContext(ctx, `DROP TABLE IF EXISTS `+quoteIdent(t)); err != nil {
			return fmt.Errorf("drop %s: %w", t, err)
		}
	}

	return nil
}

// newTables lists sorted names of tables that are in after but not in before.
func newTables(before, after map[string]bool) []string {
	created := []string{}

	for t := range after {
		if !before[t] {
			created = append(created, t)
		}
	}

	sort.Strings(created)

	return created
}
