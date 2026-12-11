package metacon

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/bool64/sqluct"
	"github.com/vearutop/dbcon/dbcon"
	"github.com/vearutop/dbcon/sqliteguard"
)

// gateway keeps one dbcon handler per case.
//
// The case DB is a scratch space: the console (dbcon handler) has a read-write connection, so users can create tables,
// import CSV and so on, immutable snapshots are reports. Agents (MCP query, create_report) use a read-only connection.
type gateway struct {
	mu sync.Mutex
	h  map[int64]http.Handler
	db map[int64]*sql.DB // Read-only.
	rw map[int64]*sql.DB // Read-write, used by the console.
}

func newGateway() *gateway {
	return &gateway{h: map[int64]http.Handler{}, db: map[int64]*sql.DB{}, rw: map[int64]*sql.DB{}}
}

// roDB returns the shared read-only DB handle of the case.
func (g *gateway) roDB(c Case) (*sql.DB, error) {
	g.mu.Lock()
	defer g.mu.Unlock()

	return g.open(c)
}

func (g *gateway) open(c Case) (*sql.DB, error) {
	if db, ok := g.db[c.ID]; ok {
		return db, nil
	}

	path, err := caseDBPath(c)
	if err != nil {
		return nil, err
	}

	if _, err := os.Stat(path); err != nil {
		return nil, errors.New("case has no data yet, import some files first")
	}

	// Read-only: agents must not change data with read tokens.
	db, err := sql.Open(sqliteguard.Driver, "file:"+path+"?mode=ro&_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}

	g.db[c.ID] = db

	return db, nil
}

func (g *gateway) handler(c Case, saveReport func(ctx context.Context, name string, html []byte) (string, error)) (http.Handler, error) {
	g.mu.Lock()
	defer g.mu.Unlock()

	if h, ok := g.h[c.ID]; ok {
		return h, nil
	}

	db, ok := g.rw[c.ID]
	if !ok {
		var err error

		// Created on first write if the case has no DB yet.
		path, perr := caseDBPath(c)
		if perr != nil {
			return nil, perr
		}

		db, err = sql.Open(sqliteguard.Driver, "file:"+path+"?_pragma=busy_timeout(5000)")
		if err != nil {
			return nil, err
		}

		g.rw[c.ID] = db
	}

	// ponytail: dbcon keeps instance names in a package global, so all cases use the same name.
	instances := []dbcon.DBInstance{{Name: caseKey, Dialect: sqluct.DialectSQLite3, Instance: db}}
	dbcon.PrepareInstances(instances)

	casePage := "/c/" + strconv.FormatInt(c.ID, 10)

	h := dbcon.Handler(casePage+"/db/", dbcon.DefaultDeps(instances), func(o *dbcon.Options) {
		o.MaxCells = maxResultCells
		o.WorkDir = c.Dir // CSV exports land next to the data files, so they can be downloaded and picked up by imports.
		o.CheckPath = func(rel string) error { return checkCSVPath(c.Dir, rel) }
		o.Title = c.Name
		o.SaveReport = saveReport
		o.Links = []dbcon.Link{{Title: "← Case page", URL: casePage}, {Title: "Home", URL: "/"}}
	})
	g.h[c.ID] = h

	return h, nil
}

// close drops the cached handler and DB handle, they are reopened on the next access.
func (g *gateway) close(id int64) {
	g.mu.Lock()
	defer g.mu.Unlock()

	for _, m := range []map[int64]*sql.DB{g.db, g.rw} {
		if db, ok := m[id]; ok {
			_ = db.Close() //nolint:errcheck // Dropping the handle, nothing to recover.

			delete(m, id)
		}
	}

	delete(g.h, id)
}

// deps makes dbcon dependencies over the read-only case DB.
func (g *gateway) deps(c Case) (dbcon.Deps, error) {
	db, err := g.roDB(c)
	if err != nil {
		return nil, err
	}

	instances := []dbcon.DBInstance{{Name: caseKey, Dialect: sqluct.DialectSQLite3, Instance: db}}
	dbcon.PrepareInstances(instances)

	return dbcon.DefaultDeps(instances), nil
}

// checkCSVPath limits console CSV exports/imports to plain *.csv files in the case dir, so a statement can not
// overwrite the case DB, reports, presets or data files of other types.
// Existing files that the name or glob pattern leads to must not be symlinks, they may point out of the case dir.
func checkCSVPath(dir, rel string) error {
	if rel != filepath.Base(rel) || strings.HasPrefix(rel, ".") || !strings.HasSuffix(strings.ToLower(rel), ".csv") {
		return fmt.Errorf("only plain .csv files in the case dir are allowed, got %q", rel)
	}

	matches, _ := filepath.Glob(filepath.Join(dir, rel)) //nolint:errcheck // Only a bad pattern fails, and then nothing matches.
	for _, m := range matches {
		if fi, err := os.Lstat(m); err == nil && fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%q is a symlink", filepath.Base(m))
		}
	}

	return nil
}
