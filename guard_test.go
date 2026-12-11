package metacon_test

import (
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/vearutop/dbcon/sqliteguard"
)

// Case connections must not reach other files, such as the metadata DB.
func TestCaseDBNoAttach(t *testing.T) {
	d := t.TempDir()

	db, err := sql.Open(sqliteguard.Driver, "file:"+filepath.Join(d, "case.sqlite"))
	if err != nil {
		t.Fatal(err)
	}

	defer db.Close() //nolint:errcheck

	if _, err := db.Exec("attach '" + filepath.Join(d, "meta.sqlite") + "' as m"); err == nil {
		t.Fatal("attach must be denied")
	}
}
