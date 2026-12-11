package metacon

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/vearutop/dbcon/dbcon"
)

// ReportQuery is a titled query of a generated report.
type ReportQuery struct {
	Title string `json:"title"`
	SQL   string `json:"sql"`
}

const maxReportSize = 32 << 20

// maxResultCells limits one statement result in the console and in reports (columns × rows).
const maxResultCells = 100_000

// buildReport renders query results into a self-contained dbcon HTML report in the case reports dir.
// Results are capped by maxResultCells per statement, a timeout and a final size check are further guards.
func (a *App) buildReport(ctx context.Context, c Case, name, title string, queries []ReportQuery) (string, error) {
	file := name + ".html"
	if !htmlRe.MatchString(file) {
		return "", errors.New("report name must match " + htmlRe.String() + " without the extension")
	}

	if len(queries) == 0 || len(queries) > 20 {
		return "", errors.New("1 to 20 queries are required")
	}

	if a.dbBusy(c) {
		return "", errDBBusy
	}

	deps, err := a.gw.deps(c)
	if err != nil {
		return "", err
	}

	// A leading comment is shown with the statement, so it works as a section title.
	var script strings.Builder

	for _, q := range queries {
		sql := strings.TrimRight(strings.TrimSpace(q.SQL), ";")
		if sql == "" {
			return "", errors.New("empty query")
		}

		script.WriteString("-- " + strings.NewReplacer("\n", " ", "\r", " ").Replace(q.Title) + "\n" + sql + ";\n")
	}

	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()

	b, err := dbcon.BuildReport(ctx, deps, title, script.String(), func(o *dbcon.Options) { o.MaxCells = maxResultCells })
	if err != nil {
		return "", err
	}

	if len(b) > maxReportSize {
		return "", fmt.Errorf("report is too large (%d MiB), narrow the queries", len(b)>>20)
	}

	return file, a.saveReport(c, file, b)
}

func (a *App) saveReport(c Case, file string, b []byte) error {
	return writeCaseFile(c, "reports", file, b)
}

// reportCSP isolates report pages: scripts run, but in an opaque origin without access to cookies or the app.
const reportCSP = "sandbox allow-scripts allow-downloads allow-popups"

type userCtxKey struct{}

// consoleSaveReport is the dbcon "Save as report" hook, the user comes from the request context (see dbcon handler).
func (a *App) consoleSaveReport(c Case) func(ctx context.Context, name string, html []byte) (string, error) {
	return func(ctx context.Context, name string, html []byte) (string, error) {
		if _, ok := ctx.Value(userCtxKey{}).(User); !ok {
			return "", errors.New("unauthenticated")
		}

		name = strings.TrimSpace(name)

		file := name + ".html"
		if !htmlRe.MatchString(file) {
			return "", errors.New("report name must match " + htmlRe.String() + " without the extension")
		}

		if len(html) > maxReportSize {
			return "", fmt.Errorf("report is too large (%d MiB), narrow the queries", len(html)>>20)
		}

		if err := a.saveReport(c, file, html); err != nil {
			return "", err
		}

		return "/c/" + strconv.FormatInt(c.ID, 10) + "/reports/" + file, nil
	}
}

// viewReport serves a saved report to case members.
func (a *App) viewReport(w http.ResponseWriter, r *http.Request, _ User, c Case) {
	file := r.PathValue("file")
	if !htmlRe.MatchString(file) {
		http.NotFound(w, r)

		return
	}

	path, err := resolveIn(c.Dir, "reports", file)
	if err != nil {
		http.NotFound(w, r)

		return
	}

	f, err := os.Open(path) //nolint:gosec // Resolved inside the case dir.
	if err != nil {
		http.NotFound(w, r)

		return
	}

	defer f.Close() //nolint:errcheck

	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		http.NotFound(w, r)

		return
	}

	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", reportCSP)
	h.Set("X-Robots-Tag", "noindex")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "private, no-cache")
	http.ServeContent(w, r, "", fi.ModTime(), f)
}
