package metacon

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

var (
	nameRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)
	tableRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,63}$`)
	htmlRe  = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]{0,99})\.html$`)
)

type page map[string]any

// pageTitles are default <title> prefixes, handlers set "Title" for pages that depend on data.
var pageTitles = map[string]string{ //nolint:gosec // Page titles, not credentials.
	"home.html": keyCases, "admin.html": "Admin", "tokens.html": "AI agent MCP", "login.html": "Log in", "setup.html": "Finish setup", "invite.html": "Sign up",
}

func (a *App) render(w http.ResponseWriter, r *http.Request, name string, u *User, data page) {
	if data == nil {
		data = page{}
	}

	data["User"], data["CSRF"] = u, a.csrf(r)

	if _, ok := data["Title"]; !ok {
		data["Title"] = pageTitles[name]
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")

	if err := a.tmpl.ExecuteTemplate(w, name, data); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func fail(w http.ResponseWriter, err error) {
	code := http.StatusBadRequest
	if errors.Is(err, ErrNotFound) {
		code = http.StatusNotFound
	}

	http.Error(w, err.Error(), code)
}

func (a *App) loginPage(w http.ResponseWriter, r *http.Request) {
	if a.setupOpen() {
		http.Redirect(w, r, "/finish-setup/", http.StatusSeeOther)

		return
	}

	a.render(w, r, "login.html", nil, page{keyError: r.URL.Query().Get("e")})
}

func (a *App) loginPost(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if a.loginL.blocked(ip) {
		http.Error(w, "too many attempts", http.StatusTooManyRequests)

		return
	}

	u, err := a.store.UserByLogin(r.FormValue("login"))
	if err == nil && u.Disabled {
		err = errors.New("disabled")
	}

	if err == nil {
		err = bcrypt.CompareHashAndPassword([]byte(u.PassHash), []byte(r.FormValue("password")))
	} else {
		_ = bcrypt.CompareHashAndPassword([]byte("$2a$10$0000000000000000000000000000000000000000000000000000"), []byte("x")) //nolint:errcheck // Even out timing.
	}

	if err != nil {
		a.loginL.fail(ip)
		http.Redirect(w, r, "/login?e=invalid+login+or+password", http.StatusSeeOther)

		return
	}

	a.setSession(w, r, u.ID)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (a *App) logout(w http.ResponseWriter, r *http.Request, _ User) {
	a.clearSession(w)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (a *App) home(w http.ResponseWriter, r *http.Request, u User) {
	cases, err := a.store.Cases(u.ID)
	if err != nil {
		fail(w, err)

		return
	}

	usage, _ := a.store.Usage(u.ID) //nolint:errcheck // Best effort, the result is optional here.

	var used int64
	if len(usage) > 0 {
		used = usage[0].Bytes
	}

	a.render(w, r, "home.html", &u, page{keyCases: cases, "Used": used})
}

// apiCases is polled by the home page to follow job progress.
func (a *App) apiCases(w http.ResponseWriter, _ *http.Request, u User) {
	cases, err := a.store.Cases(u.ID)
	if err != nil {
		fail(w, err)

		return
	}

	res := map[string]*Job{}
	for _, c := range cases {
		res[strconv.FormatInt(c.ID, 10)] = c.Job
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(res) //nolint:errcheck,errchkjson,musttag // Client is gone if the write fails, Go field names are the keys the page script reads.
}

func (a *App) admin(w http.ResponseWriter, r *http.Request, u User) {
	if !u.IsAdmin {
		http.Error(w, "admin only", http.StatusForbidden)

		return
	}

	a.adminPage(w, r, u, nil)
}

// safeDir makes sure that dir is strictly inside the root or a user home root.
func (a *App) safeDir(dir string) error {
	dir = filepath.Clean(dir)

	for _, root := range append([]string{a.cfg.Root}, a.cfg.homeRoots()...) {
		if strictlyInside(root, dir) {
			return nil
		}
	}

	return fmt.Errorf("dir %q is outside of root", dir)
}

func strictlyInside(root, dir string) bool {
	rel, err := filepath.Rel(root, dir)

	return err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func (a *App) createCase(w http.ResponseWriter, r *http.Request, u User) {
	c, err := a.newCase(u, r.FormValue("name"))
	if err != nil {
		fail(w, err)

		return
	}

	a.back(w, r, c)
}

type caseHandler func(w http.ResponseWriter, r *http.Request, u User, c Case)

// caseAuth loads the case and checks that user is its member (or owner/admin if ownerOnly).
func (a *App) caseAuth(ownerOnly bool, h caseHandler) http.HandlerFunc {
	return a.auth(func(w http.ResponseWriter, r *http.Request, u User) {
		id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64) //nolint:errcheck // Malformed number is 0, handled as missing.

		c, err := a.store.CaseByID(id)
		if err != nil || !a.store.IsMember(id, u.ID) && (!ownerOnly || !u.IsAdmin) {
			http.NotFound(w, r) // Same answer for missing and forbidden cases.

			return
		}

		if ownerOnly && c.OwnerID != u.ID && !u.IsAdmin {
			http.Error(w, "owner only", http.StatusForbidden)

			return
		}

		h(w, r, u, c)
	})
}

func (a *App) caseForm(ownerOnly bool, h caseHandler) http.HandlerFunc {
	return a.caseAuth(ownerOnly, func(w http.ResponseWriter, r *http.Request, u User, c Case) {
		if subtle.ConstantTimeCompare([]byte(r.FormValue("csrf")), []byte(a.csrf(r))) != 1 {
			http.Error(w, "bad csrf token", http.StatusForbidden)

			return
		}

		h(w, r, u, c)
	})
}

func (a *App) back(w http.ResponseWriter, r *http.Request, c Case) {
	http.Redirect(w, r, "/c/"+strconv.FormatInt(c.ID, 10), http.StatusSeeOther)
}

// resolveIn returns the real path of a regular file below dir. Symlinks may be planted in a case dir (it can live in
// a home of an OS user), so a link that leads out of the dir is refused.
func resolveIn(dir string, rel ...string) (string, error) {
	base, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", err
	}

	p, err := filepath.EvalSymlinks(filepath.Join(append([]string{base}, rel...)...))
	if err != nil {
		return "", err
	}

	if !strings.HasPrefix(p, base+string(filepath.Separator)) {
		return "", errors.New("path leads out of the case dir")
	}

	if fi, err := os.Stat(p); err != nil || !fi.Mode().IsRegular() { //nolint:gosec // p is resolved and checked to be inside base above.
		return "", errors.New("not a regular file")
	}

	return p, nil
}

// writeCaseFile saves data as sub/name in the case dir. The file is renamed into place, so a symlink planted at the
// name is replaced instead of followed, and the dir must not lead out of the case dir.
func writeCaseFile(c Case, sub, name string, data []byte) error {
	base, err := filepath.EvalSymlinks(c.Dir)
	if err != nil {
		return err
	}

	if err := os.MkdirAll(filepath.Join(base, sub), 0o700); err != nil {
		return err
	}

	dir, err := filepath.EvalSymlinks(filepath.Join(base, sub))
	if err != nil {
		return err
	}

	if !strings.HasPrefix(dir+string(filepath.Separator), base+string(filepath.Separator)) {
		return errors.New("path leads out of the case dir")
	}

	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}

	_, err = tmp.Write(data)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}

	if err == nil {
		err = os.Rename(tmp.Name(), filepath.Join(dir, name))
	}

	if err != nil {
		_ = os.Remove(tmp.Name()) //nolint:errcheck // Best effort cleanup.
	}

	return err
}

// caseDBPath is the path of the case DB, which must not be a symlink to another file.
func caseDBPath(c Case) (string, error) {
	p := filepath.Join(c.Dir, caseDBName)
	if fi, err := os.Lstat(p); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("the case DB must not be a symlink")
	}

	return p, nil
}

// caseFile resolves a plain file name inside the case dir.
func (a *App) caseFile(c Case, name string) (string, error) {
	if name == "" || name != filepath.Base(name) || strings.HasPrefix(name, ".") {
		return "", fmt.Errorf("bad file name %q", name)
	}

	p, err := resolveIn(c.Dir, name)
	if err != nil || strings.HasPrefix(filepath.Base(p), caseDBName) { // A link to the case DB is not a data file.
		return "", fmt.Errorf("no such file %q", name)
	}

	return p, nil
}

type fileInfo struct {
	Name string
	Size int64
}

func listFiles(dir string) (res []fileInfo) {
	ents, _ := os.ReadDir(dir) //nolint:errcheck // Unreadable listing is shown as empty.
	for _, e := range ents {
		if !e.Type().IsRegular() || strings.HasPrefix(e.Name(), caseDBName) {
			continue
		}

		if fi, err := e.Info(); err == nil {
			res = append(res, fileInfo{e.Name(), fi.Size()})
		}
	}

	return res
}

func (a *App) presetsFor(c Case) []Preset {
	all := map[string]Preset{}
	maps.Copy(all, a.presets)

	_ = loadPresets(filepath.Join(c.Dir, "presets"), all) //nolint:errcheck // Case-level presets win.

	res := make([]Preset, 0, len(all))
	for _, p := range all {
		res = append(res, p)
	}

	sort.Slice(res, func(i, j int) bool { return res[i].Name < res[j].Name })

	return res
}

func (a *App) casePage(w http.ResponseWriter, r *http.Request, u User, c Case) {
	a.store.TouchCase(c.ID, u.ID)

	imports, _ := a.store.Imports(c.ID) //nolint:errcheck // Best effort, the result is optional here.
	jobs, _ := a.store.Jobs(c.ID, 10)   //nolint:errcheck // Best effort, the result is optional here.
	members, _ := a.store.Members(c.ID) //nolint:errcheck // Best effort, the result is optional here.
	reports, _ := a.store.Reports(c.ID) //nolint:errcheck // Best effort, the result is optional here.

	type repRow struct {
		Name  string
		File  string
		Size  int64
		Links []Report
	}

	var repRows []repRow

	for _, f := range listFiles(filepath.Join(c.Dir, "reports")) {
		if m := htmlRe.FindStringSubmatch(f.Name); m != nil {
			row := repRow{Name: m[1], File: f.Name, Size: f.Size}

			for _, rep := range reports {
				if rep.Name == m[1] {
					row.Links = append(row.Links, rep)
				}
			}

			repRows = append(repRows, row)
		}
	}

	srcs := a.sortedSources()

	var idx []IndexInfo
	if _, err := os.Stat(filepath.Join(c.Dir, caseDBName)); err == nil && !a.dbBusy(c) {
		idx, _ = a.indexes(r.Context(), c) //nolint:errcheck // Best effort, the result is optional here.
	}

	a.render(w, r, "case.html", &u, page{
		"Title": c.Name, "Indexes": idx,
		"Case": c, "Base": a.baseURL(r), "Files": listFiles(c.Dir), "Imports": imports, "Jobs": jobRows(jobs, imports), "Members": members,
		"ReportRows": repRows, "Presets": a.presetsFor(c), "Sources": srcs,
		"IsOwner": c.OwnerID == u.ID || u.IsAdmin,
	})
}

func (a *App) deleteCase(w http.ResponseWriter, r *http.Request, _ User, c Case) {
	if jobs, _ := a.store.Jobs(c.ID, 1); len(jobs) > 0 && (jobs[0].Status == StatusQueued || jobs[0].Status == StatusRunning) { //nolint:errcheck // Best effort, the result is optional here.
		fail(w, errors.New("case has an active job, wait for it to finish"))

		return
	}

	if err := a.safeDir(c.Dir); err != nil {
		fail(w, err)

		return
	}

	a.gw.close(c.ID)
	_ = a.store.RevokeCaseReports(c.ID) //nolint:errcheck // Best effort, the result is optional here.

	if err := os.RemoveAll(c.Dir); err != nil {
		fail(w, err)

		return
	}

	if err := a.store.DeleteCase(c.ID); err != nil {
		fail(w, err)

		return
	}

	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (a *App) addMember(w http.ResponseWriter, r *http.Request, _ User, c Case) {
	if err := a.store.AddMember(c.ID, strings.TrimSpace(r.FormValue("login"))); err != nil {
		fail(w, err)

		return
	}

	a.back(w, r, c)
}

func (a *App) removeMember(w http.ResponseWriter, r *http.Request, _ User, c Case) {
	_ = a.store.RemoveMember(c.ID, r.FormValue("login")) //nolint:errcheck // Removing a missing member is a no-op.

	a.back(w, r, c)
}

// maxUpload caps one upload request.
const maxUpload = 10 << 30

// uploadFiles streams uploaded files into the case dir, never overwriting. The csrf field must come before files
// (the page form does so), otherwise nothing is read from the body.
func (a *App) uploadFiles(w http.ResponseWriter, r *http.Request, _ User, c Case) {
	mr, err := r.MultipartReader()
	if err != nil {
		fail(w, err)

		return
	}

	var csrfOK bool

	for {
		p, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}

		if err != nil {
			uploadFail(w, err)

			return
		}

		switch {
		case p.FormName() == "csrf":
			b, _ := io.ReadAll(io.LimitReader(p, 256)) //nolint:errcheck // A bad csrf value just fails the comparison.
			csrfOK = subtle.ConstantTimeCompare(b, []byte(a.csrf(r))) == 1
		case p.FormName() == "file" && p.FileName() != "":
			if !csrfOK {
				http.Error(w, "bad csrf token", http.StatusForbidden)

				return
			}

			if err := saveUpload(c, p.FileName(), p); err != nil {
				uploadFail(w, err)

				return
			}
		}
	}

	a.back(w, r, c)
}

// uploadFail tells a request over the size limit from other errors.
func uploadFail(w http.ResponseWriter, err error) {
	if tooBig, ok := errors.AsType[*http.MaxBytesError](err); ok {
		http.Error(w, fmt.Sprintf("the upload is too large, the limit is %d bytes", tooBig.Limit), http.StatusRequestEntityTooLarge)

		return
	}

	fail(w, err)
}

// parseUpload parses a form with files before the csrf check, so a body over the limit is reported as such.
func parseUpload(w http.ResponseWriter, r *http.Request) bool {
	if err := r.ParseMultipartForm(32 << 20); err != nil && !errors.Is(err, http.ErrNotMultipart) {
		uploadFail(w, err)

		return false
	}

	return true
}

func saveUpload(c Case, filename string, src io.Reader) error {
	name := filepath.Base(strings.ReplaceAll(filename, `\`, "/"))
	if name == "." || name == "/" || strings.HasPrefix(name, ".") || strings.HasPrefix(name, caseDBName) {
		return fmt.Errorf("bad file name %q", filename)
	}

	dst, err := os.OpenFile(filepath.Join(c.Dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // Base name only.
	if err != nil {
		if os.IsExist(err) {
			return fmt.Errorf("file %q already exists", name)
		}

		return err
	}

	if _, err := io.Copy(dst, src); err != nil {
		_ = dst.Close()           //nolint:errcheck // Best effort cleanup.
		_ = os.Remove(dst.Name()) //nolint:errcheck // Best effort cleanup.

		return err
	}

	return dst.Close()
}

func (a *App) startImport(w http.ResponseWriter, r *http.Request, u User, c Case) {
	if _, err := a.importFiles(r.Context(), u, c, r.FormValue("table"), r.FormValue("preset"), r.Form["file"], nil); err != nil {
		fail(w, err)

		return
	}

	a.back(w, r, c)
}

func (a *App) runImportJob(w http.ResponseWriter, r *http.Request, u User, c Case, importID int64) {
	if _, err := a.enqueue(r.Context(), Job{CaseID: c.ID, ImportID: importID, UserID: u.ID, Kind: kindImport, ParamsJSON: "{}"}); err != nil {
		fail(w, err)

		return
	}

	a.back(w, r, c)
}

func (a *App) importOf(w http.ResponseWriter, r *http.Request, c Case) (Import, bool) {
	id, _ := strconv.ParseInt(r.PathValue("iid"), 10, 64) //nolint:errcheck // Malformed number is 0, handled as missing.

	imp, err := a.store.ImportByID(id)
	if err != nil || imp.CaseID != c.ID {
		http.NotFound(w, r)

		return imp, false
	}

	return imp, true
}

func (a *App) rerunImport(w http.ResponseWriter, r *http.Request, u User, c Case) {
	if imp, ok := a.importOf(w, r, c); ok {
		a.runImportJob(w, r, u, c, imp.ID)
	}
}

func (a *App) deleteImport(w http.ResponseWriter, r *http.Request, _ User, c Case) {
	imp, ok := a.importOf(w, r, c)
	if !ok {
		return
	}

	if jobs, _ := a.store.Jobs(c.ID, 1); len(jobs) > 0 && (jobs[0].Status == StatusQueued || jobs[0].Status == StatusRunning) { //nolint:errcheck // Best effort, the result is optional here.
		fail(w, errors.New("case has an active job"))

		return
	}

	var tables []string

	_ = json.Unmarshal([]byte(imp.TablesJSON), &tables) //nolint:errcheck // Malformed JSON is treated as empty.

	if err := a.dropTables(r.Context(), c, tables); err != nil {
		fail(w, err)

		return
	}

	_ = a.store.DeleteImport(imp.ID) //nolint:errcheck // Tables are gone already, a stale record is harmless.

	a.back(w, r, c)
}

func (a *App) startFetch(w http.ResponseWriter, r *http.Request, u User, c Case) {
	params := map[string]string{}

	for k := range r.Form {
		if n, ok := strings.CutPrefix(k, "p_"); ok {
			params[n] = r.FormValue(k)
		}
	}

	if _, err := a.fetchFiles(r.Context(), u, c, r.FormValue("source"), params); err != nil {
		fail(w, err)

		return
	}

	a.back(w, r, c)
}

func (a *App) shareReport(w http.ResponseWriter, r *http.Request, u User, c Case) {
	if _, err := a.publishReport(u, c, r.FormValue("file")); err != nil {
		fail(w, err)

		return
	}

	a.back(w, r, c)
}

func (a *App) revokeReport(w http.ResponseWriter, r *http.Request, _ User, c Case) {
	id, _ := strconv.ParseInt(r.PathValue("rid"), 10, 64) //nolint:errcheck // Malformed number is 0, handled as missing.
	_ = a.store.RevokeReport(c.ID, id)                    //nolint:errcheck // Revoking a missing report is a no-op.

	a.back(w, r, c)
}

// serveReport is the only public route: the token is the secret, the name is for readable links.
func (a *App) serveReport(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if a.reportL.blocked(ip) {
		http.Error(w, "too many requests", http.StatusTooManyRequests)

		return
	}

	rep, err := a.store.ReportByToken(r.PathValue("token"))
	if err != nil || rep.Name+".html" != r.PathValue("name") || a.safeDir(rep.Path) != nil {
		a.reportL.fail(ip)
		http.NotFound(w, r)

		return
	}

	c, err := a.store.CaseByID(rep.CaseID)
	if err != nil {
		http.NotFound(w, r)

		return
	}

	path, err := resolveIn(c.Dir, "reports", filepath.Base(rep.Path))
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

	fi, _ := f.Stat() //nolint:errcheck // Opened file can be stat-ed, zero info is harmless.

	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("X-Robots-Tag", "noindex")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "private")
	h.Set("Content-Security-Policy", reportCSP)
	http.ServeContent(w, r, "", fi.ModTime(), f)
}

// dbcon serves the embedded console. Its XHR calls are JSON POSTs without our CSRF token, they are protected by
// the SameSite=Lax session cookie, and by rejecting requests that the browser marks as cross-site.
func (a *App) dbcon(w http.ResponseWriter, r *http.Request, u User, c Case) {
	if r.Method != http.MethodGet && r.Header.Get("Sec-Fetch-Site") == "cross-site" {
		http.Error(w, "cross-site request", http.StatusForbidden)

		return
	}

	if a.dbBusy(c) {
		http.Error(w, errDBBusy.Error(), http.StatusConflict)

		return
	}

	h, err := a.gw.handler(c, a.consoleSaveReport(c))
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)

		return
	}

	if r.Method == http.MethodGet && strings.TrimSuffix(r.URL.Path, "db.html") == "/c/"+strconv.FormatInt(c.ID, 10)+"/db/" { // Opening the console, not its assets.
		a.store.TouchCase(c.ID, u.ID)
	}

	h.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), userCtxKey{}, u)))
}

func (a *App) createIndex(w http.ResponseWriter, r *http.Request, u User, c Case) {
	var cols []string

	for v := range strings.SplitSeq(r.FormValue("columns"), ",") {
		if v = strings.TrimSpace(v); v != "" {
			cols = append(cols, v)
		}
	}

	if _, _, err := a.newIndex(r.Context(), u, c, r.FormValue("table"), cols, r.FormValue("unique") != ""); err != nil {
		fail(w, err)

		return
	}

	a.back(w, r, c)
}

func (a *App) removeIndex(w http.ResponseWriter, r *http.Request, _ User, c Case) {
	if err := a.dropIndex(r.Context(), c, r.FormValue("name")); err != nil {
		fail(w, err)

		return
	}

	a.back(w, r, c)
}

func (a *App) tokensPage(w http.ResponseWriter, r *http.Request, u User) {
	toks, _ := a.store.Tokens(u.ID) //nolint:errcheck // Best effort, the result is optional here.
	a.render(w, r, "tokens.html", &u, page{"Tokens": toks, "BaseURL": a.baseURL(r)})
}

func (a *App) createToken(w http.ResponseWriter, r *http.Request, u User) {
	var exp int64

	if d, _ := strconv.Atoi(r.FormValue("days")); d > 0 { //nolint:errcheck // Malformed number is 0, handled as missing.
		exp = time.Now().AddDate(0, 0, d).Unix()
	}

	tok, err := a.store.CreateToken(u.ID, strings.TrimSpace(r.FormValue("name")), r.FormValue("scope"), exp)
	if err != nil {
		fail(w, err)

		return
	}

	toks, _ := a.store.Tokens(u.ID) //nolint:errcheck // Best effort, the result is optional here.
	a.render(w, r, "tokens.html", &u, page{"Tokens": toks, "New": tok, "BaseURL": a.baseURL(r)})
}

func (a *App) revokeToken(w http.ResponseWriter, r *http.Request, u User) {
	id, _ := strconv.ParseInt(r.FormValue("id"), 10, 64) //nolint:errcheck // Malformed number is 0, handled as missing.
	_ = a.store.RevokeToken(u.ID, id)                    //nolint:errcheck // Revoking a missing token is a no-op.

	http.Redirect(w, r, "/tokens", http.StatusSeeOther)
}

// downloadFile serves a plain file of the case dir to members as a download, the case DB is not offered.
func (a *App) downloadFile(w http.ResponseWriter, r *http.Request, _ User, c Case) {
	name := r.PathValue("name")

	path, err := a.caseFile(c, name)
	if err != nil || strings.HasPrefix(name, caseDBName) {
		http.NotFound(w, r)

		return
	}

	f, err := os.Open(path) //nolint:gosec // Resolved by caseFile.
	if err != nil {
		http.NotFound(w, r)

		return
	}

	defer f.Close() //nolint:errcheck

	fi, err := f.Stat()
	if err != nil {
		http.NotFound(w, r)

		return
	}

	hd := w.Header()
	hd.Set("Content-Type", "application/octet-stream")
	hd.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
	hd.Set("X-Content-Type-Options", "nosniff")
	hd.Set("Cache-Control", "private, no-cache")
	http.ServeContent(w, r, "", fi.ModTime(), f)
}

func reportFiles(c Case) (res []string) {
	ents, _ := os.ReadDir(filepath.Join(c.Dir, "reports")) //nolint:errcheck // Unreadable listing is shown as empty.
	for _, e := range ents {
		if htmlRe.MatchString(e.Name()) && e.Type().IsRegular() {
			res = append(res, e.Name())
		}
	}

	return res
}

// baseURL is the address that users reach the app by: public_url if configured, otherwise taken from the request,
// so a local plain HTTP run does not get https links.
func (a *App) baseURL(r *http.Request) string {
	if u := a.publicURL(); u != "" {
		return u
	}

	scheme := "http"
	if secure(r) {
		scheme = "https"
	}

	return scheme + "://" + r.Host
}

// jobRow is a job with a short description of its input for the case page.
type jobRow struct {
	Job
	Input   string
	Elapsed int64 // Seconds from start to finish, or to now for a running job, 0 if not started.
}

// jobRows describes what every job was started with: the fetch parameters, the import settings, the index definition.
func jobRows(jobs []Job, imports []Import) []jobRow {
	byID := map[int64]Import{}
	for _, im := range imports {
		byID[im.ID] = im
	}

	res := make([]jobRow, len(jobs))

	for i, j := range jobs {
		res[i] = jobRow{Job: j, Elapsed: jobElapsed(j)}

		switch j.Kind {
		case kindFetch:
			res[i].Input = fetchInput(j)
		case kindImport:
			res[i].Input = importInput(j, byID)
		case kindIndex:
			res[i].Input = indexInput(j)
		}
	}

	return res
}

// jobElapsed is seconds from start to finish, or to now for a running job, 0 if not started.
func jobElapsed(j Job) int64 {
	switch {
	case j.StartedAt == 0:
		return 0
	case j.FinishedAt != 0:
		return j.FinishedAt - j.StartedAt
	default:
		return time.Now().Unix() - j.StartedAt
	}
}

func fetchInput(j Job) string {
	var params map[string]string

	_ = json.Unmarshal([]byte(j.ParamsJSON), &params) //nolint:errcheck // Malformed params are shown as empty.

	keys := make([]string, 0, len(params))

	for k, v := range params {
		if v != "" {
			keys = append(keys, k)
		}
	}

	sort.Strings(keys)

	parts := make([]string, len(keys))

	for n, k := range keys {
		parts[n] = k + "=" + params[k]
		if len(keys) == 1 {
			parts[n] = params[k] // A single parameter, such as the pull command, speaks for itself.
		}
	}

	return j.Source + ": " + strings.Join(parts, " ")
}

func importInput(j Job, byID map[int64]Import) string {
	im, ok := byID[j.ImportID]
	if !ok {
		return "import was deleted"
	}

	var files []string

	_ = json.Unmarshal([]byte(im.FilesJSON), &files) //nolint:errcheck // Malformed files are shown as empty.

	res := "table " + im.Table + " from " + strings.Join(files, ", ")
	if im.Preset != "" {
		res += " (preset " + im.Preset + ")"
	}

	return res
}

func indexInput(j Job) string {
	var p indexParams

	if json.Unmarshal([]byte(j.ParamsJSON), &p) != nil {
		return ""
	}

	res := p.Table + "(" + strings.Join(p.Columns, ", ") + ")"
	if p.Unique {
		res += " unique"
	}

	return res
}
