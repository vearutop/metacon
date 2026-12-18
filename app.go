// Package metacon is a case manager: it imports logs into per-case SQLite DBs and serves them to people and agents.
package metacon

import (
	"context"
	"embed"
	"fmt"
	"html/template"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/bool64/qlite"
	"github.com/vearutop/dbcon/dbcon"
	"github.com/vearutop/statigz"
	"golang.org/x/crypto/acme/autocert"
)

var (
	//go:embed static/*
	staticFS embed.FS

	//go:embed templates/*.html
	templatesFS embed.FS
)

// App is the metacon application, it can be extended with sources and presets before Run.
type App struct {
	cfg        Config
	store      *Store
	tmpl       *template.Template
	gw         *gateway
	broker     *qlite.Broker
	upMu       sync.Mutex
	staged     *staged
	sources    map[string]Source
	presets    map[string]Preset
	reportL    *limiter
	setupToken string // Non-empty until the admin is created on /finish-setup/.
	loginL     *limiter
}

// New creates the app.
func New(cfg Config) (*App, error) {
	if err := cfg.init(); err != nil {
		return nil, err
	}

	if d := cfg.MetaDB.Driver; d != "" && d != "sqlite" {
		return nil, fmt.Errorf("unsupported meta_db driver %q", d)
	}

	// Everything metacon creates (SQLite files and their WAL, uploads, fetched logs, unix socket) is private to its user.
	syscall.Umask(0o077)

	st, err := OpenStore(cfg.expand(cfg.MetaDB.DSN, ""))
	if err != nil {
		return nil, err
	}

	if err := cfg.loadSettings(st); err != nil {
		return nil, err
	}

	if err := cfg.initSecret(st); err != nil {
		return nil, err
	}

	if err := st.InterruptJobs(); err != nil {
		return nil, err
	}

	qs, err := qlite.Open(filepath.Join(cfg.Root, "queue.sqlite"))
	if err != nil {
		return nil, fmt.Errorf("open queue: %w", err)
	}

	a := &App{
		cfg: cfg, store: st, gw: newGateway(), broker: qlite.NewBroker(qs),
		sources: map[string]Source{}, presets: map[string]Preset{},
		reportL: newLimiter(30, time.Minute), loginL: newLimiter(10, time.Minute),
	}

	if err := a.init(); err != nil {
		return nil, err
	}

	if a.setupOpen() && !cfg.NoSetupToken {
		a.setupToken = randToken()
	}

	return a, nil
}

// init loads presets and parses templates.
func (a *App) init() error {
	if err := loadPresets(filepath.Join(a.cfg.Root, "presets"), a.presets); err != nil { // Global presets.
		return fmt.Errorf("load presets: %w", err)
	}

	var err error

	a.tmpl, err = template.New("").Funcs(templateFuncs()).ParseFS(templatesFS, "templates/*.html")
	if err != nil {
		return err
	}

	a.warnPerms()

	return nil
}

func templateFuncs() template.FuncMap {
	return template.FuncMap{
		"bytes": humanBytes,
		"dur":   humanDuration,
		"tsec":  func(t int64) string { return formatUnix(t, "2006-01-02 15:04:05") },
		"ts":    func(t int64) string { return formatUnix(t, "2006-01-02 15:04") },
	}
}

func humanDuration(sec int64) string {
	switch {
	case sec < 60:
		return fmt.Sprintf("%ds", sec)
	case sec < 3600:
		return fmt.Sprintf("%dm %ds", sec/60, sec%60)
	default:
		return fmt.Sprintf("%dh %dm", sec/3600, sec%3600/60)
	}
}

func formatUnix(t int64, layout string) string {
	if t == 0 {
		return ""
	}

	return time.Unix(t, 0).Format(layout)
}

// Store gives access to the metadata DB, e.g. for user management.
func (a *App) Store() *Store { return a.store }

// RegisterSource adds a data source.
func (a *App) RegisterSource(s Source) { a.sources[s.Name()] = s }

// RegisterPreset adds an import preset.
func (a *App) RegisterPreset(p Preset) { a.presets[p.Name] = p }

// Handler returns the HTTP handler of the app.
func (a *App) Handler() http.Handler {
	m := http.NewServeMux()

	m.Handle("GET /static/", http.StripPrefix("/static/", statigz.FileServer(staticFS, statigz.FSPrefix("static"))))
	// jQuery, uFuzzy, the table plugin and the theme of dbcon, for the sortable tables of metacon pages.
	m.Handle("GET /static/dbcon/", http.StripPrefix("/static/dbcon/", dbcon.StaticHandler()))
	m.HandleFunc("GET /finish-setup/{$}", a.setupPage)
	m.HandleFunc("POST /finish-setup/{$}", a.setupPost)
	m.HandleFunc("GET /login", a.loginPage)
	m.HandleFunc("POST /login", a.loginPost)
	m.HandleFunc("POST /logout", a.form(a.logout))
	m.HandleFunc("GET /{$}", a.auth(a.home))
	m.HandleFunc("GET /api/cases", a.auth(a.apiCases))
	m.HandleFunc("POST /cases", a.form(a.createCase))
	m.HandleFunc("GET /tokens", a.auth(a.tokensPage))
	m.HandleFunc("POST /tokens", a.form(a.createToken))
	m.HandleFunc("POST /tokens/revoke", a.form(a.revokeToken))
	m.Handle("/mcp", a.mcpHandler())
	m.HandleFunc("GET /invite/{token}", a.invitePage)
	m.HandleFunc("POST /invite/{token}", a.invitePost)
	m.HandleFunc("POST /admin/invites", a.adminForm(a.adminCreateInvite))
	m.HandleFunc("POST /admin/invites/{id}/revoke", a.adminForm(a.adminRevokeInvite))
	m.HandleFunc("POST /admin/update/stage", a.auth(a.stageUpload))
	m.HandleFunc("POST /admin/update/apply", a.adminForm(a.updateApply))
	m.HandleFunc("POST /admin/settings", a.adminForm(a.adminSaveSettings))
	m.HandleFunc("POST /admin/users", a.adminForm(a.adminAddUser))
	m.HandleFunc("POST /admin/users/{id}/disabled", a.adminForm(a.adminSetDisabled))
	m.HandleFunc("POST /admin/users/{id}/password", a.adminForm(a.adminSetPassword))
	m.HandleFunc("POST /admin/users/{id}/delete", a.adminForm(a.adminDeleteUser))
	m.HandleFunc("GET /admin", a.auth(a.admin))

	a.caseRoutes(m)
	m.HandleFunc("GET /r/{token}/{name}", a.serveReport)

	return m
}

func (a *App) caseRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /c/{id}", a.caseAuth(false, a.casePage))
	m.HandleFunc("POST /c/{id}/delete", a.caseForm(true, a.deleteCase))
	m.HandleFunc("POST /c/{id}/members", a.caseForm(true, a.addMember))
	m.HandleFunc("POST /c/{id}/members/remove", a.caseForm(true, a.removeMember))
	m.HandleFunc("POST /c/{id}/upload", func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, maxUpload)
		a.caseAuth(false, a.uploadFiles)(w, r) // Checks csrf itself, while streaming.
	})
	m.HandleFunc("POST /c/{id}/import", a.caseForm(false, a.startImport))
	m.HandleFunc("GET /c/{id}/wizard", a.caseAuth(false, a.wizardPage))
	m.HandleFunc("POST /c/{id}/wizard", a.caseForm(false, a.wizardRun))
	m.HandleFunc("POST /c/{id}/imports/{iid}/run", a.caseForm(false, a.rerunImport))
	m.HandleFunc("POST /c/{id}/imports/{iid}/delete", a.caseForm(false, a.deleteImport))
	m.HandleFunc("POST /c/{id}/fetch", a.caseForm(false, a.startFetch))
	m.HandleFunc("POST /c/{id}/indexes", a.caseForm(false, a.createIndex))
	m.HandleFunc("POST /c/{id}/indexes/drop", a.caseForm(false, a.removeIndex))
	m.HandleFunc("GET /c/{id}/files/{name}", a.caseAuth(false, a.downloadFile))
	m.HandleFunc("GET /c/{id}/reports/{file}", a.caseAuth(false, a.viewReport))
	m.HandleFunc("POST /c/{id}/reports", a.caseForm(false, a.shareReport))
	m.HandleFunc("POST /c/{id}/reports/{rid}/revoke", a.caseForm(false, a.revokeReport))
	m.HandleFunc("/c/{id}/db/", a.caseAuth(false, a.dbcon)) // All methods, dbcon has its own routes.
}

// form is auth with CSRF check.
func (a *App) form(h userHandler) http.HandlerFunc {
	return a.auth(func(w http.ResponseWriter, r *http.Request, u User) {
		if r.FormValue("csrf") != a.csrf(r) {
			http.Error(w, "bad csrf token", http.StatusForbidden)

			return
		}

		h(w, r, u)
	})
}

// stageUpload accepts a big body only from a logged in admin: the form is parsed (and spooled to disk) after
// the session is known, then the csrf token is checked.
func (a *App) stageUpload(w http.ResponseWriter, r *http.Request, u User) {
	if !u.IsAdmin {
		http.Error(w, "admin only", http.StatusForbidden)

		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxBinary)

	if !parseUpload(w, r) {
		return
	}

	if r.FormValue("csrf") != a.csrf(r) {
		http.Error(w, "bad csrf token", http.StatusForbidden)

		return
	}

	a.updateStage(w, r, u)
}

// Run serves HTTP and/or HTTPS until ctx is done.
func (a *App) Run(ctx context.Context) error {
	if err := a.startWorkers(ctx); err != nil {
		return err
	}

	defer a.closeBroker(ctx)

	go a.scanUsage(ctx)

	errc := make(chan error, 2)

	servers, err := a.startServers(ctx, a.Handler(), errc)
	if err != nil {
		return err
	}

	a.logSetupLink()

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		shutdown(ctx, servers)

		return nil
	}
}

// closeBroker closes the queue with a grace period, even if ctx is already done.
func (a *App) closeBroker(ctx context.Context) {
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()

	if err := a.broker.Close(cctx); err != nil {
		log.Println("close queue:", err)
	}
}

func shutdown(ctx context.Context, servers []*http.Server) {
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()

	for _, s := range servers {
		if err := s.Shutdown(sctx); err != nil {
			log.Println("shutdown:", err)
		}
	}
}

// startServers starts configured HTTPS and HTTP servers, their results are sent to errc.
func (a *App) startServers(ctx context.Context, h http.Handler, errc chan<- error) ([]*http.Server, error) {
	var servers []*http.Server

	httpH := h

	if a.cfg.HTTPS != "" {
		m := &autocert.Manager{
			Prompt:     autocert.AcceptTOS,
			HostPolicy: autocert.HostWhitelist(a.cfg.HTTPSHost),
			Cache:      autocert.DirCache(filepath.Join(a.cfg.Root, "certs")),
		}

		srv := &http.Server{Addr: a.cfg.HTTPS, Handler: h, TLSConfig: m.TLSConfig(), ReadHeaderTimeout: 10 * time.Second}
		servers = append(servers, srv)

		go func() { errc <- srv.ListenAndServeTLS("", "") }()

		if !isUnix(a.cfg.HTTP) {
			httpH = m.HTTPHandler(nil) // HTTP-01 challenges, redirect the rest to HTTPS.
		}
	}

	if a.cfg.HTTP != "" {
		l, err := listen(ctx, a.cfg.HTTP)
		if err != nil {
			return nil, err
		}

		srv := &http.Server{Handler: httpH, ReadHeaderTimeout: 10 * time.Second}
		servers = append(servers, srv)

		go func() { errc <- srv.Serve(l) }()

		log.Println("listening on", a.cfg.HTTP)
	}

	return servers, nil
}

func isUnix(addr string) bool {
	return strings.HasPrefix(addr, "/") || strings.HasPrefix(addr, "./")
}

func listen(ctx context.Context, addr string) (net.Listener, error) {
	var lc net.ListenConfig

	if isUnix(addr) {
		_ = os.Remove(addr) //nolint:errcheck // Stale socket may be missing.

		return lc.Listen(ctx, "unix", addr)
	}

	return lc.Listen(ctx, "tcp", addr)
}

func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}

	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}

	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}
