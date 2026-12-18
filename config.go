package metacon

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Config holds startup settings only, set by flags or in code. Everything else is a Setting stored in the meta DB.
type Config struct {
	HTTP         string // HTTP listen address or unix socket path.
	HTTPS        string // HTTPS listen address, empty disables HTTPS.
	HTTPSHost    string // Public hostname for Let's Encrypt certificates.
	Root         string // Base dir for meta DB, certs and user homes.
	NoSetupToken bool   // Let anyone who opens /finish-setup/ create the admin, no token needed.

	MetaDB struct {
		Driver string // Only sqlite for now.
		DSN    string // Supports {root}.
	}

	// Admin-managed settings, loaded from the meta DB (see settings.go).
	publicURL, homeDefault, homeFormat string
	homeRootList                       []string
	sessionTTL, scanInterval           time.Duration
	workers, importWorkers             int

	secret []byte
}

func (c *Config) init() error {
	if c.Root == "" {
		c.Root = "./metacon-data"
	}

	root, err := filepath.Abs(c.Root)
	if err != nil {
		return err
	}

	c.Root = root

	if c.HTTP == "" && c.HTTPS == "" {
		c.HTTP = "127.0.0.1:8080"
	}

	if c.HTTPS != "" && c.HTTPSHost == "" {
		return errors.New("https_host is required when https is enabled")
	}

	c.setDefaults()

	if err := os.MkdirAll(c.Root, 0o700); err != nil {
		return err
	}

	return nil
}

// setDefaults fills unset values.
func (c *Config) setDefaults() {
	if len(c.homeRootList) == 0 && c.homeDefault != "" {
		if i := strings.Index(strings.ReplaceAll(c.homeDefault, "%user%", "{login}"), "{login}"); i > 0 {
			c.homeRootList = []string{filepath.Dir(c.homeDefault[:i])}
		}
	}

	if c.homeFormat == "" {
		c.homeFormat = "{root}/users/{login}"
	}

	if c.MetaDB.DSN == "" {
		c.MetaDB.DSN = "{root}/meta.sqlite"
	}

	if c.sessionTTL == 0 {
		c.sessionTTL = 24 * time.Hour
	}

	if c.scanInterval == 0 {
		c.scanInterval = 10 * time.Minute
	}

	if c.importWorkers == 0 {
		c.importWorkers = 8
	}

	if c.workers == 0 {
		c.workers = 2
	}
}

// openStore opens the meta DB and loads the admin-managed settings and the session secret from it.
func (c *Config) openStore() (*Store, error) {
	st, err := OpenStore(c.expand(c.MetaDB.DSN, ""))
	if err != nil {
		return nil, err
	}

	if err := c.loadSettings(st); err != nil {
		return nil, err
	}

	if err := c.initSecret(st); err != nil {
		return nil, err
	}

	return st, st.InterruptJobs()
}

// initSecret makes a random session secret that lives in memory only, so a restart logs everybody out.
func (c *Config) initSecret(st *Store) error {
	c.secret = []byte(randToken())

	_, err := st.db.ExecContext(st.ctx, `DELETE FROM settings WHERE key='session_secret'`) // Left by older versions.

	return err
}

func (c *Config) expand(s, login string) string {
	return strings.NewReplacer("{root}", c.Root, "{login}", login, "%user%", login).Replace(s)
}
