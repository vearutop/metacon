package metacon

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Setting is a config value that lives in the meta DB and is edited by admins, as opposed to startup settings
// (root, http, https, https-host) that come from flags.
type Setting struct {
	Key, Help string
	get       func(*Config) string
	set       func(*Config, string) error // Gets non-empty value.
}

func strSetting(key, help string, p func(*Config) *string) Setting {
	return Setting{key, help, func(c *Config) string { return *p(c) }, func(c *Config, v string) error {
		*p(c) = v

		return nil
	}}
}

func intSetting(key, help string, p func(*Config) *int) Setting {
	return Setting{key, help, func(c *Config) string { return strconv.Itoa(*p(c)) }, func(c *Config, v string) error {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return fmt.Errorf("%s: positive number expected", key)
		}

		*p(c) = n

		return nil
	}}
}

func durSetting(key, help string, p func(*Config) *time.Duration) Setting {
	return Setting{key, help, func(c *Config) string { return p(c).String() }, func(c *Config, v string) error {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			return fmt.Errorf("%s: duration like 10m expected", key)
		}

		*p(c) = d

		return nil
	}}
}

// settings are applied at startup, so changes need a restart. Empty value means default.
var settings = []Setting{
	strSetting("public_url", "base URL for links given to agents; default is https://<https_host> if set, otherwise the scheme and host of the request", func(c *Config) *string { return &c.publicURL }),
	strSetting("home_default", "prefilled home dir of the sign-up form, supports {login}", func(c *Config) *string { return &c.homeDefault }),
	{
		"home_roots", "dirs where users may put their cases, comma separated, default is derived from home_default",
		func(c *Config) string { return strings.Join(c.homeRootList, ", ") },
		func(c *Config, v string) error {
			c.homeRootList = nil

			for r := range strings.SplitSeq(v, ",") {
				if r = strings.TrimSpace(r); r != "" {
					c.homeRootList = append(c.homeRootList, r)
				}
			}

			return nil
		},
	},
	strSetting("home_pattern", "case dir parent, supports {root} and {login}", func(c *Config) *string { return &c.homeFormat }),
	durSetting("session_ttl", "login session lifetime", func(c *Config) *time.Duration { return &c.sessionTTL }),
	durSetting("usage_scan_interval", "disk usage refresh interval", func(c *Config) *time.Duration { return &c.scanInterval }),
	intSetting("workers", "concurrent index jobs and fetches", func(c *Config) *int { return &c.workers }),
	intSetting("import_workers", "concurrent imports", func(c *Config) *int { return &c.importWorkers }),
}

// loadSettings loads the DB values into cfg, missing ones get defaults.
func (c *Config) loadSettings(st *Store) error {
	saved, err := st.Settings()
	if err != nil {
		return err
	}

	for _, s := range settings {
		c.reset(s)

		if v := saved[s.Key]; v != "" {
			if err := s.set(c, v); err != nil {
				return fmt.Errorf("setting %s: %w", s.Key, err)
			}
		}
	}

	c.setDefaults()

	return nil
}

// reset clears a setting so that setDefaults can derive it again.
func (c *Config) reset(s Setting) {
	switch s.Key {
	case "public_url":
		c.publicURL = ""
	case "home_default":
		c.homeDefault = ""
	case "home_roots":
		c.homeRootList = nil
	case "home_pattern":
		c.homeFormat = ""
	case "session_ttl":
		c.sessionTTL = 0
	case "usage_scan_interval":
		c.scanInterval = 0
	case "workers":
		c.workers = 0
	case "import_workers":
		c.importWorkers = 0
	}
}

func (a *App) adminSaveSettings(w http.ResponseWriter, r *http.Request, _ User) {
	_ = r.ParseForm() //nolint:errcheck // The form middleware has parsed it already.

	var probe Config

	vals := map[string]string{}

	for _, s := range settings {
		if _, ok := r.Form[s.Key]; !ok { // Absent is not empty: keep the stored value.
			continue
		}

		v := strings.TrimSpace(r.FormValue(s.Key))
		vals[s.Key] = v

		if v == "" {
			continue
		}

		if err := s.set(&probe, v); err != nil {
			fail(w, err)

			return
		}
	}

	if err := a.store.SaveSettings(vals); err != nil {
		fail(w, err)

		return
	}

	http.Redirect(w, r, "/admin#settings", http.StatusSeeOther)
}

// settingRows are the stored values for the admin page, with the default as a hint and the running value
// when it differs from what a restart would apply.
func (a *App) settingRows() []map[string]string {
	saved, _ := a.store.Settings() //nolint:errcheck // Best effort, the page just shows empty fields.

	var def, next Config // Defaults, and the config that a restart will load.

	def.setDefaults()

	for _, s := range settings {
		if v := saved[s.Key]; v != "" {
			_ = s.set(&next, v) //nolint:errcheck // Stored values were validated on save, a bad one fails the startup.
		}
	}

	next.setDefaults()

	res := make([]map[string]string, 0, len(settings))

	for _, s := range settings {
		row := map[string]string{"Key": s.Key, "Help": s.Help, "Value": saved[s.Key], "Default": s.get(&def)}
		if run := s.get(&a.cfg); run != s.get(&next) {
			row["Running"] = run
		}

		res = append(res, row)
	}

	return res
}
