package metacon

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Config of the app, can be loaded from YAML or built in code.
type Config struct {
	HTTP        string   `yaml:"http"`         // HTTP listen address or unix socket path.
	HTTPS       string   `yaml:"https"`        // HTTPS listen address, empty disables HTTPS.
	HTTPSHost   string   `yaml:"https_host"`   // Public hostname for Let's Encrypt certificates.
	Root        string   `yaml:"root"`         // Base dir for meta DB, certs and user homes.
	PublicURL   string   `yaml:"public_url"`   // Base URL for links given to agents, defaults to https://https_host.
	HomeDefault string   `yaml:"home_default"` // Prefilled home dir of a sign-up form, supports {login}, e.g. /home/{login}/logs.
	HomeRoots   []string `yaml:"home_roots"`   // Dirs where users may put their cases, default is the parent of the {login} dir of home_default.
	HomeFormat  string   `yaml:"home_pattern"` // Case dir parent, supports {root} and {login}.

	Session struct {
		SecretEnv string        `yaml:"secret_env"`
		TTL       time.Duration `yaml:"ttl"`
	} `yaml:"session"`

	MetaDB struct {
		Driver string `yaml:"driver"` // Only sqlite for now.
		DSN    string `yaml:"dsn"`    // Supports {root}.
	} `yaml:"meta_db"`

	Usage struct {
		ScanInterval time.Duration `yaml:"scan_interval"`
	} `yaml:"usage"`

	Workers       int                       `yaml:"workers"`        // Concurrent index jobs and fetches of sources without own cap.
	ImportWorkers int                       `yaml:"import_workers"` // Concurrent imports, default 8.
	PresetsDir    string                    `yaml:"presets_dir"`    // Dir with preset YAML files.
	Sources       map[string]map[string]any `yaml:"sources"`        // Opaque per-source settings.

	secret []byte
}

// LoadConfig reads YAML config from file.
func LoadConfig(fn string) (Config, error) {
	var c Config

	b, err := os.ReadFile(fn) //nolint:gosec // Config path is user-provided.
	if err != nil {
		return c, fmt.Errorf("read config: %w", err)
	}

	if err := yaml.Unmarshal(b, &c); err != nil {
		return c, fmt.Errorf("parse config: %w", err)
	}

	if c.PresetsDir == "" {
		c.PresetsDir = filepath.Join(filepath.Dir(fn), "presets")
	}

	return c, nil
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

	return c.initSecret()
}

// setDefaults fills unset values.
func (c *Config) setDefaults() {
	if len(c.HomeRoots) == 0 && c.HomeDefault != "" {
		if i := strings.Index(strings.ReplaceAll(c.HomeDefault, "%user%", "{login}"), "{login}"); i > 0 {
			c.HomeRoots = []string{filepath.Dir(c.HomeDefault[:i])}
		}
	}

	if c.HomeFormat == "" {
		c.HomeFormat = "{root}/users/{login}"
	}

	if c.MetaDB.DSN == "" {
		c.MetaDB.DSN = "{root}/meta.sqlite"
	}

	if c.Session.TTL == 0 {
		c.Session.TTL = 24 * time.Hour
	}

	if c.Usage.ScanInterval == 0 {
		c.Usage.ScanInterval = 10 * time.Minute
	}

	if c.ImportWorkers == 0 {
		c.ImportWorkers = 8
	}

	if c.Workers == 0 {
		c.Workers = 2
	}
}

// initSecret takes session secret from env or persists a random one in root.
func (c *Config) initSecret() error {
	if c.Session.SecretEnv != "" {
		if v := os.Getenv(c.Session.SecretEnv); v != "" {
			c.secret = []byte(v)

			return nil
		}
	}

	fn := filepath.Join(c.Root, "session.secret")

	if b, err := os.ReadFile(fn); err == nil && len(b) >= 32 { //nolint:gosec
		c.secret = b

		return nil
	}

	c.secret = []byte(randToken())

	return os.WriteFile(fn, c.secret, 0o600)
}

func (c *Config) expand(s, login string) string {
	return strings.NewReplacer("{root}", c.Root, "{login}", login, "%user%", login).Replace(s)
}
