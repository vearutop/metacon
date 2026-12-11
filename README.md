# metacon

[![Build Status](https://github.com/vearutop/metacon/workflows/test-unit/badge.svg)](https://github.com/vearutop/metacon/actions?query=branch%3Amaster+workflow%3Atest-unit)
[![Coverage Status](https://codecov.io/gh/vearutop/metacon/branch/master/graph/badge.svg)](https://codecov.io/gh/vearutop/metacon)
[![GoDevDoc](https://img.shields.io/badge/dev-doc-00ADD8?logo=go)](https://pkg.go.dev/github.com/vearutop/metacon)
[![Time Tracker](https://wakatime.com/badge/github/vearutop/metacon.svg)](https://wakatime.com/badge/github/vearutop/metacon)
![Code lines](https://sloc.xyz/github/vearutop/metacon/?category=code)
![Comments](https://sloc.xyz/github/vearutop/metacon/?category=comments)

Metacon is a user-based internal analytics manager. Users open **cases** (investigation topics), get log files into a
case (by hand or through pluggable data sources), import them into a per-case SQLite DB, and explore the data with an
embedded [dbcon](https://github.com/vearutop/dbcon) UI. Imports are done by
[flatjsonl](https://github.com/vearutop/flatjsonl). Users can also connect their own Claude (or any MCP client) to do
the same end to end.

* users with logins and passwords managed on an admin page, cases shared between users, per-user and per-case disk usage;
* background jobs (fetch, import, index) with live progress on the home page;
* import presets (flatjsonl configs) and a column-picking wizard, many imports per case so they can be joined;
* index management for users who do not want to write `CREATE INDEX`;
* static HTML reports shared by a secret link, no login needed;
* MCP server for agents, with per-user API tokens;
* optional built-in HTTPS with Let's Encrypt;
* a Go library: private forks add their own data sources and presets with their own `main`.

See [DESIGN.md](DESIGN.md) for the design and the list of known gaps.

## Install

```
go install github.com/vearutop/metacon/cmd/metacon@latest
```

Or build from a checkout: `go build ./cmd/metacon`.

## Quick start

```
metacon -root ./data -http 127.0.0.1:8080
```

On the first start, when there are no users, metacon asks for the password of the `admin` user on the terminal. Without
a terminal it reads `$METACON_ADMIN_PASSWORD`, or generates a password and prints it once. Open
http://127.0.0.1:8080, log in as `admin`, add users on the admin page, or send them an invite link (one-time, they choose their own login and password) (add, disable/enable, reset password, remove;
a user who owns cases can only be disabled, and the last admin can not be disabled or removed). Then create a case, put `.jsonl` / `.log` (plain, gzip or zstd) files into the case dir
(shown on the case page, by default `<root>/users/<login>/<case-name>`), choose files, a table name and optionally a
preset, and click Import. When the job is done, click "Open data".

There is no self-signup. If every admin is locked out, `metacon -root ./data -admin user add NAME` creates an admin from
the command line (password from `$METACON_PASSWORD` or stdin); flags go before the subcommand.

### Flags

```
-config string      config file (YAML)
-root string        root dir for data, overrides config
-http string        HTTP listen address or unix socket path
-https string       HTTPS listen address
-https-host string  public hostname for automatic Let's Encrypt certificates
-admin              with 'user add' (recovery): make the user an admin
```

## Configuration

Everything is optional, flags override the file.

```yaml
http: 127.0.0.1:8080              # TCP address or unix socket path (/run/metacon.sock)
https: :443                       # empty disables HTTPS
https_host: metacon.example.com   # required with https
public_url: https://metacon.example.com   # base for links given to agents, defaults to https://https_host
root: /var/lib/metacon            # meta DB, session secret, certs, user homes
home_pattern: "{root}/users/{login}"      # parent dir of case dirs
home_default: "/home/{login}/logs"        # optional: users choose their own dir at sign-up, prefilled like this
# home_roots: [/home]                     # where chosen dirs may be, defaults to the parent of {login} in home_default
session:
  secret_env: METACON_SESSION_SECRET      # otherwise a random secret is kept in <root>/session.secret
  ttl: 24h
usage:
  scan_interval: 10m              # disk usage refresh
workers: 2                        # concurrent index jobs, and fetches of sources without their own cap
import_workers: 8                 # concurrent imports
presets_dir: ./presets            # global presets, defaults to presets/ next to the config file
sources:                          # per-source settings for custom sources
  example: {endpoint: "..."}
```

### HTTPS

With `https` and `https_host` set, metacon gets and renews certificates from Let's Encrypt (TLS-ALPN-01 on the HTTPS
port, certs cached in `<root>/certs`). If `http` is a TCP address it redirects to HTTPS. Behind a TLS-terminating proxy
use plain `http` (or a unix socket) and send `X-Forwarded-Proto: https` so cookies get the `Secure` flag.

## Cases, imports and presets

* A case dir holds data files, `db.sqlite` (the case DB), `reports/` and `presets/`. Deleting a case removes the dir.
* An import loads files into tables of `db.sqlite` through flatjsonl; re-running it replaces its own tables only.
  Columns are named by JSON key path, e.g. `".os_name"`, quote them with double quotes in SQL.
* A **preset** is a named flatjsonl config. Put `*.yaml` files into `presets_dir` (or `<case dir>/presets/` for one case):

```yaml
name: clicks
description: Click events, selected fields only
file_pattern: "clicks-*.jsonl.gz"
table_name: clicks
config:
  includeKeys: [".ts", ".os_name", ".app_token"]
  replaceKeys: {".os_name": os_name, ".ts": created_at}
```

* "Choose columns…" opens the wizard: pick keys from a sample of the file, import them, optionally save as a preset.
* Indexes are managed on the case page. Dropping or re-running an import drops its tables with their indexes.

## Reports

Run queries in the data console and click **Save as report**: metacon builds a self-contained dbcon HTML report on the
server (sortable tables, charts) and saves it into `<case dir>/reports/`. Case members open it from the case page.
"Create public link" gives `/r/<random token>/<name>.html`, readable by anyone with the link, revocable. Reports are
snapshots, a link never exposes the case DB. Reports are served with a `sandbox` Content-Security-Policy, so their
scripts run without access to the app or its cookies.

## Agents (MCP)

Create a token on the "AI agent MCP" page (`read` scope can only look, `write` can also fetch, import, index, create
cases and publish reports), then:

```
claude mcp add --transport http metacon https://metacon.example.com/mcp --header "Authorization: Bearer mc_..."
```

The tokens page shows this command with the address you used to open it (`http://` on a plain local run). The server
name must be unique, so to switch to another instance or to replace a token, remove the old one first, or use different
names to keep several:

```
claude mcp remove metacon
claude mcp add --transport http metacon-local http://127.0.0.1:8080/mcp --header "Authorization: Bearer mc_..."
claude mcp list
```

[Codex](https://developers.openai.com/codex/mcp) takes the token from an environment variable instead of a header:

```
export METACON_TOKEN=mc_...
codex mcp add metacon --url https://metacon.example.com/mcp --bearer-token-env-var METACON_TOKEN
codex mcp remove metacon
```

or in `~/.codex/config.toml`:

```toml
[mcp_servers.metacon]
url = "https://metacon.example.com/mcp"
bearer_token_env_var = "METACON_TOKEN"
```

Tools: `list_cases`, `get_case`, `list_sources`, `list_presets`, `job_status`, `describe_schema`, `query` (read-only
SQL), `explain`, `list_indexes`, `create_case`, `start_import`, `create_index`, `drop_index`, `create_report`,
`share_report`, and a documented `fetch_<source>` tool per registered data source. Example request: "pull logs of app
foo for case missing-bar until 14:10 UTC and give me the distribution of requests by distinct user_id per minute".

A token acts as its user on all their cases. Deleting cases and managing members are not exposed to agents.
`share_report` creates a public link.

## Extending: your own sources and presets

Fork-free: write your own `main` that imports metacon.

```go
package main

import (
	"context"
	"log"
	"os/signal"
	"os"

	"github.com/vearutop/metacon"
)

type myLogSource struct{}

func (myLogSource) Name() string        { return "myLogSource" }
func (myLogSource) Description() string { return "Pull myLogSource logs of an app for a time range." }
func (myLogSource) Docs() string        { return "Markdown with details for agents, optional." }
func (myLogSource) Preset() string      { return "requests" } // Recommended import preset, optional.
func (myLogSource) Params() []metacon.Param {
	return []metacon.Param{
		{Name: "app", Label: "App", Required: true},
		{Name: "from", Label: "From", Type: "datetime", Example: "2026-12-03T14:00:00Z", Required: true},
		{Name: "to", Label: "To", Type: "datetime", Required: true},
	}
}

// Fetch writes files into c.Dir, it should honor ctx and report progress. u is the requesting user.
func (myLogSource) Fetch(ctx context.Context, c metacon.Case, u metacon.User, params map[string]string, p metacon.Progress) error {
	p.Message("downloading")
	// ... write c.Dir + "/myLogSource.jsonl.gz"
	return nil
}

func main() {
	cfg, err := metacon.LoadConfig("metacon.yaml")
	if err != nil {
		log.Fatal(err)
	}

	app, err := metacon.New(cfg)
	if err != nil {
		log.Fatal(err)
	}

	app.RegisterSource(myLogSource{})

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	log.Fatal(app.Run(ctx))
}
```

`app.RegisterPreset(metacon.Preset{...})` adds presets in code. Source settings from `sources.<name>` in the config
are available through `cfg.Sources` when you construct your source.

## Security notes

* Passwords are bcrypt hashed, sessions are signed cookies (`HttpOnly`, `SameSite=Lax`), POSTs need a CSRF token.
* Case names are restricted, every delete checks that the path is inside `root`.
* The case DB is a scratch space: the data console can write to it (create tables, import CSV, drop things), while agents
  (MCP `query`, `create_report`) use a read-only connection. Immutable snapshots are reports. Re-running an import replaces
  only the tables of that import. While an import or index job runs, the console and agents are told to wait.
* API tokens and report tokens are random; API tokens are stored hashed. Failed logins, token checks and report link
  misses are rate-limited per IP.
* Log values can contain text aimed at agents; tool results are data. Destructive operations are not exposed over MCP.

## Development

```
go test ./...
```
