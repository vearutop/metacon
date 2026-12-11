# Metacon Design

Internal, user-based analytics manager. Users open **cases** (investigation topics), get data files into a case directory (manually or via pluggable **data sources**), import them into a per-case SQLite DB with background **jobs**, and explore the data through an embedded [dbcon](https://github.com/vearutop/dbcon) UI.

Built on:
- [dbcon](https://github.com/vearutop/dbcon): embeddable web UI for querying and reporting.
- [flatjsonl](https://github.com/vearutop/flatjsonl): JSONL to SQL DB importer (Go, embeddable, can expose progress).

## Scope

- Single host, local disk.
- Login/password auth now; SSO later.
- Metacon is a **Go library first**: the stock binary is a thin `main`; private forks write their own `main` that imports metacon and registers custom data sources (see "Extending").

## Configuration

A config file (YAML) from day one; env vars override secrets.

```yaml
http: :8080                       # HTTP listen address or unix socket path
https: ""                         # HTTPS listen address, e.g. :443; empty = disabled
https_host: ""                    # public hostname for automatic Let's Encrypt certs
root: /var/lib/metacon            # base for meta db and user homes
home_pattern: "{root}/users/{login}"   # default case dir parent, a user's own home (below) wins
home_default: ""                  # prefilled home of the sign-up form, e.g. /home/{login}/logs; empty = no custom homes
home_roots: []                    # where users may put their homes, default: parent of the {login} dir of home_default
public_url: ""                    # base URL for links given to agents, default https://<https_host>
workers: 2                        # concurrent index jobs and fetches of sources without own cap
import_workers: 8                 # concurrent imports across the instance
session:
  secret_env: METACON_SESSION_SECRET
  ttl: 24h
meta_db:
  driver: sqlite                  # only sqlite for now; other drivers later
  dsn: "{root}/meta.sqlite"
cleanup:                          # future: policies, parsed but unused at first
  case_ttl: 0                     # 0 = keep forever
sources:                          # per-source settings, opaque to metacon core
  example: {endpoint: "..."}
```

`-root`, `-http`, `-https` and `-https-host` are CLI flags that override the file; `-version` prints build info (version, revision, platform) and exits.

**HTTPS (optional, built in)**
- Enabled when `https` is set; `https_host` is then required (autocert only issues for that host, via `HostWhitelist`).
- Implemented with `golang.org/x/crypto/acme/autocert`; certificates are cached in `<root>/certs/` (private, mode 0700), so restarts don't re-issue.
- Challenge: TLS-ALPN-01 on the HTTPS listener, so port 80 isn't required. If `http` is a TCP address, it additionally serves HTTP-01 challenges and redirects everything else to HTTPS; if `http` is a unix socket (behind a reverse proxy) or unset, no redirect is set up.
- With HTTPS off, plain HTTP works as before (for local use or behind a TLS-terminating proxy). The session cookie gets `Secure` when the request arrived over TLS or `X-Forwarded-Proto: https` from a trusted proxy.
- Without `https_host` and `https`, metacon never contacts Let's Encrypt.

Config is parsed into a struct passed to `metacon.New(cfg)`, so forks can also build it in code.

## Data model (metadata DB, SQLite)

```
users(id, login UNIQUE, pass_hash, is_admin, disabled, home, external_id NULL, created_at)
invites(id, token_hash, is_admin, created_by, created_at, expires_at, used_at, used_by, revoked_at)
cases(id, name, dir, owner_id, size_bytes, size_at, created_at)
case_members(case_id, user_id, is_owner)
imports(id, case_id, table_name, tables_json, preset, config_json, files_json, created_at)
reports(id, case_id, name, token UNIQUE, path, created_by, created_at, expires_at NULL, revoked_at NULL)
jobs(id, case_id, import_id NULL, user_id, kind, source NULL, params_json,
     status, done, total, message, error,
     created_at, started_at, finished_at)
```

- `pass_hash`: bcrypt. `external_id` reserved for SSO.
- `cases.dir` is stored explicitly (not re-derived from home pattern), so config changes and owner changes don't move data.
- `users.home` is the dir a user chose at sign-up for their cases (empty = `home_pattern`), see "Home directories".
- `jobs.kind`: `fetch` (data source), `import` (flatjsonl) or `index`. `status`: `queued | running | done | failed | canceled`.
- `imports`: one row per dataset loaded into the case DB. `config_json` is a **snapshot** of the effective flatjsonl config (preset + user tweaks), so later preset edits don't change history and an import can be re-run exactly. `table_name` is the base name given to flatjsonl (unique per case); flatjsonl may create several tables from it (e.g. transposed nested data), and the actual list is recorded in `tables_json` after the run so re-import and delete can drop them.
- `reports`: a static HTML report published from the case; `token` is 128+ random bits (crypto/rand, base64url). `size_bytes` is a cached disk usage figure (see "Disk usage").
- A case's displayed status is derived from its latest job (no duplicated status column).

## Filesystem layout

```
<root>/                          mode 0700, the process umask is 077
  meta.sqlite                    users, cases, jobs, ...
  queue.sqlite                   persistent job queue (qlite)
  certs/                         autocert cache
  update/                        staged binaries of the self-update
  users/<login>/<case-name>/     case dir, e.g. ES-12356-missing-clicks (or <user home>/<case-name>)
    *.jsonl, *.log, *.csv        data files (uploaded, fetched or exported by the console)
    db.sqlite                    case DB; each import owns its table(s), so imports can be joined
    reports/<name>.html          static HTML reports built by dbcon (self-contained files)
    presets/*.yaml               case-level presets
```

## Components

1. **Auth**: login form, signed session cookie, middleware resolving the current user.
2. **Case manager**: create, list (member cases only), share, delete.
3. **Job runner**: persistent queue ([qlite](https://github.com/bool64/qlite), `queue.sqlite`) with a topic per kind (`import`, `index`, `fetch_<source>`) and a concurrency cap per topic across the instance (`import_workers`, `workers`, or `Concurrency()` of a source); one active job per case. The `jobs` table stays the source of truth, a queue message only carries the job id, and a job is claimed atomically (`queued` to `running`), so duplicate or redelivered messages are harmless. Jobs get a `context` and a `Progress` reporter, progress is kept in memory and flushed to `jobs` periodically. On startup jobs left `running` are marked `failed` ("interrupted"), queued jobs are published again, and queued jobs with no consumer (source removed from the config) are failed.
4. **Importer**: a job kind wrapping embedded flatjsonl; maps its progress to `done/total`.
5. **Presets**: named flatjsonl configs (see "Presets").
6. **Import wizard**: embedded tool that peeks a source file and builds a config (see "Import wizard").
7. **Data sources**: pluggable fetchers (see "Extending"), run as `fetch` jobs.
8. **dbcon gateway**: one dbcon handler per case at `/c/{case-id}/db/`. Access control is the session + membership middleware in front, so URLs need no secret component. Handlers are lazily created, cached, closed on re-import and delete.
9. **Reports**: publishes dbcon static HTML reports and serves them by secret link (see "Shared reports").
10. **Disk usage**: per-case and per-user accounting (see "Disk usage").
11. **UI**: server-rendered pages, minimal JS (poll or SSE for job progress).

## Pages

- **Home** (`/`): a header with the user's total disk usage, then the user's cases as a table: name, owner, members, last job (kind, status, progress bar, finished time), disk usage, last imported, actions (open data, import, delete). Running jobs update live.
- **Case** (`/c/{id}`): file list of the case dir with upload, data source forms (fetch), import button, job history with errors, imports list (re-run, delete), reports list (create link, copy link, revoke), members (owner can add/remove), delete.
- **Admin** (`/admin`, admin only): all users with disk usage and case counts, all cases with owner, size and last job; user management and invite links; the self-update section (see "Self-update"); force-delete case is not wired in the UI (admins who are not members get 404 on a case page).
- **Shared report** (`/r/{token}/{report-name}.html`): public, no login.
- **Data** (`/c/{id}/db/`): embedded dbcon.

## Key flows

**Create case**: validate name, create dir, insert case + owner membership.

**Fetch** (data source): user picks a source, fills its params form, a `fetch` job runs `source.Fetch` writing files into the case dir.

**Import**: user picks files + a preset (optionally tweaks config via wizard) + a table name, creating an `imports` row and an `import` job. The job drops the import's previous tables (from `tables_json`, if re-running), then runs flatjsonl writing directly into `db.sqlite` under the import's table name, records the resulting tables, and marks done (or failed with error). Metacon only passes the config through and provides the controls; table naming and multi-table output are flatjsonl's API. Other imports' tables are untouched. The dbcon handler is closed during the job and reopened after (or kept open if SQLite WAL makes that safe). A case can hold many imports (e.g. `clicks`, `installs`) to be joined in dbcon.

**Open data**: check membership, `db.sqlite` exists, serve via cached dbcon handler.

**Publish report**: user builds a static HTML report with dbcon's report tool; metacon stores it as `reports/<name>.html`, generates a token and shows the link `/r/{token}/<name>.html`. Re-publishing the same name keeps the token unless the user asks to rotate it. Revoke sets `revoked_at` (link 404s); optional expiry.

**Delete case**: owner only. Cancel active job, close handler, mark reports revoked, verify resolved `dir` is under `<root>`, `RemoveAll(dir)`, delete DB rows (cascade members, jobs).

## Home directories

By default a case lives in `home_pattern` (a subdir of `<root>`). With `home_default` set, the sign-up form prefills a home for the invitee (`{login}` or `%user%` is replaced by the typed login), and the user may change it. Cases of that user are then created in `<home>/<case-name>`, so data lives in files of the user's own OS account.

- A home must be absolute, without `..`, inside `home_roots`, creatable and writable by the metacon OS user (probed with a temp file), must not overlap another user's home or `<root>`, and must not resolve through a symlink out of the roots. Nothing is created before these checks pass.
- `cases.dir` is stored per case, so changing a home later does not move existing cases.
- Because such a dir can be written by another OS user, file access treats it as untrusted: symlinks that lead out of a case dir are refused for downloads, imports and reports, writes go through a temp file and rename, and the case DB must not be a symlink (see "Security rules").

## Self-update

Admin only, `/admin` Update section. A new binary is staged from an upload or a local path (optionally with a sha256), smoke-tested with `-version` (must print the same `platform:`), and applied: refused while jobs run, the running binary is renamed to `<exe>.prev`, the new one takes its place and metacon re-executes itself with `syscall.Exec` (same pid and tty, so it works in `screen`). The staged file is kept if apply fails, and its hash is re-checked right before the swap. Rollback stages `<exe>.prev`. The path option executes whatever an admin points at, which is accepted for admins.

## Shared reports

- Route `/r/{token}/{report-name}.html` is the only unauthenticated route. It looks up the token (must exist, not revoked, not expired) and checks that `{report-name}` equals the stored report name (the name is for readable links, the token is the secret). It then serves that one file with `http.ServeContent`. The file path comes from the DB row, never from the URL, so there is no path traversal surface.
- Lookup misses and revoked tokens all return the same 404; no timing or enumeration hints. Rate limit by IP.
- Responses carry `X-Robots-Tag: noindex`, `Referrer-Policy: no-referrer`, `Cache-Control: private`.
- Reports are snapshots: they contain data baked in at build time and do not touch the case DB, so a link grants access to that report only, never to the case or dbcon.
- Anyone with the link sees the data, so the UI says so at publish time. Creating a link is allowed for any case member; revoking for the member who created it or the owner.
- Reports live in the case dir, so they count toward disk usage and are removed with the case.

## Disk usage

- Per case: sum of file sizes under `cases.dir`, cached in `cases.size_bytes` / `size_at`.
- Refresh: after every job finishes, on a periodic background scan (config `usage.scan_interval`, default 10m), and on demand from the case page. Not computed on page load.
- Per user: sum over cases they own (shared cases count to the owner only). Shown at the top of Home. Admin page lists all users sorted by usage (the free space of `root` is not shown yet).
- Quotas are not enforced yet; the numbers are there so quotas and cleanup policies can be added later.

## Presets

A preset = a named, reusable import recipe:

```go
type Preset struct {
    Name, Description string
    FilePattern string            // glob hint, e.g. "requests-*.jsonl.gz"
    TableName   string            // default table name
    Config      flatjsonl.Config  // fields subset, renames, types, etc.
}
```

Sources of presets, merged by name (later wins):
1. Built-in / registered in Go by forks (`app.RegisterPreset`).
2. Files in `presets/*.yaml` next to the config file (ops-managed).
3. Case-level presets saved from the wizard (`<case dir>/presets/*.yaml`), private to that case; can be copied to (2) manually to share.

Presets are plain flatjsonl config plus metadata, so the wizard's output is a preset and nothing else needs to be invented.

## Import wizard

An embedded tool in the case page: choose a file, it peeks at it via flatjsonl's key discovery.

**v1**: a table of the discovered columns with an example value and an include checkbox. Output is a flatjsonl config restricted to the checked columns, which the user can run once, save as a case preset, or both. Starting from an existing preset is allowed (preset prefilled, wizard edits a copy).

**Later**: renames, types, filters, computed columns, frequency stats.

Later milestone overall; the preset/config snapshot design means it needs no changes to the import pipeline.

## Extending (private forks)

```go
// private-fork main.go
func main() {
    app := metacon.New(cfg)
    app.RegisterSource(&myfleet.Source{})      // custom data source
    app.RegisterPreset(myfleet.RequestsPreset) // custom import preset
    log.Fatal(app.Run())
}
```

```go
type Source interface {
    Name() string
    // Params describes the input form (name, label, type, required).
    Params() []Param
    // Fetch writes files into c.Dir. Must honor ctx and report progress.
    Fetch(ctx context.Context, c Case, params map[string]string, p Progress) error
}

type Progress interface {
    Set(done, total int64)   // total may be 0 = unknown
    Message(string)
}
```

- `Case` exposes `ID`, `Name`, `Dir`, and the requesting `User` (so a source can enforce per-user permissions on the upstream system).
- Source-specific config comes from `sources.<name>` in the config file, handed to the source at registration.
- Sources only write files; importing is a separate step so users can inspect/clean files between.
- Same pattern can later extend auth (SSO providers) and cleanup policies.

## Frontend

- Plain HTML, CSS and JS. No frameworks, no bundler, no build step, no npm.
- Pages are server-rendered with Go `html/template`; JS is progressive enhancement only (live job progress via polling `/api/jobs` or SSE, copy-link buttons, the wizard's checkbox table, confirm dialogs).
- Static resources (`static/*.css`, `static/*.js`) are embedded with `go:embed` and served via [vearutop/statigz](https://github.com/vearutop/statigz), the same way as in dbcon: pre-compressed, served with ETag/long cache headers.
- One small shared stylesheet, light and dark via `prefers-color-scheme`. Dbcon keeps its own UI under `/c/{id}/db/`.
- CSRF: state-changing requests use POST with a per-session token (form field or header); session cookie is `HttpOnly`, `SameSite=Lax`, `Secure` when served over TLS.

## Agent access (MCP)

Users can connect their own Claude (or any MCP client) to a remote metacon and do end-to-end analysis: fetch logs, import, inspect, query, manage indexes, share a report.

- **Transport**: MCP over streamable HTTP at `/mcp` on the same server (same TLS, same host).
- **Auth**: personal API tokens. A user creates them on the `/tokens` page (shown once, stored as SHA-256 hash, revocable, optional expiry) and gives the client `Authorization: Bearer <token>`. One token covers all cases of its user; membership and owner checks are the same as in the web UI. OAuth/SSO later, together with SSO.
- **Service layer**: case logic lives in `App` methods taking a `User` (create case, start import, start fetch, create index, query, ...). Web handlers and MCP tools are thin adapters over it.
- **Documentation for agents** travels through MCP itself:
  - server `instructions` describe the workflow (fetch, import, describe schema, query; jobs are async);
  - tool descriptions and JSON Schemas, with per-field descriptions, types and examples, are generated from `Source.Params()`, so a fork's source gets a documented tool with no MCP code;
  - `Source.Docs()` / `Preset.Description` markdown is exposed as MCP resources.
- **Extension API additions**: `Param{Description, Type (string|datetime|enum), Example, Enum}`; `Source.Description()`, `Source.Docs()`, `Source.Preset()` (recommended import preset).

### Tools

Read: `list_cases`, `get_case` (files, imports, indexes, latest jobs), `list_sources`, `list_presets`, `job_status` (waits up to 30s for a change), `describe_schema` (tables, columns, row counts, sample rows), `query` (read-only SQL, row/byte caps, timeout, `truncated` flag), `explain` (`EXPLAIN QUERY PLAN`), `list_indexes`, `inspect_file` (keys, types and examples of a data file), `console_link` (a link that opens a SQL script, with `-- plot:` charts, in the data console).

Write: `create_case`, one `fetch_<source>` tool per registered source (documented from `Source.Params()`, async job), `start_import` (files, preset, table, async job), `create_index`, `drop_index`, `create_report` (queries to a saved report), `share_report` (returns public link).

Links returned to agents are absolute (the request's base URL, or `public_url`), and the instructions ask the agent to offer opening them in the browser. The instructions also document the dbcon plot directives.

Not exposed: delete case/files, member management.

### Index management

Also available in the case page, so users without an agent can use it.
- `create_index(table, columns[], unique=false)` runs as an `index` job (slow on big tables) under the one-active-job-per-case rule.
- Table and column names are validated against the case DB schema; only tables of the case DB are allowed; index names are generated (`idx_<table>_<cols>`).
- `suggest_indexes`: not built; the agent uses `explain` to find full scans.
- Index changes use a short-lived write connection while the dbcon handle is closed, like imports. Indexes of an import's tables are dropped with the tables on re-run, so after a re-import the user (or agent) recreates them; remembering them is a later improvement.

### Risks

- Log values may contain text aimed at the agent (prompt injection); accepted for internal data. Tool results are data; destructive tools are not exposed.
- `share_report` creates a public link, it is a write tool.
- Fetches hit upstream systems with the requesting user's identity (`Source.Fetch` receives the user); per-user rate limits are a later improvement.

## Security rules

- Case names restricted to `[A-Za-z0-9._-]`, max length, no leading dot.
- Every filesystem op on `cases.dir` re-checks the path is under `<root>` or a configured home root.
- Symlinks: `resolveIn` follows links and requires the real file to stay inside the case dir (downloads, imports, reports, public report links); writes of reports and presets use temp file plus rename, the dir must not lead out; the case DB and console CSV files must not be symlinks.
- SQL typed in the console and agent queries run on connections of the `sqliteguard` driver (dbcon), which denies `ATTACH`, `DETACH`, `VACUUM INTO` and a few pragmas, so a case DB connection cannot reach `meta.sqlite` or other files.
- Service files: process umask 077, `<root>` is 0700; metacon logs a warning with the `chmod` to run when the root, meta DB or queue DB is group/other accessible (existing installs are not changed).
- The stage-upload endpoint checks the session and admin role before it reads the body.
- Case routes check membership; delete and share require owner.
- User management is on the admin page. Open self-signup does not exist, but an admin can create invite links (`/invite/<token>`): one-time, expire after 7 days by default (1-90), optionally for an admin; the invitee picks login and password (repeated), the link is shown once (only its hash is stored), unused links are listed and can be revoked. A taken login keeps the invite usable; bad tokens count against the login rate limiter. First start with no users: the password of `admin` is asked on the terminal (or `$METACON_ADMIN_PASSWORD`, or generated and printed once when there is no terminal). Admins add users (login restricted like case names, since it is a dir name; password 8+ chars), disable/enable (a disabled user's sessions and API tokens stop working at once), reset passwords and remove users. Guards: no self-disable/remove, the last enabled admin stays, a user who owns cases can only be disabled. `metacon user add` remains as a lockout recovery path.

## Required tweaks in dependencies

- **flatjsonl**: confirmed to support writing into an existing DB under a custom table name and producing multiple tables; the API should report the resulting table list.
- **dbcon**: serve under a configurable base path (assets, API calls, links relative to the prefix); accept a DB path and a separate state-DB path; expose `http.Handler` and `Close()`.
- **flatjsonl**: library entry point taking input paths + a config struct + output DB path + table name + `context.Context`; progress callback (bytes or lines processed / total); a "discover keys" call for the wizard (sampled keys, types, frequencies, sample values); config must be serializable (for snapshots and preset files).

## Implementation status

Built (package `metacon` + `cmd/metacon`, covered by `TestFlow` and `TestMCP`): config and flags, HTTPS via autocert, users/sessions/CSRF, cases with sharing and safe delete, job runner (`fetch`, `import`, `index`), flatjsonl import with per-import tables, dbcon gateway at `/c/{id}/db/` (read-write scratch DB for the console; agents use a read-only connection), file upload, home directories, self-update, persistent job queue, shared report links, disk usage, admin page, YAML presets (global and per case), source registration API, index management (UI and MCP), API tokens (`/tokens`) and the MCP server at `/mcp` with the tools listed above plus a `fetch_<source>` tool and docs resource per registered source.

Known gaps and deviations:
- `Source.Fetch` takes `(ctx, Case, User, params, Progress)`.
- Reports: dbcon gained `dbcon.BuildReport(ctx, deps, title, script)`, which builds the same self-contained HTML as the console's "Download results as HTML report" (charts and histograms included) on the server. `create_report` uses it, with a leading `-- Title` comment per query as the section title. The console has a "Save as report" button (`Options.SaveReport` hook, `save-report` endpoint): dbcon builds the report on the server from the script in the editor and metacon stores it in `<case>/reports/`; there is no upload of arbitrary HTML. Members view reports at `/c/{id}/reports/{file}`, public links are created explicitly. Report pages are served with `Content-Security-Policy: sandbox allow-scripts ...` (opaque origin). `dbcon.Options.WorkDir` and `CheckPath` confine `-- csv:export=` and `-- csv:import=`: metacon uses the case dir itself, allows plain `*.csv` names only (no subdirs, so the case DB, reports and presets can not be overwritten), and lists/downloads files from the case page (`/c/{id}/files/{name}`), nothing is written to the server's working directory. The console connection is read-write (the case DB is scratch space, reports are the immutable snapshots), so `-- csv:import=` creates tables there. Readers stay away from the DB while an import or index job runs (`dbBusy`), because flatjsonl does not wait for locks. Users can drop or alter imported tables; re-running an import recreates its own tables. `dbcon.Options.MaxCells` (columns × rows per statement, 0 = unlimited) cuts a result and sets `Result.Truncated`, which the console and reports show as a warning; metacon uses 100000, plus a timeout and a 32 MiB report size check.
- Key discovery for the wizard is `flatjsonl.Inspect` (keys, types, counts and examples of the first `MaxLinesKeys` lines, any compression flatjsonl reads); metacon has no copy of that logic anymore.
- Dependencies are tagged releases (flatjsonl v0.10.8, dbcon v0.4.19, plot-go v0.2.2); no `replace` directives.
- flatjsonl `Process` has no `context`, so cancel is not possible; progress is its status string, not done/total.
- flatjsonl names columns by JSON key path (`.os_name`), they need double quotes in SQL; the MCP instructions say so. Presets with `replaceKeys` can give friendlier names.
- dbcon keeps instance names in a package global, so every case uses the instance name `case`; dbcon state is not yet split into `dbcon.sqlite`.
- Indexes are dropped together with their table on re-import, they are not remembered.
- MCP: sessions are stateful in memory (lost on restart, clients reconnect); no per-user rate limit on fetches.
- Import wizard v1 is built (`/c/{id}/wizard`): a table of keys sampled from the first 1000 lines of the first selected file, with type, presence %, example and an include checkbox; the result is a flatjsonl `includeKeys` config, optionally saved as a case preset. Keys first seen later in the file (after `MaxLinesKeys`, 1000 by default) are not listed, and the page says whether the whole file was read; renames, types and filters are not offered yet.
- Not built: job cancel button, free space on the admin page, `suggest_indexes`, ownership transfer, self-service password change.
- Sessions are stateless signed cookies: logout and password resets do not invalidate a copied cookie before its TTL.
- Rate limits key on the peer address, so behind a reverse proxy all clients share one bucket (metacon is meant to be reached directly).
- A console link (`?form=`) runs its SQL on open, on the read-write console connection.
- CLI: flags go before the subcommand: `metacon -admin user add LOGIN`.

## Open questions

1. Job retention: keep full history, or last N per case?
2. Per-user rate limits for fetches (upstream systems are called with the user's identity).
3. Should admins see and delete other users' cases from the admin page without being members?
4. Session invalidation (a per-user version in the cookie) and OAuth/SSO.

Decided: source params are a flat string map with `Param{Description, Type, Example, Enum, Multiline}`; report tokens are stored plain (the DB holds the data anyway); the dbcon report builder produces one self-contained `.html` file; concurrency is capped per queue topic (`workers`, `import_workers`, source `Concurrency()`).

## Later

- Import cancel (needs `context` in flatjsonl), remembering indexes across re-imports, `suggest_indexes`.
- Wizard: renames, types, filters, computed columns.
- Per-case dbcon state (saved queries), incremental import, SSO, audit log, quota enforcement, cleanup policies, report expiry defaults, non-SQLite meta DB.
- Native `tls_cert`/`tls_key` for networks where Let's Encrypt is not possible; a supervisor wrapper for updates.
