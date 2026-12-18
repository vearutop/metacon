package metacon_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime/multipart"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/vearutop/dbcon/dbcon"
	"github.com/vearutop/metacon"
)

// TestFlow covers login, case, import via flatjsonl, dbcon access, shared report, access control and delete.
func TestFlow(t *testing.T) { //nolint:gocognit,gocyclo,cyclop,maintidx // Sequential end-to-end scenario.
	root := t.TempDir()

	app, err := metacon.New(metacon.Config{Root: root, HTTP: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}

	app.RegisterSource(fakeSource{})

	h, _ := metacon.HashPassword("pw") //nolint:errcheck // Test helper, a failure shows up in the assertions.
	for _, l := range []string{"alice", "bob"} {
		if err := app.Store().CreateUser(l, h, false); err != nil {
			t.Fatal(err)
		}
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	go func() { _ = app.Run(ctx) }() //nolint:errcheck // Test helper, a failure shows up in the assertions.

	srv := httptest.NewServer(app.Handler())
	defer srv.Close()

	client := func() *http.Client {
		jar, _ := cookiejar.New(nil) //nolint:errcheck // Test helper, a failure shows up in the assertions.

		return &http.Client{Jar: jar}
	}

	get := func(c *http.Client, p string) (int, string) {
		r, err := c.Get(srv.URL + p)
		if err != nil {
			t.Fatal(err)
		}

		defer r.Body.Close() //nolint:errcheck // Best effort cleanup.

		b, _ := io.ReadAll(r.Body) //nolint:errcheck // Test helper, a failure shows up in the assertions.

		return r.StatusCode, string(b)
	}

	csrfRe := regexp.MustCompile(`name="csrf" value="([^"]+)"`)
	post := func(c *http.Client, p string, v url.Values) (int, string) {
		_, home := get(c, "/")
		if m := csrfRe.FindStringSubmatch(home); m != nil {
			v.Set("csrf", m[1])
		}

		r, err := c.PostForm(srv.URL+p, v)
		if err != nil {
			t.Fatal(err)
		}

		defer r.Body.Close() //nolint:errcheck // Best effort cleanup.

		b, _ := io.ReadAll(r.Body) //nolint:errcheck // Test helper, a failure shows up in the assertions.

		return r.StatusCode, string(b)
	}

	alice, bob := client(), client()
	for c, l := range map[*http.Client]string{alice: "alice", bob: "bob"} {
		if code, body := post(c, "/login", url.Values{"login": {l}, "password": {"pw"}}); code != 200 || !strings.Contains(body, "Cases") {
			t.Fatalf("login %s: %d %s", l, code, body)
		}
	}

	if code, _ := post(client(), "/login", url.Values{"login": {"alice"}, "password": {"bad"}}); code != 200 {
		t.Fatal("bad login should land on login page")
	}

	// Create case, it ends up in alice's home.
	if code, body := post(alice, "/cases", url.Values{"name": {"ES-1-clicks"}}); code != 200 || !strings.Contains(body, "ES-1-clicks") {
		t.Fatalf("create case: %d %s", code, body)
	}

	if code, _ := post(alice, "/cases", url.Values{"name": {"../evil"}}); code != 400 {
		t.Fatalf("path traversal name must be rejected, got %d", code)
	}

	dir := filepath.Join(root, "users", "alice", "ES-1-clicks")
	if err := os.WriteFile(filepath.Join(dir, "clicks.jsonl"), []byte(`{"a":1,"b":"x"}`+"\n"+`{"a":2,"b":"y"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, body := get(alice, "/c/1"); !strings.Contains(body, "<title>ES-1-clicks · Metacon</title>") {
		t.Fatalf("case page title: %.300s", body)
	}

	if _, body := get(alice, "/"); !strings.Contains(body, "<title>Cases · Metacon</title>") {
		t.Fatalf("home page title: %.300s", body)
	}

	// Opening the case page records "last opened" of that user only, the home table lists both times.
	if au, err := app.Store().UserByLogin("alice"); err != nil {
		t.Fatal(err)
	} else if cs, _ := app.Store().Cases(au.ID); len(cs) != 1 || cs[0].LastOpenedAt == 0 || cs[0].CreatedAt == 0 { //nolint:errcheck // Test helper, a failure shows up in the assertions.
		t.Fatalf("created and last opened times must be set: %+v", cs)
	}

	if _, body := get(alice, "/"); !strings.Contains(body, `data-sortvalue=`) || !strings.Contains(body, "fancytable.js") {
		t.Fatalf("home table must be sortable: %.300s", body)
	}

	if code, body := get(alice, "/static/dbcon/favicon.png"); code != 200 || len(body) < 100 {
		t.Fatalf("favicon must be served: %d", code)
	}

	if code, body := get(alice, "/static/dbcon/fancytable.js"); code != 200 || !strings.Contains(body, "fancyTable") {
		t.Fatalf("dbcon table plugin must be served: %d", code)
	}

	// Upload stores into the case dir, refuses overwrite and hidden names, requires access.
	upload := func(c *http.Client, name, content string) int {
		_, home := get(c, "/")
		tok := csrfRe.FindStringSubmatch(home)[1]

		var buf bytes.Buffer

		mw := multipart.NewWriter(&buf)
		_ = mw.WriteField("csrf", tok)           //nolint:errcheck // Test helper, a failure shows up in the assertions.
		fw, _ := mw.CreateFormFile("file", name) //nolint:errcheck // Test helper, a failure shows up in the assertions.
		_, _ = fw.Write([]byte(content))         //nolint:errcheck // Test helper, a failure shows up in the assertions.
		_ = mw.Close()                           //nolint:errcheck // Best effort cleanup.

		r, err := c.Post(srv.URL+"/c/1/upload", mw.FormDataContentType(), &buf)
		if err != nil {
			t.Fatal(err)
		}

		_ = r.Body.Close() //nolint:errcheck // Best effort cleanup.

		return r.StatusCode
	}

	if code := upload(alice, "up.csv", "a,b\n1,2\n"); code != 200 {
		t.Fatalf("upload: %d", code)
	}

	if b, err := os.ReadFile(filepath.Join(dir, "up.csv")); err != nil || string(b) != "a,b\n1,2\n" {
		t.Fatalf("uploaded file: %q %v", b, err)
	}

	if code := upload(alice, "up.csv", "x"); code != 400 {
		t.Fatalf("overwrite must be refused, got %d", code)
	}

	if code := upload(alice, ".hidden", "x"); code != 400 {
		t.Fatalf("hidden name must be refused, got %d", code)
	}

	if code := upload(alice, "../esc.csv", "x"); code != 200 {
		t.Fatalf("path part must be stripped, got %d", code)
	}

	if _, err := os.Stat(filepath.Join(root, "users", "alice", "esc.csv")); err == nil {
		t.Fatal("upload escaped the case dir")
	}

	if code := upload(bob, "bob.csv", "x"); code != 404 {
		t.Fatalf("bob must not upload, got %d", code)
	}

	// Bob has no access until shared.
	if code, _ := get(bob, "/c/1"); code != 404 {
		t.Fatalf("bob must not see the case, got %d", code)
	}

	if code, _ := post(alice, "/c/1/import", url.Values{"table": {"clicks"}, "file": {"clicks.jsonl"}}); code != 200 {
		t.Fatalf("import: %d", code)
	}

	deadline := time.Now().Add(30 * time.Second)

	for {
		jobs, _ := app.Store().Jobs(1, 1) //nolint:errcheck // Test helper, a failure shows up in the assertions.
		if len(jobs) == 1 && jobs[0].Status == metacon.StatusDone {
			break
		}

		if len(jobs) == 1 && jobs[0].Status == metacon.StatusFailed {
			t.Fatal("import failed:", jobs[0].Error)
		}

		if time.Now().After(deadline) {
			t.Fatal("import timeout")
		}

		time.Sleep(100 * time.Millisecond)
	}

	// The jobs table tells when the job ran and what it was started with.
	if _, body := get(alice, "/c/1"); !strings.Contains(body, `>Started</th>`) || !strings.Contains(body, `>Elapsed</th>`) || !strings.Contains(body, "table clicks from clicks.jsonl") {
		t.Fatalf("jobs must show times and input: %.1500s", body)
	}

	if _, body := get(alice, "/c/1/db/"); !strings.Contains(body, `href="/c/1">← Case page</a>`) || !strings.Contains(body, "<title>ES-1-clicks</title>") {
		t.Fatalf("dbcon must link back to the case page: %.400s", body)
	}

	if code, body := get(alice, "/c/1/db/"); code != 200 || !strings.Contains(strings.ToLower(body), "sql") {
		t.Fatalf("dbcon: %d %.200s", code, body)
	}

	// dbcon XHR: JSON POST works for a member without the CSRF form token, but not cross-site or for others.
	dbPost := func(c *http.Client, site string) int {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/c/1/db/query-db", strings.NewReader(`{"statement":"select 1"}`)) //nolint:errcheck // Test helper, a failure shows up in the assertions.
		req.Header.Set("Content-Type", "application/json")

		if site != "" {
			req.Header.Set("Sec-Fetch-Site", site)
		}

		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}

		defer resp.Body.Close() //nolint:errcheck // Best effort cleanup.

		return resp.StatusCode
	}

	if code := dbPost(alice, "same-origin"); code != 200 {
		t.Fatalf("dbcon query-db: %d", code)
	}

	// A pathological result is cut at 100000 cells and says so.
	big, err := alice.Post(srv.URL+"/c/1/db/query-db", "application/json", strings.NewReader(
		`{"statement":"WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x<150000) SELECT x FROM c"}`))
	if err != nil {
		t.Fatal(err)
	}

	bigBody, _ := io.ReadAll(big.Body) //nolint:errcheck // Test helper, a failure shows up in the assertions.
	big.Body.Close()                   //nolint:errcheck // Best effort cleanup.

	if !strings.Contains(string(bigBody), "Result is truncated to 100000 rows") || strings.Contains(string(bigBody), `"150000"`) {
		t.Fatalf("big result must be truncated: %d %.300s", big.StatusCode, bigBody)
	}

	// CSV export lands in the case dir as a plain .csv file, it can not escape or overwrite anything else.
	exp, err := alice.Post(srv.URL+"/c/1/db/query-db", "application/json", strings.NewReader(
		`{"statement":"-- csv:export=out.csv\nselect \".a\" from clicks;\n-- csv:export=../out2.csv\nselect \".a\" from clicks;\n-- csv:export=db.sqlite\nselect 1;\n-- csv:export=reports/x.csv\nselect 1"}`))
	if err != nil {
		t.Fatal(err)
	}

	expBody, _ := io.ReadAll(exp.Body) //nolint:errcheck // Test helper, a failure shows up in the assertions.
	exp.Body.Close()                   //nolint:errcheck // Best effort cleanup.

	if !strings.Contains(string(expBody), "streamed 2 rows to out.csv") || strings.Count(string(expBody), "only plain .csv files in the case dir are allowed") != 3 {
		t.Fatalf("export: %.600s", expBody)
	}

	if _, err := os.Stat(filepath.Join(dir, "out.csv")); err != nil {
		t.Fatal("export must land in the case dir:", err)
	}

	if _, err := os.Stat("out.csv"); err == nil {
		t.Fatal("nothing may be written to the server working directory")
	}

	if _, body := get(alice, "/c/1"); !strings.Contains(body, `href="/c/1/files/out.csv"`) {
		t.Fatalf("export must be listed on the case page: %.300s", body)
	}

	dl, err := alice.Get(srv.URL + "/c/1/files/out.csv")
	if err != nil {
		t.Fatal(err)
	}

	dlBody, _ := io.ReadAll(dl.Body) //nolint:errcheck // Test helper, a failure shows up in the assertions.
	dl.Body.Close()                  //nolint:errcheck // Best effort cleanup.

	if dl.StatusCode != http.StatusOK || !strings.Contains(dl.Header.Get("Content-Disposition"), "attachment") || !strings.Contains(string(dlBody), "1") {
		t.Fatalf("download: %d %q %q", dl.StatusCode, dl.Header.Get("Content-Disposition"), dlBody)
	}

	// The console DB is a scratch space: CSV import and other writes work, a read-only agent connection is separate.
	consoleSQL := func(stmt string) string {
		b, _ := json.Marshal(map[string]string{"statement": stmt}) //nolint:errcheck,errchkjson // Plain values always encode.

		r, err := alice.Post(srv.URL+"/c/1/db/query-db", "application/json", bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}

		defer r.Body.Close() //nolint:errcheck // Best effort cleanup.

		out, _ := io.ReadAll(r.Body) //nolint:errcheck // Test helper, a failure shows up in the assertions.

		return string(out)
	}

	if out := consoleSQL("-- csv:import=out.csv into=imp"); strings.Contains(out, `"error"`) {
		t.Fatalf("console csv import: %.400s", out)
	}

	if out := consoleSQL("select count(*) c from imp"); !strings.Contains(out, `"values":[["2"]]`) {
		t.Fatalf("imported rows: %.400s", out)
	}

	if out := consoleSQL("drop table imp"); strings.Contains(out, `"error"`) {
		t.Fatalf("console writes must work: %.400s", out)
	}

	if code, _ := get(alice, "/c/1/files/db.sqlite"); code != 404 {
		t.Fatalf("case DB must not be downloadable: %d", code)
	}

	if code, _ := get(bob, "/c/1/files/out.csv"); code != 404 {
		t.Fatalf("non-member must not download: %d", code)
	}

	if code := dbPost(alice, "cross-site"); code != 403 {
		t.Fatalf("cross-site dbcon post: %d", code)
	}

	if code := dbPost(bob, ""); code != 404 {
		t.Fatalf("bob must not query: %d", code)
	}

	if code, _ := get(bob, "/c/1/db/"); code != 404 {
		t.Fatalf("bob must not reach dbcon, got %d", code)
	}

	// Shared report: public by token, 404 for a wrong token or name.
	_ = os.MkdirAll(filepath.Join(dir, "reports"), 0o700)                                        //nolint:errcheck // Test helper, a failure shows up in the assertions.
	_ = os.WriteFile(filepath.Join(dir, "reports", "r1.html"), []byte("<h1>report</h1>"), 0o600) //nolint:errcheck // Test helper, a failure shows up in the assertions.

	post(alice, "/c/1/reports", url.Values{"file": {"r1.html"}})

	reps, _ := app.Store().Reports(1) //nolint:errcheck // Test helper, a failure shows up in the assertions.
	if len(reps) != 1 {
		t.Fatal("report not created")
	}

	if _, body := get(alice, "/c/1"); !strings.Contains(body, `<textarea name="p_app_token"`) || !strings.Contains(body, `<input name="p_until"`) {
		t.Fatal("multiline params must be textareas, others inputs")
	}

	if _, body := get(alice, "/c/1"); !strings.Contains(body, `<a href="`+srv.URL+"/r/"+reps[0].Token+`/r1.html">`+srv.URL+"/r/"+reps[0].Token+"/r1.html</a>") {
		t.Fatal("the case page must show the public report link as an absolute anchor")
	}

	anon := client()
	if code, body := get(anon, "/r/"+reps[0].Token+"/r1.html"); code != 200 || body != "<h1>report</h1>" {
		t.Fatalf("report: %d %s", code, body)
	}

	if code, _ := get(anon, "/r/"+reps[0].Token+"/other.html"); code != 404 {
		t.Fatalf("wrong name: %d", code)
	}

	post(alice, "/c/1/reports/1/revoke", url.Values{})

	if code, _ := get(anon, "/r/"+reps[0].Token+"/r1.html"); code != 404 {
		t.Fatalf("revoked: %d", code)
	}

	// Wizard: sample keys are listed, selected columns only are imported and the choice saved as a case preset.
	if code, body := get(alice, "/c/1/wizard?file=clicks.jsonl&table=clicks2"); code != 200 || !strings.Contains(body, ".a") || !strings.Contains(body, ".b") || !strings.Contains(body, `id="keys"`) || !strings.Contains(body, "Filter keys") {
		t.Fatalf("wizard page: %d %.300s", code, body)
	}

	// The wizard reads zstd files like flatjsonl does.
	var zb bytes.Buffer

	zw, _ := zstd.NewWriter(&zb)              //nolint:errcheck // Test helper, a failure shows up in the assertions.
	_, _ = zw.Write([]byte(`{"z":1}` + "\n")) //nolint:errcheck // Test helper, a failure shows up in the assertions.
	_ = zw.Close()                            //nolint:errcheck // Best effort cleanup.

	if err := os.WriteFile(filepath.Join(dir, "z.jsonl.zst"), zb.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	if code, body := get(alice, "/c/1/wizard?file=z.jsonl.zst&table=z"); code != 200 || !strings.Contains(body, ".z") {
		t.Fatalf("wizard zstd: %d %.300s", code, body)
	}

	if code, _ := post(alice, "/c/1/wizard", url.Values{"table": {"clicks2"}, "file": {"clicks.jsonl"}, "key": {".a"}, "save_preset": {"only-a"}}); code != 200 {
		t.Fatalf("wizard run: %d", code)
	}

	waitJobs := func() {
		for range 300 {
			if jobs, _ := app.Store().Jobs(1, 1); len(jobs) == 1 && jobs[0].Status != metacon.StatusQueued && jobs[0].Status != metacon.StatusRunning { //nolint:errcheck // Test helper, a failure shows up in the assertions.
				if jobs[0].Status != metacon.StatusDone {
					t.Fatal("job failed:", jobs[0].Error)
				}

				return
			}

			time.Sleep(100 * time.Millisecond)
		}

		t.Fatal("job timeout")
	}

	waitJobs()

	if _, err := os.Stat(filepath.Join(dir, "presets", "only-a.yaml")); err != nil {
		t.Fatal("preset must be saved:", err)
	}

	cols := tableColumns(t, filepath.Join(dir, "db.sqlite"), "clicks2")

	if strings.Join(cols, ",") != "_seq_id,.a" {
		t.Fatalf("only selected columns must be imported, got %v", cols)
	}

	// "Save as report" in the dbcon console saves a private report, members can view it, others can not.
	savePost := func(c *http.Client, name string) (int, string) {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/c/1/db/save-report", //nolint:errcheck // Test helper, a failure shows up in the assertions.
			strings.NewReader(`{"name":"`+name+`","statement":"-- Clicks\nselect \".a\" from clicks"}`))
		req.Header.Set("Content-Type", "application/json")

		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}

		defer resp.Body.Close() //nolint:errcheck // Best effort cleanup.

		b, _ := io.ReadAll(resp.Body) //nolint:errcheck // Test helper, a failure shows up in the assertions.

		return resp.StatusCode, string(b)
	}

	if code, body := savePost(alice, "console-1"); code != 200 || !strings.Contains(body, "/c/1/reports/console-1.html") {
		t.Fatalf("save report: %d %s", code, body)
	}

	if code, _ := savePost(alice, "../evil"); code != 400 {
		t.Fatalf("bad report name: %d", code)
	}

	vr, err := alice.Get(srv.URL + "/c/1/reports/console-1.html")
	if err != nil {
		t.Fatal(err)
	}

	vb, _ := io.ReadAll(vr.Body) //nolint:errcheck // Test helper, a failure shows up in the assertions.
	vr.Body.Close()              //nolint:errcheck // Best effort cleanup.

	if vr.StatusCode != http.StatusOK || !strings.Contains(string(vb), "isPortableReport = true") || !strings.HasPrefix(vr.Header.Get("Content-Security-Policy"), "sandbox") {
		t.Fatalf("view report: %d csp=%q", vr.StatusCode, vr.Header.Get("Content-Security-Policy"))
	}

	if code, _ := get(bob, "/c/1/reports/console-1.html"); code != 404 {
		t.Fatalf("non-member must not view reports: %d", code)
	}

	// Tokens page issues a token once.
	if code, body := post(alice, "/tokens", url.Values{"name": {"laptop"}, "scope": {"read"}}); code != 200 || !strings.Contains(body, "mc_") ||
		!strings.Contains(body, "--transport http metacon "+srv.URL+"/mcp ") || !strings.Contains(body, "claude mcp remove metacon") {
		t.Fatalf("token page must show add and remove commands with the real scheme: %d %.600s", code, body)
	}

	// Only the owner deletes.
	post(alice, "/c/1/members", url.Values{"login": {"bob"}})

	if code, _ := post(bob, "/c/1/delete", url.Values{}); code != 403 {
		t.Fatalf("member delete: %d", code)
	}

	if code, _ := post(alice, "/c/1/delete", url.Values{}); code != 200 {
		t.Fatalf("owner delete: %d", code)
	}

	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("case dir must be removed")
	}
}

type fakeSource struct{}

func (fakeSource) Name() string        { return "fake" }
func (fakeSource) Description() string { return "Writes sample JSONL logs." }
func (fakeSource) Docs() string        { return "# fake\nSample source." }
func (fakeSource) Preset() string      { return "" }
func (fakeSource) Params() []metacon.Param {
	return []metacon.Param{
		{Name: "app_token", Label: "App token", Required: true, Multiline: true},
		{Name: "until", Label: "Until", Type: "datetime"},
	}
}

func (fakeSource) Fetch(_ context.Context, c metacon.Case, _ metacon.User, params map[string]string, p metacon.Progress) error {
	p.Message("writing")

	var b strings.Builder
	for i := range 20 {
		b.WriteString(`{"os_name":"` + []string{"android", "ios"}[i%2] + `","app_token":"` + params["app_token"] + `","n":` + string(rune('0'+i%10)) + "}\n")
	}

	return os.WriteFile(filepath.Join(c.Dir, "bagger.jsonl"), []byte(b.String()), 0o600)
}

type bearer struct{ tok string }

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.tok)

	return http.DefaultTransport.RoundTrip(r)
}

// TestMCP drives the end-to-end analysis flow through MCP: fetch, import, schema, query, index.
func TestMCP(t *testing.T) { //nolint:gocognit,gocyclo,cyclop,maintidx // Sequential end-to-end scenario.
	app, err := metacon.New(metacon.Config{Root: t.TempDir(), HTTP: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}

	app.RegisterSource(fakeSource{})

	h, _ := metacon.HashPassword("pw")                        //nolint:errcheck // Test helper, a failure shows up in the assertions.
	_ = app.Store().CreateUser("carol", h, false)             //nolint:errcheck // Test helper, a failure shows up in the assertions.
	u, _ := app.Store().UserByLogin("carol")                  //nolint:errcheck // Test helper, a failure shows up in the assertions.
	wtok, _ := app.Store().CreateToken(u.ID, "w", "write", 0) //nolint:errcheck // Test helper, a failure shows up in the assertions.
	rtok, _ := app.Store().CreateToken(u.ID, "r", "read", 0)  //nolint:errcheck // Test helper, a failure shows up in the assertions.

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	go func() { _ = app.Run(ctx) }() //nolint:errcheck // Test helper, a failure shows up in the assertions.

	srv := httptest.NewServer(app.Handler())
	defer srv.Close()

	connect := func(tok string) (*mcp.ClientSession, error) {
		c := mcp.NewClient(&mcp.Implementation{Name: "test"}, nil)

		return c.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: srv.URL + "/mcp", HTTPClient: &http.Client{Transport: bearer{tok}}}, nil)
	}

	if _, err := connect("mc_bad"); err == nil {
		t.Fatal("bad token must be rejected")
	}

	call := func(s *mcp.ClientSession, name string, args map[string]any) (map[string]any, error) {
		res, err := s.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
		if err != nil {
			return nil, err
		}

		txt := res.Content[0].(*mcp.TextContent).Text //nolint:errcheck // Test helper, a failure shows up in the assertions.
		if res.IsError {
			return nil, errors.New(txt)
		}

		var m map[string]any

		return m, json.Unmarshal([]byte(txt), &m)
	}

	wait := func(s *mcp.ClientSession, out map[string]any) {
		t.Helper()

		st, err := call(s, "job_status", map[string]any{"job_id": out["job_id"], "wait_seconds": 20})
		if err != nil || st["status"] != "done" {
			t.Fatalf("job: %v %v", st, err)
		}
	}

	w, err := connect(wtok)
	if err != nil {
		t.Fatal(err)
	}

	defer w.Close() //nolint:errcheck // Best effort cleanup.

	r, err := connect(rtok)
	if err != nil {
		t.Fatal(err)
	}

	defer r.Close() //nolint:errcheck // Best effort cleanup.

	tools, _ := w.ListTools(ctx, nil) //nolint:errcheck // Test helper, a failure shows up in the assertions.

	var hasFetch bool

	for _, tl := range tools.Tools {
		hasFetch = hasFetch || tl.Name == "fetch_fake"
	}

	if !hasFetch {
		t.Fatal("fetch_fake tool is not registered")
	}

	if _, err := call(r, "create_case", map[string]any{"name": "ES-1"}); err == nil {
		t.Fatal("read token must not create cases")
	}

	if _, err := call(w, "create_case", map[string]any{"name": "ES-1"}); err != nil {
		t.Fatal(err)
	}

	if _, err := call(w, "fetch_fake", map[string]any{"case": "ES-1", "until": "yesterday", "app_token": "123456"}); err == nil {
		t.Fatal("bad datetime must be rejected")
	}

	out, err := call(w, "fetch_fake", map[string]any{"case": "ES-1", "app_token": "123456", "until": "2026-12-03T14:10:00Z"})
	if err != nil {
		t.Fatal(err)
	}

	wait(w, out)

	insp, err := call(r, "inspect_file", map[string]any{"case": "ES-1", "file": "bagger.jsonl"})
	if err != nil || !strings.Contains(fmt.Sprint(insp), ".os_name") {
		t.Fatalf("inspect: %v %v", insp, err)
	}

	if out, err = call(w, "start_import", map[string]any{"case": "ES-1", "files": []string{"bagger.jsonl"}, "table": "bagger", "keys": []string{".os_name"}}); err != nil {
		t.Fatal(err)
	}

	wait(w, out)

	sch, err := call(r, "describe_schema", map[string]any{"case": "ES-1"})
	if err != nil || !strings.Contains(fmt.Sprint(sch), "os_name") {
		t.Fatalf("schema: %v %v", sch, err)
	}

	q, err := call(r, "query", map[string]any{"case": "ES-1", "sql": `select ".os_name", count(*) c from bagger group by 1 order by 1`})
	if err != nil || fmt.Sprint(q["rows"]) != "[[android 10] [ios 10]]" {
		t.Fatalf("query: %v %v\nschema: %v", q, err, sch)
	}

	if _, err := call(r, "query", map[string]any{"case": "ES-1", "sql": "drop table bagger"}); err == nil {
		t.Fatal("read-only DB must reject writes")
	}

	if out, err = call(w, "create_index", map[string]any{"case": "ES-1", "table": "bagger", "columns": []string{".os_name"}}); err != nil {
		t.Fatal(err)
	}

	wait(w, out)

	if _, err := call(w, "create_index", map[string]any{"case": "ES-1", "table": "bagger", "columns": []string{"nope"}}); err == nil {
		t.Fatal("unknown column must be rejected")
	}

	ex, err := call(r, "explain", map[string]any{"case": "ES-1", "sql": "select * from bagger where \".os_name\"='ios'"})
	if err != nil || !strings.Contains(fmt.Sprint(ex), "idx_bagger__os_name") {
		t.Fatalf("explain must use the index: %v %v", ex, err)
	}

	rep, err := call(w, "create_report", map[string]any{
		"case": "ES-1", "name": "by-os", "title": "By OS",
		"queries": []map[string]any{{"title": "Clicks", "sql": `select ".os_name" os, count(*) c from bagger group by 1`}},
	})
	if err != nil || rep["file"] != "by-os.html" {
		t.Fatalf("create_report: %v %v", rep, err)
	}

	link, err := call(w, "console_link", map[string]any{"case": "ES-1", "sql": "-- plot:pie\nSELECT 1, 'a'"})
	if err != nil {
		t.Fatal(err)
	}

	p := fmt.Sprint(link["path"])
	if u := fmt.Sprint(link["url"]); u != srv.URL+p {
		t.Fatalf("console_link must return the full url, got %q want %q", u, srv.URL+p)
	}

	_, form, found := strings.Cut(p, "/db/?form=")
	if !strings.HasPrefix(p, "/c/") || !found {
		t.Fatalf("console_link: %v", link)
	}

	raw, _ := url.QueryUnescape(form) //nolint:errcheck // Test helper, a failure shows up in the assertions.

	if qr, err := dbcon.DecodeForm(raw); err != nil || qr.Statement != "-- plot:pie\nSELECT 1, 'a'" {
		t.Fatalf("console_link form: %v %q", err, qr.Statement)
	}

	shared, err := call(w, "share_report", map[string]any{"case": "ES-1", "file": "by-os.html"})
	if err != nil {
		t.Fatal(err)
	}

	pub, err := http.Get(srv.URL + fmt.Sprint(shared["path"]))
	if err != nil {
		t.Fatal(err)
	}

	body, _ := io.ReadAll(pub.Body) //nolint:errcheck // Test helper, a failure shows up in the assertions.
	pub.Body.Close()                //nolint:errcheck // Best effort cleanup.

	if pub.StatusCode != http.StatusOK || !strings.Contains(string(body), `"values":[["android","10"],["ios","10"]]`) {
		t.Fatalf("shared report: %d %s", pub.StatusCode, body)
	}

	if _, err := call(w, "drop_index", map[string]any{"case": "ES-1", "name": "idx_bagger__os_name"}); err != nil {
		t.Fatal(err)
	}

	idx, _ := call(r, "list_indexes", map[string]any{"case": "ES-1"}) //nolint:errcheck // Test helper, a failure shows up in the assertions.
	if fmt.Sprint(idx["indexes"]) != "<nil>" && fmt.Sprint(idx["indexes"]) != "[]" {
		t.Fatalf("index must be dropped: %v", idx)
	}
}

// TestUsers covers the bootstrap admin and user management from the admin page.
func TestUsers(t *testing.T) { //nolint:gocognit,gocyclo,cyclop,maintidx // Sequential end-to-end scenario.
	homes := t.TempDir()

	root := t.TempDir()

	st, err := metacon.OpenStore(root + "/meta.sqlite")
	if err != nil {
		t.Fatal(err)
	}

	if err := st.SetSetting("home_default", homes+"/{login}/logs"); err != nil {
		t.Fatal(err)
	}

	_ = st.Close() //nolint:errcheck // Test helper.

	app, err := metacon.New(metacon.Config{Root: root, HTTP: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(app.Handler())
	defer srv.Close()

	csrfRe := regexp.MustCompile(`name="csrf" value="([^"]+)"`)

	type web struct{ c *http.Client }

	newWeb := func() web {
		jar, _ := cookiejar.New(nil) //nolint:errcheck // Test helper, a failure shows up in the assertions.

		return web{&http.Client{Jar: jar}}
	}

	get := func(w web, p string) (int, string) {
		r, err := w.c.Get(srv.URL + p)
		if err != nil {
			t.Fatal(err)
		}

		defer r.Body.Close() //nolint:errcheck // Best effort cleanup.

		b, _ := io.ReadAll(r.Body) //nolint:errcheck // Test helper, a failure shows up in the assertions.

		return r.StatusCode, string(b)
	}

	post := func(w web, p string, v url.Values) (int, string) {
		_, page := get(w, "/")
		if m := csrfRe.FindStringSubmatch(page); m != nil {
			v.Set("csrf", m[1])
		}

		r, err := w.c.PostForm(srv.URL+p, v)
		if err != nil {
			t.Fatal(err)
		}

		defer r.Body.Close() //nolint:errcheck // Best effort cleanup.

		b, _ := io.ReadAll(r.Body) //nolint:errcheck // Test helper, a failure shows up in the assertions.

		return r.StatusCode, string(b)
	}

	// First start: login redirects to the setup page, which needs the token and works once.
	setup := func(tok, pw string) int {
		r, err := newWeb().c.PostForm(srv.URL+"/finish-setup/", url.Values{"token": {tok}, "password": {pw}, "password2": {pw}})
		if err != nil {
			t.Fatal(err)
		}

		_ = r.Body.Close() //nolint:errcheck // Test helper.

		return r.StatusCode
	}

	if code, body := get(newWeb(), "/login"); code != 200 || !strings.Contains(body, "Finish setup") {
		t.Fatal("login must lead to setup on empty state", code)
	}

	if code := setup("wrong", "adminpass1"); code != http.StatusForbidden {
		t.Fatal("setup must need the token", code)
	}

	if code := setup(app.SetupToken(), "adminpass1"); code != 200 {
		t.Fatal("setup must succeed", code)
	}

	if code := setup(app.SetupToken(), "other-pass1"); code != http.StatusForbidden {
		t.Fatal("setup must be closed once finished", code)
	}

	if _, body := get(newWeb(), "/finish-setup/"); !strings.Contains(body, "Setup is finished") {
		t.Fatal("setup page must say it is finished")
	}

	loggedIn := func(w web) bool {
		_, body := get(w, "/")

		return strings.Contains(body, "<h1>Cases</h1>")
	}

	login := func(w web, l, p string) bool {
		post(w, "/login", url.Values{"login": {l}, "password": {p}})

		return loggedIn(w)
	}

	adm := newWeb()
	if !login(adm, "admin", "adminpass1") {
		t.Fatal("admin must log in")
	}

	// Add a user, only admins can.
	if code, _ := post(adm, "/admin/users", url.Values{"login": {"bob"}, "password": {"bobpass12"}}); code != 200 {
		t.Fatalf("add user: %d", code)
	}

	if code, _ := post(adm, "/admin/users", url.Values{"login": {"../x"}, "password": {"bobpass12"}}); code != 400 {
		t.Fatalf("bad login must be rejected: %d", code)
	}

	bob := newWeb()
	if !login(bob, "bob", "bobpass12") {
		t.Fatal("new user must log in")
	}

	if code, _ := get(bob, "/admin"); code != 403 {
		t.Fatalf("non-admin on admin page: %d", code)
	}

	if code, _ := post(bob, "/admin/users", url.Values{"login": {"eve"}, "password": {"evepass123"}}); code != 403 {
		t.Fatalf("non-admin add user: %d", code)
	}

	bobU, _ := app.Store().UserByLogin("bob") //nolint:errcheck // Test helper, a failure shows up in the assertions.
	id := strconv.FormatInt(bobU.ID, 10)

	// Disabled users lose their session and can not log in again.
	post(adm, "/admin/users/"+id+"/disabled", url.Values{"disabled": {"1"}})

	if loggedIn(bob) {
		t.Fatal("disabled user session must stop working")
	}

	if login(newWeb(), "bob", "bobpass12") {
		t.Fatal("disabled user must not log in")
	}

	post(adm, "/admin/users/"+id+"/disabled", url.Values{"disabled": {"0"}})

	if !login(newWeb(), "bob", "bobpass12") {
		t.Fatal("enabled user must log in again")
	}

	// Password reset.
	post(adm, "/admin/users/"+id+"/password", url.Values{"password": {"newpass123"}})

	if login(newWeb(), "bob", "bobpass12") || !login(newWeb(), "bob", "newpass123") {
		t.Fatal("password must be replaced")
	}

	// Guards: no self disable/remove, owners of cases can not be removed.
	admU, _ := app.Store().UserByLogin("admin") //nolint:errcheck // Test helper, a failure shows up in the assertions.
	aid := strconv.FormatInt(admU.ID, 10)

	if code, _ := post(adm, "/admin/users/"+aid+"/disabled", url.Values{"disabled": {"1"}}); code != 400 {
		t.Fatalf("self disable: %d", code)
	}

	if code, _ := post(adm, "/admin/users/"+aid+"/delete", url.Values{}); code != 400 {
		t.Fatalf("self delete: %d", code)
	}

	b2 := newWeb()
	login(b2, "bob", "newpass123")
	post(b2, "/cases", url.Values{"name": {"c1"}})

	if code, _ := post(adm, "/admin/users/"+id+"/delete", url.Values{}); code != 400 {
		t.Fatalf("user with cases must not be removed: %d", code)
	}

	post(b2, "/c/1/delete", url.Values{})

	if code, _ := post(adm, "/admin/users/"+id+"/delete", url.Values{}); code != 200 {
		t.Fatalf("remove user: %d", code)
	}

	if login(newWeb(), "bob", "newpass123") {
		t.Fatal("removed user must not log in")
	}

	// Invite links: the new user picks login and password, a link works once.
	linkRe := regexp.MustCompile(`<pre>(http[^<]*/invite/[^<]+)</pre>`)

	newInvite := func(admin bool) string {
		v := url.Values{"days": {"7"}}
		if admin {
			v.Set("admin", "1")
		}

		code, body := post(adm, "/admin/invites", v)

		m := linkRe.FindStringSubmatch(body)
		if code != 200 || m == nil {
			t.Fatalf("create invite: %d %s", code, body)
		}

		return strings.TrimPrefix(m[1], srv.URL)
	}

	link := newInvite(false)

	if code, _ := get(newWeb(), "/invite/nope"); code != 404 {
		t.Fatalf("unknown invite: %d", code)
	}

	guest := newWeb()
	if code, body := get(guest, link); code != 200 || !strings.Contains(body, "Sign up") {
		t.Fatalf("invite page: %d", code)
	}

	signup := func(w web, l, login, pw, pw2 string) bool {
		r, err := w.c.PostForm(srv.URL+l, url.Values{"login": {login}, "password": {pw}, "password2": {pw2}})
		if err != nil {
			t.Fatal(err)
		}

		_ = r.Body.Close() //nolint:errcheck // Best effort cleanup.

		return loggedIn(w)
	}

	if signup(guest, link, "dave", "davepass1", "different1") || signup(guest, link, "x/y", "davepass1", "davepass1") || signup(guest, link, "dave", "short", "short") {
		t.Fatal("bad sign-ups must be rejected")
	}

	if signup(guest, link, "admin", "davepass1", "davepass1") {
		t.Fatal("taken login must be rejected")
	}

	if !signup(guest, link, "dave", "davepass1", "davepass1") {
		t.Fatal("sign-up with a valid invite must log in")
	}

	if code, _ := post(guest, "/admin/invites", url.Values{}); code != 403 {
		t.Fatalf("non-admin invite: %d", code)
	}

	if signup(newWeb(), link, "erin", "erinpass1", "erinpass1") {
		t.Fatal("invite must work once")
	}

	if dave, _ := app.Store().UserByLogin("dave"); dave.IsAdmin { //nolint:errcheck // Test helper, a failure shows up in the assertions.
		t.Fatal("invite was not for an admin")
	}

	if !login(newWeb(), "dave", "davepass1") {
		t.Fatal("invited user must log in with the chosen password")
	}

	// A user may choose where the cases live: inside the allowed root, writable, not shared with others.
	signupHome := func(l, login, home string) bool {
		w := newWeb()

		r, err := w.c.PostForm(srv.URL+l, url.Values{"login": {login}, "password": {"gwenpass1"}, "password2": {"gwenpass1"}, "home": {home}})
		if err != nil {
			t.Fatal(err)
		}

		_ = r.Body.Close() //nolint:errcheck // Best effort cleanup.

		return loggedIn(w)
	}

	hl := newInvite(false)

	if _, body := get(newWeb(), hl+"?login=gwen"); !strings.Contains(body, `value="`+homes+`/gwen/logs"`) {
		t.Fatalf("home must be prefilled from the login: %s", body)
	}

	for _, bad := range []string{"relative/dir", "/etc/metacon", homes + "/../x/y", homes} {
		if signupHome(hl, "gwen", bad) {
			t.Fatalf("home %q must be rejected", bad)
		}
	}

	gwenHome := homes + "/gwen/logs"
	if !signupHome(hl, "gwen", gwenHome) {
		t.Fatal("sign-up with a valid home")
	}

	if signupHome(newInvite(false), "gus", gwenHome+"/sub") {
		t.Fatal("home inside another home must be rejected")
	}

	if _, err := os.Stat(gwenHome + "/sub"); err == nil {
		t.Fatal("a rejected home must not be created")
	}

	gwen := newWeb()
	if !login(gwen, "gwen", "gwenpass1") {
		t.Fatal("gwen must log in")
	}

	if code, _ := post(gwen, "/cases", url.Values{"name": {"mine"}}); code != 200 {
		t.Fatalf("create case in own home: %d", code)
	}

	if st, err := os.Stat(filepath.Join(homes, "gwen", "logs", "mine")); err != nil || !st.IsDir() {
		t.Fatal("case dir must be in the user's home", err)
	}

	// Admin invites and revoked invites.
	if !signup(newWeb(), newInvite(true), "frank", "frankpass1", "frankpass1") {
		t.Fatal("admin invite sign-up")
	}

	if f, _ := app.Store().UserByLogin("frank"); !f.IsAdmin { //nolint:errcheck // Test helper, a failure shows up in the assertions.
		t.Fatal("invited admin must be admin")
	}

	revoked := newInvite(false)
	_, adminPage := get(adm, "/admin")

	ms := regexp.MustCompile(`/admin/invites/(\d+)/revoke`).FindAllStringSubmatch(adminPage, -1)
	if len(ms) == 0 {
		t.Fatal("pending invite must be listed")
	}

	post(adm, "/admin/invites/"+ms[len(ms)-1][1]+"/revoke", url.Values{}) // The newest one.

	if signup(newWeb(), revoked, "gina", "ginapass1", "ginapass1") {
		t.Fatal("revoked invite must not work")
	}
}

// TestPermissions checks that a new install keeps service files private, and that loose modes are reported.
func TestPermissions(t *testing.T) {
	root := filepath.Join(t.TempDir(), "root")

	app, err := metacon.New(metacon.Config{Root: root, HTTP: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}

	_ = app

	assertPrivate(t, root)

	// Loose modes are not changed, only reported.
	if err := os.Chmod(filepath.Join(root, "meta.sqlite"), 0o644); err != nil {
		t.Fatal(err)
	}

	var logs bytes.Buffer

	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)

	if _, err := metacon.New(metacon.Config{Root: root, HTTP: "127.0.0.1:0"}); err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(logs.String(), "WARNING") || !strings.Contains(logs.String(), "meta.sqlite") {
		t.Fatalf("loose mode must be reported: %q", logs.String())
	}

	if st, _ := os.Stat(filepath.Join(root, "meta.sqlite")); st.Mode().Perm() != 0o644 { //nolint:errcheck // Unreadable entries are skipped.
		t.Fatal("existing files must stay as they are")
	}
}

// assertPrivate checks that root and everything directly in it is accessible by the owner only.
func assertPrivate(t *testing.T, root string) {
	t.Helper()

	entries, _ := os.ReadDir(root) //nolint:errcheck // Unreadable entries are skipped.
	if len(entries) < 3 {          // meta.sqlite, queue.sqlite at least.
		t.Fatalf("unexpected root content: %v", entries)
	}

	paths := make([]string, 0, 1+len(entries))
	paths = append(paths, root)

	for _, e := range entries {
		paths = append(paths, filepath.Join(root, e.Name()))
	}

	for _, p := range paths {
		if st, err := os.Stat(p); err != nil || st.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s must be private to the owner: %v %v", p, st.Mode().Perm(), err)
		}
	}
}

// tableColumns lists column names of a table in a SQLite file.
func tableColumns(t *testing.T, path, table string) []string {
	t.Helper()

	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}

	defer db.Close() //nolint:errcheck

	rows, err := db.QueryContext(t.Context(), `SELECT name FROM pragma_table_info('`+table+`')`)
	if err != nil {
		t.Fatal(err)
	}

	defer rows.Close() //nolint:errcheck

	var cols []string

	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}

		cols = append(cols, n)
	}

	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}

	return cols
}
