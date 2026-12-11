//nolint:errcheck // Test setup, failures show in assertions.
package metacon_test

import (
	"bytes"
	"context"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"testing"
	"time"

	"github.com/vearutop/metacon"
)

// Jobs that wait for a worker nobody provides must not stay queued forever, others are published again.
func TestRequeueAfterRestart(t *testing.T) {
	root := t.TempDir()

	app, err := metacon.New(metacon.Config{Root: root, HTTP: "127.0.0.1:0", Workers: 1})
	if err != nil {
		t.Fatal(err)
	}

	if err := app.Store().CreateUser("alice", "x", false); err != nil {
		t.Fatal(err)
	}

	u, _ := app.Store().UserByLogin("alice") //nolint:errcheck // Test helper, a failure shows up in the assertions.

	cid, err := app.Store().CreateCase("c", t.TempDir(), u.ID)
	if err != nil {
		t.Fatal(err)
	}

	orphan, err := app.Store().CreateJob(metacon.Job{CaseID: cid, UserID: u.ID, Kind: "fetch", Source: "gone", ParamsJSON: "{}"})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	go func() { _ = app.Run(ctx) }() //nolint:errcheck // Test helper, a failure shows up in the assertions.

	deadline := time.Now().Add(10 * time.Second)

	for {
		j, _ := app.Store().JobByID(orphan) //nolint:errcheck // Test helper, a failure shows up in the assertions.
		if j.Status == metacon.StatusFailed {
			return
		}

		if time.Now().After(deadline) {
			t.Fatalf("orphan job must fail, status %q", j.Status)
		}

		time.Sleep(50 * time.Millisecond)
	}
}

// A symlink planted in a case dir must not expose files outside of it.
func TestSymlinkDownload(t *testing.T) {
	root := t.TempDir()

	app, err := metacon.New(metacon.Config{Root: root, HTTP: "127.0.0.1:0", Workers: 1})
	if err != nil {
		t.Fatal(err)
	}

	h, _ := metacon.HashPassword("pw") //nolint:errcheck // Test helper, a failure shows up in the assertions.
	if err := app.Store().CreateUser("alice", h, false); err != nil {
		t.Fatal(err)
	}

	u, _ := app.Store().UserByLogin("alice") //nolint:errcheck // Test helper, a failure shows up in the assertions.
	dir := filepath.Join(t.TempDir(), "case")

	if err := os.MkdirAll(filepath.Join(dir, "reports"), 0o700); err != nil {
		t.Fatal(err)
	}

	cid, err := app.Store().CreateCase("c", dir, u.ID)
	if err != nil {
		t.Fatal(err)
	}

	secret := filepath.Join(t.TempDir(), "secret.txt")
	_ = os.WriteFile(secret, []byte("top secret"), 0o600)                   //nolint:errcheck // Test helper, a failure shows up in the assertions.
	_ = os.WriteFile(filepath.Join(dir, "ok.csv"), []byte("a\n1\n"), 0o600) //nolint:errcheck // Test helper, a failure shows up in the assertions.
	_ = os.Symlink(secret, filepath.Join(dir, "leak.csv"))                  //nolint:errcheck // Test helper, a failure shows up in the assertions.
	_ = os.Symlink(secret, filepath.Join(dir, "reports", "leak.html"))      //nolint:errcheck // Test helper, a failure shows up in the assertions.
	_ = os.Symlink("ok.csv", filepath.Join(dir, "alias.csv"))               //nolint:errcheck // Test helper, a failure shows up in the assertions.

	srv := httptest.NewServer(app.Handler())
	defer srv.Close()

	cl := login(t, srv.URL, "alice", "pw")

	for p, want := range map[string]int{
		"/c/1/files/ok.csv":      200,
		"/c/1/files/alias.csv":   200,
		"/c/1/files/leak.csv":    404,
		"/c/1/reports/leak.html": 404,
		"/c/1/files/case.sqlite": 404,
	} {
		if cid != 1 {
			t.Fatal("case id")
		}

		r, err := cl.Get(srv.URL + p)
		if err != nil {
			t.Fatal(err)
		}

		_ = r.Body.Close() //nolint:errcheck // Best effort cleanup.

		if r.StatusCode != want {
			t.Errorf("%s: got %d, want %d", p, r.StatusCode, want)
		}
	}
}

func login(t *testing.T, base, user, pass string) *http.Client {
	t.Helper()

	jar, _ := cookiejar.New(nil) //nolint:errcheck // Test helper, a failure shows up in the assertions.
	cl := &http.Client{Jar: jar}

	r, err := cl.PostForm(base+"/login", url.Values{"login": {user}, "password": {pass}})
	if err != nil {
		t.Fatal(err)
	}

	_ = r.Body.Close() //nolint:errcheck // Best effort cleanup.

	return cl
}

// A new case must not adopt a dir that already exists, deleting the case would delete the dir.
func TestCaseNeedsNewDir(t *testing.T) {
	root := t.TempDir()

	app, err := metacon.New(metacon.Config{Root: root, HTTP: "127.0.0.1:0", Workers: 1})
	if err != nil {
		t.Fatal(err)
	}

	h, _ := metacon.HashPassword("pw") //nolint:errcheck // Test helper, a failure shows up in the assertions.
	if err := app.Store().CreateUser("alice", h, false); err != nil {
		t.Fatal(err)
	}

	existing := filepath.Join(root, "users", "alice", "mine")
	if err := os.MkdirAll(existing, 0o700); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(app.Handler())
	defer srv.Close()

	cl := login(t, srv.URL, "alice", "pw")

	r, err := cl.PostForm(srv.URL+"/cases", url.Values{"name": {"mine"}, "csrf": {csrfOf(t, cl, srv.URL)}})
	if err != nil {
		t.Fatal(err)
	}

	_ = r.Body.Close() //nolint:errcheck // Best effort cleanup.

	if r.StatusCode != http.StatusBadRequest {
		t.Fatalf("existing dir must be refused, got %d", r.StatusCode)
	}

	// An upload without the csrf field is refused before any file is written.
	var buf bytes.Buffer

	mw := multipart.NewWriter(&buf)
	fw, _ := mw.CreateFormFile("file", "x.csv") //nolint:errcheck // Test helper, a failure shows up in the assertions.
	_, _ = fw.Write([]byte("a"))                //nolint:errcheck // Test helper, a failure shows up in the assertions.
	_ = mw.Close()                              //nolint:errcheck // Best effort cleanup.

	if _, err := app.Store().CreateCase("c", existing, 1); err != nil {
		t.Fatal(err)
	}

	r, err = cl.Post(srv.URL+"/c/1/upload", mw.FormDataContentType(), &buf)
	if err != nil {
		t.Fatal(err)
	}

	_ = r.Body.Close() //nolint:errcheck // Best effort cleanup.

	if _, err := os.Stat(filepath.Join(existing, "x.csv")); err == nil || r.StatusCode != http.StatusForbidden {
		t.Fatalf("upload without csrf must be refused, got %d", r.StatusCode)
	}
}

func csrfOf(t *testing.T, cl *http.Client, base string) string {
	t.Helper()

	r, err := cl.Get(base + "/")
	if err != nil {
		t.Fatal(err)
	}

	defer r.Body.Close() //nolint:errcheck

	b, _ := io.ReadAll(r.Body) //nolint:errcheck // Test helper, a failure shows up in the assertions.

	m := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindSubmatch(b)
	if m == nil {
		t.Fatal("no csrf token")
	}

	return string(m[1])
}

// Writes into a case dir replace a planted symlink instead of following it, and the stage upload needs an admin.
func TestSymlinkWrite(t *testing.T) { //nolint:cyclop // Sequential scenario.
	root := t.TempDir()

	app, err := metacon.New(metacon.Config{Root: root, HTTP: "127.0.0.1:0", Workers: 1})
	if err != nil {
		t.Fatal(err)
	}

	h, _ := metacon.HashPassword("pw")
	if err := app.Store().CreateUser("alice", h, false); err != nil {
		t.Fatal(err)
	}

	dir := filepath.Join(t.TempDir(), "case")
	if err := os.MkdirAll(filepath.Join(dir, "reports"), 0o700); err != nil {
		t.Fatal(err)
	}

	victim := filepath.Join(t.TempDir(), "victim.txt")
	_ = os.WriteFile(victim, []byte("keep"), 0o600)
	_ = os.Symlink(victim, filepath.Join(dir, "reports", "x.html"))

	if _, err := app.Store().CreateCase("c", dir, 1); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(app.Handler())
	defer srv.Close()

	cl := login(t, srv.URL, "alice", "pw")

	// Not an admin: the body is refused before it is read.
	var buf bytes.Buffer

	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("csrf", csrfOf(t, cl, srv.URL))
	_ = mw.Close()

	r, err := cl.Post(srv.URL+"/admin/update/stage", mw.FormDataContentType(), &buf)
	if err != nil {
		t.Fatal(err)
	}

	_ = r.Body.Close()

	if r.StatusCode != http.StatusForbidden {
		t.Fatalf("stage by a non-admin: got %d", r.StatusCode)
	}

	if err := metacon.WriteCaseFile(metacon.Case{Dir: dir}, "reports", "x.html", []byte("report")); err != nil {
		t.Fatal(err)
	}

	if b, _ := os.ReadFile(filepath.Join(dir, "reports", "x.html")); string(b) != "report" {
		t.Fatalf("report was not written in place of the link: %q", b)
	}

	if err := os.Symlink(t.TempDir(), filepath.Join(dir, "presets")); err != nil {
		t.Fatal(err)
	}

	if err := metacon.WriteCaseFile(metacon.Case{Dir: dir}, "presets", "p.yaml", []byte("x")); err == nil {
		t.Fatal("a dir symlink that leads out of the case dir must be refused")
	}

	if b, _ := os.ReadFile(victim); string(b) != "keep" {
		t.Fatalf("victim file was written through a symlink: %q", b)
	}
}
