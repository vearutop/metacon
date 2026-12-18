package metacon_test

import (
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"testing"

	"github.com/vearutop/metacon"
)

func TestSettingsPersist(t *testing.T) {
	root := t.TempDir()

	a, err := metacon.New(metacon.Config{Root: root, HTTP: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}

	if err := a.Store().SetSetting("workers", "3"); err != nil {
		t.Fatal(err)
	}

	if _, err := metacon.New(metacon.Config{Root: root, HTTP: "127.0.0.1:0"}); err != nil {
		t.Fatal(err)
	}

	if err := a.Store().SetSetting("workers", "x"); err != nil {
		t.Fatal(err)
	}

	if _, err := metacon.New(metacon.Config{Root: root, HTTP: "127.0.0.1:0"}); err == nil {
		t.Fatal("bad setting must fail startup")
	}
}

func TestSetupWithoutToken(t *testing.T) {
	a, err := metacon.New(metacon.Config{Root: t.TempDir(), HTTP: "127.0.0.1:0", NoSetupToken: true})
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(a.Handler())
	defer srv.Close()

	post := func() int {
		r, err := http.PostForm(srv.URL+"/finish-setup/", url.Values{"password": {"adminpass1"}, "password2": {"adminpass1"}})
		if err != nil {
			t.Fatal(err)
		}

		_ = r.Body.Close() //nolint:errcheck // Test helper.

		return r.StatusCode
	}

	if a.SetupToken() != "" || post() != http.StatusOK {
		t.Fatal("setup must work without a token")
	}

	if post() != http.StatusForbidden {
		t.Fatal("setup must be closed afterwards")
	}
}

func TestSettingsForm(t *testing.T) { //nolint:cyclop // Sequential scenario.
	a, err := metacon.New(metacon.Config{Root: t.TempDir(), HTTP: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}

	h, _ := metacon.HashPassword("adminpass1") //nolint:errcheck // Test helper.
	if err := a.Store().CreateUser("admin", h, true); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(a.Handler())
	defer srv.Close()

	jar, _ := cookiejar.New(nil) //nolint:errcheck // Test helper.
	c := &http.Client{Jar: jar}

	lr, err := c.PostForm(srv.URL+"/login", url.Values{"login": {"admin"}, "password": {"adminpass1"}})
	if err != nil {
		t.Fatal(err)
	}

	_ = lr.Body.Close() //nolint:errcheck // Test helper.

	save := func(v url.Values) int {
		r, err := c.Get(srv.URL + "/admin")
		if err != nil {
			t.Fatal(err)
		}

		b, _ := io.ReadAll(r.Body) //nolint:errcheck // Test helper.
		_ = r.Body.Close()         //nolint:errcheck // Test helper.

		v.Set("csrf", regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(string(b))[1])

		r, err = c.PostForm(srv.URL+"/admin/settings", v)
		if err != nil {
			t.Fatal(err)
		}

		_ = r.Body.Close() //nolint:errcheck // Test helper.

		return r.StatusCode
	}

	get := func(k string) string {
		m, _ := a.Store().Settings() //nolint:errcheck // Test helper.

		return m[k]
	}

	save(url.Values{"workers": {"4"}, "import_workers": {"6"}})
	save(url.Values{"workers": {"5"}}) // import_workers is absent: untouched.

	if get("workers") != "5" || get("import_workers") != "6" {
		t.Fatal("absent field must keep its value")
	}

	save(url.Values{"workers": {""}}) // Empty: back to default.

	if get("workers") != "" || get("import_workers") != "6" {
		t.Fatal("empty field must be reset")
	}

	if save(url.Values{"workers": {"x"}, "import_workers": {"7"}}) != http.StatusBadRequest || get("import_workers") != "6" {
		t.Fatal("bad value must reject the whole form")
	}
}
