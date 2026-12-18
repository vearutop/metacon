package metacon

import (
	"crypto/subtle"
	"errors"
	"log"
	"net/http"
	"strings"
)

var errSetupDone = errors.New("setup is finished")

// adminLogin is the login of the admin created by the setup page.
const adminLogin = "admin"

// SetupToken is the secret of the /finish-setup/ link printed on start, empty if there were users on start or Config.NoSetupToken is set.
// The token keeps whoever reaches the port first from becoming the admin.
func (a *App) SetupToken() string { return a.setupToken }

func (a *App) logSetupLink() {
	if !a.setupOpen() {
		return
	}

	base := a.publicURL()
	if base == "" {
		base = "http://<host>"
		if a.cfg.HTTP != "" && !isUnix(a.cfg.HTTP) {
			base = "http://" + a.cfg.HTTP
		}
	}

	q := "?token=" + a.setupToken
	if a.cfg.NoSetupToken {
		q = ""
	}

	log.Printf("no users yet, open %s/finish-setup/%s to set the admin password", base, q)
}

func (a *App) setupOpen() bool {
	n, err := a.store.CountUsers()

	return err == nil && n == 0
}

func (a *App) setupPage(w http.ResponseWriter, r *http.Request) {
	a.render(w, r, "setup.html", nil, page{"Open": a.setupOpen(), "Token": r.URL.Query().Get("token"), keyError: r.URL.Query().Get("e")})
}

func (a *App) setupPost(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")

	ip := clientIP(r)
	if a.loginL.blocked(ip) {
		http.Error(w, "too many attempts", http.StatusTooManyRequests)

		return
	}

	tok := r.FormValue("token")

	if !a.setupOpen() {
		http.Error(w, errSetupDone.Error(), http.StatusForbidden)

		return
	}

	if !a.cfg.NoSetupToken && subtle.ConstantTimeCompare([]byte(tok), []byte(a.setupToken)) != 1 {
		a.loginL.fail(ip)
		http.Error(w, "bad setup token, use the link printed by metacon on start", http.StatusForbidden)

		return
	}

	pw := r.FormValue("password")
	if msg := signupProblem(adminLogin, pw, r.FormValue("password2")); msg != "" {
		http.Redirect(w, r, "/finish-setup/?token="+tok+"&e="+strings.ReplaceAll(msg, " ", "+"), http.StatusSeeOther)

		return
	}

	h, err := HashPassword(pw)
	if err != nil {
		fail(w, err)

		return
	}

	switch err := a.store.CreateFirstAdmin(adminLogin, h); {
	case errors.Is(err, errSetupDone):
		http.Error(w, err.Error(), http.StatusForbidden)

		return
	case err != nil:
		fail(w, err)

		return
	}

	http.Redirect(w, r, "/finish-setup/", http.StatusSeeOther)
}
