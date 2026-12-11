package metacon

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strconv"
	"strings"
)

const minPasswordLen = 8

// EnsureAdmin creates the initial admin if there are no users yet, the password comes from the callback.
// It returns true if the admin was created.
func (a *App) EnsureAdmin(password func() (string, error)) (bool, error) {
	n, err := a.store.CountUsers()
	if err != nil || n > 0 {
		return false, err
	}

	pw, err := password()
	if err != nil {
		return false, err
	}

	if len(pw) < minPasswordLen {
		return false, fmt.Errorf("password must have at least %d characters", minPasswordLen)
	}

	h, err := HashPassword(pw)
	if err != nil {
		return false, err
	}

	return true, a.store.CreateUser("admin", h, true)
}

// RandomPassword makes a random password for non-interactive bootstrap.
func RandomPassword() string {
	const chars = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"

	b := make([]byte, 20)
	for i := range b {
		n, _ := rand.Int(rand.Reader, big.NewInt(int64(len(chars)))) //nolint:errcheck // Best effort, the result is optional here.
		b[i] = chars[n.Int64()]
	}

	return string(b)
}

// adminForm is form restricted to admins.
func (a *App) adminForm(h userHandler) http.HandlerFunc {
	return a.form(func(w http.ResponseWriter, r *http.Request, u User) {
		if !u.IsAdmin {
			http.Error(w, "admin only", http.StatusForbidden)

			return
		}

		h(w, r, u)
	})
}

func (a *App) adminAddUser(w http.ResponseWriter, r *http.Request, _ User) {
	login, pw := strings.TrimSpace(r.FormValue("login")), r.FormValue("password")

	if !nameRe.MatchString(login) { // The login is a dir name in the home pattern.
		fail(w, errors.New("login must match "+nameRe.String()))

		return
	}

	if len(pw) < minPasswordLen {
		fail(w, fmt.Errorf("password must have at least %d characters", minPasswordLen))

		return
	}

	h, err := HashPassword(pw)
	if err == nil {
		err = a.store.CreateUser(login, h, r.FormValue("admin") != "")
	}

	if err != nil {
		fail(w, fmt.Errorf("create user (login taken?): %w", err))

		return
	}

	http.Redirect(w, r, "/admin", http.StatusSeeOther)
}

// targetUser loads the user from the path.
func (a *App) targetUser(w http.ResponseWriter, r *http.Request) (User, bool) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64) //nolint:errcheck // Malformed number is 0, handled as missing.

	t, err := a.store.UserByID(id)
	if err != nil {
		http.NotFound(w, r)
	}

	return t, err == nil
}

// lastAdmin tells if the user is the only enabled admin.
func (a *App) lastAdmin(t User) bool {
	n, _ := a.store.EnabledAdmins() //nolint:errcheck // Best effort, the result is optional here.

	return t.IsAdmin && !t.Disabled && n <= 1
}

func (a *App) adminSetDisabled(w http.ResponseWriter, r *http.Request, u User) {
	t, ok := a.targetUser(w, r)
	if !ok {
		return
	}

	disable := r.FormValue("disabled") == "1"

	if disable && (t.ID == u.ID || a.lastAdmin(t)) {
		fail(w, errors.New("you can not disable yourself or the last admin"))

		return
	}

	if err := a.store.SetUserDisabled(t.ID, disable); err != nil {
		fail(w, err)

		return
	}

	http.Redirect(w, r, "/admin", http.StatusSeeOther)
}

func (a *App) adminSetPassword(w http.ResponseWriter, r *http.Request, _ User) {
	t, ok := a.targetUser(w, r)
	if !ok {
		return
	}

	if len(r.FormValue("password")) < minPasswordLen {
		fail(w, fmt.Errorf("password must have at least %d characters", minPasswordLen))

		return
	}

	h, err := HashPassword(r.FormValue("password"))
	if err == nil {
		err = a.store.SetPassword(t.ID, h)
	}

	if err != nil {
		fail(w, err)

		return
	}

	http.Redirect(w, r, "/admin", http.StatusSeeOther)
}

func (a *App) adminDeleteUser(w http.ResponseWriter, r *http.Request, u User) {
	t, ok := a.targetUser(w, r)
	if !ok {
		return
	}

	if t.ID == u.ID || a.lastAdmin(t) {
		fail(w, errors.New("you can not remove yourself or the last admin"))

		return
	}

	if n, _ := a.store.OwnedCases(t.ID); n > 0 { //nolint:errcheck // Best effort, the result is optional here.
		fail(w, fmt.Errorf("user owns %d case(s), delete them first (disabling the user keeps the data)", n))

		return
	}

	if err := a.store.DeleteUser(t.ID); err != nil {
		fail(w, err)

		return
	}

	http.Redirect(w, r, "/admin", http.StatusSeeOther)
}
