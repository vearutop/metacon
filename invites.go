package metacon

import (
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"os/user"
	"strconv"
	"strings"
	"time"
)

const defaultInviteDays = 7

// Invite is a one-time sign-up link created by an admin, only the hash of its token is stored.
type Invite struct {
	ID        int64
	IsAdmin   bool
	CreatedBy string
	CreatedAt int64
	ExpiresAt int64
}

// CreateInvite makes an invite, the plain token is only returned here.
func (s *Store) CreateInvite(admin bool, createdBy int64, expires int64) (string, error) {
	tok := randToken()
	_, err := s.db.ExecContext(s.ctx, `INSERT INTO invites(token_hash, is_admin, created_by, created_at, expires_at) VALUES(?,?,?,?,?)`,
		hashToken(tok), admin, createdBy, now(), expires)

	return tok, err
}

// Invites lists invites that can still be used.
func (s *Store) Invites() (res []Invite, err error) {
	rows, err := s.db.QueryContext(s.ctx, `SELECT i.id, i.is_admin, u.login, i.created_at, i.expires_at FROM invites i JOIN users u ON u.id=i.created_by
WHERE i.used_at=0 AND i.revoked_at=0 AND i.expires_at>? ORDER BY i.id`, now())
	if err != nil {
		return nil, err
	}

	defer rows.Close() //nolint:errcheck

	for rows.Next() {
		var i Invite
		if err := rows.Scan(&i.ID, &i.IsAdmin, &i.CreatedBy, &i.CreatedAt, &i.ExpiresAt); err != nil {
			return nil, err
		}

		res = append(res, i)
	}

	return res, rows.Err()
}

// RevokeInvite makes an invite unusable.
func (s *Store) RevokeInvite(id int64) error {
	_, err := s.db.ExecContext(s.ctx, `UPDATE invites SET revoked_at=? WHERE id=? AND used_at=0 AND revoked_at=0`, now(), id)

	return err
}

// InviteValid tells if the token is a live invite.
func (s *Store) InviteValid(tok string) bool {
	var id int64

	return s.db.QueryRowContext(s.ctx, `SELECT id FROM invites WHERE token_hash=? AND used_at=0 AND revoked_at=0 AND expires_at>?`, hashToken(tok), now()).Scan(&id) == nil
}

// Signup creates the user and spends the invite in one transaction, a taken login leaves the invite usable.
func (s *Store) Signup(tok, login, hash, home string) (int64, error) {
	tx, err := s.db.BeginTx(s.ctx, nil)
	if err != nil {
		return 0, err
	}

	defer tx.Rollback() //nolint:errcheck

	var (
		inviteID int64
		admin    bool
	)

	err = tx.QueryRowContext(s.ctx, `SELECT id, is_admin FROM invites WHERE token_hash=? AND used_at=0 AND revoked_at=0 AND expires_at>?`, hashToken(tok), now()).
		Scan(&inviteID, &admin)
	if err != nil {
		return 0, nf(err)
	}

	res, err := tx.ExecContext(s.ctx, `INSERT INTO users(login, pass_hash, is_admin, created_at, home) VALUES(?,?,?,?,?)`, login, hash, admin, now(), home)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed: users.login") {
			return 0, errLoginTaken
		}

		return 0, err
	}

	uid, _ := res.LastInsertId() //nolint:errcheck // SQLite supports it.

	// The guard makes a concurrent use of the same invite fail.
	if r, err := tx.ExecContext(s.ctx, `UPDATE invites SET used_at=?, used_by=? WHERE id=? AND used_at=0`, now(), uid, inviteID); err != nil {
		return 0, err
	} else if n, _ := r.RowsAffected(); n != 1 { //nolint:errcheck // SQLite supports it.
		return 0, ErrNotFound
	}

	return uid, tx.Commit()
}

var errLoginTaken = errors.New("this login is taken, choose another one")

func (a *App) adminPage(w http.ResponseWriter, r *http.Request, u User, extra page) {
	usage, _ := a.store.Usage(0)    //nolint:errcheck // Best effort, the result is optional here.
	cases, _ := a.store.Cases(0)    //nolint:errcheck // Best effort, the result is optional here.
	invites, _ := a.store.Invites() //nolint:errcheck // Best effort, the result is optional here.

	data := page{"Usage": usage, keyCases: cases, "Invites": invites, "InviteDays": defaultInviteDays, "Settings": a.settingRows()}
	maps.Copy(data, a.updateInfo())
	maps.Copy(data, extra)

	a.render(w, r, "admin.html", &u, data)
}

func (a *App) adminCreateInvite(w http.ResponseWriter, r *http.Request, u User) {
	days, _ := strconv.Atoi(r.FormValue("days")) //nolint:errcheck // Malformed number is 0, handled as missing.
	if days <= 0 || days > 90 {
		days = defaultInviteDays
	}

	tok, err := a.store.CreateInvite(r.FormValue("admin") != "", u.ID, time.Now().AddDate(0, 0, days).Unix())
	if err != nil {
		fail(w, err)

		return
	}

	a.adminPage(w, r, u, page{"NewInvite": a.baseURL(r) + "/invite/" + tok})
}

func (a *App) adminRevokeInvite(w http.ResponseWriter, r *http.Request, _ User) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64) //nolint:errcheck // Malformed number is 0, handled as missing.
	_ = a.store.RevokeInvite(id)                         //nolint:errcheck // Revoking a missing invite is a no-op.

	http.Redirect(w, r, "/admin", http.StatusSeeOther)
}

func (a *App) invitePage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer") // The token is in the URL.

	if !a.store.InviteValid(r.PathValue("token")) {
		http.Error(w, "this invitation link is invalid, used or expired, ask an admin for a new one", http.StatusNotFound)

		return
	}

	q := r.URL.Query()
	data := page{keyError: q.Get("e"), "Login": q.Get("login")}

	if a.cfg.homeEnabled() {
		osUser := "the metacon user"
		if cu, err := user.Current(); err == nil {
			osUser = cu.Username
		}

		home := q.Get("home")
		if home == "" && a.cfg.homeDefault != "" {
			home = a.cfg.expand(a.cfg.homeDefault, q.Get("login"))
		}

		data["HomeEnabled"], data["Home"], data["HomeTpl"], data["OSUser"] = true, home, a.cfg.expand(a.cfg.homeDefault, "{login}"), osUser
	}

	a.render(w, r, "invite.html", nil, data)
}

// signupProblem describes what is wrong with the sign-up credentials, empty if all is fine.
func signupProblem(login, pw, pw2 string) string {
	switch {
	case !nameRe.MatchString(login): // The login is a dir name in the home pattern.
		return "login must be letters, digits, dot, dash or underscore"
	case len(pw) < minPasswordLen:
		return fmt.Sprintf("password must have at least %d characters", minPasswordLen)
	case pw != pw2:
		return "passwords do not match"
	}

	return ""
}

// signupHome validates the chosen home dir, it is ignored unless homes are enabled.
func (a *App) signupHome(home string) (string, error) {
	if home == "" || !a.cfg.homeEnabled() {
		return "", nil
	}

	return a.checkHome(home)
}

func (a *App) invitePost(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")

	ip := clientIP(r)
	if a.loginL.blocked(ip) {
		http.Error(w, "too many attempts", http.StatusTooManyRequests)

		return
	}

	tok, login, pw := r.PathValue("token"), strings.TrimSpace(r.FormValue("login")), r.FormValue("password")
	home := strings.TrimSpace(r.FormValue("home"))

	if !a.store.InviteValid(tok) { // Before any work: no dirs are created and no passwords hashed for a bad token.
		a.loginL.fail(ip)
		http.Error(w, "this invitation link is invalid, used or expired, ask an admin for a new one", http.StatusNotFound)

		return
	}

	retry := func(msg string) {
		http.Redirect(w, r, "/invite/"+tok+"?"+url.Values{"login": {login}, "home": {home}, "e": {msg}}.Encode(), http.StatusSeeOther)
	}

	if msg := signupProblem(login, pw, r.FormValue("password2")); msg != "" {
		retry(msg)

		return
	}

	home, err := a.signupHome(home)
	if err != nil {
		retry(err.Error())

		return
	}

	h, err := HashPassword(pw)
	if err != nil {
		fail(w, err)

		return
	}

	uid, err := a.store.Signup(tok, login, h, home)

	switch {
	case errors.Is(err, errLoginTaken):
		retry(err.Error())

		return
	case err != nil:
		a.loginL.fail(ip) // Guessing tokens is limited like guessing passwords.
		http.Error(w, "this invitation link is invalid, used or expired, ask an admin for a new one", http.StatusNotFound)

		return
	}

	a.setSession(w, r, uid)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}
