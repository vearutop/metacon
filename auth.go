package metacon

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const cookieName = "mc_session"

// HashPassword makes a bcrypt hash.
func HashPassword(p string) (string, error) {
	b, err := bcrypt.GenerateFromPassword([]byte(p), bcrypt.DefaultCost)

	return string(b), err
}

func (a *App) mac(s string) string {
	h := hmac.New(sha256.New, a.cfg.secret)
	h.Write([]byte(s))

	return hex.EncodeToString(h.Sum(nil))
}

func secure(r *http.Request) bool {
	// ponytail: trusts X-Forwarded-Proto from anyone, only matters for the Secure cookie flag.
	return r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https"
}

func (a *App) setSession(w http.ResponseWriter, r *http.Request, uid int64) {
	v := strconv.FormatInt(uid, 10) + "." + strconv.FormatInt(time.Now().Add(a.cfg.Session.TTL).Unix(), 10)
	v = base64.RawURLEncoding.EncodeToString([]byte(v)) + "." + a.mac(v)

	http.SetCookie(w, &http.Cookie{ //nolint:gosec // Secure follows the request scheme, plain HTTP is allowed for local use.
		Name: cookieName, Value: v, Path: "/", HttpOnly: true, Secure: secure(r),
		SameSite: http.SameSiteLaxMode, MaxAge: int(a.cfg.Session.TTL.Seconds()),
	})
}

func (a *App) clearSession(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", MaxAge: -1}) //nolint:gosec // Expires the cookie, carries no value.
}

// sessionUser resolves the user from the session cookie.
func (a *App) sessionUser(r *http.Request) (User, bool) {
	ck, err := r.Cookie(cookieName)
	if err != nil {
		return User{}, false
	}

	enc, sig, ok := strings.Cut(ck.Value, ".")
	if !ok {
		return User{}, false
	}

	raw, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil || !hmac.Equal([]byte(sig), []byte(a.mac(string(raw)))) {
		return User{}, false
	}

	uid, exp, ok := strings.Cut(string(raw), ".")
	if !ok {
		return User{}, false
	}

	if e, _ := strconv.ParseInt(exp, 10, 64); e < time.Now().Unix() { //nolint:errcheck // Malformed expiry is 0, so expired.
		return User{}, false
	}

	id, _ := strconv.ParseInt(uid, 10, 64) //nolint:errcheck // Malformed id is 0, no such user.

	u, err := a.store.UserByID(id)

	return u, err == nil && !u.Disabled
}

// csrf is derived from the session cookie, so it needs no storage.
func (a *App) csrf(r *http.Request) string {
	ck, _ := r.Cookie(cookieName) //nolint:errcheck // Missing cookie is handled as nil.
	if ck == nil {
		return ""
	}

	return a.mac("csrf|" + ck.Value)
}

type userHandler func(w http.ResponseWriter, r *http.Request, u User)

// auth requires a logged in user. State-changing form handlers must also check the CSRF token,
// see form, caseForm and adminForm.
func (a *App) auth(h userHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u, ok := a.sessionUser(r)
		if !ok {
			http.Redirect(w, r, "/login", http.StatusSeeOther)

			return
		}

		h(w, r, u)
	}
}

// limiter counts failures per IP in a sliding window.
type limiter struct {
	mu   sync.Mutex
	hits map[string][]time.Time
	max  int
	win  time.Duration
}

func newLimiter(limit int, win time.Duration) *limiter {
	return &limiter{hits: map[string][]time.Time{}, max: limit, win: win}
}

func clientIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}

	return h
}

func (l *limiter) blocked(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	return len(l.recent(ip)) >= l.max
}

func (l *limiter) fail(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.hits[ip] = append(l.recent(ip), time.Now())
}

func (l *limiter) recent(ip string) []time.Time {
	var keep []time.Time

	for _, t := range l.hits[ip] {
		if time.Since(t) < l.win {
			keep = append(keep, t)
		}
	}

	if len(keep) == 0 {
		delete(l.hits, ip)
	}

	return keep
}
