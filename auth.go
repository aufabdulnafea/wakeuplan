package main

// Authentication, adapted from Upbeat: bcrypt passwords, HMAC-signed sessions bound to the password
// and a session generation, TOTP two-factor with recovery codes, and a per-IP attempt limiter.

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"log"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const sessionTTL = 7 * 24 * time.Hour

var bcryptCost = 12

// Compared against when the user is unknown, so timing doesn't reveal valid usernames.
var dummyHash, _ = bcrypt.GenerateFromPassword([]byte("dummy-password"), bcryptCost)

var userRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{2,32}$`)

func checkPassword(pw, pw2 string) error {
	switch {
	case len(pw) < 10:
		return errors.New("Password must be at least 10 characters.")
	case len(pw) > 72:
		return errors.New("Password must be at most 72 characters.")
	case pw != pw2:
		return errors.New("Passwords do not match.")
	}
	return nil
}

// addUser validates and stores a new user; the first user is always an admin.
func (s *store) addUser(name, pw, pw2 string, admin bool) error {
	if !userRe.MatchString(name) {
		return errors.New("Username must be 2–32 letters, digits, dots, dashes or underscores.")
	}
	if err := checkPassword(pw, pw2); err != nil {
		return err
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(pw), bcryptCost)
	if err != nil {
		return err
	}
	return s.edit(func() error {
		if slices.ContainsFunc(s.Users, func(u User) bool { return strings.EqualFold(u.Name, name) }) {
			return errors.New("That username is taken.")
		}
		s.Users = append(s.Users, User{Name: name, PasswordHash: string(hash), Admin: admin || len(s.Users) == 0})
		return nil
	})
}

// setPassword stores a new password, which ends every session of the user.
func (s *store) setPassword(name, pw string) error {
	hash, err := bcrypt.GenerateFromPassword([]byte(pw), bcryptCost)
	if err != nil {
		return err
	}
	return s.editUser(name, func(x *User) error { x.PasswordHash = string(hash); return nil })
}

// tag binds a session to the password it was issued under and the user's session generation:
// changing the password or "log out everywhere" ends every other session.
func (u User) tag() string {
	sum := sha256.Sum256([]byte(u.PasswordHash + "|" + strconv.Itoa(u.Gen)))
	return base64.RawURLEncoding.EncodeToString(sum[:12])
}

// shortcut: stateless HMAC sessions; one stolen cookie can't be revoked alone. Changing the password or "log out everywhere" ends it.
func (s *server) sign(name, tag string, exp time.Time) string {
	v := []byte(name + "|" + strconv.FormatInt(exp.Unix(), 10) + "|" + tag)
	mac := hmac.New(sha256.New, s.secret)
	mac.Write(v)
	return base64.RawURLEncoding.EncodeToString(v) + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// unsign checks a value made by sign and returns its name and password tag.
func (s *server) unsign(val string) (name, tag string, ok bool) {
	p, sig, _ := strings.Cut(val, ".")
	v, err1 := base64.RawURLEncoding.DecodeString(p)
	got, err2 := base64.RawURLEncoding.DecodeString(sig)
	if err1 != nil || err2 != nil {
		return "", "", false
	}
	mac := hmac.New(sha256.New, s.secret)
	mac.Write(v)
	if !hmac.Equal(got, mac.Sum(nil)) {
		return "", "", false
	}
	rest, tag, ok1 := cutLast(string(v))
	name, expS, ok2 := cutLast(rest)
	if !ok1 || !ok2 {
		return "", "", false
	}
	exp, err := strconv.ParseInt(expS, 10, 64)
	if err != nil || time.Now().Unix() > exp {
		return "", "", false
	}
	return name, tag, true
}

func cutLast(v string) (before, after string, ok bool) {
	i := strings.LastIndexByte(v, '|')
	if i < 0 {
		return "", "", false
	}
	return v[:i], v[i+1:], true
}

// user returns a copy of the logged-in user, or nil.
func (s *server) user(r *http.Request) *User {
	c, err := r.Cookie("session")
	if err != nil {
		return nil
	}
	name, tag, ok := s.unsign(c.Value)
	if !ok {
		return nil
	}
	return s.lookup(name, tag)
}

// fromToken checks a 2FA token: purpose prefix, signature, expiry and unchanged password.
// User names can't contain ':', so these tokens never pass as a session.
func (s *server) fromToken(tok, purpose string) *User {
	name, tag, ok := s.unsign(tok)
	if name, found := strings.CutPrefix(name, purpose); ok && found {
		return s.lookup(name, tag)
	}
	return nil
}

// lookup returns a copy of the user if their password and generation still match tag.
func (s *server) lookup(name, tag string) *User {
	s.st.mu.Lock()
	defer s.st.mu.Unlock()
	for _, u := range s.st.Users {
		if u.Name == name {
			if subtle.ConstantTimeCompare([]byte(tag), []byte(u.tag())) != 1 {
				return nil
			}
			return &u
		}
	}
	return nil
}

func (s *server) startSession(w http.ResponseWriter, r *http.Request, name string) {
	s.st.mu.Lock()
	tag := ""
	if i := slices.IndexFunc(s.st.Users, func(u User) bool { return u.Name == name }); i >= 0 {
		tag = s.st.Users[i].tag()
	}
	s.st.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: "session", Value: s.sign(name, tag, time.Now().Add(sessionTTL)), Path: "/",
		MaxAge: int(sessionTTL.Seconds()), HttpOnly: true, Secure: s.https(r), SameSite: http.SameSiteStrictMode})
}

func (s *server) logout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: "session", Path: "/", MaxAge: -1, HttpOnly: true, Secure: s.https(r), SameSite: http.SameSiteStrictMode})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *server) login(w http.ResponseWriter, r *http.Request) {
	ip := s.clientIP(r)
	fail := func(code int, msg string) { s.render(w, r, code, "login", page{Title: "Log in", Error: msg}) }
	if s.lim.blocked(ip) {
		fail(http.StatusTooManyRequests, "Too many attempts. Try again in a few minutes.")
		return
	}
	if tok := r.FormValue("token"); tok != "" { // step 2: the authenticator code
		u := s.fromToken(tok, "2fa:")
		if u == nil {
			fail(http.StatusUnauthorized, "That sign-in took too long. Log in again.")
			return
		}
		if s.lim.blocked("2fa:" + u.Name) { // per account too, so many IPs can't share the guessing
			fail(http.StatusTooManyRequests, "Too many attempts. Try again in a few minutes.")
			return
		}
		if err := s.st.useCode(u.Name, r.FormValue("code")); err != nil {
			s.lim.fail(ip)
			s.lim.fail("2fa:" + u.Name)
			log.Printf("2fa failed for %q from %s", u.Name, ip)
			s.render(w, r, http.StatusUnauthorized, "login2fa", page{Title: "Two-factor authentication", Token: tok, Error: err.Error()})
			return
		}
		s.startSession(w, r, u.Name)
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	name := strings.TrimSpace(r.FormValue("username"))
	s.st.mu.Lock()
	i := slices.IndexFunc(s.st.Users, func(u User) bool { return u.Name == name })
	hash, totp, tag := dummyHash, "", ""
	if i >= 0 {
		hash, totp, tag = []byte(s.st.Users[i].PasswordHash), s.st.Users[i].TOTP, s.st.Users[i].tag()
	}
	s.st.mu.Unlock()
	if bcrypt.CompareHashAndPassword(hash, []byte(r.FormValue("password"))) != nil || i < 0 {
		s.lim.fail(ip)
		log.Printf("login failed for %q from %s", name, ip)
		fail(http.StatusUnauthorized, "Wrong username or password.")
		return
	}
	if totp != "" {
		tok := s.sign("2fa:"+name, tag, time.Now().Add(5*time.Minute))
		s.render(w, r, http.StatusOK, "login2fa", page{Title: "Two-factor authentication", Token: tok})
		return
	}
	s.startSession(w, r, name)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// setup creates the first (admin) account. It needs the one-time code printed in the server log,
// so whoever reaches a fresh install first can't claim it.
func (s *server) setup(w http.ResponseWriter, r *http.Request) {
	if !s.noUsers() {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	p := page{Title: "Set up WakeUpLan"}
	if r.Method == http.MethodGet {
		s.render(w, r, http.StatusOK, "setup", p)
		return
	}
	ip := s.clientIP(r)
	if s.lim.blocked(ip) {
		p.Error = "Too many attempts. Try again in a few minutes."
		s.render(w, r, http.StatusTooManyRequests, "setup", p)
		return
	}
	if subtle.ConstantTimeCompare([]byte(strings.TrimSpace(r.FormValue("code"))), []byte(s.setupCode)) != 1 {
		s.lim.fail(ip)
		p.Error = "Wrong setup code. Find it in the server log."
		s.render(w, r, http.StatusUnauthorized, "setup", p)
		return
	}
	name := r.FormValue("username")
	if err := s.st.addUser(name, r.FormValue("password"), r.FormValue("password2"), true); err != nil {
		p.Error = err.Error()
		s.render(w, r, http.StatusBadRequest, "setup", p)
		return
	}
	log.Printf("set up admin %q from %s", name, ip)
	s.startSession(w, r, name)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *server) noUsers() bool {
	s.st.mu.Lock()
	defer s.st.mu.Unlock()
	return len(s.st.Users) == 0
}

func (s *server) account(w http.ResponseWriter, r *http.Request, u *User) {
	p := page{Title: "Account", User: u}
	if r.Method == http.MethodGet {
		if r.URL.Query().Has("2fa") && u.TOTP == "" {
			s.totpSetup(&p, newTOTPSecret())
		}
		p.Flash = map[string]string{"password": "Password changed.", "2fa-off": "Two-factor authentication is off.", "logout-all": "Logged out everywhere else."}[r.URL.Query().Get("ok")]
		s.render(w, r, http.StatusOK, "account", p)
		return
	}
	ip := s.clientIP(r)
	if s.lim.blocked(ip) {
		p.Error = "Too many attempts. Try again in a few minutes."
		s.render(w, r, http.StatusTooManyRequests, "account", p)
		return
	}
	// Every change needs proof beyond the session cookie: the current password, or an authenticator code.
	current := func() error {
		if bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(r.FormValue("current"))) != nil {
			s.lim.fail(ip)
			return errors.New("Current password is wrong.")
		}
		return nil
	}
	var err error
	var done string
	switch r.FormValue("action") {
	case "2fa-on":
		secret := r.FormValue("secret")
		key, kerr := b32.DecodeString(secret)
		step := totpMatch(secret, r.FormValue("code"))
		switch {
		case u.TOTP != "":
			err = errors.New("Two-factor authentication is already on.")
		case kerr != nil || len(key) < 16:
			err = errors.New("Start again: the setup key is broken.")
		case step == 0:
			s.lim.fail(ip)
			err = errors.New("That code didn't match. Enter the newest code, and check that your phone's clock is set automatically.")
			s.totpSetup(&p, secret)
		default:
			p.Codes = recoveryCodes()
			err = s.st.editUser(u.Name, func(x *User) error {
				x.TOTP, x.TOTPStep, x.Recovery = secret, step, nil
				for _, c := range p.Codes {
					x.Recovery = append(x.Recovery, hashToken(c))
				}
				return nil
			})
			if err == nil { // show the recovery codes once, instead of redirecting
				p.User.TOTP, p.Flash = secret, "Two-factor authentication is on. Save your recovery codes now."
				s.render(w, r, http.StatusOK, "account", p)
				return
			}
		}
	case "2fa-off":
		if err = s.st.useCode(u.Name, r.FormValue("code")); err != nil {
			s.lim.fail(ip)
		} else {
			err = s.st.editUser(u.Name, func(x *User) error { x.TOTP, x.TOTPStep, x.Recovery = "", 0, nil; return nil })
		}
		done = "2fa-off"
	case "logout-all":
		if err = current(); err == nil {
			err = s.st.editUser(u.Name, func(x *User) error { x.Gen++; return nil })
		}
		if err == nil {
			s.startSession(w, r, u.Name) // this browser stays in
		}
		done = "logout-all"
	default:
		if err = checkPassword(r.FormValue("new"), r.FormValue("new2")); err == nil {
			err = current()
		}
		if err == nil {
			err = s.st.setPassword(u.Name, r.FormValue("new"))
		}
		if err == nil {
			s.startSession(w, r, u.Name) // keep this browser logged in; all others are now out
		}
		done = "password"
	}
	if err != nil {
		p.Error = err.Error()
		s.render(w, r, http.StatusBadRequest, "account", p)
		return
	}
	http.Redirect(w, r, "/account?ok="+done, http.StatusSeeOther)
}

func (s *server) totpSetup(p *page, secret string) {
	p.TOTPSecret, p.TOTPQR = secret, totpQR("WakeUpLan", p.User.Name, secret)
}

func (s *server) clientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); s.trustProxy && xff != "" {
		parts := strings.Split(xff, ",")
		return strings.TrimSpace(parts[len(parts)-1]) // last hop = what our proxy saw
	}
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	return host
}

func (s *server) https(r *http.Request) bool {
	return r.TLS != nil || (s.trustProxy && r.Header.Get("X-Forwarded-Proto") == "https")
}

type attempts struct {
	n     int
	reset time.Time
}

// limiter: 5 failed attempts per key (an IP, or an account for 2FA) per 15 minutes.
type limiter struct {
	mu sync.Mutex
	m  map[string]*attempts
}

func (l *limiter) blocked(k string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	a := l.m[k]
	return a != nil && a.n >= 5 && time.Now().Before(a.reset)
}

func (l *limiter) fail(k string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if len(l.m) > 10000 {
		for key, a := range l.m {
			if now.After(a.reset) {
				delete(l.m, key)
			}
		}
	}
	a := l.m[k]
	if a == nil || now.After(a.reset) {
		a = &attempts{reset: now.Add(15 * time.Minute)}
		l.m[k] = a
	}
	a.n++
}
