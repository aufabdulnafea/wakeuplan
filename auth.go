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
	"net/url"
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
// The web forms require an email; only the command-line break-glass path passes none.
func (s *store) addUser(name, addr, pw, pw2 string, admin bool) error {
	if !userRe.MatchString(name) {
		return errors.New("Username must be 2–32 letters, digits, dots, dashes or underscores.")
	}
	addr, err := checkEmail(addr)
	if err != nil {
		return err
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
		if addr != "" && slices.ContainsFunc(s.Users, func(u User) bool { return strings.EqualFold(u.Email, addr) }) {
			return errors.New("Another user already has that email address.")
		}
		s.Users = append(s.Users, User{Name: name, Email: addr, PasswordHash: string(hash), Admin: admin || len(s.Users) == 0})
		return nil
	})
}

// setPassword stores a new password, which ends every session of the user.
func (s *store) setPassword(name, pw string) error {
	hash, err := bcrypt.GenerateFromPassword([]byte(pw), bcryptCost)
	if err != nil {
		return err
	}
	return s.editUser(name, func(x *User) error { x.PasswordHash, x.Sessions = string(hash), nil; return nil })
}

// tag binds a signed token to the password it was issued under and the user's session generation.
func (u User) tag() string {
	sum := sha256.Sum256([]byte(u.PasswordHash + "|" + strconv.Itoa(u.Gen)))
	return base64.RawURLEncoding.EncodeToString(sum[:12])
}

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

// user returns a copy of the logged-in user, or nil. The cookie holds "name/secret", and works only
// while the secret's session is still listed for the user.
func (s *server) user(r *http.Request) *User {
	c, err := r.Cookie("session")
	if err != nil {
		return nil
	}
	val, tag, ok := s.unsign(c.Value)
	name, sid, ok2 := strings.Cut(val, "/")
	if !ok || !ok2 {
		return nil
	}
	u := s.lookup(name, tag)
	if u == nil {
		return nil
	}
	u.Cur = hashToken(sid)
	i := slices.IndexFunc(u.Sessions, func(x Session) bool { return x.ID == u.Cur })
	if i < 0 {
		return nil
	}
	if time.Since(u.Sessions[i].Seen) > 5*time.Minute { // saved at most every 5 minutes, not on every poll
		now, ip, agent := time.Now(), s.clientIP(r), trim(r.UserAgent(), 300)
		s.st.editUser(name, func(x *User) error {
			for j := range x.Sessions {
				if x.Sessions[j].ID == u.Cur {
					x.Sessions[j].Seen, x.Sessions[j].IP, x.Sessions[j].Agent = now, ip, agent
				}
			}
			x.Sessions = slices.DeleteFunc(x.Sessions, func(x Session) bool { return now.Sub(x.Created) > sessionTTL })
			return nil
		})
	}
	return u
}

func trim(v string, n int) string {
	if len(v) > n {
		return v[:n]
	}
	return v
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

// startSession lists a new session for the user and gives this browser its cookie.
func (s *server) startSession(w http.ResponseWriter, r *http.Request, name string) {
	sid, now := newToken(), time.Now()
	tag := ""
	s.st.editUser(name, func(x *User) error {
		x.Sessions = slices.DeleteFunc(x.Sessions, func(x Session) bool { return now.Sub(x.Created) > sessionTTL })
		if len(x.Sessions) >= 50 { // keep the list bounded: drop the oldest
			x.Sessions = x.Sessions[len(x.Sessions)-49:]
		}
		x.Sessions = append(x.Sessions, Session{ID: hashToken(sid), Created: now, Seen: now, IP: s.clientIP(r), Agent: trim(r.UserAgent(), 300)})
		tag = x.tag()
		return nil
	})
	http.SetCookie(w, &http.Cookie{Name: "session", Value: s.sign(name+"/"+sid, tag, now.Add(sessionTTL)), Path: "/",
		MaxAge: int(sessionTTL.Seconds()), HttpOnly: true, Secure: s.https(r), SameSite: http.SameSiteStrictMode})
}

// endSessions removes the user's sessions with the given IDs.
func (s *server) endSessions(name string, ids ...string) error {
	return s.st.editUser(name, func(x *User) error {
		x.Sessions = slices.DeleteFunc(x.Sessions, func(x Session) bool { return slices.Contains(ids, x.ID) })
		return nil
	})
}

func (s *server) logout(w http.ResponseWriter, r *http.Request) {
	if u := s.user(r); u != nil {
		s.endSessions(u.Name, u.Cur)
	}
	http.SetCookie(w, &http.Cookie{Name: "session", Path: "/", MaxAge: -1, HttpOnly: true, Secure: s.https(r), SameSite: http.SameSiteStrictMode})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *server) login(w http.ResponseWriter, r *http.Request) {
	ip := s.clientIP(r)
	fail := func(code int, msg string) {
		s.render(w, r, code, "login", page{Title: "Log in", Error: msg, Mail: s.pubMail()})
	}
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
	name := strings.TrimSpace(r.FormValue("username")) // a username or an email address
	s.st.mu.Lock()
	i := slices.IndexFunc(s.st.Users, func(u User) bool { return u.Name == name || u.Email != "" && strings.EqualFold(u.Email, name) })
	hash, totp, tag := dummyHash, "", ""
	if i >= 0 {
		name, hash, totp, tag = s.st.Users[i].Name, []byte(s.st.Users[i].PasswordHash), s.st.Users[i].TOTP, s.st.Users[i].tag()
	}
	s.st.mu.Unlock()
	if bcrypt.CompareHashAndPassword(hash, []byte(r.FormValue("password"))) != nil || i < 0 {
		s.lim.fail(ip)
		log.Printf("login failed for %q from %s", name, ip)
		fail(http.StatusUnauthorized, "Wrong username, email or password.")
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
	name, addr := r.FormValue("username"), strings.TrimSpace(r.FormValue("email"))
	err := errors.New("Enter an email address.")
	if addr != "" {
		err = s.st.addUser(name, addr, r.FormValue("password"), r.FormValue("password2"), true)
	}
	if err != nil {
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
	p := page{Title: "Account", User: u, Providers: s.providers()}
	if r.Method == http.MethodGet {
		if r.URL.Query().Has("2fa") && u.TOTP == "" {
			s.totpSetup(&p, newTOTPSecret())
		}
		p.Flash = map[string]string{"password": "Password changed.", "2fa-off": "Two-factor authentication is off.", "logout-all": "Logged out everywhere else.", "email": "Email address saved.",
			"revoke": "Logged out the selected sessions.", "unlink": "Sign-in unlinked.", "token-revoke": "API token revoked.", "linked": "Sign-in linked. You can now log in with it."}[r.URL.Query().Get("ok")]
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
	case "logout-all": // ending sessions only takes access away, so it needs no password
		err = s.st.editUser(u.Name, func(x *User) error {
			x.Sessions = slices.DeleteFunc(x.Sessions, func(x Session) bool { return x.ID != u.Cur })
			return nil
		})
		done = "logout-all"
	case "revoke":
		ids := r.Form["sid"]
		if len(ids) == 0 {
			err = errors.New("Select the sessions to log out.")
		} else if err = s.endSessions(u.Name, ids...); err == nil && slices.Contains(ids, u.Cur) {
			s.logout(w, r) // this browser was one of them
			return
		}
		done = "revoke"
	case "token-new": // a token outlives sessions, so making one needs the password
		name := strings.TrimSpace(r.FormValue("token_name"))
		if err = current(); err == nil && (name == "" || len(name) > 40) {
			err = errors.New("Give the token a name of up to 40 characters, like Home Assistant.")
		}
		if err == nil {
			secret := "wul_" + newToken()
			err = s.st.editUser(u.Name, func(x *User) error {
				if len(x.Tokens) >= 20 {
					return errors.New("You have 20 tokens. Revoke one first.")
				}
				x.Tokens = append(x.Tokens, Token{ID: newToken()[:8], Hash: hashToken(secret), Name: name, Created: time.Now()})
				p.User.Tokens = x.Tokens
				return nil
			})
			if err == nil { // show the token once, instead of redirecting
				s.st.logEvent(u.Name, "Created API token "+name, false)
				p.NewToken, p.Flash = secret, "Token created. Copy it now: it isn't shown again."
				p.AppURL = s.baseURL(r)
				s.render(w, r, http.StatusOK, "account", p)
				return
			}
		}
	case "token-revoke": // only takes access away, so it needs no password
		err = s.st.editUser(u.Name, func(x *User) error {
			x.Tokens = slices.DeleteFunc(x.Tokens, func(t Token) bool { return t.ID == r.FormValue("id") })
			return nil
		})
		done = "token-revoke"
	case "unlink":
		err = s.st.editUser(u.Name, func(x *User) error {
			x.Links = slices.DeleteFunc(x.Links, func(l Link) bool { return l.Provider == r.FormValue("provider") })
			return nil
		})
		done = "unlink"
	default:
		if err = checkPassword(r.FormValue("new"), r.FormValue("new2")); err == nil {
			err = current()
		}
		if err == nil {
			err = s.st.setPassword(u.Name, r.FormValue("new"))
		}
		if err == nil {
			s.startSession(w, r, u.Name) // keep this browser logged in; all others are now out
			s.st.mailUser(u.Name, passwordChangedEmail(u.Name, ip))
		}
		done = "password"
	case "email":
		if err = current(); err == nil {
			err = s.st.setEmail(u.Name, strings.TrimSpace(r.FormValue("email")))
		}
		done = "email"
	}
	if err != nil {
		p.Error = err.Error()
		s.render(w, r, http.StatusBadRequest, "account", p)
		return
	}
	http.Redirect(w, r, "/account?ok="+done, http.StatusSeeOther)
}

// pubMail is the email setup for pages: the SMTP password itself never goes into one.
func (s *server) pubMail() Mail {
	m := s.st.mail()
	if m.Pass != "" {
		m.Pass = "set"
	}
	return m
}

const resetTTL = time.Hour

// forgot emails a password-reset link. It answers the same whether or not the account exists, and
// counts every request against the IP, so it can't be used to find accounts or to flood a mailbox.
func (s *server) forgot(w http.ResponseWriter, r *http.Request) {
	p := page{Title: "Reset password", Mail: s.pubMail()}
	if r.Method == http.MethodGet || !p.Mail.On() {
		s.render(w, r, http.StatusOK, "forgot", p)
		return
	}
	ip := s.clientIP(r)
	if s.lim.blocked(ip) {
		p.Error = "Too many attempts. Try again in a few minutes."
		s.render(w, r, http.StatusTooManyRequests, "forgot", p)
		return
	}
	s.lim.fail(ip)
	who := strings.TrimSpace(r.FormValue("who"))
	s.st.mu.Lock()
	i := slices.IndexFunc(s.st.Users, func(u User) bool {
		return u.Email != "" && (u.Name == who || strings.EqualFold(u.Email, who))
	})
	var name, tag string
	if i >= 0 {
		name, tag = s.st.Users[i].Name, s.st.Users[i].tag()
	}
	s.st.mu.Unlock()
	if i >= 0 {
		// The token is bound to the current password, so it stops working once used.
		link := p.Mail.URL + "/reset?t=" + url.QueryEscape(s.sign("reset:"+name, tag, time.Now().Add(resetTTL)))
		s.st.mailUser(name, email{Subject: "Reset your WakeUpLan password", Preheader: "This link works for one hour, once.",
			Badge: "Password reset", Heading: "Reset your password",
			Body:   []string{"Hi " + name + ", someone asked to reset the password for your WakeUpLan account. If it was you, choose a new one below. The link works for one hour, and only once."},
			Facts:  [][2]string{{"Account", name}, {"Requested from", ip}, {"When", time.Now().Format("Mon, Jan 2 2006 at 15:04 MST")}},
			Button: "Choose a new password", Link: link,
			Note: "Didn't ask for this? Ignore this email: your password stays the same. Two-factor authentication, if it's on, is still needed to log in."})
		log.Printf("password reset requested for %q from %s", name, ip)
	}
	p.Flash = "If that account has an email address, a reset link is on its way. Check your inbox."
	s.render(w, r, http.StatusOK, "forgot", p)
}

// reset sets a new password from an emailed link.
func (s *server) reset(w http.ResponseWriter, r *http.Request) {
	tok := r.FormValue("t")
	u := s.fromToken(tok, "reset:")
	p := page{Title: "Choose a new password", Token: tok}
	if u == nil {
		p.Token = "" // the page offers a new link instead of the form
		p.Error = "This reset link has expired or was already used. Ask for a new one."
		s.render(w, r, http.StatusGone, "reset", p)
		return
	}
	if r.Method == http.MethodGet {
		s.render(w, r, http.StatusOK, "reset", p)
		return
	}
	err := checkPassword(r.FormValue("password"), r.FormValue("password2"))
	if err == nil {
		err = s.st.setPassword(u.Name, r.FormValue("password"))
	}
	if err != nil {
		p.Error = err.Error()
		s.render(w, r, http.StatusBadRequest, "reset", p)
		return
	}
	ip := s.clientIP(r)
	log.Printf("password reset for %q from %s", u.Name, ip)
	s.st.logEvent(u.Name, "Reset their password by email", false)
	s.st.mailUser(u.Name, passwordChangedEmail(u.Name, ip))
	http.Redirect(w, r, "/login?ok=reset", http.StatusSeeOther)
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
