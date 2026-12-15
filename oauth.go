package main

// Sign-in with OAuth 2.0 and OpenID Connect providers (authorization code flow with PKCE).
// The provider's account is read from its userinfo endpoint with the access token, which came straight
// from the token endpoint over TLS, so no ID token signature needs checking (OIDC Core 3.1.3.7).
// A provider account logs in only as the user who linked it under Account.

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

type Provider struct {
	ID       string // from the name; part of the callback URL
	Name     string
	Issuer   string `json:",omitempty"` // OpenID Connect: the endpoints below come from its discovery document
	AuthURL  string
	TokenURL string
	UserURL  string
	ClientID string
	Secret   string
	Scopes   string `json:",omitempty"`
}

var oauthClient = &http.Client{Timeout: 10 * time.Second}

var nonSlug = regexp.MustCompile(`[^a-z0-9]+`)

// providers returns the providers without their client secrets, for pages.
func (s *server) providers() []Provider {
	s.st.mu.Lock()
	defer s.st.mu.Unlock()
	out := slices.Clone(s.st.Providers)
	for i := range out {
		if out[i].Secret != "" {
			out[i].Secret = "set"
		}
	}
	return out
}

func (s *server) provider(id string) (Provider, bool) {
	s.st.mu.Lock()
	defer s.st.mu.Unlock()
	i := slices.IndexFunc(s.st.Providers, func(p Provider) bool { return p.ID == id })
	if i < 0 {
		return Provider{}, false
	}
	return s.st.Providers[i], true
}

func httpURL(v string) bool {
	u, err := url.Parse(v)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != ""
}

// saveProvider checks a provider from the settings form and adds it, or with edit updates the one with the same name.
func (s *server) saveProvider(p Provider, edit bool) error {
	p.ID = strings.Trim(nonSlug.ReplaceAllString(strings.ToLower(p.Name), "-"), "-")
	switch {
	case p.ID == "" || len(p.Name) > 40:
		return errors.New("Give the provider a name of up to 40 characters, like GitHub.")
	case p.ClientID == "":
		return errors.New("Enter the client ID the provider gave you.")
	case p.Issuer != "":
		if !httpURL(p.Issuer) {
			return errors.New("The issuer must be a URL, like https://accounts.google.com.")
		}
		if err := discover(&p); err != nil {
			return fmt.Errorf("Couldn't read the issuer's OpenID configuration: %v", err)
		}
		if p.Scopes == "" {
			p.Scopes = "openid email profile"
		}
	case !httpURL(p.AuthURL) || !httpURL(p.TokenURL) || !httpURL(p.UserURL):
		return errors.New("Enter an issuer for OpenID Connect, or all three URLs for OAuth 2.0.")
	}
	return s.st.edit(func() error {
		i := slices.IndexFunc(s.st.Providers, func(x Provider) bool { return x.ID == p.ID })
		switch {
		case i >= 0 && !edit:
			return fmt.Errorf("There's already a provider named %s. Edit it in the list instead.", s.st.Providers[i].Name)
		case i < 0 && edit:
			return errors.New("That provider no longer exists.")
		case i < 0:
			if p.Secret == "" {
				return errors.New("Enter the client secret the provider gave you.")
			}
			s.st.Providers = append(s.st.Providers, p)
			return nil
		}
		if p.Secret == "" {
			p.Secret = s.st.Providers[i].Secret // an empty field keeps the saved secret
		}
		s.st.Providers[i] = p
		return nil
	})
}

// deleteProvider removes a provider and every link to it.
func (s *server) deleteProvider(id string) error {
	return s.st.edit(func() error {
		s.st.Providers = slices.DeleteFunc(s.st.Providers, func(p Provider) bool { return p.ID == id })
		for i := range s.st.Users {
			s.st.Users[i].Links = slices.DeleteFunc(s.st.Users[i].Links, func(l Link) bool { return l.Provider == id })
		}
		return nil
	})
}

// discover fills in the endpoints from the issuer's /.well-known/openid-configuration.
func discover(p *Provider) error {
	p.Issuer = strings.TrimSuffix(p.Issuer, "/")
	var d struct {
		Issuer                string
		AuthorizationEndpoint string `json:"authorization_endpoint"`
		TokenEndpoint         string `json:"token_endpoint"`
		UserinfoEndpoint      string `json:"userinfo_endpoint"`
	}
	if err := getJSON(p.Issuer+"/.well-known/openid-configuration", "", &d); err != nil {
		return err
	}
	if strings.TrimSuffix(d.Issuer, "/") != p.Issuer {
		return fmt.Errorf("it names the issuer %q", d.Issuer)
	}
	if !httpURL(d.AuthorizationEndpoint) || !httpURL(d.TokenEndpoint) || !httpURL(d.UserinfoEndpoint) {
		return errors.New("it lacks the authorization, token or userinfo endpoint")
	}
	p.AuthURL, p.TokenURL, p.UserURL = d.AuthorizationEndpoint, d.TokenEndpoint, d.UserinfoEndpoint
	return nil
}

func getJSON(u, bearer string, v any) error {
	req, err := http.NewRequest("GET", u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	return doJSON(req, v)
}

func doJSON(req *http.Request, v any) error {
	req.Header.Set("User-Agent", "WakeUpLan")
	res, err := oauthClient.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("%s answered %s", req.URL.Host, res.Status)
	}
	d := json.NewDecoder(strings.NewReader(string(body)))
	d.UseNumber() // GitHub's numeric user IDs stay exact
	return d.Decode(v)
}

// baseURL is where the provider sends the browser back: the configured address, else this request's.
func (s *server) baseURL(r *http.Request) string {
	if m := s.st.mail(); m.URL != "" {
		return strings.TrimSuffix(m.URL, "/")
	}
	if s.https(r) {
		return "https://" + r.Host
	}
	return "http://" + r.Host
}

func pkce(verifier string) string {
	h := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// oauthStart sends the browser to the provider. With ?link, the logged-in user links the provider account
// to theirs: the user goes into the signed state cookie, since the strict session cookie doesn't come back
// with the provider's cross-site redirect.
func (s *server) oauthStart(w http.ResponseWriter, r *http.Request) {
	p, ok := s.provider(r.PathValue("id"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	name, tag := "", ""
	if r.URL.Query().Has("link") {
		u := s.user(r)
		if u == nil {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		name, tag = u.Name, u.tag()
	}
	state, verifier := newToken(), newToken()+newToken()
	http.SetCookie(w, &http.Cookie{Name: "oauth", Value: s.sign("oauth:"+p.ID+"/"+state+"/"+verifier+"/"+name, tag, time.Now().Add(10*time.Minute)),
		Path: "/oauth/", MaxAge: 600, HttpOnly: true, Secure: s.https(r), SameSite: http.SameSiteLaxMode})
	q := url.Values{"response_type": {"code"}, "client_id": {p.ClientID}, "redirect_uri": {s.baseURL(r) + "/oauth/" + p.ID + "/callback"},
		"state": {state}, "code_challenge": {pkce(verifier)}, "code_challenge_method": {"S256"}}
	if p.Scopes != "" {
		q.Set("scope", p.Scopes)
	}
	sep := "?"
	if strings.Contains(p.AuthURL, "?") {
		sep = "&"
	}
	http.Redirect(w, r, p.AuthURL+sep+q.Encode(), http.StatusSeeOther)
}

// oauthCallback finishes the sign-in or the link.
func (s *server) oauthCallback(w http.ResponseWriter, r *http.Request) {
	fail := func(msg string) {
		s.render(w, r, http.StatusUnauthorized, "login", page{Title: "Log in", Error: msg, Mail: s.pubMail(), Providers: s.providers()})
	}
	p, ok := s.provider(r.PathValue("id"))
	c, err := r.Cookie("oauth")
	if !ok || err != nil {
		fail("That sign-in took too long or was started elsewhere. Try again.")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "oauth", Path: "/oauth/", MaxAge: -1, HttpOnly: true, Secure: s.https(r), SameSite: http.SameSiteLaxMode})
	val, tag, ok := s.unsign(c.Value)
	parts := strings.Split(strings.TrimPrefix(val, "oauth:"), "/")
	if !ok || !strings.HasPrefix(val, "oauth:") || len(parts) != 4 || parts[0] != p.ID ||
		subtle.ConstantTimeCompare([]byte(parts[1]), []byte(r.FormValue("state"))) != 1 {
		fail("That sign-in took too long or was started elsewhere. Try again.")
		return
	}
	if e := r.FormValue("error"); e != "" {
		fail(p.Name + " didn't sign you in (" + trim(e, 60) + ").")
		return
	}
	sub, label, err := s.oauthAccount(r, p, r.FormValue("code"), parts[2])
	if err != nil {
		log.Printf("oauth %s: %v", p.ID, err)
		fail("Couldn't sign in with " + p.Name + ". Try again, or log in with your password.")
		return
	}
	if linker := parts[3]; linker != "" {
		u := s.lookup(linker, tag)
		if u == nil {
			fail("Log in again to link " + p.Name + ".")
			return
		}
		err := s.st.edit(func() error {
			for _, x := range s.st.Users {
				if x.Name != u.Name && slices.ContainsFunc(x.Links, func(l Link) bool { return l.Provider == p.ID && l.Subject == sub }) {
					return errors.New("That " + p.Name + " account is already linked to another user.")
				}
			}
			i := slices.IndexFunc(s.st.Users, func(x User) bool { return x.Name == u.Name })
			if i < 0 {
				return errors.New("user not found")
			}
			s.st.Users[i].Links = append(slices.DeleteFunc(s.st.Users[i].Links, func(l Link) bool { return l.Provider == p.ID }), Link{p.ID, sub, label})
			return nil
		})
		if err != nil {
			fail(err.Error())
			return
		}
		s.st.logEvent(u.Name, "Linked a "+p.Name+" sign-in", false)
		samesiteRedirect(w, "/account?ok=linked")
		return
	}
	s.st.mu.Lock()
	i := slices.IndexFunc(s.st.Users, func(x User) bool {
		return slices.ContainsFunc(x.Links, func(l Link) bool { return l.Provider == p.ID && l.Subject == sub })
	})
	var name, totp string
	if i >= 0 {
		name, totp, tag = s.st.Users[i].Name, s.st.Users[i].TOTP, s.st.Users[i].tag()
	}
	s.st.mu.Unlock()
	if i < 0 {
		log.Printf("oauth %s: no user linked to %q from %s", p.ID, label, s.clientIP(r))
		fail("No account is linked to that " + p.Name + " account. Log in with your password, then link it under Account.")
		return
	}
	if totp != "" { // the provider replaces the password, not the second factor
		s.render(w, r, http.StatusOK, "login2fa", page{Title: "Two-factor authentication", Token: s.sign("2fa:"+name, tag, time.Now().Add(5*time.Minute))})
		return
	}
	s.startSession(w, r, name)
	samesiteRedirect(w, "/")
}

// samesiteRedirect moves on with a page instead of a 303: a redirect would still count as part of the
// provider's cross-site navigation, and the browser would hold back the strict session cookie.
func samesiteRedirect(w http.ResponseWriter, to string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	fmt.Fprintf(w, `<!doctype html><meta http-equiv="refresh" content="0;url=%s"><a href="%s">Continue</a>`, to, to)
}

// oauthAccount trades the code for an access token and reads the account it belongs to.
func (s *server) oauthAccount(r *http.Request, p Provider, code, verifier string) (sub, label string, err error) {
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {s.baseURL(r) + "/oauth/" + p.ID + "/callback"},
		"client_id": {p.ClientID}, "client_secret": {p.Secret}, "code_verifier": {verifier}}
	req, err := http.NewRequest("POST", p.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json") // GitHub answers form-encoded otherwise
	var tok struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
	}
	if err := doJSON(req, &tok); err != nil {
		return "", "", err
	}
	if tok.AccessToken == "" {
		return "", "", fmt.Errorf("no access token (%s)", tok.Error)
	}
	var info map[string]any
	if err := getJSON(p.UserURL, tok.AccessToken, &info); err != nil {
		return "", "", err
	}
	str := func(k string) string {
		if v, ok := info[k].(string); ok {
			return v
		}
		if v, ok := info[k].(json.Number); ok {
			return v.String()
		}
		return ""
	}
	sub = str("sub") // OpenID Connect; plain OAuth APIs such as GitHub's use "id"
	if sub == "" {
		sub = str("id")
	}
	for _, k := range []string{"email", "preferred_username", "login", "name"} {
		if label = str(k); label != "" {
			break
		}
	}
	if sub == "" {
		return "", "", errors.New("the user info has no sub or id")
	}
	return sub, trim(label, 100), nil
}
