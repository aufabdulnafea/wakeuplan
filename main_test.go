package main

import (
	"bytes"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"net/netip"
	"net/textproto"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func init() { bcryptCost = 4 } // fast tests

func TestCron(t *testing.T) {
	loc := time.UTC
	at := func(s string) time.Time { v, _ := time.ParseInLocation("2006-01-02 15:04", s, loc); return v }
	for _, c := range []struct{ spec, from, want string }{
		{"30 7 * * 1-5", "2026-12-18 08:00", "2026-12-21 07:30"}, // Friday after 7:30 -> Monday
		{"*/15 * * * *", "2026-12-15 10:01", "2026-12-15 10:15"},
		{"0 0 1 * *", "2026-12-15 10:00", "2027-01-01 00:00"},
		{"0 9 * * 7", "2026-12-15 10:00", "2026-12-20 09:00"},  // 7 is Sunday
		{"0 9 13 * 5", "2026-12-15 10:00", "2026-12-18 09:00"}, // day OR weekday when both are set
		{"@daily", "2026-12-15 10:00", "2026-12-16 00:00"},
		{"5/20 3 * * *", "2026-12-15 03:06", "2026-12-15 03:25"},
		{"0 0 30 2 *", "2026-12-15 10:00", "0001-01-01 00:00"}, // never
	} {
		cr, err := parseCron(c.spec)
		if err != nil {
			t.Fatalf("%s: %v", c.spec, err)
		}
		if got := cr.next(at(c.from)); !got.Equal(at(c.want)) && !(got.IsZero() && c.want[0] == '0') {
			t.Errorf("%s from %s: got %s, want %s", c.spec, c.from, got, c.want)
		}
		if n := cr.next(at(c.from)); !n.IsZero() && !cr.match(n) {
			t.Errorf("%s: next %s doesn't match", c.spec, n)
		}
	}
	for _, bad := range []string{"", "* * * *", "60 * * * *", "* 24 * * *", "* * 0 * *", "*/0 * * * *", "5-1 * * * *", "a * * * *"} {
		if _, err := parseCron(bad); err == nil {
			t.Errorf("%q: want an error", bad)
		}
	}
}

func TestInitials(t *testing.T) {
	for in, want := range map[string]string{"admin": "A", "jane.doe": "JD", "a_b-c": "AB", "-x": "X", "": ""} {
		if got := initials(in); got != want {
			t.Errorf("initials(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMagicPacket(t *testing.T) {
	mac, _ := net.ParseMAC("3c:7c:3f:12:ab:cd")
	p := magicPacket(mac)
	if len(p) != 102 || !bytes.Equal(p[:6], []byte{255, 255, 255, 255, 255, 255}) || !bytes.Equal(p[96:], mac) {
		t.Fatalf("bad packet % x", p)
	}
	if got := lastAddr(netip.MustParsePrefix("192.168.1.20/24")).String(); got != "192.168.1.255" {
		t.Fatal(got)
	}
	if got := lastAddr(netip.MustParsePrefix("10.0.5.1/22")).String(); got != "10.0.7.255" {
		t.Fatal(got)
	}
}

func TestValidate(t *testing.T) {
	ok := Device{Name: "PC", IP: "192.168.1.5", MAC: "3C-7C-3F-12-AB-CD", ShutdownCmd: defaultShutdown}
	d := ok
	if err := validate(&d, "22"); err != nil || d.MAC != "3c:7c:3f:12:ab:cd" || d.ShutdownCmd != "" || d.SSHPort != 0 {
		t.Fatal(err, d)
	}
	for _, bad := range []func(*Device) string{
		func(d *Device) string { d.Name = ""; return "" },
		func(d *Device) string { d.IP = "pc.local"; return "" },
		func(d *Device) string { d.MAC = "zz"; return "" },
		func(d *Device) string { d.Broadcast = "::1"; return "" },
		func(d *Device) string { d.SSHUser = "-oProxyCommand=x"; return "" },
		func(d *Device) string { d.SSHUser = "u"; d.ShutdownCmd = "a\nb"; return "" },
		func(d *Device) string { d.WakeCron = "every day"; return "" },
		func(d *Device) string { d.ShutdownCron = "0 23 * * *"; return "" }, // no SSH user
		func(d *Device) string { return "70000" },
		func(d *Device) string { d.Ports = []int{0}; return "" },
		func(d *Device) string { d.Ports = []int{70000}; return "" },
		func(d *Device) string { d.Ports = make([]int, 17); return "" },
		func(d *Device) string { d.URL = "javascript:alert(1)"; return "" },
		func(d *Device) string { d.URL = "https://"; return "" },
		func(d *Device) string { d.RebootCmd = suggestReboot; return "" }, // no SSH user
		func(d *Device) string { d.SSHUser = "u"; d.SleepCmd = "a\nb"; return "" },
	} {
		d := ok
		port := bad(&d)
		if err := validate(&d, port); err == nil {
			t.Errorf("want an error for %+v port %q", d, port)
		}
	}
}

// client keeps cookies and sends the same-origin headers a browser would.
type client struct {
	t   *testing.T
	srv *httptest.Server
	jar map[string]*http.Cookie
}

func (c *client) do(method, path string, form url.Values, hdr ...string) *http.Response {
	req, _ := http.NewRequest(method, c.srv.URL+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	for _, ck := range c.jar {
		req.AddCookie(ck)
	}
	cl := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := cl.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	for _, ck := range res.Cookies() {
		c.jar[ck.Name] = ck
	}
	return res
}

func TestPortsAndKeyLine(t *testing.T) {
	d := Device{Name: "PC", IP: "192.168.1.5", MAC: "3c:7c:3f:12:ab:cd", Ports: []int{8006, 22, 8006}, URL: "https://pve.lan:8006"}
	if err := validate(&d, ""); err != nil || len(d.Ports) != 2 || d.Ports[0] != 22 {
		t.Fatal(err, d.Ports)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	open := l.Addr().(*net.TCPAddr).Port
	l2, _ := net.Listen("tcp", "127.0.0.1:0")
	closed := l2.Addr().(*net.TCPAddr).Port
	l2.Close()
	if got := openPorts(t.Context(), "127.0.0.1", []int{closed, open}, time.Second); len(got) != 1 || got[0] != open {
		t.Fatal(got)
	}
	st, err := openStore(filepath.Join(t.TempDir(), "d.json"))
	if err != nil {
		t.Fatal(err)
	}
	line := keyLine(st.signer.PublicKey())
	if !strings.HasPrefix(line, `restrict,command="case $SSH_ORIGINAL_COMMAND in sudo\ shutdown\ -h\ now|sudo\ shutdown\ -r\ now|sudo\ systemctl\ suspend)`) ||
		strings.Contains(line, "'") || !strings.HasSuffix(line, " wakeuplan") {
		t.Fatal(line)
	}
}

func TestAccessAndAPI(t *testing.T) {
	st, err := openStore(filepath.Join(t.TempDir(), "d.json"))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(newServer(st, false, "setup123"))
	defer srv.Close()
	want := func(res *http.Response, code int) string {
		t.Helper()
		b, _ := io.ReadAll(res.Body)
		if res.StatusCode != code {
			t.Fatalf("%s %s: got %d, want %d: %s", res.Request.Method, res.Request.URL.Path, res.StatusCode, code, b)
		}
		return string(b)
	}
	c := &client{t: t, srv: srv, jar: map[string]*http.Cookie{}}
	want(c.do("POST", "/setup", url.Values{"code": {"setup123"}, "username": {"admin"}, "email": {"admin@example.com"}, "password": {"correct horse"}, "password2": {"correct horse"}}), 303)
	// Broadcast to loopback, so the tests send no packets onto the LAN.
	st.edit(func() error {
		st.Devices = []Device{{ID: "aaa", Name: "Alpha", IP: "127.0.0.1", MAC: "aa:bb:cc:dd:ee:01", Broadcast: "127.0.0.1"},
			{ID: "bbb", Name: "Bravo", IP: "127.0.0.1", MAC: "aa:bb:cc:dd:ee:02", Broadcast: "127.0.0.1"}}
		return nil
	})
	want(c.do("POST", "/settings", url.Values{"action": {"add"}, "name": {"bob"}, "email": {"bob@example.com"}, "password": {"bobs password"}, "password2": {"bobs password"}}), 200)
	want(c.do("POST", "/settings", url.Values{"action": {"access"}, "name": {"bob"}, "limited": {"1"}, "dev": {"aaa", "nope"}}), 200)
	if u := st.Users[1]; !u.Limited || len(u.Devices) != 1 || u.Devices[0] != "aaa" {
		t.Fatal(u.Limited, u.Devices)
	}

	b := &client{t: t, srv: srv, jar: map[string]*http.Cookie{}}
	want(b.do("POST", "/login", url.Values{"username": {"bob"}, "password": {"bobs password"}}), 303)
	if g := want(b.do("GET", "/devices", nil), 200); !strings.Contains(g, "Alpha") || strings.Contains(g, "Bravo") {
		t.Fatal("bob sees the wrong devices:", g)
	}
	res := b.do("POST", "/devices/bbb/wake", nil, "HX-Request", "true")
	if want(res, 204); !strings.Contains(res.Header.Get("HX-Trigger"), "gone") {
		t.Fatal(res.Header.Get("HX-Trigger"))
	}

	// A token needs the password, and is shown once.
	want(b.do("POST", "/account", url.Values{"action": {"token-new"}, "token_name": {"HA"}, "current": {"wrong"}}), 400)
	tok := regexp.MustCompile(`wul_[0-9a-f]{48}`).FindString(want(b.do("POST", "/account", url.Values{"action": {"token-new"}, "token_name": {"HA"}, "current": {"bobs password"}}), 200))
	if tok == "" {
		t.Fatal("no token shown")
	}
	api := &client{t: t, srv: srv, jar: map[string]*http.Cookie{}}
	bearer := []string{"Authorization", "Bearer " + tok}
	var devs []apiDevice
	if err := json.Unmarshal([]byte(want(api.do("GET", "/api/devices", nil, bearer...), 200)), &devs); err != nil || len(devs) != 1 || devs[0].ID != "aaa" {
		t.Fatal(err, devs)
	}
	want(api.do("POST", "/api/devices/aaa/wake", nil, bearer...), 200)
	want(api.do("POST", "/api/devices/bbb/wake", nil, bearer...), 404)
	want(api.do("POST", "/api/devices/aaa/reboot", nil, bearer...), 400) // no SSH user
	want(api.do("GET", "/settings", nil, bearer...), 303)                // a token is no session
	want(api.do("GET", "/api/devices", nil, "Authorization", "Bearer wul_nope"), 401)

	want(b.do("POST", "/account", url.Values{"action": {"token-revoke"}, "id": {st.Users[1].Tokens[0].ID}}), 303)
	want(api.do("GET", "/api/devices", nil, bearer...), 401)

	// Deleting a device takes it off limited users' lists.
	want(c.do("POST", "/devices/aaa", url.Values{"action": {"delete"}}, "HX-Request", "true"), 204)
	if len(st.Users[1].Devices) != 0 || !st.Users[1].Limited {
		t.Fatal(st.Users[1])
	}
}

func TestFlows(t *testing.T) {
	st, err := openStore(filepath.Join(t.TempDir(), "d.json"))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(newServer(st, false, "setup123"))
	defer srv.Close()
	c := &client{t: t, srv: srv, jar: map[string]*http.Cookie{}}
	want := func(res *http.Response, code int, loc string) {
		t.Helper()
		if res.StatusCode != code || loc != "" && res.Header.Get("Location") != loc {
			t.Fatalf("%s: got %d %s, want %d %s", res.Request.URL.Path, res.StatusCode, res.Header.Get("Location"), code, loc)
		}
	}

	want(c.do("GET", "/", nil), 303, "/login")
	want(c.do("GET", "/login", nil), 303, "/setup")
	acct := url.Values{"username": {"admin"}, "email": {"admin@example.com"}, "password": {"correct horse"}, "password2": {"correct horse"}}
	acct.Set("code", "wrong")
	want(c.do("POST", "/setup", acct), 401, "")
	acct.Set("code", "setup123")
	want(c.do("POST", "/setup", acct), 303, "/")
	want(c.do("GET", "/", nil), 200, "")
	want(c.do("POST", "/setup", acct), 303, "/login") // only once

	// CSRF: a cross-site post is refused even with the cookie.
	dev := url.Values{"name": {"NAS"}, "ip": {"127.0.0.1"}, "mac": {"aa:bb:cc:dd:ee:ff"}}
	want(c.do("POST", "/devices", dev, "Sec-Fetch-Site", "cross-site"), 403, "")
	want(c.do("POST", "/devices", dev, "HX-Request", "true"), 204, "")
	if len(st.Devices) != 1 || st.Devices[0].Name != "NAS" {
		t.Fatal(st.Devices)
	}
	res := c.do("POST", "/devices/"+st.Devices[0].ID+"/shutdown", nil, "HX-Request", "true")
	if want(res, 204, ""); !strings.Contains(res.Header.Get("HX-Trigger"), "no SSH user") {
		t.Fatal(res.Header.Get("HX-Trigger"))
	}

	want(c.do("GET", "/scan", nil), 200, "")       // renders before any scan
	want(c.do("POST", "/scan?join", nil), 200, "") // nothing running: answers at once, starts no scan
	want(c.do("GET", "/scan", nil), 200, "")

	// A plain user may wake but not edit devices.
	bob := url.Values{"action": {"add"}, "name": {"bob"}, "password": {"bobs password"}, "password2": {"bobs password"}}
	c.do("POST", "/settings", bob) // no email: refused
	if len(st.Users) != 1 {
		t.Fatal("added a user without an email")
	}
	bob.Set("email", "Bob@example.com")
	want(c.do("POST", "/settings", bob), 200, "")
	b := &client{t: t, srv: srv, jar: map[string]*http.Cookie{}}
	want(b.do("POST", "/login", url.Values{"username": {"bob"}, "password": {"nope nope nope"}}), 401, "")
	want(b.do("POST", "/login", url.Values{"username": {"bob@example.com"}, "password": {"bobs password"}}), 303, "/") // email works too
	want(b.do("POST", "/login", url.Values{"username": {"bob"}, "password": {"bobs password"}}), 303, "/")
	want(b.do("POST", "/devices", dev, "HX-Request", "true"), 403, "")
	want(b.do("GET", "/settings", nil), 403, "")
	want(b.do("GET", "/devices", nil), 200, "")

	// Changing the password ends the other sessions.
	want(b.do("POST", "/account", url.Values{"current": {"bobs password"}, "new": {"bobs new password"}, "new2": {"bobs new password"}}), 303, "/account?ok=password")
	old := b.jar["session"]
	want(b.do("GET", "/devices", nil), 200, "")
	b.jar["session"] = &http.Cookie{Name: "session", Value: "x" + old.Value}
	want(b.do("GET", "/devices", nil), 303, "/login")

	// The login limiter blocks after 5 failures.
	x := &client{t: t, srv: srv, jar: map[string]*http.Cookie{}}
	for range 5 {
		x.do("POST", "/login", url.Values{"username": {"admin"}, "password": {"guess"}})
	}
	want(x.do("POST", "/login", url.Values{"username": {"admin"}, "password": {"correct horse"}}), 429, "")

	// Security headers are on every response.
	if csp := c.do("GET", "/login", nil).Header.Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self'") {
		t.Fatal(csp)
	}
	// The inline theme script must reach the page unescaped, or its CSP hash won't match and it is blocked.
	if b, _ := io.ReadAll(c.do("GET", "/login", nil).Body); !strings.Contains(string(b), "<script>"+themeJS+"</script>") {
		t.Fatal("inline theme script altered by the template")
	}

	// The PWA manifest is public and every icon it lists is served.
	var m struct{ Icons []struct{ Src string } }
	if err := json.NewDecoder(c.do("GET", "/static/manifest.json", nil).Body).Decode(&m); err != nil || len(m.Icons) == 0 {
		t.Fatal(err, m)
	}
	for _, i := range m.Icons {
		want(c.do("GET", i.Src, nil), 200, "")
	}
}

func TestPhysical(t *testing.T) {
	if _, err := os.Stat("/sys/class/net/lo"); err != nil {
		t.Skip("no /sys/class/net")
	}
	if physical("lo") {
		t.Error("lo counted as physical")
	}
	for _, p := range localNets() {
		t.Log("scans", p)
	}
}

// fakeSMTP accepts one message per connection, without TLS or auth, and hands over its raw text.
func fakeSMTP(t *testing.T) (port string, msgs chan string) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	msgs = make(chan string, 10)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				tp := textproto.NewConn(conn)
				tp.PrintfLine("220 fake")
				for {
					line, err := tp.ReadLine()
					if err != nil {
						return
					}
					switch cmd := strings.ToUpper(strings.Fields(line + " x")[0]); cmd {
					case "DATA":
						tp.PrintfLine("354 go on")
						b, _ := tp.ReadDotBytes()
						msgs <- string(b)
						tp.PrintfLine("250 ok")
					case "QUIT":
						tp.PrintfLine("221 bye")
						return
					default:
						tp.PrintfLine("250 ok")
					}
				}
			}()
		}
	}()
	_, port, _ = net.SplitHostPort(ln.Addr().String())
	return port, msgs
}

// textPart decodes a message's plain-text part.
func textPart(t *testing.T, raw string) string {
	t.Helper()
	m, err := mail.ReadMessage(strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	_, params, _ := mime.ParseMediaType(m.Header.Get("Content-Type"))
	p, err := multipart.NewReader(m.Body, params["boundary"]).NextPart()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(p)
	return string(b)
}

func TestMailAndReset(t *testing.T) {
	port, msgs := fakeSMTP(t)
	st, err := openStore(filepath.Join(t.TempDir(), "d.json"))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(newServer(st, false, "setup123"))
	defer srv.Close()
	c := &client{t: t, srv: srv, jar: map[string]*http.Cookie{}}
	acct := url.Values{"code": {"setup123"}, "username": {"admin"}, "email": {"admin@example.com"}, "password": {"correct horse"}, "password2": {"correct horse"}}
	c.do("POST", "/setup", acct)
	next := func() string {
		t.Helper()
		select {
		case m := <-msgs:
			return m
		case <-time.After(5 * time.Second):
			t.Fatal("no email")
		}
		return ""
	}

	if res := c.do("POST", "/settings", url.Values{"action": {"mail"}, "host": {"127.0.0.1"}, "port": {"x"}}); res.StatusCode != 200 || st.Mail.Host != "" {
		t.Fatal("bad settings saved", st.Mail)
	}
	c.do("POST", "/settings", url.Values{"action": {"mail"}, "host": {"127.0.0.1"}, "port": {port}, "from": {"wake@example.com"}, "url": {"http://wake.test/"}})
	if !st.Mail.On() || st.Mail.URL != "http://wake.test" {
		t.Fatal(st.Mail)
	}
	if res := c.do("POST", "/account", url.Values{"action": {"email"}, "current": {"correct horse"}, "email": {"admin@example.com"}}); res.Header.Get("Location") != "/account?ok=email" {
		t.Fatal(res.StatusCode)
	}
	c.do("POST", "/settings", url.Values{"action": {"mail-test"}, "host": {"127.0.0.1"}, "port": {port}, "from": {"wake@example.com"}, "url": {"http://wake.test"}})
	if m := next(); !strings.Contains(m, "To: <admin@example.com>") || !strings.Contains(textPart(t, m), "Email is working") {
		t.Fatal(m)
	}

	// Forgot password: same answer for unknown accounts, a link for known ones.
	x := &client{t: t, srv: srv, jar: map[string]*http.Cookie{}}
	x.do("POST", "/forgot", url.Values{"who": {"nobody"}})
	x.do("POST", "/forgot", url.Values{"who": {"ADMIN@example.com"}})
	body := textPart(t, next())
	i := strings.Index(body, "http://wake.test/reset?t=")
	if i < 0 {
		t.Fatal(body)
	}
	link, _ := url.Parse(strings.Fields(body[i:])[0])
	tok := link.Query().Get("t")
	if res := x.do("GET", "/reset?t="+url.QueryEscape(tok), nil); res.StatusCode != 200 {
		t.Fatal(res.StatusCode)
	}
	if res := x.do("POST", "/reset", url.Values{"t": {tok}, "password": {"a new long one"}, "password2": {"a new long one"}}); res.Header.Get("Location") != "/login?ok=reset" {
		t.Fatal(res.StatusCode)
	}
	if !strings.Contains(textPart(t, next()), "password was changed") {
		t.Fatal("no password-changed email")
	}
	if res := x.do("POST", "/reset", url.Values{"t": {tok}, "password": {"another long one"}, "password2": {"another long one"}}); res.StatusCode != http.StatusGone {
		t.Fatal("reset link worked twice:", res.StatusCode)
	}
	if res := x.do("POST", "/login", url.Values{"username": {"admin"}, "password": {"a new long one"}}); res.Header.Get("Location") != "/" {
		t.Fatal("new password refused")
	}
}

func TestSessionsAndOAuth(t *testing.T) {
	st, err := openStore(filepath.Join(t.TempDir(), "d.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.addUser("alice", "alice@example.com", "alices password", "alices password", true); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(newServer(st, false, ""))
	defer srv.Close()
	login := func() *client {
		c := &client{t: t, srv: srv, jar: map[string]*http.Cookie{}}
		if res := c.do("POST", "/login", url.Values{"username": {"alice"}, "password": {"alices password"}}, "User-Agent", "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0"); res.StatusCode != 303 {
			t.Fatal(res.Status)
		}
		return c
	}
	code := func(c *client, path string) int { return c.do("GET", path, nil).StatusCode }
	a, b, c := login(), login(), login()
	if len(st.Users[0].Sessions) != 3 {
		t.Fatal(st.Users[0].Sessions)
	}
	res := a.do("GET", "/account", nil)
	body, _ := io.ReadAll(res.Body)
	if n := strings.Count(string(body), "This browser"); n != 1 || !strings.Contains(string(body), "Firefox on Linux") {
		t.Fatalf("want one current session marked, got %d", n)
	}
	// Revoke b's session from a: b is out, a and c stay in.
	bID := st.Users[0].Sessions[1].ID
	a.do("POST", "/account", url.Values{"action": {"revoke"}, "sid": {bID}})
	if code(b, "/account") != 303 || code(a, "/account") != 200 || code(c, "/account") != 200 {
		t.Fatal("revoke ended the wrong sessions")
	}
	// Logging out ends that session on the server, so a copied cookie stops working too.
	saved := *c.jar["session"]
	c.do("POST", "/logout", nil)
	c.jar["session"] = &saved
	if code(c, "/account") != 303 || len(st.Users[0].Sessions) != 1 {
		t.Fatal("logout left the session", st.Users[0].Sessions)
	}

	// A fake OAuth 2.0 provider, GitHub-style: numeric id, form-encoded unless JSON is asked for.
	var gotVerifier string
	prov := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			u := "http://" + r.Host
			json.NewEncoder(w).Encode(map[string]string{"issuer": u, "authorization_endpoint": u + "/auth", "token_endpoint": u + "/token", "userinfo_endpoint": u + "/user"})
		case "/token":
			gotVerifier = r.FormValue("code_verifier")
			if r.FormValue("code") != "good" || r.FormValue("client_secret") != "shh" {
				w.Write([]byte(`{"error":"bad_verification_code"}`))
				return
			}
			w.Write([]byte(`{"access_token":"at1"}`))
		case "/user":
			if r.Header.Get("Authorization") != "Bearer at1" {
				w.WriteHeader(401)
				return
			}
			w.Write([]byte(`{"id":12345678901,"login":"alice-gh"}`))
		}
	}))
	defer prov.Close()
	a.do("POST", "/settings", url.Values{"action": {"provider"}, "pname": {"Git Hub"}, "client_id": {"cid"}, "secret": {"shh"},
		"auth_url": {prov.URL + "/auth"}, "token_url": {prov.URL + "/token"}, "user_url": {prov.URL + "/user"}})
	if len(st.Providers) != 1 || st.Providers[0].ID != "git-hub" {
		t.Fatal(st.Providers)
	}
	a.do("POST", "/settings", url.Values{"action": {"provider"}, "pname": {"Corp SSO"}, "client_id": {"cid"}, "secret": {"shh"}, "issuer": {prov.URL + "/"}})
	if len(st.Providers) != 2 || st.Providers[1].TokenURL != prov.URL+"/token" || st.Providers[1].Scopes != "openid email profile" {
		t.Fatal(st.Providers)
	}
	// adding a name that exists is refused; editing keeps the secret when the field is empty
	a.do("POST", "/settings", url.Values{"action": {"provider"}, "pname": {"Corp SSO"}, "client_id": {"other"}, "secret": {"x"}, "issuer": {prov.URL}})
	a.do("POST", "/settings", url.Values{"action": {"provider"}, "edit": {"1"}, "pname": {"Corp SSO"}, "client_id": {"cid2"}, "issuer": {prov.URL}})
	if len(st.Providers) != 2 || st.Providers[1].ClientID != "cid2" || st.Providers[1].Secret != "shh" {
		t.Fatal(st.Providers)
	}
	if b, _ := io.ReadAll(a.do("GET", "/settings", nil).Body); !strings.Contains(string(b), "Save Corp SSO") || !strings.Contains(string(b), "Add provider") {
		t.Fatal(b)
	}
	// flow runs the browser's side: start, then the provider's redirect back with code.
	flow := func(c *client, start, code string) *http.Response {
		res := c.do("GET", start, nil)
		loc, _ := url.Parse(res.Header.Get("Location"))
		if q := loc.Query(); res.StatusCode != 303 || q.Get("code_challenge") == "" || !strings.HasSuffix(q.Get("redirect_uri"), "/oauth/git-hub/callback") {
			t.Fatal(res.Status, loc)
		}
		return c.do("GET", "/oauth/git-hub/callback?"+url.Values{"code": {code}, "state": {loc.Query().Get("state")}}.Encode(), nil, "Sec-Fetch-Site", "cross-site")
	}
	x := &client{t: t, srv: srv, jar: map[string]*http.Cookie{}}
	if res := flow(x, "/oauth/git-hub/start", "good"); res.StatusCode != 401 { // not linked yet
		t.Fatal(res.Status)
	}
	if res := flow(a, "/oauth/git-hub/start?link", "good"); res.StatusCode != 200 || len(st.Users[0].Links) != 1 || st.Users[0].Links[0].Subject != "12345678901" {
		t.Fatal(res.Status, st.Users[0].Links)
	}
	if pkce(gotVerifier) == "" || len(gotVerifier) < 43 {
		t.Fatal("no PKCE verifier sent")
	}
	if res := flow(x, "/oauth/git-hub/start", "bad"); res.StatusCode != 401 {
		t.Fatal(res.Status)
	}
	if res := flow(x, "/oauth/git-hub/start", "good"); res.StatusCode != 200 || code(x, "/account") != 200 {
		t.Fatal("linked login failed", res.Status)
	}
	// A state that doesn't match the cookie is refused.
	y := &client{t: t, srv: srv, jar: map[string]*http.Cookie{}}
	y.do("GET", "/oauth/git-hub/start", nil)
	if res := y.do("GET", "/oauth/git-hub/callback?code=good&state=forged", nil); res.StatusCode != 401 || code(y, "/account") != 303 {
		t.Fatal(res.Status)
	}
	// Deleting the provider drops the links.
	a.do("POST", "/settings", url.Values{"action": {"provider-delete"}, "id": {"git-hub"}})
	if len(st.Providers) != 1 || len(st.Users[0].Links) != 0 {
		t.Fatal(st.Providers, st.Users[0].Links)
	}
}

func TestClaim(t *testing.T) {
	st, err := openStore(filepath.Join(t.TempDir(), "d.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := st.claim("a", "shutdown"); !ok {
		t.Fatal("first claim refused")
	}
	if busy, ok := st.claim("a", "wake"); ok || busy != "shutdown" {
		t.Fatalf("second claim: %q %v", busy, ok)
	}
	if _, ok := st.claim("b", "wake"); !ok {
		t.Fatal("another device is not busy")
	}
	st.setPending("a", "", 0) // a failed action frees the device
	if _, ok := st.claim("a", "wake"); !ok {
		t.Fatal("claim after clear refused")
	}
	st.setPending("a", "wake", -time.Second) // an expired wait frees it too
	if _, ok := st.claim("a", "sleep"); !ok {
		t.Fatal("claim after expiry refused")
	}
}
