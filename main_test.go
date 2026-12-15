package main

import (
	"bytes"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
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
	acct := url.Values{"username": {"admin"}, "password": {"correct horse"}, "password2": {"correct horse"}}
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

	// A plain user may wake but not edit devices.
	want(c.do("POST", "/settings", url.Values{"action": {"add"}, "name": {"bob"}, "password": {"bobs password"}, "password2": {"bobs password"}}), 200, "")
	b := &client{t: t, srv: srv, jar: map[string]*http.Cookie{}}
	want(b.do("POST", "/login", url.Values{"username": {"bob"}, "password": {"nope nope nope"}}), 401, "")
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
}
