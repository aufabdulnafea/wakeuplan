package main

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

//go:embed ui.html
var uiHTML string

//go:embed static
var staticFS embed.FS

type server struct {
	st         *store
	secret     []byte
	tmpl       *template.Template
	lim        limiter
	trustProxy bool
	setupCode  string // needed to create the first account
}

type page struct {
	Title, Error, Flash string
	User                *User
	Token               string       // signed token carried by the 2FA form
	TOTPSecret          string       // shown while turning on two-factor
	TOTPQR              template.URL // the same secret as a QR code
	Codes               []string     // recovery codes, shown once

	Cards   []card
	Dev     Device // the device form
	New     bool
	Found   []found
	Users   []User
	Log     []Event
	PubKey  string
	Scanned bool
}

type card struct {
	Device
	status
	NextWake, NextShutdown time.Time
}

func newServer(st *store, trustProxy bool, setupCode string) http.Handler {
	funcs := template.FuncMap{
		"ago": func(t time.Time) string {
			d := time.Since(t).Round(time.Second)
			switch {
			case d < 10*time.Second:
				return "just now"
			case d < time.Minute:
				return strconv.Itoa(int(d.Seconds())) + "s ago"
			case d < time.Hour:
				return strconv.Itoa(int(d.Minutes())) + "m ago"
			case d < 48*time.Hour:
				return strconv.Itoa(int(d.Hours())) + "h ago"
			}
			return t.Format("Jan 2")
		},
		"when": func(t time.Time) string {
			if time.Until(t) < 24*time.Hour && t.Day() == time.Now().Day() {
				return "today " + t.Format("15:04")
			}
			if time.Until(t) < 7*24*time.Hour {
				return t.Format("Mon 15:04")
			}
			return t.Format("Jan 2 15:04")
		},
	}
	s := &server{st: st, secret: []byte(st.Secret), tmpl: template.Must(template.New("").Funcs(funcs).Parse(uiHTML)),
		lim: limiter{m: map[string]*attempts{}}, trustProxy: trustProxy, setupCode: setupCode}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /login", func(w http.ResponseWriter, r *http.Request) {
		if s.noUsers() {
			http.Redirect(w, r, "/setup", http.StatusSeeOther)
			return
		}
		s.render(w, r, http.StatusOK, "login", page{Title: "Log in"})
	})
	mux.HandleFunc("POST /login", s.login)
	mux.HandleFunc("GET /setup", s.setup)
	mux.HandleFunc("POST /setup", s.setup)
	mux.HandleFunc("POST /logout", s.logout)

	mux.HandleFunc("GET /{$}", s.auth(false, s.home))
	mux.HandleFunc("GET /devices", s.auth(false, s.grid))
	mux.HandleFunc("POST /devices/{id}/wake", s.auth(false, s.action))
	mux.HandleFunc("POST /devices/{id}/shutdown", s.auth(false, s.action))
	mux.HandleFunc("GET /devices/new", s.auth(true, s.deviceForm))
	mux.HandleFunc("GET /devices/{id}/edit", s.auth(true, s.deviceForm))
	mux.HandleFunc("POST /devices", s.auth(true, s.saveDevice))
	mux.HandleFunc("POST /devices/{id}", s.auth(true, s.saveDevice))
	mux.HandleFunc("GET /scan", s.auth(true, func(w http.ResponseWriter, r *http.Request, u *User) {
		s.render(w, r, http.StatusOK, "scan", page{Title: "Scan network", User: u})
	}))
	mux.HandleFunc("POST /scan", s.auth(true, s.scan))
	mux.HandleFunc("GET /settings", s.auth(true, s.settings))
	mux.HandleFunc("POST /settings", s.auth(true, s.settings))
	mux.HandleFunc("GET /account", s.auth(false, s.account))
	mux.HandleFunc("POST /account", s.auth(false, s.account))

	static := http.FileServerFS(staticFS)
	mux.HandleFunc("GET /static/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=3600")
		static.ServeHTTP(w, r)
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	// Rejects cross-site form posts (CSRF) by Sec-Fetch-Site/Origin.
	return securityHeaders(http.NewCrossOriginProtection().Handler(limitBody(mux)))
}

const csp = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"

func securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		hd.Set("Content-Security-Policy", csp)
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("Referrer-Policy", "no-referrer")
		hd.Set("Cross-Origin-Opener-Policy", "same-origin")
		hd.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		h.ServeHTTP(w, r)
	})
}

func limitBody(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
		h.ServeHTTP(w, r)
	})
}

// auth lets in logged-in users (admins only when admin is set); others go to the login page.
func (s *server) auth(admin bool, h func(http.ResponseWriter, *http.Request, *User)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u := s.user(r)
		if u == nil {
			if r.Header.Get("HX-Request") != "" {
				w.Header().Set("HX-Redirect", "/login")
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		if admin && !u.Admin {
			http.Error(w, "admins only", http.StatusForbidden)
			return
		}
		h(w, r, u)
	}
}

func (s *server) render(w http.ResponseWriter, r *http.Request, code int, name string, p page) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	if err := s.tmpl.ExecuteTemplate(w, name, p); err != nil {
		log.Printf("render %s: %v", name, err)
	}
}

// toast answers an htmx request with no content and a message for the toast list.
func toast(w http.ResponseWriter, msg string, ok bool, extra ...string) {
	ev := map[string]any{"toast": map[string]any{"msg": msg, "ok": ok}}
	for _, e := range extra {
		ev[e] = true
	}
	b, _ := json.Marshal(ev)
	w.Header().Set("HX-Trigger", string(b))
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) cards() []card {
	s.st.mu.Lock()
	defer s.st.mu.Unlock()
	now := time.Now()
	out := make([]card, len(s.st.Devices))
	for i, d := range s.st.Devices {
		out[i] = card{Device: d, status: s.st.status[d.ID]}
		if c, err := parseCron(d.WakeCron); err == nil {
			out[i].NextWake = c.next(now)
		}
		if c, err := parseCron(d.ShutdownCron); err == nil && d.SSHUser != "" {
			out[i].NextShutdown = c.next(now)
		}
	}
	slices.SortStableFunc(out, func(a, b card) int { return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
	return out
}

func (s *server) home(w http.ResponseWriter, r *http.Request, u *User) {
	s.render(w, r, http.StatusOK, "home", page{Title: "Devices", User: u, Cards: s.cards()})
}

func (s *server) grid(w http.ResponseWriter, r *http.Request, u *User) {
	s.render(w, r, http.StatusOK, "grid", page{User: u, Cards: s.cards()})
}

func (s *server) action(w http.ResponseWriter, r *http.Request, u *User) {
	d, ok := s.st.device(r.PathValue("id"))
	if !ok {
		toast(w, "That device is gone.", false, "refresh")
		return
	}
	if strings.HasSuffix(r.URL.Path, "/wake") {
		if err := s.st.doWake(d, u.Name); err != nil {
			toast(w, "Couldn't wake "+d.Name+": "+err.Error(), false)
			return
		}
		toast(w, "Magic packet sent to "+d.Name+".", true, "refresh")
		return
	}
	if d.SSHUser == "" {
		toast(w, d.Name+" has no SSH user set, so it can't be shut down.", false)
		return
	}
	if err := s.st.doShutdown(d, u.Name); err != nil {
		toast(w, "Couldn't shut down "+d.Name+": "+err.Error(), false)
		return
	}
	toast(w, d.Name+" is shutting down.", true, "refresh")
}

func (s *server) deviceForm(w http.ResponseWriter, r *http.Request, u *User) {
	p := page{User: u, New: true}
	if id := r.PathValue("id"); id != "" {
		d, ok := s.st.device(id)
		if !ok {
			http.NotFound(w, r)
			return
		}
		p.Dev, p.New = d, false
	} else { // prefilled from a scan result
		q := r.URL.Query()
		p.Dev = Device{Name: q.Get("name"), IP: q.Get("ip"), MAC: q.Get("mac")}
	}
	s.render(w, r, http.StatusOK, "deviceform", p)
}

var sshUserRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.\\-]{0,63}$`)

func (s *server) saveDevice(w http.ResponseWriter, r *http.Request, u *User) {
	id := r.PathValue("id")
	if r.FormValue("action") == "delete" {
		var name string
		s.st.edit(func() error {
			s.st.Devices = slices.DeleteFunc(s.st.Devices, func(d Device) bool {
				if d.ID == id {
					name = d.Name
				}
				return d.ID == id
			})
			return nil
		})
		s.st.logEvent(u.Name, "Deleted device "+name, false)
		toast(w, "Deleted "+name+".", true, "saved", "refresh")
		return
	}
	d := Device{
		ID: id, Name: strings.TrimSpace(r.FormValue("name")), MAC: strings.TrimSpace(r.FormValue("mac")),
		IP: strings.TrimSpace(r.FormValue("ip")), Broadcast: strings.TrimSpace(r.FormValue("broadcast")),
		SSHUser: strings.TrimSpace(r.FormValue("ssh_user")), ShutdownCmd: strings.TrimSpace(r.FormValue("shutdown_cmd")),
		WakeCron: strings.Join(strings.Fields(r.FormValue("wake_cron")), " "), ShutdownCron: strings.Join(strings.Fields(r.FormValue("shutdown_cron")), " "),
	}
	err := validate(&d, r.FormValue("ssh_port"))
	if err == nil {
		err = s.st.edit(func() error {
			if d.ID == "" {
				d.ID = newToken()[:12]
				s.st.Devices = append(s.st.Devices, d)
				return nil
			}
			i := slices.IndexFunc(s.st.Devices, func(x Device) bool { return x.ID == d.ID })
			if i < 0 {
				return errors.New("That device was deleted.")
			}
			old := s.st.Devices[i]
			if old.IP == d.IP && old.SSHPort == d.SSHPort && r.FormValue("forget_key") == "" {
				d.HostKey = old.HostKey // keep the pinned SSH host key unless the address changed
			}
			s.st.Devices[i] = d
			return nil
		})
	}
	if err != nil {
		w.Header().Set("HX-Retarget", "#modal-body")
		s.render(w, r, http.StatusUnprocessableEntity, "deviceform", page{User: u, Dev: d, New: id == "", Error: err.Error()})
		return
	}
	s.st.logEvent(u.Name, "Saved device "+d.Name, false)
	toast(w, "Saved "+d.Name+".", true, "saved", "refresh")
}

// validate checks a device from the form; everything is admin input, but still checked at the boundary.
func validate(d *Device, port string) error {
	switch {
	case d.Name == "" || len(d.Name) > 64:
		return errors.New("Give the device a name of up to 64 characters.")
	case net.ParseIP(d.IP) == nil:
		return errors.New("Enter the device's IP address, like 192.168.1.20.")
	case d.Broadcast != "" && net.ParseIP(d.Broadcast).To4() == nil:
		return errors.New("The broadcast address must be an IPv4 address, like 192.168.1.255, or empty.")
	case d.SSHUser != "" && !sshUserRe.MatchString(d.SSHUser):
		return errors.New("That SSH user name isn't valid.")
	case len(d.ShutdownCmd) > 200 || strings.ContainsAny(d.ShutdownCmd, "\r\n\x00"):
		return errors.New("The shutdown command must be one line of up to 200 characters.")
	}
	mac, err := net.ParseMAC(d.MAC)
	if err != nil || len(mac) != 6 {
		return errors.New("Enter the MAC address, like 3c:7c:3f:12:ab:cd.")
	}
	d.MAC = mac.String()
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return errors.New("The SSH port must be a number from 1 to 65535.")
		}
		if n != 22 {
			d.SSHPort = n
		}
	}
	if d.ShutdownCmd == defaultShutdown {
		d.ShutdownCmd = ""
	}
	for _, c := range []struct{ v, what string }{{d.WakeCron, "Wake"}, {d.ShutdownCron, "Shutdown"}} {
		if c.v == "" {
			continue
		}
		if _, err := parseCron(c.v); err != nil {
			return fmt.Errorf("%s schedule: %v", c.what, err)
		}
	}
	if d.ShutdownCron != "" && d.SSHUser == "" {
		return errors.New("A shutdown schedule needs an SSH user.")
	}
	return nil
}

func (s *server) scan(w http.ResponseWriter, r *http.Request, u *User) {
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	res := scan(ctx)
	s.st.mu.Lock()
	for i := range res {
		for _, d := range s.st.Devices {
			if d.IP == res[i].IP || res[i].MAC != "" && strings.EqualFold(d.MAC, res[i].MAC) {
				res[i].Known = d.Name
			}
		}
	}
	s.st.mu.Unlock()
	s.render(w, r, http.StatusOK, "found", page{User: u, Found: res, Scanned: true})
}

func (s *server) settings(w http.ResponseWriter, r *http.Request, u *User) {
	p := page{Title: "Settings", User: u}
	if r.Method == http.MethodPost {
		name := r.FormValue("name")
		var err error
		switch r.FormValue("action") {
		case "add":
			err = s.st.addUser(name, r.FormValue("password"), r.FormValue("password2"), r.FormValue("admin") != "")
			p.Flash = "Added " + name + "."
		case "delete":
			err = s.st.edit(func() error {
				if name == u.Name {
					return errors.New("You can't delete yourself.")
				}
				s.st.Users = slices.DeleteFunc(s.st.Users, func(x User) bool { return x.Name == name })
				return nil
			})
			p.Flash = "Deleted " + name + "."
		case "reset-2fa":
			err = s.st.editUser(name, func(x *User) error { x.TOTP, x.TOTPStep, x.Recovery = "", 0, nil; x.Gen++; return nil })
			p.Flash = "Two-factor authentication is off for " + name + ". They can turn it on again under Account."
		}
		if err != nil {
			p.Error, p.Flash = err.Error(), ""
		} else {
			s.st.logEvent(u.Name, "Users: "+r.FormValue("action")+" "+name, false)
		}
	}
	s.st.mu.Lock()
	p.Users = slices.Clone(s.st.Users)
	p.Log = slices.Clone(s.st.Log)
	s.st.mu.Unlock()
	slices.Reverse(p.Log)
	p.PubKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.st.signer.PublicKey()))) + " wakeuplan"
	s.render(w, r, http.StatusOK, "settings", p)
}

// State names the card's look: waking, stopping, unknown, up or down.
func (c card) State() string {
	switch {
	case c.Pending == "wake":
		return "waking"
	case c.Pending == "shutdown":
		return "stopping"
	case !c.Known:
		return "unknown"
	case c.Up:
		return "up"
	}
	return "down"
}

func (c card) Label() string {
	return map[string]string{"waking": "Waking", "stopping": "Shutting down", "unknown": "Checking", "up": "Online", "down": "Offline"}[c.State()]
}
