package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/fnv"
	"html/template"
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

	"github.com/aufabdulnafea/tessera"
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

	scanMu   sync.Mutex
	scanDone chan struct{} // closed when the running scan ends; nil while none runs
	scanRes  []found       // the last finished scan, kept so leaving the page loses nothing
	scanAt   time.Time
	scanAg   string // the agent that ran the last scan; empty = this server
}

type page struct {
	Title, Error, Flash string
	User                *User
	Token               string       // signed token carried by the 2FA form
	TOTPSecret          string       // shown while turning on two-factor
	TOTPQR              template.URL // the same secret as a QR code
	Codes               []string     // recovery codes, shown once

	Cards     []card
	Dev       Device // the device form
	New       bool   // device form: adding; settings: reopen the add-user popup
	Found     []found
	Users     []User
	Log       []Event
	PubKey    string
	ScannedAt time.Time // when .Found was scanned; zero before the first scan
	Scanning  bool
	Mail      Mail       // the SMTP password is never set here: see pubMail
	Providers []Provider // sign-in providers, without secrets: see providers
	AppURL    string     // settings: a guess at the app's address, only as a placeholder
	Devs      []Device   // settings: to choose a user's devices
	NewToken  string     // account: a new API token, shown once; settings: a new agent's link
	Agents    []agentView
	ScanAgent string // scan: which network was scanned; device form: the agents to choose from are in Agents
}

type agentView struct {
	Agent
	Online bool
	agentOnline
	Devices int // how many devices use it
}

// agents lists the agents, each with whether it is connected.
func (s *server) agents() []agentView {
	s.st.mu.Lock()
	defer s.st.mu.Unlock()
	var out []agentView
	for _, a := range s.st.Agents {
		o, on := s.st.online[a.ID]
		n := 0
		for _, d := range s.st.Devices {
			if d.Agent == a.ID {
				n++
			}
		}
		out = append(out, agentView{Agent: a, Online: on, agentOnline: o, Devices: n})
	}
	return out
}

type card struct {
	Device
	status
	NextWake, NextShutdown time.Time
}

// agent names a browser from its User-Agent, like "Firefox on Linux".
func agent(ua string) string {
	name := func(pairs ...string) string {
		for i := 0; i < len(pairs); i += 2 {
			if strings.Contains(ua, pairs[i]) {
				return pairs[i+1]
			}
		}
		return ""
	}
	b := name("Edg/", "Edge", "OPR/", "Opera", "Firefox/", "Firefox", "Chrome/", "Chrome", "Safari/", "Safari")
	o := name("Windows", "Windows", "Android", "Android", "iPhone", "iPhone", "iPad", "iPad", "Mac OS X", "macOS", "Linux", "Linux")
	switch {
	case b != "" && o != "":
		return b + " on " + o
	case b+o != "":
		return b + o
	}
	return "Unknown browser"
}

// appVersion busts the cache for the app's own stylesheet; tessera.Version covers the kit's files.
var appVersion = func() string {
	b, _ := staticFS.ReadFile("static/app.css")
	h := fnv.New32a()
	h.Write(b)
	return strconv.FormatUint(uint64(h.Sum32()), 36)
}()

func newServer(st *store, trustProxy bool, setupCode string) http.Handler {
	funcs := template.FuncMap{
		"newprov": func() Provider { return Provider{} },
		"agent":   agent,
		"phone": func(ua string) bool {
			return strings.Contains(ua, "Mobi") || strings.Contains(ua, "Android") || strings.Contains(ua, "iPad")
		},
		"appv": func() string { return appVersion },
	}
	s := &server{st: st, secret: []byte(st.Secret), tmpl: template.Must(tessera.Templates(funcs).Parse(uiHTML)),
		lim: limiter{m: map[string]*attempts{}}, trustProxy: trustProxy, setupCode: setupCode}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /login", func(w http.ResponseWriter, r *http.Request) {
		if s.noUsers() {
			http.Redirect(w, r, "/setup", http.StatusSeeOther)
			return
		}
		p := page{Title: "Log in", Mail: s.pubMail(), Providers: s.providers()}
		if r.URL.Query().Get("ok") == "reset" {
			p.Flash = "Password changed. Log in with your new password."
		}
		s.render(w, r, http.StatusOK, "login", p)
	})
	mux.HandleFunc("GET /forgot", s.forgot)
	mux.HandleFunc("POST /forgot", s.forgot)
	mux.HandleFunc("GET /reset", s.reset)
	mux.HandleFunc("POST /reset", s.reset)
	mux.HandleFunc("POST /login", s.login)
	mux.HandleFunc("GET /setup", s.setup)
	mux.HandleFunc("POST /setup", s.setup)
	mux.HandleFunc("POST /logout", s.logout)
	mux.HandleFunc("GET /oauth/{id}/start", s.oauthStart)
	mux.HandleFunc("GET /oauth/{id}/callback", s.oauthCallback)

	mux.HandleFunc("GET /{$}", s.auth(false, s.home))
	mux.HandleFunc("GET /devices", s.auth(false, s.grid))
	mux.HandleFunc("POST /devices/{id}/{verb}", s.auth(false, s.action))
	mux.HandleFunc("GET /api/devices", s.api(s.apiDevices))
	mux.HandleFunc("POST /api/devices/{id}/{verb}", s.api(s.apiAction))
	mux.HandleFunc("GET /devices/new", s.auth(true, s.deviceForm))
	mux.HandleFunc("GET /devices/{id}/edit", s.auth(true, s.deviceForm))
	mux.HandleFunc("POST /devices", s.auth(true, s.saveDevice))
	mux.HandleFunc("POST /devices/{id}", s.auth(true, s.saveDevice))
	mux.HandleFunc("GET /scan", s.auth(true, func(w http.ResponseWriter, r *http.Request, u *User) {
		p := s.scanPage(u)
		p.Title = "Scan network"
		s.render(w, r, http.StatusOK, "scan", p)
	}))
	mux.HandleFunc("POST /scan", s.auth(true, s.scan))
	mux.HandleFunc("GET /settings", s.auth(true, s.settings))
	mux.HandleFunc("POST /settings", s.auth(true, s.settings))
	mux.HandleFunc("GET /account", s.auth(false, s.account))
	mux.HandleFunc("POST /account", s.auth(false, s.account))

	static := http.FileServerFS(staticFS)
	mux.HandleFunc("GET /static/", func(w http.ResponseWriter, r *http.Request) {
		cc := "public, max-age=3600"
		if r.URL.Query().Has("v") { // versioned URLs change whenever the file does
			cc = "public, max-age=31536000, immutable"
		}
		w.Header().Set("Cache-Control", cc)
		static.ServeHTTP(w, r)
	})
	mux.Handle("GET /ui/", tessera.Static())
	mux.HandleFunc("GET /agent", s.agentWS)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	// CSP and security headers, and rejects cross-site form posts (CSRF) by Sec-Fetch-Site/Origin.
	return tessera.Secure(limitBody(mux))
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
	tessera.Render(w, s.tmpl, code, name, p)
}

// toast answers an htmx request with no content and a message for the toast list.
func toast(w http.ResponseWriter, msg string, ok bool, extra ...string) {
	tessera.Toast(w, msg, ok, extra...)
}

// cards are the devices u may use, with their status.
func (s *server) cards(u *User) []card {
	s.st.mu.Lock()
	defer s.st.mu.Unlock()
	now := time.Now()
	var out []card
	for _, d := range s.st.Devices {
		if !u.Can(d.ID) {
			continue
		}
		c := card{Device: d, status: s.st.status[d.ID]}
		if cr, err := parseCron(d.WakeCron); err == nil {
			c.NextWake = cr.next(now)
		}
		if cr, err := parseCron(d.ShutdownCron); err == nil && d.SSHUser != "" {
			c.NextShutdown = cr.next(now)
		}
		out = append(out, c)
	}
	slices.SortStableFunc(out, func(a, b card) int { return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
	return out
}

func (s *server) home(w http.ResponseWriter, r *http.Request, u *User) {
	s.render(w, r, http.StatusOK, "home", page{Title: "Devices", User: u, Cards: s.cards(u)})
}

// grid answers the dashboard's poll. It is asked for every 2 seconds, so an unchanged grid comes back as
// 204 (no swap): the cards keep their focus and hover, and the page stays quiet.
func (s *server) grid(w http.ResponseWriter, r *http.Request, u *User) {
	var b bytes.Buffer
	if err := s.tmpl.ExecuteTemplate(&b, "grid", page{User: u, Cards: s.cards(u)}); err != nil {
		log.Printf("render grid: %v", err)
		http.Error(w, "render failed", http.StatusInternalServerError)
		return
	}
	sum := sha256.Sum256(b.Bytes())
	w.Header().Set("Cache-Control", "no-store")
	if tessera.Unchanged(w, r, hex.EncodeToString(sum[:8])) {
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write(b.Bytes())
}

var errGone = errors.New("That device is gone.")

// power wakes, shuts down, restarts or suspends device id for u, and says what it did. who goes to the log.
func (s *server) power(u *User, id, verb, who string) (string, error) {
	d, ok := s.st.device(id)
	if !ok || !u.Can(id) {
		return "", errGone // a device the user may not use looks like one that doesn't exist
	}
	var busy errBusy
	if verb == "wake" {
		if err := s.st.doWake(d, who); errors.As(err, &busy) {
			return "", errors.New(d.Name + " is still " + busy.Error() + ".")
		} else if err != nil {
			return "", errors.New("Couldn't wake " + d.Name + ": " + err.Error())
		}
		return "Magic packet sent to " + d.Name + ".", nil
	}
	words, ok := powerWords[verb]
	if !ok {
		return "", errors.New("Unknown action.")
	}
	if d.SSHUser == "" {
		return "", errors.New(d.Name + " has no SSH user set, so WakeUpLan can't reach it over SSH.")
	}
	if powerCmd(d, verb) == "" {
		return "", errors.New(d.Name + " isn't set up to " + words[1] + " over SSH.")
	}
	if err := s.st.doPower(d, who, verb); errors.As(err, &busy) {
		return "", errors.New(d.Name + " is still " + busy.Error() + ".")
	} else if err != nil {
		return "", errors.New("Couldn't " + words[1] + " " + d.Name + ": " + err.Error())
	}
	return d.Name + map[string]string{"shutdown": " is shutting down.", "reboot": " is restarting.", "sleep": " is going to sleep."}[verb], nil
}

func (s *server) action(w http.ResponseWriter, r *http.Request, u *User) {
	msg, err := s.power(u, r.PathValue("id"), r.PathValue("verb"), u.Name)
	if err != nil {
		toast(w, err.Error(), false, "refresh")
		return
	}
	toast(w, msg, true, "refresh")
}

func (s *server) deviceForm(w http.ResponseWriter, r *http.Request, u *User) {
	p := page{User: u, New: true, Agents: s.agents()}
	if id := r.PathValue("id"); id != "" {
		d, ok := s.st.device(id)
		if !ok {
			http.NotFound(w, r)
			return
		}
		p.Dev, p.New = d, false
	} else { // prefilled from a scan result
		q := r.URL.Query()
		p.Dev = Device{Name: q.Get("name"), IP: q.Get("ip"), MAC: q.Get("mac"), Agent: q.Get("agent")}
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
			for i := range s.st.Users {
				s.st.Users[i].Devices = slices.DeleteFunc(s.st.Users[i].Devices, func(x string) bool { return x == id })
			}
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
		RebootCmd: strings.TrimSpace(r.FormValue("reboot_cmd")), SleepCmd: strings.TrimSpace(r.FormValue("sleep_cmd")),
		URL: strings.TrimSpace(r.FormValue("url")), Agent: r.FormValue("agent"),
		WakeCron: strings.Join(strings.Fields(r.FormValue("wake_cron")), " "), ShutdownCron: strings.Join(strings.Fields(r.FormValue("shutdown_cron")), " "),
	}
	var err error
	for _, f := range strings.FieldsFunc(r.FormValue("ports"), func(c rune) bool { return c == ',' || c == ' ' }) {
		n, perr := strconv.Atoi(f)
		if perr != nil {
			n = -1 // let validate say so
		}
		d.Ports = append(d.Ports, n)
	}
	if err = validate(&d, r.FormValue("ssh_port")); err == nil {
		err = s.st.edit(func() error {
			if d.Agent != "" && !slices.ContainsFunc(s.st.Agents, func(a Agent) bool { return a.ID == d.Agent }) {
				return errors.New("That agent was deleted. Choose another network.")
			}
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
			if old.IP == d.IP && old.SSHPort == d.SSHPort && old.Agent == d.Agent && r.FormValue("forget_key") == "" {
				d.HostKey = old.HostKey // keep the pinned SSH host key unless the address changed
			}
			s.st.Devices[i] = d
			return nil
		})
	}
	if err != nil {
		w.Header().Set("HX-Retarget", "#modal-body")
		s.render(w, r, http.StatusUnprocessableEntity, "deviceform", page{User: u, Dev: d, New: id == "", Error: err.Error(), Agents: s.agents()})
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
	case badCmd(d.ShutdownCmd) || badCmd(d.RebootCmd) || badCmd(d.SleepCmd):
		return errors.New("Each SSH command must be one line of up to 200 characters.")
	case len(d.Ports) > 16:
		return errors.New("List up to 16 service ports.")
	case slices.ContainsFunc(d.Ports, func(p int) bool { return p < 1 || p > 65535 }):
		return errors.New("Service ports must be numbers from 1 to 65535, separated by commas.")
	case d.URL != "" && !webURL(d.URL):
		return errors.New("The link must be a web address starting with http:// or https://.")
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
	if (d.RebootCmd != "" || d.SleepCmd != "") && d.SSHUser == "" {
		return errors.New("Restart and sleep need an SSH user.")
	}
	slices.Sort(d.Ports)
	d.Ports = slices.Compact(d.Ports)
	return nil
}

func badCmd(c string) bool { return len(c) > 200 || strings.ContainsAny(c, "\r\n\x00") }

func webURL(v string) bool {
	u, err := url.Parse(v)
	return err == nil && len(v) <= 300 && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}

// scan starts a scan unless one is running (?join only waits for a running one) and answers with the
// results. The scan runs on without the request, so leaving the page doesn't cancel it.
func (s *server) scan(w http.ResponseWriter, r *http.Request, u *User) {
	ag := r.FormValue("agent")
	var a *agentConn
	if ag != "" {
		if a = s.st.agent(ag); a == nil {
			toast(w, "That agent is offline, so it can't scan its network.", false)
			return
		}
	}
	s.scanMu.Lock()
	if s.scanDone == nil && !r.URL.Query().Has("join") {
		done := make(chan struct{})
		s.scanDone = done
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
			var res []found
			if a != nil {
				var err error
				if res, err = a.scan(ctx); err != nil {
					log.Printf("agent scan: %v", err)
				}
			} else {
				res = scan(ctx)
			}
			cancel()
			s.scanMu.Lock()
			s.scanRes, s.scanAt, s.scanAg, s.scanDone = res, time.Now(), ag, nil
			s.scanMu.Unlock()
			close(done)
		}()
	}
	done := s.scanDone
	s.scanMu.Unlock()
	if done != nil {
		select {
		case <-done:
		case <-r.Context().Done():
			return
		}
	}
	s.render(w, r, http.StatusOK, "found", s.scanPage(u))
}

// scanPage holds the last scan's results, each marked with the saved device it matches.
func (s *server) scanPage(u *User) page {
	s.scanMu.Lock()
	p := page{User: u, Found: slices.Clone(s.scanRes), ScannedAt: s.scanAt, Scanning: s.scanDone != nil, ScanAgent: s.scanAg}
	s.scanMu.Unlock()
	p.Agents = s.agents()
	s.st.mu.Lock()
	for i := range p.Found {
		for _, d := range s.st.Devices {
			if d.Agent != p.ScanAgent { // the same address on another network is another machine
				continue
			}
			if d.IP == p.Found[i].IP || p.Found[i].MAC != "" && strings.EqualFold(d.MAC, p.Found[i].MAC) {
				p.Found[i].Known = d.Name
			}
		}
	}
	s.st.mu.Unlock()
	return p
}

func (s *server) settings(w http.ResponseWriter, r *http.Request, u *User) {
	p := page{Title: "Settings", User: u}
	if r.Method == http.MethodPost {
		name := r.FormValue("name")
		var err error
		switch r.FormValue("action") {
		case "add":
			err = errors.New("Enter an email address.")
			if addr := strings.TrimSpace(r.FormValue("email")); addr != "" {
				err = s.st.addUser(name, addr, r.FormValue("password"), r.FormValue("password2"), r.FormValue("admin") != "")
			}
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
		case "mail", "mail-test":
			port, _ := strconv.Atoi(r.FormValue("port"))
			m := Mail{Host: strings.TrimSpace(r.FormValue("host")), Port: port, User: strings.TrimSpace(r.FormValue("user")), Pass: r.FormValue("pass"),
				From: strings.TrimSpace(r.FormValue("from")), URL: strings.TrimSpace(r.FormValue("url")), Notify: r.FormValue("notify")}
			if r.FormValue("port") != "" && port == 0 {
				m.Port = -1 // not a number: let checkMail say so
			}
			if err = checkMail(&m); err == nil {
				err = s.st.edit(func() error {
					if m.Pass == "" && m.Host == s.st.Mail.Host && m.User == s.st.Mail.User {
						m.Pass = s.st.Mail.Pass // an empty field keeps the saved password
					}
					s.st.Mail = m
					return nil
				})
			}
			name, p.Flash = "", "Email settings saved."
			if err == nil && r.FormValue("action") == "mail-test" {
				switch {
				case !m.On():
					err = errors.New("Enter an SMTP server and sender first.")
				case u.Email == "":
					err = errors.New("Settings saved. Add your own email address under Account, then send a test.")
				default:
					err = m.send(u.Email, email{Subject: "WakeUpLan can send email", Preheader: "Your SMTP settings work.",
						Tone: "ok", Badge: "Test email", Heading: "Email is working",
						Body:   []string{"Good news: WakeUpLan can send email through your server. Password resets and notifications will arrive just like this one."},
						Facts:  [][2]string{{"SMTP server", net.JoinHostPort(m.Host, strconv.Itoa(m.Port))}, {"Sender", m.From}, {"Notifications", map[string]string{"": "Off", "fail": "Failures only", "all": "All activity"}[m.Notify]}},
						Button: "Open WakeUpLan", Link: m.URL})
					if err != nil {
						err = errors.New("Settings saved, but the test email failed: " + err.Error())
					}
					p.Flash = "Settings saved. A test email is on its way to " + u.Email + "."
				}
			}
		case "provider":
			err = s.saveProvider(Provider{Name: strings.TrimSpace(r.FormValue("pname")), Issuer: strings.TrimSpace(r.FormValue("issuer")),
				AuthURL: strings.TrimSpace(r.FormValue("auth_url")), TokenURL: strings.TrimSpace(r.FormValue("token_url")), UserURL: strings.TrimSpace(r.FormValue("user_url")),
				ClientID: strings.TrimSpace(r.FormValue("client_id")), Secret: strings.TrimSpace(r.FormValue("secret")), Scopes: strings.Join(strings.Fields(r.FormValue("scopes")), " ")}, r.FormValue("edit") != "")
			name, p.Flash = strings.TrimSpace(r.FormValue("pname")), "Saved the sign-in provider."
		case "provider-delete":
			err = s.deleteProvider(r.FormValue("id"))
			name, p.Flash = r.FormValue("id"), "Deleted the sign-in provider."
		case "access":
			err = s.st.editUser(name, func(x *User) error {
				x.Limited, x.Devices = r.FormValue("limited") != "", nil
				for _, id := range r.Form["dev"] {
					if slices.ContainsFunc(s.st.Devices, func(d Device) bool { return d.ID == id }) {
						x.Devices = append(x.Devices, id)
					}
				}
				return nil
			})
			p.Flash = "Saved which devices " + name + " can use."
		case "agent-add":
			name = strings.TrimSpace(r.FormValue("aname"))
			err = errors.New("Give the agent a name of up to 64 characters, like Home or Office.")
			if name != "" && len(name) <= 64 {
				secret := newToken()
				err = s.st.edit(func() error {
					s.st.Agents = append(s.st.Agents, Agent{ID: newToken()[:12], Name: name, TokenHash: hashToken(secret), Created: time.Now()})
					return nil
				})
				if err == nil {
					p.NewToken = s.baseURL(r) + "/agent#" + secret
				}
			}
			p.Flash = "Added agent " + name + ". Copy its link now: it isn't shown again."
		case "agent-delete":
			id := r.FormValue("id")
			err = s.st.edit(func() error {
				if slices.ContainsFunc(s.st.Devices, func(d Device) bool { return d.Agent == id }) {
					return errors.New("Devices still use that agent. Move them to another network first.")
				}
				i := slices.IndexFunc(s.st.Agents, func(a Agent) bool { return a.ID == id })
				if i < 0 {
					return errors.New("That agent is already gone.")
				}
				name = s.st.Agents[i].Name
				s.st.Agents = slices.Delete(s.st.Agents, i, i+1)
				return nil
			})
			if err == nil {
				s.st.kickAgent(id)
			}
			p.Flash = "Deleted agent " + name + ". Its token no longer works."
		case "reset-2fa":
			err = s.st.editUser(name, func(x *User) error { x.TOTP, x.TOTPStep, x.Recovery, x.Sessions = "", 0, nil, nil; x.Gen++; return nil })
			p.Flash = "Two-factor authentication is off for " + name + ". They can turn it on again under Account."
		}
		if err != nil {
			p.Error, p.Flash = err.Error(), ""
			p.New = r.FormValue("action") == "add" // reopens the add-user popup with the error in it
		} else {
			s.st.logEvent(u.Name, map[string]string{"add": "Added user ", "delete": "Deleted user ", "reset-2fa": "Reset two-factor for ", "access": "Changed device access for ",
				"mail": "Changed the email settings", "mail-test": "Changed the email settings",
				"provider": "Saved sign-in provider ", "provider-delete": "Deleted sign-in provider ", "agent-add": "Added agent ", "agent-delete": "Deleted agent "}[r.FormValue("action")]+name, false)
		}
	}
	s.st.mu.Lock()
	p.Users = slices.Clone(s.st.Users)
	p.Log = slices.Clone(s.st.Log)
	p.Devs = slices.Clone(s.st.Devices)
	s.st.mu.Unlock()
	slices.Reverse(p.Log)
	p.Mail = s.pubMail()
	p.Providers = s.providers()
	p.Agents = s.agents()
	p.AppURL = s.baseURL(r)
	p.PubKey = keyLine(s.st.signer.PublicKey())
	s.render(w, r, http.StatusOK, "settings", p)
}

// State names the card's look: waking, stopping, unknown, up or down.
func (c card) State() string {
	switch c.Pending {
	case "wake", "reboot":
		return "waking"
	case "shutdown", "sleep":
		return "stopping"
	}
	switch {
	case !c.Known:
		return "unknown"
	case c.Up:
		return "up"
	}
	return "down"
}

func (c card) IsOpen(port int) bool { return slices.Contains(c.Open, port) }

func (c card) Label() string {
	if l, ok := map[string]string{"reboot": "Restarting", "sleep": "Going to sleep"}[c.Pending]; ok {
		return l
	}
	return map[string]string{"waking": "Waking", "stopping": "Shutting down", "unknown": "Checking", "up": "Online", "down": "Offline"}[c.State()]
}
