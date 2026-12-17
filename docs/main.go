// Command docs serves the WakeUpLan documentation site, built with the Tessera UI kit.
//
//	go run ./docs                              # then open http://localhost:8080 (ADDR=:9000 to change)
//	OUT=_site BASE=/wakeuplan go run ./docs    # write it as static files, for GitHub Pages
//
// Each page is a "doc/<slug>" template in pages.html, listed in sections below.
package main

import (
	"bytes"
	"cmp"
	"embed"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/aufabdulnafea/tessera"
)

//go:embed layout.html pages.html static
var files embed.FS

type doc struct{ Slug, Title, Desc string }

type section struct {
	Title string
	Docs  []doc
}

var sections = []section{
	{"Getting started", []doc{
		{"introduction", "Introduction", "A small, secure web app to wake, shut down and schedule the computers on your network."},
		{"install", "Installation", "Run it with Docker Compose, or as a single Go binary."},
		{"first-run", "First run", "Claim the install with the setup code and add your first device."},
	}},
	{"Guides", []doc{
		{"devices", "Devices & Wake-on-LAN", "Add machines, wake them, and watch their status and services live."},
		{"shutdown", "Shutdown over SSH", "Power off, restart or suspend a machine with a key that can do nothing else."},
		{"scan", "Network scan", "Find the machines on your LAN and add one with a click."},
		{"agent", "Remote networks (ESP32 agent)", "Run the server anywhere, even behind a reverse proxy, with a $5 ESP32 on the LAN."},
		{"schedules", "Schedules", "Wake and shut down devices on a cron schedule."},
		{"users", "Users & 2FA", "Admins, users, per-device access, two-factor and sessions."},
		{"providers", "Sign-in providers", "Log in with OpenID Connect or OAuth 2.0 providers such as Google or GitHub."},
		{"email", "Email", "SMTP for password resets, password-change notices and activity alerts."},
		{"api", "API & Home Assistant", "Tokens for scripts and home automation."},
	}},
	{"Reference", []doc{
		{"flags", "Command-line flags", "Every flag the binary accepts."},
		{"security", "Security", "How WakeUpLan protects your network and your data."},
		{"troubleshooting", "Troubleshooting", "Locked out, magic packets that go nowhere, and other fixes."},
	}},
}

type page struct {
	Title    string
	Doc      doc
	Sections []section
	Prev     *doc
	Next     *doc
	Section  string
}

func main() {
	if out := os.Getenv("OUT"); out != "" {
		if err := export(out, os.Getenv("BASE")); err != nil {
			log.Fatal(err)
		}
		return
	}
	addr := cmp.Or(os.Getenv("ADDR"), ":8080")
	log.Println("docs on", addr)
	log.Fatal(http.ListenAndServe(addr, newSite()))
}

func newSite() http.Handler {
	var t *template.Template
	// render runs a template whose name is computed, which {{template}} can't do
	render := func(name string, data any) (template.HTML, error) {
		var b bytes.Buffer
		err := t.ExecuteTemplate(&b, name, data)
		return template.HTML(b.String()), err
	}
	t = template.Must(tessera.Templates(template.FuncMap{"render": render}).ParseFS(files, "layout.html", "pages.html"))

	var all []doc
	for _, s := range sections {
		all = append(all, s.Docs...)
	}

	mux := http.NewServeMux()
	mux.Handle("GET /ui/", tessera.Static())
	static, _ := fs.Sub(files, "static")
	mux.Handle("GET /docs-static/", http.StripPrefix("/docs-static/", http.FileServerFS(static)))
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		tessera.Render(w, t, http.StatusOK, "home", page{Sections: sections})
	})
	mux.HandleFunc("GET /docs/{slug}", func(w http.ResponseWriter, r *http.Request) {
		i := slices.IndexFunc(all, func(d doc) bool { return d.Slug == r.PathValue("slug") })
		if i < 0 {
			http.NotFound(w, r)
			return
		}
		p := page{Title: all[i].Title, Doc: all[i], Sections: sections}
		for _, s := range sections {
			if slices.Contains(s.Docs, all[i]) {
				p.Section = s.Title
			}
		}
		if i > 0 {
			p.Prev = &all[i-1]
		}
		if i+1 < len(all) {
			p.Next = &all[i+1]
		}
		tessera.Render(w, t, http.StatusOK, "docpage", p)
	})
	return tessera.Secure(mux)
}

// export writes the site under dir as static files, served at the URL prefix base (e.g. /wakeuplan on GitHub Pages).
func export(dir, base string) error {
	site := newSite()
	paths := []string{"/"}
	for _, s := range sections {
		for _, d := range s.Docs {
			paths = append(paths, "/docs/"+d.Slug)
		}
	}
	assets := []string{"/ui/ui.css", "/ui/ui.js", "/ui/htmx.min.js", "/ui/alpine.min.js"}
	statics, _ := fs.Glob(files, "static/*")
	for _, f := range statics {
		assets = append(assets, "/docs-static/"+strings.TrimPrefix(f, "static/"))
	}

	write := func(path string, b []byte) error {
		path = filepath.Join(dir, filepath.FromSlash(path))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		return os.WriteFile(path, b, 0o644)
	}
	get := func(path string) ([]byte, error) {
		w := httptest.NewRecorder()
		site.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != http.StatusOK {
			return nil, fmt.Errorf("%s: %d", path, w.Code)
		}
		return w.Body.Bytes(), nil
	}
	for _, p := range assets {
		b, err := get(p)
		if err == nil {
			err = write(p, b)
		}
		if err != nil {
			return err
		}
	}
	// every root-relative URL in the pages is an attribute value; code samples are escaped (&#34;) so they stay as written
	prefix := strings.NewReplacer(`="/`, `="`+base+"/")
	for _, p := range paths {
		b, err := get(p)
		if err == nil {
			err = write(p+"/index.html", []byte(prefix.Replace(string(b))))
		}
		if err != nil {
			return err
		}
	}
	return nil
}
