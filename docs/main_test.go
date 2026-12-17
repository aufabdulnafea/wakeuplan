package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The export renders every page (so every doc/<slug> template must exist) and prefixes root links with BASE.
func TestExport(t *testing.T) {
	dir := t.TempDir()
	if err := export(dir, "/wakeuplan"); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"index.html", "docs/api/index.html", "ui/ui.css", "docs-static/docs.css"} {
		if _, err := os.Stat(filepath.Join(dir, p)); err != nil {
			t.Error(err)
		}
	}
	b, _ := os.ReadFile(filepath.Join(dir, "docs/install/index.html"))
	if !strings.Contains(string(b), `href="/wakeuplan/docs/flags"`) || strings.Contains(string(b), `href="/docs/`) {
		t.Error("links not prefixed with BASE")
	}
}
