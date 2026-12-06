package main

import (
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestPreview writes the review pages with sample packages to $REVIEW_PREVIEW, for looking at the design.
func TestPreview(t *testing.T) {
	out := os.Getenv("REVIEW_PREVIEW")
	if out == "" {
		t.Skip("set REVIEW_PREVIEW to a folder")
	}
	ts, st, a := adminSetup(t)
	a.fetch = func(code string) (map[string]bool, bool, error) {
		if strings.HasPrefix(code, "0004000000055D00") {
			return nil, false, nil
		}
		return map[string]bool{"00100000": true}, true, nil
	}
	pts, _ := setupWithStore(t, st)
	c := newClient(t, pts)
	for _, body := range []string{
		`{"code":"000400000011C400-466920F849B94E6E","addresses":["00100000","00100004"]}`,
		`{"code":"000400000011C400-466920F849B94E6E","addresses":["00100000","00100004","00100008","0010000C"]}`,
		`{"code":"0004000000055D00-C582E699CEBEDF79","addresses":["00200000","00200010","00200020"]}`,
	} {
		p := c.pkg(c.nonce(), body)
		if code := c.send(p, c.sign(p)); code != http.StatusAccepted {
			t.Fatal(code)
		}
	}
	_, cookie := signIn(t, ts, "admin", "right password")
	pages := map[string]string{"queue.html": "/review", "approved.html": "/review?in=approved"}
	_, login := getPage(t, ts, "/review/login", "")
	os.MkdirAll(out, 0o755)
	os.WriteFile(filepath.Join(out, "login.html"), []byte(strings.ReplaceAll(login, "/review/static/", "static/")), 0o644)
	for name, path := range pages {
		_, html := getPage(t, ts, path, cookie)
		os.WriteFile(filepath.Join(out, name), []byte(strings.ReplaceAll(html, "/review/static/", "static/")), 0o644)
	}
	sub, _ := fs.Sub(staticFiles, "static")
	fs.WalkDir(sub, ".", func(p string, d fs.DirEntry, err error) error {
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(out, "static", p), 0o755)
		}
		b, _ := fs.ReadFile(sub, p)
		return os.WriteFile(filepath.Join(out, "static", p), b, 0o644)
	})
}
