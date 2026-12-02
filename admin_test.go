package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

type fakeAccounts map[string]*account

func (f fakeAccounts) find(_ context.Context, username string) (*account, error) {
	return f[username], nil
}

const testOrigin = "https://submit.example"

func adminSetup(t *testing.T) (*httptest.Server, *store, *admin) {
	t.Helper()
	st, err := openStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := newServer(st, false)
	hash, _ := bcrypt.GenerateFromPassword([]byte("right password"), bcrypt.MinCost)
	other, _ := bcrypt.GenerateFromPassword([]byte("other password"), bcrypt.MinCost)
	a := newAdmin(s, fakeAccounts{
		"hails": {ID: 1, Username: "hails", Hash: string(hash)},
		"bob":   {ID: 2, Username: "bob", Hash: string(other)},
	}, "hails", testOrigin)
	a.fetch = func(code string) (map[string]bool, bool, error) {
		return map[string]bool{"00100000": true}, true, nil
	}
	ts := httptest.NewServer(a.routes())
	t.Cleanup(ts.Close)
	return ts, st, a
}

var noRedirect = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func postForm(t *testing.T, u, origin, cookie string, form url.Values) *http.Response {
	t.Helper()
	req, _ := http.NewRequest("POST", u, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	if cookie != "" {
		req.AddCookie(&http.Cookie{Name: adminCookie, Value: cookie})
	}
	resp, err := noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func signIn(t *testing.T, ts *httptest.Server, user, pass string) (int, string) {
	resp := postForm(t, ts.URL+"/review/login", testOrigin, "", url.Values{"username": {user}, "password": {pass}})
	for _, c := range resp.Cookies() {
		if c.Name == adminCookie && c.Value != "" {
			if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteStrictMode || c.Path != "/review" {
				t.Fatalf("cookie flags: %+v", c)
			}
			return resp.StatusCode, c.Value
		}
	}
	return resp.StatusCode, ""
}

func getPage(t *testing.T, ts *httptest.Server, path, cookie string) (int, string) {
	req, _ := http.NewRequest("GET", ts.URL+path, nil)
	if cookie != "" {
		req.AddCookie(&http.Cookie{Name: adminCookie, Value: cookie})
	}
	resp, err := noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func csrfOf(t *testing.T, page string) string {
	m := regexp.MustCompile(`name="csrf" value="([0-9a-f]{64})"`).FindStringSubmatch(page)
	if m == nil {
		t.Fatal("no csrf token on the page")
	}
	return m[1]
}

func TestOnlyTheSuperadminSignsIn(t *testing.T) {
	ts, _, _ := adminSetup(t)
	if code, _ := getPage(t, ts, "/review", ""); code != http.StatusSeeOther {
		t.Fatalf("page without a session: %d", code)
	}
	if code, c := signIn(t, ts, "hails", "wrong"); code != http.StatusUnauthorized || c != "" {
		t.Fatalf("wrong password: %d", code)
	}
	if code, c := signIn(t, ts, "bob", "other password"); code != http.StatusUnauthorized || c != "" {
		t.Fatalf("another FlexDex account: %d", code)
	}
	if code, c := signIn(t, ts, "Hails", "right password"); code != http.StatusUnauthorized || c != "" {
		t.Fatalf("name in other case: %d", code)
	}
	code, c := signIn(t, ts, "hails", "right password")
	if code != http.StatusSeeOther || c == "" {
		t.Fatalf("superadmin: %d", code)
	}
	if code, body := getPage(t, ts, "/review", c); code != http.StatusOK || !strings.Contains(body, "All caught up") {
		t.Fatalf("page: %d", code)
	}
}

func TestDisabledAccountRefused(t *testing.T) {
	ts, _, a := adminSetup(t)
	a.acc.(fakeAccounts)["hails"].Disabled = true
	if code, c := signIn(t, ts, "hails", "right password"); code != http.StatusUnauthorized || c != "" {
		t.Fatalf("disabled: %d", code)
	}
}

func TestSignInFromAnotherSiteRefused(t *testing.T) {
	ts, _, _ := adminSetup(t)
	for _, origin := range []string{"", "https://evil.example", "null"} {
		resp := postForm(t, ts.URL+"/review/login", origin, "", url.Values{"username": {"hails"}, "password": {"right password"}})
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("origin %q: %d", origin, resp.StatusCode)
		}
	}
}

func TestWrongPasswordsLockSigningIn(t *testing.T) {
	ts, _, _ := adminSetup(t)
	for i := 0; i < loginFailLimit; i++ {
		signIn(t, ts, "hails", "wrong")
	}
	if code, c := signIn(t, ts, "hails", "right password"); code != http.StatusTooManyRequests || c != "" {
		t.Fatalf("after %d wrong passwords: %d", loginFailLimit, code)
	}
}

func TestActionsNeedTheSessionsToken(t *testing.T) {
	ts, st, _ := adminSetup(t)
	receipt := queueOne(t, st)
	_, c := signIn(t, ts, "hails", "right password")
	_, page := getPage(t, ts, "/review", c)
	csrf := csrfOf(t, page)
	if !strings.Contains(page, "Pokémon Omega Ruby") || !regexp.MustCompile(`class="stat good"><span class="n">1</span>`).MatchString(page) || !strings.Contains(page, `<span class="n">1</span><span class="l">In the published list`) {
		t.Fatalf("package not shown as expected:\n%s", page)
	}

	wrong := "0"
	if csrf[0] == '0' {
		wrong = "1"
	}
	form := url.Values{"do": {"approve"}, "receipt": {receipt}, "csrf": {wrong + csrf[1:]}}
	if r := postForm(t, ts.URL+"/review/act", testOrigin, c, form); r.StatusCode != http.StatusForbidden {
		t.Fatalf("wrong token: %d", r.StatusCode)
	}
	form.Set("csrf", csrf)
	if r := postForm(t, ts.URL+"/review/act", "https://evil.example", c, form); r.StatusCode != http.StatusForbidden {
		t.Fatalf("other origin: %d", r.StatusCode)
	}
	if r := postForm(t, ts.URL+"/review/act", testOrigin, "", form); r.StatusCode != http.StatusForbidden {
		t.Fatalf("no session: %d", r.StatusCode)
	}
	if _, err := os.Stat(filepath.Join(st.dir, "queue", receipt+".package")); err != nil {
		t.Fatal("refused actions moved the package")
	}
	if r := postForm(t, ts.URL+"/review/act", testOrigin, c, form); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("approve: %d", r.StatusCode)
	}
	if _, err := os.Stat(filepath.Join(st.dir, "approved", receipt+".package")); err != nil {
		t.Fatal("approve didn't move the package")
	}
	if _, page := getPage(t, ts, "/review?in=approved", c); !strings.Contains(page, "merge.ps1") {
		t.Fatal("approved package shows no merge line")
	}
}

func TestBanNeedsTheBox(t *testing.T) {
	ts, st, _ := adminSetup(t)
	_, c := signIn(t, ts, "hails", "right password")
	_, page := getPage(t, ts, "/review", c)
	key := strings.Repeat("ab", 16)
	form := url.Values{"do": {"ban"}, "key": {key}, "csrf": {csrfOf(t, page)}}
	if r := postForm(t, ts.URL+"/review/act", testOrigin, c, form); r.StatusCode != http.StatusBadRequest || st.banned(key) {
		t.Fatalf("ban without the box: %d", r.StatusCode)
	}
	form.Set("sure", "yes")
	if r := postForm(t, ts.URL+"/review/act", testOrigin, c, form); r.StatusCode != http.StatusSeeOther || !st.banned(key) {
		t.Fatalf("ban: %d", r.StatusCode)
	}
}

func TestSignOutEndsTheSession(t *testing.T) {
	ts, _, _ := adminSetup(t)
	_, c := signIn(t, ts, "hails", "right password")
	_, page := getPage(t, ts, "/review", c)
	if r := postForm(t, ts.URL+"/review/logout", testOrigin, c, url.Values{"csrf": {csrfOf(t, page)}}); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("sign out: %d", r.StatusCode)
	}
	if code, _ := getPage(t, ts, "/review", c); code != http.StatusSeeOther {
		t.Fatalf("old cookie still works: %d", code)
	}
}

// queueOne puts a package in the queue as the public API would, signed by a fresh install key.
func queueOne(t *testing.T, st *store) string {
	pts, _ := setupWithStore(t, st)
	c := newClient(t, pts)
	body := `{"code":"000400000011C400-466920F849B94E6E","addresses":["00100000","00100004"]}`
	p := c.pkg(c.nonce(), body)
	if code := c.send(p, c.sign(p)); code != http.StatusAccepted {
		t.Fatalf("queueing a package: %d", code)
	}
	ms, _ := st.list("queue")
	return ms[len(ms)-1].Receipt
}

func setupWithStore(t *testing.T, st *store) (*httptest.Server, *server) {
	s := newServer(st, false)
	ts := httptest.NewServer(s.routes())
	t.Cleanup(ts.Close)
	return ts, s
}

func TestStylesServedAndNoInlineStyles(t *testing.T) {
	ts, _, _ := adminSetup(t)
	for _, p := range []string{"/review/static/review.css", "/review/static/fonts/figtree-latin.woff2"} {
		if code, _ := getPage(t, ts, p, ""); code != http.StatusOK {
			t.Fatalf("%s: %d", p, code)
		}
	}
	if code, _ := getPage(t, ts, "/review/static/fonts/", ""); code != http.StatusNotFound {
		t.Fatalf("folder listing: %d", code)
	}
	_, c := signIn(t, ts, "hails", "right password")
	_, page := getPage(t, ts, "/review", c)
	_, login := getPage(t, ts, "/review/login", "")
	for _, p := range []string{page, login} {
		if strings.Contains(p, "style=") || strings.Contains(p, "<style") || strings.Contains(p, "<script") {
			t.Fatal("inline style or script on a page the CSP would block")
		}
	}
}
