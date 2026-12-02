package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// The review page at submit.hails.app/review: each package with what it adds, and approve, reject and ban.
// Only the FlexDex superadmin (NMSUBMIT_ADMIN_USER) signs in. It has a listener of its own, so the public
// API's routes never include it; Caddy sends /review there.

const (
	adminCookie     = "nmsubmit_review"
	adminSessionTTL = 12 * time.Hour
	loginIPLimit    = 10 // sign-in attempts per address in loginWindow
	loginFailLimit  = 5  // wrong passwords in loginWindow, then nobody can try until the window passes
	loginWindow     = 15 * time.Minute
	publishedTTL    = 10 * time.Minute
	hintsBase       = "https://raw.githubusercontent.com/Hailey-Ross/zakuro/nativemons-hints/hints/"
)

// The page's stylesheet and FlexDex's fonts (OFL, licenses beside them).
//
//go:embed static
var staticFiles embed.FS

var gameNames = map[string]string{
	"0004000000055D00": "X", "0004000000055E00": "Y", "000400000011C400": "Omega Ruby", "000400000011C500": "Alpha Sapphire",
	"0004000000164800": "Sun", "0004000000175E00": "Moon", "00040000001B5000": "Ultra Sun", "00040000001B5100": "Ultra Moon",
}

type adminSession struct {
	expires time.Time
	csrf    string
}

type publishedList struct {
	at    time.Time
	set   map[string]bool
	found bool
	err   error
}

type admin struct {
	srv    *server
	acc    accounts
	user   string
	origin string
	dummy  []byte
	fetch  func(code string) (map[string]bool, bool, error)

	mu        sync.Mutex
	sessions  map[string]adminSession // sha256 of the cookie's token -> session
	fails     []time.Time
	published map[string]publishedList
}

func newAdmin(srv *server, acc accounts, user, origin string) *admin {
	dummy, _ := bcrypt.GenerateFromPassword([]byte("never a password"), bcrypt.DefaultCost)
	a := &admin{srv: srv, acc: acc, user: user, origin: origin, dummy: dummy,
		sessions: map[string]adminSession{}, published: map[string]publishedList{}}
	a.fetch = fetchPublished
	return a
}

func (a *admin) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /review", a.page)
	mux.HandleFunc("GET /review/login", a.loginPage)
	mux.HandleFunc("POST /review/login", a.login)
	mux.HandleFunc("POST /review/logout", a.logout)
	mux.HandleFunc("POST /review/act", a.act)
	sub, _ := fs.Sub(staticFiles, "static")
	files := http.StripPrefix("/review/static/", http.FileServerFS(sub))
	mux.HandleFunc("GET /review/static/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/") {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "public, max-age=86400")
		files.ServeHTTP(w, r)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; font-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})
}

func hashToken(tok string) string {
	sum := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(sum[:])
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// session is the signed-in session of this request, if any.
func (a *admin) session(r *http.Request) (string, *adminSession) {
	c, err := r.Cookie(adminCookie)
	if err != nil || len(c.Value) != 64 {
		return "", nil
	}
	h := hashToken(c.Value)
	a.mu.Lock()
	defer a.mu.Unlock()
	s, ok := a.sessions[h]
	if !ok {
		return "", nil
	}
	if a.srv.now().After(s.expires) {
		delete(a.sessions, h)
		return "", nil
	}
	return h, &s
}

// Forms are only taken from this site: browsers always send Origin with a form POST.
func (a *admin) sameOrigin(r *http.Request) bool {
	return r.Header.Get("Origin") == a.origin
}

func (a *admin) checkCSRF(r *http.Request, s *adminSession) bool {
	return subtle.ConstantTimeCompare([]byte(r.PostForm.Get("csrf")), []byte(s.csrf)) == 1
}

func setCookie(w http.ResponseWriter, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: adminCookie, Value: value, Path: "/review", MaxAge: maxAge,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
}

func (a *admin) loginPage(w http.ResponseWriter, r *http.Request) {
	if _, s := a.session(r); s != nil {
		http.Redirect(w, r, "/review", http.StatusSeeOther)
		return
	}
	render(w, http.StatusOK, "login", loginView{})
}

type loginView struct {
	Error    string
	Username string
}

// tooManyFails is the account's brake: after loginFailLimit wrong passwords nobody signs in until they age out.
func (a *admin) tooManyFails() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.srv.now()
	kept := a.fails[:0]
	for _, t := range a.fails {
		if now.Sub(t) < loginWindow {
			kept = append(kept, t)
		}
	}
	a.fails = kept
	return len(kept) >= loginFailLimit
}

func (a *admin) login(w http.ResponseWriter, r *http.Request) {
	tag := a.srv.ipTag(a.srv.clientIP(r))
	if a.srv.blockedNow("ip:" + tag) {
		render(w, http.StatusTooManyRequests, "login", loginView{Error: "Too many tries. Try again later."})
		return
	}
	if !a.sameOrigin(r) {
		render(w, http.StatusForbidden, "login", loginView{Error: "This form has to be sent from " + a.origin + "."})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	if err := r.ParseForm(); err != nil {
		render(w, http.StatusBadRequest, "login", loginView{Error: "Enter your username and password."})
		return
	}
	username := strings.TrimSpace(r.PostForm.Get("username"))
	password := r.PostForm.Get("password")
	view := loginView{Username: username}
	if username == "" || password == "" || len(username) > 64 || len(password) > 200 {
		view.Error = "Enter your username and password."
		render(w, http.StatusBadRequest, "login", view)
		return
	}
	if !a.srv.allow("l:"+tag, loginIPLimit, loginWindow) || a.tooManyFails() {
		view.Error = "Too many tries. Wait a few minutes and try again."
		render(w, http.StatusTooManyRequests, "login", view)
		return
	}

	var acct *account
	if username == a.user {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		var err error
		if acct, err = a.acc.find(ctx, username); err != nil {
			log.Printf("review sign in: account lookup: %v", err)
			view.Error = "Signing in is unavailable right now."
			render(w, http.StatusServiceUnavailable, "login", view)
			return
		}
	}
	// Every wrong name or password costs the same bcrypt time, so neither shows which was wrong.
	hash := a.dummy
	if acct != nil {
		hash = []byte(acct.Hash)
	}
	good := bcrypt.CompareHashAndPassword(hash, []byte(password)) == nil
	if !good || acct == nil || acct.Disabled || acct.Username != a.user {
		a.mu.Lock()
		a.fails = append(a.fails, a.srv.now())
		a.mu.Unlock()
		a.srv.record(http.StatusUnauthorized, "review sign in failed", tag, "")
		if a.srv.strike("ip:"+tag, a.srv.ipStrikes, ipStrikeWindow) {
			a.srv.record(http.StatusTooManyRequests, "address blocked", tag, "")
		}
		view.Error = "Wrong username or password."
		render(w, http.StatusUnauthorized, "login", view)
		return
	}

	tok := randomHex(32)
	a.mu.Lock()
	// One session at a time: a new sign in ends the others.
	a.sessions = map[string]adminSession{hashToken(tok): {expires: a.srv.now().Add(adminSessionTTL), csrf: randomHex(32)}}
	a.fails = nil
	a.mu.Unlock()
	log.Printf("review sign in: %s from address %s", acct.Username, tag)
	setCookie(w, tok, int(adminSessionTTL/time.Second))
	http.Redirect(w, r, "/review", http.StatusSeeOther)
}

func (a *admin) logout(w http.ResponseWriter, r *http.Request) {
	h, s := a.session(r)
	if s == nil || !a.sameOrigin(r) || r.ParseForm() != nil || !a.checkCSRF(r, s) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	a.mu.Lock()
	delete(a.sessions, h)
	a.mu.Unlock()
	setCookie(w, "", -1)
	http.Redirect(w, r, "/review/login", http.StatusSeeOther)
}

func (a *admin) act(w http.ResponseWriter, r *http.Request) {
	_, s := a.session(r)
	if s == nil || !a.sameOrigin(r) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	if r.ParseForm() != nil || !a.checkCSRF(r, s) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	back := "/review?in=" + listName(r.PostForm.Get("in"))
	var err error
	switch what := r.PostForm.Get("do"); what {
	case "approve", "reject":
		err = a.srv.store.move(r.PostForm.Get("receipt"), map[string]string{"approve": "approved", "reject": "rejected"}[what])
		if err == nil {
			log.Printf("review: %s %s", what, r.PostForm.Get("receipt"))
		}
	case "ban":
		if r.PostForm.Get("sure") != "yes" {
			err = fmt.Errorf("tick the box to ban an install")
		} else if err = a.srv.store.ban(r.PostForm.Get("key")); err == nil {
			log.Printf("review: ban %s", r.PostForm.Get("key"))
		}
	default:
		err = fmt.Errorf("unknown action")
	}
	if err != nil {
		http.Error(w, "Not done: "+err.Error(), http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, back, http.StatusSeeOther)
}

func listName(s string) string {
	if s == "approved" || s == "rejected" {
		return s
	}
	return "queue"
}

type hintsBody struct {
	Code      string   `json:"code"`
	Addresses []string `json:"addresses"`
}
