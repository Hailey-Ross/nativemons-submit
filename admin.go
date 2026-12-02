package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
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
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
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

type pkgView struct {
	Receipt, Where, Received, Key, IPTag, Game, Code, Launcher, Zakuro, Made string
	Count                                                                    int
	Published, Merge, Err                                                    string
	Notes                                                                    []string
	Banned                                                                   bool
	set                                                                      map[string]bool
}

type pageView struct {
	In       string
	Counts   map[string]int
	Packages []pkgView
	Refusals int
	CSRF     string
}

// load reads one list's packages and what each holds.
func (a *admin) load(where string) []pkgView {
	ms, err := a.srv.store.list(where)
	if err != nil {
		return nil
	}
	var out []pkgView
	for _, m := range ms {
		v := pkgView{Receipt: m.Receipt, Where: where, Received: m.Received, Key: m.Key, IPTag: m.IPTag,
			Banned: a.srv.store.banned(m.Key)}
		data, err := os.ReadFile(filepath.Join(a.srv.store.dir, where, m.Receipt+".package"))
		var e *envelope
		if err == nil {
			e, err = readEnvelope(data)
		}
		var b hintsBody
		if err == nil && e.Kind == "zakuro-hints" {
			err = json.Unmarshal(e.Body, &b)
		}
		if err != nil {
			v.Err = "can't be read: " + err.Error()
			out = append(out, v)
			continue
		}
		v.Launcher, v.Zakuro, v.Code, v.Count = e.Launcher, e.Zakuro, b.Code, len(b.Addresses)
		if t, err := strconv.ParseInt(e.Created.String(), 10, 64); err == nil {
			v.Made = time.Unix(t, 0).UTC().Format("2006-01-02 15:04 UTC")
		}
		if m := reCode.FindStringSubmatch(b.Code); m != nil {
			v.Game = gameNames[m[1]]
		}
		v.set = make(map[string]bool, len(b.Addresses))
		for _, x := range b.Addresses {
			v.set[x] = true
		}
		out = append(out, v)
	}
	return out
}

func subset(small, big map[string]bool) bool {
	if len(small) > len(big) {
		return false
	}
	for x := range small {
		if !big[x] {
			return false
		}
	}
	return true
}

func (a *admin) page(w http.ResponseWriter, r *http.Request) {
	_, s := a.session(r)
	if s == nil {
		http.Redirect(w, r, "/review/login", http.StatusSeeOther)
		return
	}
	in := listName(r.URL.Query().Get("in"))
	all := map[string][]pkgView{}
	counts := map[string]int{}
	for _, where := range []string{"queue", "approved", "rejected"} {
		all[where] = a.load(where)
		counts[where] = len(all[where])
	}
	shown := all[in]
	for i := range shown {
		v := &shown[i]
		if v.Err != "" {
			continue
		}
		// The same install's other packages for the same game: a list inside a bigger one adds nothing.
		for _, where := range []string{"queue", "approved", "rejected"} {
			for _, o := range all[where] {
				if o.Receipt == v.Receipt || o.Key != v.Key || o.Code != v.Code || o.Err != "" {
					continue
				}
				switch {
				case len(o.set) == len(v.set) && subset(v.set, o.set):
					v.Notes = append(v.Notes, "Same list as "+o.Receipt+" ("+where+").")
				case subset(v.set, o.set):
					v.Notes = append(v.Notes, "All of it is in "+o.Receipt+" ("+where+", "+strconv.Itoa(len(o.set))+").")
				case subset(o.set, v.set):
					v.Notes = append(v.Notes, "Holds all of "+o.Receipt+" ("+where+", "+strconv.Itoa(len(o.set))+").")
				}
			}
		}
		pub := a.publishedFor(v.Code)
		switch {
		case pub.err != nil:
			v.Published = "The published list couldn't be read."
		case !pub.found:
			v.Published = "All new: nothing is published for this game yet."
		default:
			n := 0
			for x := range v.set {
				if !pub.set[x] {
					n++
				}
			}
			v.Published = fmt.Sprintf("%d not in the published list (%d), before pruning.", n, len(pub.set))
		}
		if in == "approved" {
			v.Merge = `tools\zakuro-hints\merge.ps1 -Package <copy of ` + v.Receipt + `.package> -Branch <nativemons-hints checkout> -Roms <your 3DS dumps>`
		}
	}
	sort.SliceStable(shown, func(i, j int) bool { return shown[i].Receipt > shown[j].Receipt })
	render(w, http.StatusOK, "page", pageView{In: in, Counts: counts, Packages: shown, CSRF: s.csrf,
		Refusals: len(a.srv.store.refusals(a.srv.now().Add(-24 * time.Hour)))})
}

func (a *admin) publishedFor(code string) publishedList {
	if reCode.FindStringSubmatch(code) == nil {
		return publishedList{err: fmt.Errorf("bad code")}
	}
	a.mu.Lock()
	p, ok := a.published[code]
	a.mu.Unlock()
	if ok && a.srv.now().Sub(p.at) < publishedTTL {
		return p
	}
	set, found, err := a.fetch(code)
	p = publishedList{at: a.srv.now(), set: set, found: found, err: err}
	a.mu.Lock()
	a.published[code] = p
	a.mu.Unlock()
	return p
}

var publishedClient = &http.Client{Timeout: 5 * time.Second}

// fetchPublished reads the list launchers download for this code.
func fetchPublished(code string) (map[string]bool, bool, error) {
	resp, err := publishedClient.Get(hintsBase + code + ".hints")
	if err != nil {
		return nil, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, false, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, false, fmt.Errorf("status %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, false, err
	}
	set := map[string]bool{}
	for _, l := range strings.Split(string(data), "\n") {
		if l = strings.TrimSpace(l); reAddr.MatchString(l) {
			set[l] = true
		}
	}
	return set, true, nil
}

func render(w http.ResponseWriter, status int, name string, v any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := pages.ExecuteTemplate(w, name, v); err != nil {
		log.Printf("review page: %v", err)
	}
}

var pages = template.Must(template.New("").Parse(`
{{define "head"}}<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex"><title>nativeMons submissions</title><style>
body{font:15px/1.5 system-ui,sans-serif;margin:0;background:#15171c;color:#e6e8ee}
main{max-width:980px;margin:0 auto;padding:24px}
h1{font-size:20px;margin:0 0 16px}a{color:#8ab4ff}
nav a{margin-right:14px;text-decoration:none}nav a.on{font-weight:700;text-decoration:underline}
.card{background:#1e2129;border:1px solid #2c303a;border-radius:10px;padding:14px 16px;margin:12px 0}
.row{display:flex;flex-wrap:wrap;gap:6px 18px;color:#aab0bd;font-size:13px}
.big{font-size:16px;color:#e6e8ee;font-weight:600}
.note{color:#f0c36d}.err{color:#ff7b7b}.ok{color:#7bd88f}
code{background:#11131a;padding:2px 6px;border-radius:5px;font-size:12px;word-break:break-all}
form{display:inline}button{font:inherit;padding:5px 14px;border-radius:7px;border:1px solid #3a3f4b;background:#2a2e38;color:#e6e8ee;cursor:pointer}
button.go{background:#245a35;border-color:#2f7a46}button.no{background:#5a2424;border-color:#7a2f2f}
.acts{margin-top:10px;display:flex;gap:8px;align-items:center;flex-wrap:wrap}
input[type=text],input[type=password]{font:inherit;padding:8px;border-radius:7px;border:1px solid #3a3f4b;background:#11131a;color:#e6e8ee;width:100%;box-sizing:border-box;margin:4px 0 12px}
.login{max-width:340px;margin:12vh auto}
</style></head><body><main>{{end}}

{{define "login"}}{{template "head"}}<div class="login"><h1>nativeMons submissions</h1>
<p>Sign in with your FlexDex account.</p>{{if .Error}}<p class="err">{{.Error}}</p>{{end}}
<form method="post" action="/review/login" style="display:block">
<label>Username<input type="text" name="username" value="{{.Username}}" autocomplete="username" required></label>
<label>Password<input type="password" name="password" autocomplete="current-password" required></label>
<button class="go" type="submit">Sign in</button></form></div></main></body></html>{{end}}

{{define "page"}}{{template "head"}}<h1>nativeMons submissions</h1>
<nav><a href="/review?in=queue" {{if eq .In "queue"}}class="on"{{end}}>Queue ({{index .Counts "queue"}})</a>
<a href="/review?in=approved" {{if eq .In "approved"}}class="on"{{end}}>Approved ({{index .Counts "approved"}})</a>
<a href="/review?in=rejected" {{if eq .In "rejected"}}class="on"{{end}}>Rejected ({{index .Counts "rejected"}})</a>
<form method="post" action="/review/logout"><input type="hidden" name="csrf" value="{{.CSRF}}"><button type="submit">Sign out</button></form></nav>
<p class="row">Refused requests in the last 24 hours: {{.Refusals}} (details: <code>review refusals</code> on the server)</p>
{{if not .Packages}}<p>Nothing here.</p>{{end}}
{{range .Packages}}<div class="card">
<div class="big">{{if .Game}}{{.Game}}{{else}}{{.Code}}{{end}}: {{.Count}} addresses</div>
<div class="row"><span>{{.Receipt}}</span><span>received {{.Received}}</span><span>made {{.Made}}</span></div>
<div class="row"><span>{{.Launcher}}</span><span>Zakuro {{.Zakuro}}</span><span>code {{.Code}}</span></div>
<div class="row"><span>install {{.Key}}{{if .Banned}} <b class="err">banned</b>{{end}}</span><span>address tag {{.IPTag}}</span></div>
{{if .Err}}<p class="err">{{.Err}}</p>{{else}}<p>{{.Published}}</p>{{end}}
{{range .Notes}}<p class="note">{{.}}</p>{{end}}
{{if .Merge}}<p>Merge on the PC: <code>{{.Merge}}</code></p>{{end}}
<div class="acts">
{{if eq .Where "queue"}}
<form method="post" action="/review/act"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="in" value="{{$.In}}"><input type="hidden" name="receipt" value="{{.Receipt}}"><button class="go" name="do" value="approve">Approve</button></form>
<form method="post" action="/review/act"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="in" value="{{$.In}}"><input type="hidden" name="receipt" value="{{.Receipt}}"><button class="no" name="do" value="reject">Reject</button></form>
{{end}}
{{if not .Banned}}<form method="post" action="/review/act"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="in" value="{{$.In}}"><input type="hidden" name="key" value="{{.Key}}">
<label><input type="checkbox" name="sure" value="yes"> ban this install</label> <button class="no" name="do" value="ban">Ban</button></form>{{end}}
</div></div>{{end}}
</main></body></html>{{end}}
`))
