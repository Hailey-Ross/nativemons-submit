package main

import (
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
	"time"
)

// The review page itself: what each package holds, compared with the published list and the same install's
// other packages.

type pkgView struct {
	Receipt, Where, Received, Key, IPTag, Game, Code, Launcher, Zakuro, Made string
	Count, New, PubSize                                                      int
	PubState                                                                 string // "found", "none" or "error"
	Merge, Err                                                               string
	Notes                                                                    []string
	Banned                                                                   bool
	set                                                                      map[string]bool
}

type pageView struct {
	In, Title, User, CSRF string
	Counts                map[string]int
	Packages              []pkgView
	Refusals              int
}

var listTitles = map[string]string{"queue": "Waiting for review", "approved": "Approved", "rejected": "Rejected"}

func shortTime(t time.Time) string { return t.UTC().Format("Jan 2, 2006 · 15:04 UTC") }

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
		if t, err := time.Parse(time.RFC3339, m.Received); err == nil {
			v.Received = shortTime(t)
		}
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
			v.Err = "This package can't be read: " + err.Error()
			out = append(out, v)
			continue
		}
		v.Launcher, v.Zakuro, v.Code, v.Count = e.Launcher, e.Zakuro, b.Code, len(b.Addresses)
		if t, err := strconv.ParseInt(e.Created.String(), 10, 64); err == nil {
			v.Made = shortTime(time.Unix(t, 0))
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

// short names a receipt by the first hex digits after its date, as the user refers to them.
func short(receipt string) string {
	if i := strings.IndexByte(receipt, '-'); i >= 0 && len(receipt) > i+5 {
		return receipt[i+1 : i+5]
	}
	return receipt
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
				other := fmt.Sprintf("%s (%s, %d addresses)", short(o.Receipt), where, len(o.set))
				switch {
				case len(o.set) == len(v.set) && subset(v.set, o.set):
					v.Notes = append(v.Notes, "The same list as "+other+".")
				case subset(v.set, o.set):
					v.Notes = append(v.Notes, "Adds nothing: all of it is in "+other+".")
				case subset(o.set, v.set):
					v.Notes = append(v.Notes, "Holds all of "+other+", from the same install.")
				}
			}
		}
		pub := a.publishedFor(v.Code)
		switch {
		case pub.err != nil:
			v.PubState = "error"
		case !pub.found:
			v.PubState, v.New = "none", v.Count
		default:
			v.PubState, v.PubSize = "found", len(pub.set)
			for x := range v.set {
				if !pub.set[x] {
					v.New++
				}
			}
		}
		if in == "approved" {
			v.Merge = `tools\zakuro-hints\merge.ps1 -Package <copy of ` + v.Receipt + `.package> -Branch <nativemons-hints checkout> -Roms <your 3DS dumps>`
		}
	}
	sort.SliceStable(shown, func(i, j int) bool { return shown[i].Receipt > shown[j].Receipt })
	render(w, http.StatusOK, "page", pageView{In: in, Title: listTitles[in], User: a.user, Counts: counts,
		Packages: shown, CSRF: s.csrf, Refusals: len(a.srv.store.refusals(a.srv.now().Add(-24 * time.Hour)))})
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
<meta name="robots" content="noindex"><meta name="color-scheme" content="light dark"><title>Submissions · nativeMons</title>
<link rel="stylesheet" href="/review/static/review.css"></head><body>{{end}}

{{define "brand"}}<div class="brand"><span class="mark">nM</span><span>Submissions <small>nativeMons</small></span></div>{{end}}

{{define "login"}}{{template "head"}}<div class="login-wrap"><div class="login">
{{template "brand"}}
<h1>Sign in</h1><p class="sub">Use your FlexDex account from pogo.hails.app.</p>
{{if .Error}}<div class="alert">{{.Error}}</div>{{end}}
<form method="post" action="/review/login">
<label class="field"><span>Username</span><input type="text" name="username" value="{{.Username}}" autocomplete="username" autofocus required></label>
<label class="field"><span>Password</span><input type="password" name="password" autocomplete="current-password" required></label>
<button class="btn go" type="submit">Sign in</button></form>
<div class="foot">Only the FlexDex superadmin can sign in here.</div>
</div></div></body></html>{{end}}

{{define "page"}}{{template "head"}}
<header class="bar">{{template "brand"}}<div class="spacer"></div>
<div class="who"><span class="chip accent">{{.User}}</span>
<form method="post" action="/review/logout"><input type="hidden" name="csrf" value="{{.CSRF}}"><button class="btn ghost" type="submit">Sign out</button></form></div></header>
<main>
<nav class="tiles">
<a class="tile{{if eq .In "queue"}} on{{end}}" href="/review?in=queue"><span class="n">{{index .Counts "queue"}}</span><span class="l">Waiting</span></a>
<a class="tile{{if eq .In "approved"}} on{{end}}" href="/review?in=approved"><span class="n">{{index .Counts "approved"}}</span><span class="l">Approved</span></a>
<a class="tile{{if eq .In "rejected"}} on{{end}}" href="/review?in=rejected"><span class="n">{{index .Counts "rejected"}}</span><span class="l">Rejected</span></a>
<div class="tile quiet"><span class="n">{{.Refusals}}</span><span class="l">Refused requests, 24 h</span></div>
</nav>
<div class="section-title"><h1>{{.Title}}</h1><span>{{len .Packages}} package{{if ne (len .Packages) 1}}s{{end}}</span></div>
{{if not .Packages}}<div class="empty"><div class="display">{{if eq .In "queue"}}All caught up{{else}}Nothing here{{end}}</div>
{{if eq .In "queue"}}New hint lists from players show up here.{{end}}</div>{{end}}
{{range .Packages}}<article class="card">
<div class="head"><div><h2 class="game">{{if .Game}}Pokémon {{.Game}}{{else if .Code}}{{.Code}}{{else}}Unreadable package{{end}}</h2>
<div class="chips"><span class="chip mono">{{.Receipt}}</span>{{if .Banned}}<span class="chip bad">install banned</span>{{end}}</div></div>
<div class="spacer"></div><div class="when">Received {{.Received}}{{if .Made}}<br>Made {{.Made}}{{end}}</div></div>
{{if .Err}}<div class="notes"><div class="note bad">{{.Err}}</div></div>{{else}}
<div class="stats">
<div class="stat"><span class="n">{{.Count}}</span><span class="l">Addresses sent</span></div>
{{if eq .PubState "error"}}<div class="stat dim"><span class="n">?</span><span class="l">The published list couldn't be read</span></div>
{{else}}<div class="stat{{if .New}} good{{else}} dim{{end}}"><span class="n">{{.New}}</span><span class="l">Not published yet (before pruning)</span></div>{{end}}
<div class="stat dim"><span class="n">{{if eq .PubState "found"}}{{.PubSize}}{{else}}–{{end}}</span><span class="l">{{if eq .PubState "none"}}Nothing published for this game{{else}}In the published list{{end}}</span></div>
</div>
{{if .Notes}}<div class="notes">{{range .Notes}}<div class="note">{{.}}</div>{{end}}</div>{{end}}
<dl class="meta"><dt>Launcher</dt><dd>{{.Launcher}}</dd><dt>Zakuro</dt><dd class="mono">{{.Zakuro}}</dd><dt>Code</dt><dd class="mono">{{.Code}}</dd>
<dt>Install</dt><dd class="mono">{{.Key}}</dd><dt>Address tag</dt><dd class="mono">{{.IPTag}}</dd></dl>
{{if .Merge}}<div class="merge"><div class="l">Merge on the PC</div><code>{{.Merge}}</code></div>{{end}}
{{end}}
<div class="acts">
{{if eq .Where "queue"}}
<form method="post" action="/review/act"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="in" value="{{$.In}}"><input type="hidden" name="receipt" value="{{.Receipt}}"><button class="btn go" name="do" value="approve">Approve</button></form>
<form method="post" action="/review/act"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="in" value="{{$.In}}"><input type="hidden" name="receipt" value="{{.Receipt}}"><button class="btn no" name="do" value="reject">Reject</button></form>
{{end}}
<div class="spacer"></div>
{{if not .Banned}}<details class="more"><summary>More</summary>
<form method="post" action="/review/act" class="ban"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="in" value="{{$.In}}"><input type="hidden" name="key" value="{{.Key}}">
<label><input type="checkbox" name="sure" value="yes"> Ban this install for good</label><button class="btn danger" name="do" value="ban">Ban</button></form></details>{{end}}
</div></article>{{end}}
</main></body></html>{{end}}
`))
