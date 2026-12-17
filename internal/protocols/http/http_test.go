package http

import (
	"context"
	"fmt"
	nethttp "net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/atg06/nobetci/internal/protocols"
)

func compile(t *testing.T, y string) protocols.Request {
	t.Helper()
	r, err := proto{}.Compile([]byte(y))
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	return r
}

func run(t *testing.T, r protocols.Request, in protocols.Input) ([]protocols.Result, error) {
	t.Helper()
	var out []protocols.Result
	err := r.Execute(context.Background(), in, func(x protocols.Result) { out = append(out, x) })
	return out, err
}

// OZ-006
func TestOZ006_Registered(t *testing.T) {
	p, ok := protocols.Get("http")
	if !ok || p.Name() != "http" {
		t.Fatal("http kayıtlı olmalı")
	}
}

// OZ-006
func TestOZ006_CompileRejects(t *testing.T) {
	bad := map[string]string{
		"POST":         "method: POST\nmatchers:\n  - type: status\n    status: [200]\n",
		"PUT":          "method: put\nmatchers:\n  - type: status\n    status: [200]\n",
		"matchersiz":   "method: GET\n",
		"dış path":     "path: [\"http://evil.example/\"]\nmatchers:\n  - type: status\n    status: [200]\n",
		"kötü part":    "matchers:\n  - type: word\n    part: nope\n    words: [a]\n",
		"kötü cond":    "matchers-condition: xor\nmatchers:\n  - type: status\n    status: [200]\n",
		"bilinmeyen":   "foo: 1\nmatchers:\n  - type: status\n    status: [200]\n",
		"kötü regex":   "matchers:\n  - type: regex\n    regex: [\"(\"]\n",
		"max-redir>10": "max-redirects: 50\nmatchers:\n  - type: status\n    status: [200]\n",
	}
	for name, y := range bad {
		if _, err := (proto{}).Compile([]byte(y)); err == nil {
			t.Errorf("%s: Compile hata vermeli", name)
		}
	}
	for _, m := range []string{"GET", "HEAD", "head"} {
		if _, err := (proto{}).Compile([]byte("method: " + m + "\nmatchers:\n  - type: status\n    status: [200]\n")); err != nil {
			t.Errorf("%s kabul edilmeli: %v", m, err)
		}
	}
}

// OZ-006: POST asla gönderilmez (Compile reddeder; sunucu hiç POST görmez).
func TestOZ006_NoPostEverSent(t *testing.T) {
	var methods []string
	srv := httptest.NewServer(nethttp.HandlerFunc(func(w nethttp.ResponseWriter, r *nethttp.Request) {
		methods = append(methods, r.Method)
	}))
	defer srv.Close()
	if _, err := (proto{}).Compile([]byte("method: POST\nmatchers:\n  - type: status\n    status: [200]\n")); err == nil {
		t.Fatal("POST reddedilmeli")
	}
	r := compile(t, "matchers:\n  - type: status\n    status: [200]\n")
	if _, err := run(t, r, protocols.Input{Target: srv.URL}); err != nil {
		t.Fatal(err)
	}
	for _, m := range methods {
		if m != "GET" && m != "HEAD" {
			t.Fatalf("beklenmeyen yöntem %s", m)
		}
	}
}

// OZ-006
func TestOZ006_HeaderMissingAndUserAgent(t *testing.T) {
	var ua string
	srv := httptest.NewServer(nethttp.HandlerFunc(func(w nethttp.ResponseWriter, r *nethttp.Request) {
		ua = r.Header.Get("User-Agent")
		w.Header().Set("Server", "demo/1.2")
		fmt.Fprint(w, "merhaba dünya")
	}))
	defer srv.Close()
	r := compile(t, `
matchers:
  - type: header
    header: Strict-Transport-Security
    exists: false
  - type: status
    status: [200]
extractors:
  - type: kv
    part: header
    name: Server
`)
	res, err := run(t, r, protocols.Input{Target: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 1 {
		t.Fatalf("1 bulgu beklenir: %v", res)
	}
	if ua != UserAgent {
		t.Errorf("User-Agent: %q", ua)
	}
	if got := res[0].Extracted["Server"]; len(got) != 1 || got[0] != "demo/1.2" {
		t.Errorf("extracted: %v", res[0].Extracted)
	}
	if res[0].Location != srv.URL+"/" {
		t.Errorf("Location: %q", res[0].Location)
	}
}

// OZ-006
func TestOZ006_MultiPathAndBodyWords(t *testing.T) {
	var paths []string
	srv := httptest.NewServer(nethttp.HandlerFunc(func(w nethttp.ResponseWriter, r *nethttp.Request) {
		paths = append(paths, r.URL.Path)
		if r.URL.Path == "/.well-known/security.txt" {
			fmt.Fprint(w, "Contact: mailto:sec@example.test")
			return
		}
		nethttp.NotFound(w, r)
	}))
	defer srv.Close()
	r := compile(t, `
path:
  - "{{BaseURL}}/"
  - "{{BaseURL}}/.well-known/security.txt"
matchers:
  - type: word
    part: body
    words: ["Contact:"]
  - type: status
    status: [200]
`)
	res, err := run(t, r, protocols.Input{Target: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) != 2 || len(res) != 1 || !strings.HasSuffix(res[0].Location, "/.well-known/security.txt") {
		t.Fatalf("paths=%v res=%v", paths, res)
	}
}

func cookieServer() *httptest.Server {
	return httptest.NewServer(nethttp.HandlerFunc(func(w nethttp.ResponseWriter, r *nethttp.Request) {
		nethttp.SetCookie(w, &nethttp.Cookie{Name: "sid", Value: "SECRETVALUE", Path: "/"})
		nethttp.SetCookie(w, &nethttp.Cookie{Name: "pref", Value: "x", Secure: true, HttpOnly: true, SameSite: nethttp.SameSiteLaxMode})
	}))
}

// OZ-006: çerez bayrakları Structured + path matcher ile.
func TestOZ006_CookieFlagsPath(t *testing.T) {
	srv := cookieServer()
	defer srv.Close()
	r := compile(t, `
matchers:
  - type: path
    path: cookies[*].secure
    equals: false
`)
	res, err := run(t, r, protocols.Input{Target: srv.URL})
	if err != nil || len(res) != 1 {
		t.Fatalf("res=%v err=%v", res, err)
	}
	r = compile(t, `
matchers:
  - type: path
    path: cookies[*].httponly
    equals: false
  - type: path
    path: cookies[*].samesite
    equals: lax
`)
	if res, _ := run(t, r, protocols.Input{Target: srv.URL}); len(res) != 1 {
		t.Fatalf("httponly=false ve samesite=lax birlikte beklenir: %v", res)
	}
	r = compile(t, `
matchers:
  - type: path
    path: cookies[*].samesite
    equals: strict
`)
	if res, _ := run(t, r, protocols.Input{Target: srv.URL}); len(res) != 0 {
		t.Fatalf("strict yok: %v", res)
	}
}

// OZ-006: part: cookie metin eşleşmesi; değerler kanıta sızmaz.
func TestOZ006_CookiePartNoValueLeak(t *testing.T) {
	srv := cookieServer()
	defer srv.Close()
	r := compile(t, `
matchers:
  - type: word
    part: cookie
    words: ["pref; Secure; HttpOnly; SameSite=lax"]
extractors:
  - type: regex
    part: cookie
    regex: ["(?m)^sid.*$"]
`)
	res, err := run(t, r, protocols.Input{Target: srv.URL})
	if err != nil || len(res) != 1 {
		t.Fatalf("res=%v err=%v", res, err)
	}
	if strings.Contains(fmt.Sprint(res[0]), "SECRETVALUE") {
		t.Fatalf("çerez değeri sızdı: %v", res[0])
	}
	if got := res[0].Extracted["extracted"]; len(got) != 1 || got[0] != "sid" {
		t.Errorf("extracted: %v", res[0].Extracted)
	}
}

// OZ-006: status part ve all part.
func TestOZ006_StatusAndAllParts(t *testing.T) {
	srv := httptest.NewServer(nethttp.HandlerFunc(func(w nethttp.ResponseWriter, r *nethttp.Request) {
		w.Header().Set("X-Powered-By", "PHP/5.6")
		w.WriteHeader(403)
		fmt.Fprint(w, "yasak")
	}))
	defer srv.Close()
	r := compile(t, `
matchers-condition: and
matchers:
  - type: word
    part: status
    words: ["403"]
  - type: regex
    part: all
    regex: ["PHP/[0-9.]+"]
  - type: word
    part: body
    words: ["yasak"]
`)
	if res, err := run(t, r, protocols.Input{Target: srv.URL}); err != nil || len(res) != 1 {
		t.Fatalf("res=%v err=%v", res, err)
	}
}

// OZ-006: HEAD isteği, gövde yok.
func TestOZ006_Head(t *testing.T) {
	var method string
	srv := httptest.NewServer(nethttp.HandlerFunc(func(w nethttp.ResponseWriter, r *nethttp.Request) {
		method = r.Method
		w.Header().Set("X-Frame-Options", "DENY")
	}))
	defer srv.Close()
	r := compile(t, `
method: HEAD
matchers:
  - type: header
    header: X-Frame-Options
    words: [DENY]
`)
	res, err := run(t, r, protocols.Input{Target: srv.URL})
	if err != nil || len(res) != 1 || method != "HEAD" {
		t.Fatalf("res=%v err=%v method=%s", res, err, method)
	}
}

// OZ-006: kapsam dışı yönlendirme takip edilmez.
func TestOZ006_RedirectOutOfScopeNotFollowed(t *testing.T) {
	var outHits int32
	out := httptest.NewServer(nethttp.HandlerFunc(func(w nethttp.ResponseWriter, r *nethttp.Request) {
		atomic.AddInt32(&outHits, 1)
	}))
	defer out.Close()
	ou, _ := url.Parse(out.URL)
	// 127.0.0.1 -> localhost: farklı host adı = kapsam dışı
	outside := "http://localhost:" + ou.Port() + "/"
	in := httptest.NewServer(nethttp.HandlerFunc(func(w nethttp.ResponseWriter, r *nethttp.Request) {
		nethttp.Redirect(w, r, outside, nethttp.StatusFound)
	}))
	defer in.Close()
	r := compile(t, `
redirects: true
matchers:
  - type: path
    path: redirect_blocked
    equals: true
  - type: status
    status: [302]
`)
	res, err := run(t, r, protocols.Input{Target: in.URL})
	if err != nil || len(res) != 1 {
		t.Fatalf("res=%v err=%v", res, err)
	}
	if atomic.LoadInt32(&outHits) != 0 {
		t.Fatal("kapsam dışı hosta istek atıldı!")
	}
}

// OZ-006: aynı host içi yönlendirme takip edilir; Location son URL; limit uygulanır.
func TestOZ006_RedirectInScopeAndLimit(t *testing.T) {
	srv := httptest.NewServer(nethttp.HandlerFunc(func(w nethttp.ResponseWriter, r *nethttp.Request) {
		var n int
		fmt.Sscanf(r.URL.Path, "/r%d", &n)
		if r.URL.Path == "/" {
			nethttp.Redirect(w, r, "/r1", 302)
			return
		}
		if n >= 1 && n < 6 {
			nethttp.Redirect(w, r, fmt.Sprintf("/r%d", n+1), 302)
			return
		}
		fmt.Fprint(w, "bitti")
	}))
	defer srv.Close()

	// 3 yönlendirme izni: / -> r1 -> r2 -> r3 (r3 hâlâ 302), r4'e gidilmez.
	r := compile(t, "redirects: true\nmatchers:\n  - type: status\n    status: [302]\n")
	res, err := run(t, r, protocols.Input{Target: srv.URL})
	if err != nil || len(res) != 1 || !strings.HasSuffix(res[0].Location, "/r3") {
		t.Fatalf("limit: res=%v err=%v", res, err)
	}
	// Daha yüksek limit sonuna ulaşır.
	r = compile(t, "redirects: true\nmax-redirects: 10\nmatchers:\n  - type: word\n    words: [bitti]\n")
	res, err = run(t, r, protocols.Input{Target: srv.URL})
	if err != nil || len(res) != 1 || !strings.HasSuffix(res[0].Location, "/r6") {
		t.Fatalf("takip: res=%v err=%v", res, err)
	}
	// redirects:false (varsayılan) ilk 302'de durur.
	r = compile(t, "matchers:\n  - type: status\n    status: [302]\n")
	res, _ = run(t, r, protocols.Input{Target: srv.URL})
	if len(res) != 1 || !strings.HasSuffix(res[0].Location, "/") || strings.Contains(res[0].Location, "/r") {
		t.Fatalf("redirects false: %v", res)
	}
}

// OZ-006: gövde 2MB ile sınırlanır.
func TestOZ006_BodyLimit(t *testing.T) {
	srv := httptest.NewServer(nethttp.HandlerFunc(func(w nethttp.ResponseWriter, r *nethttp.Request) {
		chunk := []byte(strings.Repeat("a", 1024))
		for i := 0; i < 3*1024; i++ { // 3 MB
			w.Write(chunk)
		}
		fmt.Fprint(w, "SONDAKI-ISARET")
	}))
	defer srv.Close()
	r := compile(t, `
matchers:
  - type: size
    size: [2097152]
  - type: word
    words: ["SONDAKI-ISARET"]
    negative: true
`)
	res, err := run(t, r, protocols.Input{Target: srv.URL})
	if err != nil || len(res) != 1 {
		t.Fatalf("2MB sınırı: res=%v err=%v", res, err)
	}
}

type countLimiter struct{ n int32 }

func (c *countLimiter) Wait(context.Context) error { atomic.AddInt32(&c.n, 1); return nil }

// OZ-006: her istekten önce Limiter.Wait.
func TestOZ006_Limiter(t *testing.T) {
	srv := httptest.NewServer(nethttp.HandlerFunc(func(w nethttp.ResponseWriter, r *nethttp.Request) {}))
	defer srv.Close()
	r := compile(t, "path: [\"{{BaseURL}}/a\", \"{{BaseURL}}/b\", \"/c\"]\nmatchers:\n  - type: status\n    status: [200]\n")
	lim := &countLimiter{}
	res, err := run(t, r, protocols.Input{Target: srv.URL, Options: protocols.Options{Limiter: lim}})
	if err != nil || len(res) != 3 || lim.n != 3 {
		t.Fatalf("res=%d wait=%d err=%v", len(res), lim.n, err)
	}
}

// OZ-006: şemasız hedef https:// varsayılır.
func TestOZ006_DefaultHTTPS(t *testing.T) {
	srv := httptest.NewTLSServer(nethttp.HandlerFunc(func(w nethttp.ResponseWriter, r *nethttp.Request) {
		fmt.Fprint(w, "güvenli")
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	r := compile(t, "matchers:\n  - type: word\n    words: [güvenli]\n")
	res, err := run(t, r, protocols.Input{Target: u.Host, Options: protocols.Options{HTTPClient: srv.Client()}})
	if err != nil || len(res) != 1 || !strings.HasPrefix(res[0].Location, "https://") {
		t.Fatalf("res=%v err=%v", res, err)
	}
	// Kendi istemcisi güvenilmeyen sertifikayı reddeder (sessizce geçmez).
	if _, err := run(t, r, protocols.Input{Target: u.Host}); err == nil {
		t.Fatal("doğrulanmayan sertifikada hata beklenir")
	}
}

// OZ-006: özel istek başlığı gönderilir; bağlantı hatası hata döner.
func TestOZ006_HeadersAndErrors(t *testing.T) {
	var got string
	srv := httptest.NewServer(nethttp.HandlerFunc(func(w nethttp.ResponseWriter, r *nethttp.Request) {
		got = r.Header.Get("X-Audit")
	}))
	r := compile(t, "headers:\n  X-Audit: evet\nmatchers:\n  - type: status\n    status: [200]\n")
	if res, err := run(t, r, protocols.Input{Target: srv.URL}); err != nil || len(res) != 1 || got != "evet" {
		t.Fatalf("res=%v err=%v got=%q", res, err, got)
	}
	srv.Close()
	if _, err := run(t, r, protocols.Input{Target: srv.URL}); err == nil {
		t.Fatal("kapalı sunucuda hata beklenir")
	}
	if _, err := run(t, r, protocols.Input{Target: "ftp://x"}); err == nil {
		t.Fatal("ftp reddedilmeli")
	}
	if _, err := run(t, r, protocols.Input{Target: ""}); err == nil {
		t.Fatal("boş hedef reddedilmeli")
	}
}

// OZ-006: {{BaseURL}} sonrası '/', '?', '#' dışı karakter reddedilir (kapsam aşımı).
func TestOZ006_CompileRejectsScopeEscape(t *testing.T) {
	for _, p := range []string{"{{BaseURL}}@localhost:8099/.env", "{{BaseURL}}.evil.com/", "{{BaseURL}}:81/", "//evil.com/x", "{{BaseURL}}/{{Other}}"} {
		y := "path: ['" + p + "']\nmatchers:\n  - type: status\n    status: [200]\n"
		if _, err := (proto{}).Compile([]byte(y)); err == nil {
			t.Errorf("%q reddedilmeli", p)
		}
	}
	for _, p := range []string{"{{BaseURL}}", "{{BaseURL}}/", "{{BaseURL}}?a=1", "{{BaseURL}}#x", "/robots.txt"} {
		y := "path: ['" + p + "']\nmatchers:\n  - type: status\n    status: [200]\n"
		if _, err := (proto{}).Compile([]byte(y)); err != nil {
			t.Errorf("%q kabul edilmeli: %v", p, err)
		}
	}
}

// OZ-006: Compile atlatılsa bile Execute başka host'a istek atmaz.
func TestOZ006_ExecuteBlocksForeignHost(t *testing.T) {
	var other int32
	evil := httptest.NewServer(nethttp.HandlerFunc(func(w nethttp.ResponseWriter, r *nethttp.Request) { atomic.AddInt32(&other, 1) }))
	defer evil.Close()
	eu, _ := url.Parse(evil.URL)
	good := httptest.NewServer(nethttp.HandlerFunc(func(w nethttp.ResponseWriter, r *nethttp.Request) {}))
	defer good.Close()
	for _, p := range []string{"{{BaseURL}}@" + eu.Host + "/.env", "{{BaseURL}}.evil.com/", "{{BaseURL}}@localhost:" + eu.Port() + "/"} {
		r := &request{method: "GET", paths: []string{p}, maxRedir: 3, matchers: nil}
		if err := r.Execute(context.Background(), protocols.Input{Target: good.URL}, func(protocols.Result) {}); err == nil {
			t.Errorf("%q: hata beklenir", p)
		}
	}
	if atomic.LoadInt32(&other) != 0 {
		t.Fatal("başka host'a istek atıldı!")
	}
}

// OZ-006: aynı host, farklı port yönlendirmesi engellenir.
func TestOZ006_RedirectDifferentPortBlocked(t *testing.T) {
	var hits int32
	other := httptest.NewServer(nethttp.HandlerFunc(func(w nethttp.ResponseWriter, r *nethttp.Request) { atomic.AddInt32(&hits, 1) }))
	defer other.Close()
	in := httptest.NewServer(nethttp.HandlerFunc(func(w nethttp.ResponseWriter, r *nethttp.Request) {
		nethttp.Redirect(w, r, other.URL+"/", 302) // 127.0.0.1 aynı, port farklı
	}))
	defer in.Close()
	r := compile(t, "redirects: true\nmatchers:\n  - type: path\n    path: redirect_blocked\n    equals: true\n")
	res, err := run(t, r, protocols.Input{Target: in.URL})
	if err != nil || len(res) != 1 || atomic.LoadInt32(&hits) != 0 {
		t.Fatalf("res=%v err=%v hits=%d", res, err, hits)
	}
}

// OZ-006: https -> http düşürme engellenir.
func TestOZ006_RedirectDowngradeBlocked(t *testing.T) {
	var hits int32
	plain := httptest.NewServer(nethttp.HandlerFunc(func(w nethttp.ResponseWriter, r *nethttp.Request) { atomic.AddInt32(&hits, 1) }))
	defer plain.Close()
	tls := httptest.NewTLSServer(nethttp.HandlerFunc(func(w nethttp.ResponseWriter, r *nethttp.Request) {
		nethttp.Redirect(w, r, plain.URL+"/", 302)
	}))
	defer tls.Close()
	r := compile(t, "redirects: true\nmatchers:\n  - type: path\n    path: redirect_blocked\n    equals: true\n")
	res, err := run(t, r, protocols.Input{Target: tls.URL, Options: protocols.Options{HTTPClient: tls.Client()}})
	if err != nil || len(res) != 1 || atomic.LoadInt32(&hits) != 0 {
		t.Fatalf("res=%v err=%v hits=%d", res, err, hits)
	}
}

// OZ-006: şablon başlıkları yönlendirmeye taşınmaz.
func TestOZ006_RedirectDropsCustomHeaders(t *testing.T) {
	var first, second string
	srv := httptest.NewServer(nethttp.HandlerFunc(func(w nethttp.ResponseWriter, r *nethttp.Request) {
		if r.URL.Path == "/" {
			first = r.Header.Get("X-Token") + "|" + r.Header.Get("Authorization")
			nethttp.Redirect(w, r, "/next", 302)
			return
		}
		second = r.Header.Get("X-Token") + "|" + r.Header.Get("Authorization")
		if r.Header.Get("User-Agent") != UserAgent {
			t.Errorf("UA: %q", r.Header.Get("User-Agent"))
		}
	}))
	defer srv.Close()
	r := compile(t, "redirects: true\nheaders:\n  X-Token: gizli\n  Authorization: Bearer x\nmatchers:\n  - type: status\n    status: [200]\n")
	res, err := run(t, r, protocols.Input{Target: srv.URL})
	if err != nil || len(res) != 1 || first != "gizli|Bearer x" || second != "|" {
		t.Fatalf("res=%v err=%v first=%q second=%q", res, err, first, second)
	}
}

// OZ-006: 10 şablon aynı yolu istediğinde sunucu 1 istek görür; farklı tarama paylaşmaz.
func TestOZ006_RequestCacheSharesAcrossTemplates(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(nethttp.HandlerFunc(func(w nethttp.ResponseWriter, r *nethttp.Request) {
		atomic.AddInt32(&hits, 1)
		time.Sleep(20 * time.Millisecond)
		fmt.Fprint(w, "merhaba")
	}))
	defer srv.Close()
	opts := protocols.Options{ScanID: "scan-A"}
	var wg sync.WaitGroup
	var found int32
	for i := 0; i < 10; i++ {
		r := compile(t, fmt.Sprintf("matchers:\n  - type: word\n    words: [merhaba]\n"))
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := run(t, r, protocols.Input{Target: srv.URL, Options: opts})
			if err == nil && len(res) == 1 {
				atomic.AddInt32(&found, 1)
			}
		}()
	}
	wg.Wait()
	if h := atomic.LoadInt32(&hits); h != 1 || found != 10 {
		t.Fatalf("istek=%d bulgu=%d", h, found)
	}
	// Farklı tarama kimliği (ScanID) yeniden ister; ScanID'siz çağrı önbelleksizdir.
	r := compile(t, "matchers:\n  - type: word\n    words: [merhaba]\n")
	run(t, r, protocols.Input{Target: srv.URL, Options: protocols.Options{ScanID: "scan-B"}})
	if atomic.LoadInt32(&hits) != 2 {
		t.Fatalf("yeni tarama önbellekten beslendi: %d", hits)
	}
	run(t, r, protocols.Input{Target: srv.URL, Options: protocols.Options{}})
	if atomic.LoadInt32(&hits) != 3 {
		t.Fatalf("ScanID'siz istek önbelleksiz olmalı: %d", hits)
	}
	hits = 2
	// Farklı başlık seti ayrı istektir.
	r = compile(t, "headers:\n  X-A: b\nmatchers:\n  - type: word\n    words: [merhaba]\n")
	run(t, r, protocols.Input{Target: srv.URL, Options: opts})
	if atomic.LoadInt32(&hits) != 3 {
		t.Fatalf("başlık anahtarda yok: %d", hits)
	}
}

// OZ-006: önbellek 64 girişle sınırlıdır.
func TestOZ006_RequestCacheBounded(t *testing.T) {
	c := newReqCache()
	for i := 0; i < 200; i++ {
		c.do(context.Background(), fmt.Sprint(i), func() (*fetched, error) { return &fetched{}, nil })
	}
	if len(c.m) > maxCacheEntries || len(c.order) != len(c.m) {
		t.Fatalf("m=%d order=%d", len(c.m), len(c.order))
	}
}
