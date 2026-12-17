// Package http pasif HTTP denetim protokolünü uygular. OZ-006
//
// Yalnız GET/HEAD; yönlendirmeler hedefin host'u dışına takip edilmez (K-004).
package http

import (
	"context"
	"fmt"
	"io"
	nethttp "net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/goccy/go-yaml"

	"github.com/atg06/nobetci/internal/match"
	"github.com/atg06/nobetci/internal/protocols"
)

const (
	// UserAgent tüm isteklerde varsayılan User-Agent'tır.
	UserAgent = "Nobetci/1.0 (+defensive-audit)"
	// MaxBody yanıt gövdesi okuma sınırıdır (2 MB).
	MaxBody        = 2 << 20
	defaultTimeout = 10 * time.Second
	defaultMaxRedi = 3
)

func init() { protocols.Register(proto{}) }

type proto struct{}

func (proto) Name() string { return "http" }

// TargetKind K-021: ağ hedeflere uygulanır.
func (proto) TargetKind() protocols.Kind { return protocols.KindNetwork }

// block http blok şemasıdır.
type block struct {
	Method            string            `yaml:"method"`
	Path              []string          `yaml:"path"`
	Headers           map[string]string `yaml:"headers"`
	Redirects         bool              `yaml:"redirects"`
	MaxRedirects      *int              `yaml:"max-redirects"`
	Matchers          []match.Matcher   `yaml:"matchers"`
	MatchersCondition string            `yaml:"matchers-condition"`
	Extractors        []match.Extractor `yaml:"extractors"`
}

type request struct {
	method     string
	paths      []string
	headers    map[string]string
	redirects  bool
	maxRedir   int
	matchers   []match.Matcher
	mparts     []string // matcher başına özel part ("cookie", "status" ya da "")
	cond       match.Condition
	extractors []match.Extractor
	eparts     []string
}

// customPart match paketinin tanımadığı, bu protokole özgü part'ı ayırır.
func customPart(p string) (custom, normalized string, err error) {
	switch strings.ToLower(p) {
	case "cookie", "cookies":
		return "cookie", "", nil
	case "status":
		return "status", "", nil
	case "", "body", "header", "headers", "all", "response":
		return "", p, nil
	}
	return "", "", fmt.Errorf("geçersiz part %q (body, header, status, all, cookie)", p)
}

// Compile http bloğunu çözer ve doğrular.
func (proto) Compile(raw []byte) (protocols.Request, error) {
	var b block
	if err := yaml.UnmarshalWithOptions(raw, &b, yaml.Strict()); err != nil {
		return nil, fmt.Errorf("http bloğu: %v", err)
	}
	r := &request{headers: b.Headers, redirects: b.Redirects, maxRedir: defaultMaxRedi}
	r.method = strings.ToUpper(strings.TrimSpace(b.Method))
	switch r.method {
	case "":
		r.method = nethttp.MethodGet
	case nethttp.MethodGet, nethttp.MethodHead:
	default:
		return nil, fmt.Errorf("http bloğu: method %q izinli değil (yalnız GET, HEAD)", b.Method)
	}
	if b.MaxRedirects != nil {
		if *b.MaxRedirects < 0 || *b.MaxRedirects > 10 {
			return nil, fmt.Errorf("http bloğu: max-redirects 0..10 olmalı")
		}
		r.maxRedir = *b.MaxRedirects
	}
	r.paths = b.Path
	if len(r.paths) == 0 {
		r.paths = []string{"{{BaseURL}}/"}
	}
	for _, p := range r.paths {
		if err := checkPath(p); err != nil {
			return nil, err
		}
	}
	switch c := match.Condition(strings.ToLower(b.MatchersCondition)); c {
	case "", match.And, match.Or:
		r.cond = c
	default:
		return nil, fmt.Errorf("http bloğu: geçersiz matchers-condition %q", b.MatchersCondition)
	}
	if len(b.Matchers) == 0 {
		return nil, fmt.Errorf("http bloğu: en az bir matcher gerekli")
	}
	for i := range b.Matchers {
		c, n, err := customPart(b.Matchers[i].Part)
		if err != nil {
			return nil, fmt.Errorf("http bloğu: matchers[%d]: %v", i, err)
		}
		b.Matchers[i].Part = n
		r.mparts = append(r.mparts, c)
	}
	if err := match.CompileAll(b.Matchers); err != nil {
		return nil, fmt.Errorf("http bloğu: %w", err)
	}
	r.matchers = b.Matchers
	for i := range b.Extractors {
		c, n, err := customPart(b.Extractors[i].Part)
		if err != nil {
			return nil, fmt.Errorf("http bloğu: extractors[%d]: %v", i, err)
		}
		b.Extractors[i].Part = n
		if err := b.Extractors[i].Compile(); err != nil {
			return nil, fmt.Errorf("http bloğu: extractors[%d]: %v", i, err)
		}
		r.eparts = append(r.eparts, c)
	}
	r.extractors = b.Extractors
	return r, nil
}

// NormalizeTarget şemasız hedefe https:// ekler ve (şema, host) ayrıştırır; BaseURL döndürür.
func normalizeTarget(t string) (*url.URL, error) {
	t = strings.TrimSpace(t)
	if t == "" {
		return nil, fmt.Errorf("boş hedef")
	}
	if !strings.Contains(t, "://") {
		t = "https://" + t
	}
	u, err := url.Parse(t)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("desteklenmeyen şema %q", u.Scheme)
	}
	if u.Hostname() == "" {
		return nil, fmt.Errorf("hedefte host yok")
	}
	return &url.URL{Scheme: u.Scheme, Host: u.Host}, nil
}

// checkPath şablon path'ini doğrular (kapsam koruması). OZ-006
// "{{BaseURL}}" sonrası boş, "/", "?" ya da "#" ile başlamak zorundadır; aksi halde
// "{{BaseURL}}@evil" ya da "{{BaseURL}}.evil.com" gibi bir birleşim başka host'a gider.
func checkPath(p string) error {
	const bu = "{{BaseURL}}"
	if strings.HasPrefix(p, bu) {
		rest := p[len(bu):]
		if rest != "" && rest[0] != '/' && rest[0] != '?' && rest[0] != '#' {
			return fmt.Errorf("http bloğu: path %q: {{BaseURL}} sonrası '/', '?' ya da '#' ile başlamalı (kapsam koruması)", p)
		}
		if strings.Contains(rest, "{{") {
			return fmt.Errorf("http bloğu: path %q: desteklenmeyen değişken", p)
		}
		return nil
	}
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.Contains(p, "{{") {
		return fmt.Errorf("http bloğu: path %q {{BaseURL}} ya da tek '/' ile başlamalı (kapsam koruması)", p)
	}
	return nil
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if strings.EqualFold(u.Scheme, "https") {
		return "443"
	}
	return "80"
}

// sameOrigin scheme+host+port'u karşılaştırır; u'da kullanıcı bilgisi olmamalıdır.
func sameOrigin(u, base *url.URL) bool {
	return u != nil && u.User == nil &&
		strings.EqualFold(u.Scheme, base.Scheme) &&
		strings.EqualFold(u.Hostname(), base.Hostname()) &&
		effectivePort(u) == effectivePort(base)
}

// buildURL path'i hedefe ekler ve sonucun hedefle aynı kaynak olduğunu doğrular.
func buildURL(base *url.URL, p string) (*url.URL, error) {
	rest := strings.TrimPrefix(p, "{{BaseURL}}")
	if rest == "" {
		rest = "/"
	}
	u, err := url.Parse(base.String() + rest)
	if err != nil {
		return nil, err
	}
	if !sameOrigin(u, base) {
		return nil, fmt.Errorf("path hedef kapsamı dışına çıkıyor")
	}
	return u, nil
}

// fetched bir yanıtın önbelleğe alınabilir özetidir.
type fetched struct {
	status  int
	header  nethttp.Header
	body    string
	final   *url.URL
	blocked bool
}

func (f *fetched) response() *nethttp.Response {
	return &nethttp.Response{StatusCode: f.status, Header: f.header.Clone(), Request: &nethttp.Request{URL: f.final}}
}

// fetch tek bir isteği (yönlendirmeler dahil) kapsam korumasıyla yapar.
func (r *request) fetch(ctx context.Context, in protocols.Input, base, u *url.URL) (*fetched, error) {
	if lim := in.Options.Limiter; lim != nil {
		if err := lim.Wait(ctx); err != nil {
			return nil, err
		}
	}
	timeout := in.Options.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	var blocked bool
	var client nethttp.Client
	if in.Options.HTTPClient != nil {
		client = *in.Options.HTTPClient
	}
	if client.Timeout <= 0 {
		client.Timeout = timeout
	}
	client.CheckRedirect = func(req *nethttp.Request, via []*nethttp.Request) error {
		if !r.redirects {
			return nethttp.ErrUseLastResponse
		}
		if !sameOrigin(req.URL, base) { // scheme+host+port; https->http ve farklı port engelli
			blocked = true
			return nethttp.ErrUseLastResponse
		}
		if len(via) > r.maxRedir {
			return nethttp.ErrUseLastResponse
		}
		for k := range r.headers { // şablon başlıkları yönlendirmeye taşınmaz
			req.Header.Del(k)
		}
		req.Header.Set("User-Agent", UserAgent)
		return nil
	}
	req, err := nethttp.NewRequestWithContext(ctx, r.method, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", UserAgent)
	for k, v := range r.headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, MaxBody))
	resp.Body.Close()
	final := u
	if resp.Request != nil && resp.Request.URL != nil {
		final = resp.Request.URL
	}
	return &fetched{status: resp.StatusCode, header: resp.Header.Clone(), body: string(body), final: final, blocked: blocked}, nil
}

// Execute her path için bir istek atar ve eşleşmeleri emit eder.
func (r *request) Execute(ctx context.Context, in protocols.Input, emit func(protocols.Result)) error {
	base, err := normalizeTarget(in.Target)
	if err != nil {
		return fmt.Errorf("http: %w", err)
	}
	cache := cacheFor(in.Options)
	var firstErr error
	okCount := 0
	for _, p := range r.paths {
		if err := ctx.Err(); err != nil {
			return err
		}
		u, err := buildURL(base, p)
		if err != nil {
			return fmt.Errorf("http: %w", err)
		}
		do := func() (*fetched, error) { return r.fetch(ctx, in, base, u) }
		var f *fetched
		if cache != nil {
			f, err = cache.do(ctx, r.cacheKey(u), do)
		} else {
			f, err = do()
		}
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if firstErr == nil {
				firstErr = fmt.Errorf("http %s: %w", u.String(), err)
			}
			continue
		}
		okCount++
		r.evaluate(f.response(), f.body, f.blocked, in.Target, emit)
	}
	if okCount == 0 && firstErr != nil {
		return firstErr
	}
	return nil
}

func (r *request) evaluate(resp *nethttp.Response, body string, blocked bool, target string, emit func(protocols.Result)) {
	cookies := resp.Cookies()
	data := match.MatchData{
		Body:       body,
		Headers:    map[string][]string(resp.Header.Clone()),
		Status:     resp.StatusCode,
		Structured: structured(resp, cookies, blocked),
	}
	cookieText := cookieSummary(cookies)
	statusText := strconv.Itoa(resp.StatusCode)
	view := func(part string) match.MatchData {
		d := data
		switch part {
		case "cookie":
			d.Body = cookieText
		case "status":
			d.Body = statusText
		}
		return d
	}

	cond := r.cond
	if cond == "" {
		cond = match.And
	}
	var evidence []string
	matched := cond == match.And
	for i := range r.matchers {
		ok, ev := r.matchers[i].Match(view(r.mparts[i]))
		if ok {
			evidence = append(evidence, ev...)
			if cond == match.Or {
				matched = true
				break
			}
		} else if cond == match.And {
			matched = false
			break
		}
	}
	if !matched {
		return
	}
	var extracted map[string][]string
	for i := range r.extractors {
		vals := r.extractors[i].Extract(view(r.eparts[i]))
		if len(vals) == 0 {
			continue
		}
		if extracted == nil {
			extracted = map[string][]string{}
		}
		k := r.extractors[i].Key()
		extracted[k] = append(extracted[k], vals...)
	}
	emit(protocols.Result{
		Target:    target,
		Location:  resp.Request.URL.String(),
		Evidence:  strings.Join(evidence, "; "),
		Extracted: extracted,
	})
}

func sameSite(s nethttp.SameSite) string {
	switch s {
	case nethttp.SameSiteLaxMode:
		return "lax"
	case nethttp.SameSiteStrictMode:
		return "strict"
	case nethttp.SameSiteNoneMode:
		return "none"
	case nethttp.SameSiteDefaultMode:
		return "default"
	}
	return ""
}

// cookieSummary çerez değerlerini İÇERMEZ (gizli bilgi sızmasın); ad ve bayrakları satır satır yazar.
func cookieSummary(cs []*nethttp.Cookie) string {
	var b strings.Builder
	for _, c := range cs {
		b.WriteString(c.Name)
		if c.Secure {
			b.WriteString("; Secure")
		}
		if c.HttpOnly {
			b.WriteString("; HttpOnly")
		}
		if ss := sameSite(c.SameSite); ss != "" {
			b.WriteString("; SameSite=" + ss)
		}
		b.WriteString("\n")
	}
	return b.String()
}

// structured path eşleştirici için yapısal görünümü üretir:
// {status, url, redirect_blocked, headers{ad: değer}, cookies[{name, secure, httponly, samesite, path, domain, persistent}]}
func structured(resp *nethttp.Response, cookies []*nethttp.Cookie, blocked bool) map[string]any {
	hs := map[string]any{}
	for k, v := range resp.Header {
		hs[strings.ToLower(k)] = strings.Join(v, ", ")
	}
	cs := make([]any, 0, len(cookies))
	for _, c := range cookies {
		cs = append(cs, map[string]any{
			"name":       c.Name,
			"secure":     c.Secure,
			"httponly":   c.HttpOnly,
			"samesite":   sameSite(c.SameSite),
			"path":       c.Path,
			"domain":     c.Domain,
			"persistent": c.MaxAge > 0 || !c.Expires.IsZero(),
		})
	}
	return map[string]any{
		"status":           resp.StatusCode,
		"url":              resp.Request.URL.String(),
		"redirect_blocked": blocked,
		"headers":          hs,
		"cookies":          cs,
	}
}
