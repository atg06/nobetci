// Package engine şablon x hedef işlerini işçi havuzunda çalıştırır. OZ-002
package engine

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/atg06/nobetci/internal/ignore"
	"github.com/atg06/nobetci/internal/protocols"
	"github.com/atg06/nobetci/internal/redact"
	"github.com/atg06/nobetci/internal/template"
)

// DefaultConcurrency -c verilmediğinde kullanılan işçi sayısı.
const DefaultConcurrency = 10

// Engine çalıştırma yapılandırmasıdır.
type Engine struct {
	Concurrency int     // işçi sayısı (<=0: DefaultConcurrency)
	RateLimit   float64 // saniyede iş (token bucket); <=0 sınırsız
	Filters     Filters
	Root        string            // dosya protokolleri kökü (boş: "/")
	Options     protocols.Options // Limiter motor tarafından doldurulur
}

// RunError bir iş ya da şablon derleme hatasıdır.
type RunError struct {
	TemplateID string
	Protocol   string
	Target     string
	Source     string // şablon dosyası
	Line       int
	Panic      bool
	Err        error
}

func (e *RunError) Error() string {
	var b strings.Builder
	if e.Source != "" {
		b.WriteString(e.Source)
		if e.Line > 0 {
			fmt.Fprintf(&b, ":%d", e.Line)
		}
		b.WriteString(": ")
	}
	b.WriteString(e.TemplateID)
	if e.Protocol != "" {
		b.WriteString(" [" + e.Protocol + "]")
	}
	if e.Target != "" {
		b.WriteString(" @ " + e.Target)
	}
	if e.Panic {
		b.WriteString(": panic")
	}
	b.WriteString(": " + e.Err.Error())
	return redact.URLUserinfo(b.String()) // K-063
}

func (e *RunError) Unwrap() error { return e.Err }

// Stats çalıştırma istatistikleridir.
type Stats struct {
	Templates int // filtreden geçen şablon
	Targets   int
	Jobs      int // çalıştırılan (blok x hedef)
	Skipped   int // uygulanmamış protokol nedeniyle atlanan blok
	Findings  int
	Errors    int
	Duration  time.Duration
	Excluded  ignore.Info // K-061: dışlama özeti (kural yoksa sıfır değer)
}

// Output Collect'in toplu çıktısıdır; Findings deterministik sıralıdır.
type Output struct {
	Findings []protocols.Result
	Errors   []*RunError
	Stats    Stats
}

// Compiled derlenmiş bir şablon bloğudur.
type Compiled struct {
	Template *template.Template
	Block    template.Block
	Request  protocols.Request
	Kind     protocols.Kind // K-021: protokolün hedef türü
}

// Compile şablonun tüm bloklarını ilgili protokole derletir. Uygulanmamış protokoller
// skipped sayısına yansır, hata sayılmaz. Hatalar kaynak dosya:satır taşır.
func Compile(t *template.Template) (reqs []Compiled, skipped int, errs []*RunError) {
	for _, name := range t.ProtocolNames() {
		for _, b := range t.Protocols[name] {
			re := &RunError{TemplateID: t.ID, Protocol: name, Source: t.Source, Line: b.Line}
			p, ok := protocols.Get(name)
			if !ok {
				re.Err = fmt.Errorf("protokol kayıtlı değil")
				errs = append(errs, re)
				continue
			}
			req, err := safeCompile(p, b.Raw)
			switch {
			case errors.Is(err, protocols.ErrNotImplemented):
				skipped++
			case err != nil:
				re.Err = err
				errs = append(errs, re)
			default:
				reqs = append(reqs, Compiled{Template: t, Block: b, Request: req, Kind: protocols.KindOf(p)})
			}
		}
	}
	return
}

func safeCompile(p protocols.Protocol, raw []byte) (req protocols.Request, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("derleme paniği: %v", r)
		}
	}()
	return p.Compile(raw)
}

type job struct {
	c      Compiled
	target string
}

// Run süzgeçten geçen şablonları hedeflere karşı çalıştırır. emit, motor tarafından
// seri çağrılır (çağıranın kilitlemesi gerekmez); sıra deterministik değildir, sıralı
// çıktı için Collect kullanın. ctx iptalinde ctx.Err() döner.
func (e *Engine) Run(ctx context.Context, tpls []*template.Template, targets []string, emit func(protocols.Result)) (Stats, []*RunError, error) {
	start := time.Now()
	tpls = e.Filters.Apply(tpls)
	st := Stats{Templates: len(tpls), Targets: len(targets)}
	var errs []*RunError
	var mu sync.Mutex // emit + errs
	addErr := func(re *RunError) {
		mu.Lock()
		errs = append(errs, re)
		mu.Unlock()
	}

	var compiled []Compiled
	for _, t := range tpls {
		c, skipped, cerrs := Compile(t)
		compiled = append(compiled, c...)
		st.Skipped += skipped
		errs = append(errs, cerrs...)
	}

	workers := e.Concurrency
	if workers <= 0 {
		workers = DefaultConcurrency
	}
	lim := NewLimiter(e.RateLimit)
	opts := e.Options
	if opts.Ignore == nil {
		ig, ierr := ignore.LoadWith(e.Root, opts.Exclude, opts.NoIgnoreFile)
		if ierr != nil {
			return st, errs, ierr
		}
		opts.Ignore = ig
	}
	opts.ScanID = newScanID()
	if lim != nil {
		opts.Limiter = lim
	}

	jobs := make(chan job)
	var nFindings, nJobs atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				if ctx.Err() != nil {
					continue // kuyruğu boşalt
				}
				if err := lim.Wait(ctx); err != nil {
					continue
				}
				nJobs.Add(1)
				in := protocols.Input{Target: j.target, Root: e.Root, Options: opts}
				if err := runJob(ctx, j, in, e.Root, func(r protocols.Result) {
					nFindings.Add(1)
					mu.Lock()
					emit(r)
					mu.Unlock()
				}); err != nil {
					var re *RunError
					if errors.As(err, &re) {
						addErr(re)
					} else if ctx.Err() == nil {
						addErr(&RunError{TemplateID: j.c.Template.ID, Protocol: j.c.Block.Protocol, Target: j.target,
							Source: j.c.Template.Source, Line: j.c.Block.Line, Err: err})
					}
				}
			}
		}()
	}

feed:
	for _, c := range compiled {
		for _, tg := range targets {
			// K-021: uyumsuz (protokol türü, hedef) çifti hiç çalıştırılmaz; hız sınırını da tüketmez.
			if !c.Kind.Applies(tg) {
				continue
			}
			// tls protokolü yalnız TLS konuşan hedeflerde anlamlıdır: açık http:// şeması işi hiç oluşturmaz.
			if c.Block.Protocol == "tls" && strings.HasPrefix(strings.ToLower(tg), "http://") {
				continue
			}
			select {
			case jobs <- job{c, tg}:
			case <-ctx.Done():
				break feed
			}
		}
	}
	close(jobs)
	wg.Wait()

	st.Jobs = int(nJobs.Load())
	st.Findings = int(nFindings.Load())
	st.Errors = len(errs)
	st.Duration = time.Since(start)
	st.Excluded = opts.Ignore.Info()
	sortErrors(errs)
	return st, errs, ctx.Err()
}

// runJob tek işi çalıştırır; panik yakalanıp RunError olarak döner. Sonuçları zenginleştirir.
func runJob(ctx context.Context, j job, in protocols.Input, root string, emit func(protocols.Result)) (err error) {
	t := j.c.Template
	defer func() {
		if r := recover(); r != nil {
			err = &RunError{TemplateID: t.ID, Protocol: j.c.Block.Protocol, Target: j.target, Source: t.Source,
				Line: j.c.Block.Line, Panic: true,
				Err: fmt.Errorf("%v\n%s", r, firstFrames(debug.Stack(), 6))}
		}
	}()
	return j.c.Request.Execute(ctx, in, func(r protocols.Result) {
		emit(enrich(r, t, j, root))
	})
}

func firstFrames(stack []byte, n int) string {
	lines := strings.Split(string(stack), "\n")
	if len(lines) > 2*n+1 {
		lines = lines[:2*n+1]
	}
	return strings.Join(lines, "\n")
}

// enrich eksik kimlik/derece/ad alanlarını şablondan doldurur ve Meta'ya bilgi ekler.
func enrich(r protocols.Result, t *template.Template, j job, root string) protocols.Result {
	if r.TemplateID == "" {
		r.TemplateID = t.ID
		r.Severity = t.Info.Severity
	}
	if r.Name == "" {
		r.Name = t.Info.Name
	}
	if r.Target == "" {
		r.Target = j.target
	}
	// K-063: hedef URL'deki userinfo hiçbir çıktıya düşmez (istek yine gerçek kimlikle gider).
	r.Target = redact.URLUserinfo(r.Target)
	r.Location = redact.URLUserinfo(r.Location)
	r.Evidence = redact.URLUserinfo(r.Evidence)
	meta := make(map[string]string, len(r.Meta)+5)
	for k, v := range r.Meta {
		meta[k] = v
	}
	set := func(k, v string) {
		if _, ok := meta[k]; !ok && v != "" {
			meta[k] = v
		}
	}
	set("protocol", j.c.Block.Protocol)
	set("description", t.Info.Description)
	set("remediation", t.Info.Remediation)
	set("references", strings.Join(t.Info.References, "\n"))
	set("tags", strings.Join(t.Info.Tags, ","))
	// OZ-018: uyum sınıflandırması (virgülle ayrılmış)
	cl := t.Info.Classification
	set("cwe", strings.Join(cl.CWE, ","))
	set("cis", strings.Join(cl.CIS, ","))
	set("owasp", strings.Join(cl.OWASP, ","))
	set("nist", strings.Join(cl.NIST, ","))
	set("mitre", strings.Join(cl.MITRE, ","))
	// K-040: yerel bulgularda konum köke göreli (ileri eğik çizgili) olur; mutlak kök Meta["root"]'ta taşınır.
	if j.target == protocols.LocalTarget {
		abs := rootOrDefault(root)
		r.Location = RelativeLocation(abs, r.Location)
		if _, ok := meta["root"]; !ok {
			meta["root"] = filepath.ToSlash(abs)
		}
	}
	r.Meta = meta
	return r
}

func rootOrDefault(root string) string {
	if root == "" {
		return "/"
	}
	return root
}

// RelativeLocation loc kökün (root) altında bir yolsa köke göreli ileri eğik çizgili biçime çevirir
// ("./" öneksiz; satır/sütun ekleri korunur). Kök altında olmayan konumlar (kayıt defteri anahtarı,
// zaten göreli yol) olduğu gibi döner. Windows'ta karşılaştırma büyük/küçük harfe duyarsızdır.
func RelativeLocation(root, loc string) string {
	if loc == "" {
		return loc
	}
	r := strings.TrimRight(filepath.ToSlash(root), "/")
	l := filepath.ToSlash(loc)
	if strings.HasPrefix(l, "./") {
		return strings.TrimPrefix(l, "./")
	}
	if len(l) > len(r) && l[len(r)] == '/' {
		pre := l[:len(r)]
		if pre == r || (runtime.GOOS == "windows" && strings.EqualFold(pre, r)) {
			return l[len(r)+1:]
		}
	}
	return loc
}

// SortResults bulguları şablon id, hedef, konum, kanıt sırasıyla deterministik sıralar.
func SortResults(rs []protocols.Result) {
	sort.SliceStable(rs, func(i, j int) bool {
		a, b := rs[i], rs[j]
		if a.TemplateID != b.TemplateID {
			return a.TemplateID < b.TemplateID
		}
		if a.Target != b.Target {
			return a.Target < b.Target
		}
		if a.Location != b.Location {
			return a.Location < b.Location
		}
		return a.Evidence < b.Evidence
	})
}

func sortErrors(es []*RunError) {
	sort.SliceStable(es, func(i, j int) bool {
		a, b := es[i], es[j]
		if a.TemplateID != b.TemplateID {
			return a.TemplateID < b.TemplateID
		}
		if a.Target != b.Target {
			return a.Target < b.Target
		}
		return a.Line < b.Line
	})
}

// Collect Run'ı çalıştırır ve bulguları deterministik sıralı toplar.
func (e *Engine) Collect(ctx context.Context, tpls []*template.Template, targets []string) (Output, error) {
	var out Output
	st, errs, err := e.Run(ctx, tpls, targets, func(r protocols.Result) { out.Findings = append(out.Findings, r) })
	SortResults(out.Findings)
	out.Errors, out.Stats = errs, st
	return out, err
}

// newScanID taramaya özgü rastgele kimlik üretir (http önbelleği anahtarı, K-052).
func newScanID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// rastgelelik yoksa benzersizlik için sayaç + zaman
		return fmt.Sprintf("t%d-%d", time.Now().UnixNano(), scanSeq.Add(1))
	}
	return hex.EncodeToString(b[:])
}

var scanSeq atomic.Int64
