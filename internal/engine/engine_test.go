package engine

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/goccy/go-yaml"

	"github.com/atg06/nobetci/internal/protocols"
	"github.com/atg06/nobetci/internal/template"
)

// ---- sahte protokol ----

var (
	running, maxRunning atomic.Int64
	calls               atomic.Int64
)

type fakeProto struct{}

func (fakeProto) Name() string { return "fake" }

type fakeCfg struct {
	Mode    string `yaml:"mode"` // emit | panic | error | sleep | block
	Count   int    `yaml:"count"`
	SleepMS int    `yaml:"sleep_ms"`
}

func (fakeProto) Compile(raw []byte) (protocols.Request, error) {
	var c fakeCfg
	if err := yaml.Unmarshal(raw, &c); err != nil {
		return nil, err
	}
	if c.Mode == "bad" {
		return nil, errors.New("kötü blok")
	}
	return &fakeReq{c}, nil
}

type fakeReq struct{ c fakeCfg }

func (r *fakeReq) Execute(ctx context.Context, in protocols.Input, emit func(protocols.Result)) error {
	calls.Add(1)
	n := running.Add(1)
	defer running.Add(-1)
	for {
		m := maxRunning.Load()
		if n <= m || maxRunning.CompareAndSwap(m, n) {
			break
		}
	}
	switch r.c.Mode {
	case "panic":
		panic("şablon patladı")
	case "error":
		return errors.New("yürütme hatası")
	case "sleep":
		select {
		case <-time.After(time.Duration(r.c.SleepMS) * time.Millisecond):
		case <-ctx.Done():
			return ctx.Err()
		}
	case "block":
		<-ctx.Done()
		return ctx.Err()
	}
	cnt := r.c.Count
	if cnt == 0 {
		cnt = 1
	}
	for i := 0; i < cnt; i++ {
		emit(protocols.Result{Location: fmt.Sprintf("%s:%d", in.Target, cnt-i), Evidence: "ev"})
	}
	return nil
}

func init() {
	protocols.Register(fakeProto{})
	protocols.Register(protocols.Stub{ProtoName: "file"})
}

func tpl(t *testing.T, id, sev, tags, block string) *template.Template {
	t.Helper()
	src := fmt.Sprintf("id: %s\ninfo:\n  name: Ad %s\n  severity: %s\n  tags: %s\n  remediation: düzelt\nfake:\n  - %s\n", id, id, sev, tags, block)
	tp, errs := template.Parse([]byte(src), id+".yaml")
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	return tp
}

func targets(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("host-%02d", i)
	}
	return out
}

// OZ-002
func TestOZ002_CollectDeterministicOrderAndEnrichment(t *testing.T) {
	tpls := []*template.Template{
		tpl(t, "zz-last", "high", "b", "mode: emit\n    count: 2"),
		tpl(t, "aa-first", "low", "a", "mode: emit"),
	}
	e := &Engine{Concurrency: 8}
	var first []protocols.Result
	for i := 0; i < 15; i++ {
		out, err := e.Collect(context.Background(), tpls, []string{"b-host", "a-host"})
		if err != nil || len(out.Errors) != 0 {
			t.Fatal(err, out.Errors)
		}
		if i == 0 {
			first = out.Findings
			continue
		}
		if !reflect.DeepEqual(first, out.Findings) {
			t.Fatalf("sıra deterministik değil:\n%v\n%v", first, out.Findings)
		}
	}
	if len(first) != 6 {
		t.Fatalf("6 bulgu bekleniyordu: %d", len(first))
	}
	order := []string{first[0].TemplateID + first[0].Target, first[1].TemplateID + first[1].Target, first[2].TemplateID + first[2].Target}
	if !reflect.DeepEqual(order, []string{"aa-firsta-host", "aa-firstb-host", "zz-lasta-host"}) {
		t.Fatalf("sıra: %v", order)
	}
	// aynı şablon+hedefte konuma göre artan
	if first[2].Location != "a-host:1" || first[3].Location != "a-host:2" {
		t.Fatalf("konum sırası: %v %v", first[2].Location, first[3].Location)
	}
	r := first[0]
	if r.Severity != template.SeverityLow || r.Name != "Ad aa-first" || r.Meta["remediation"] != "düzelt" || r.Meta["protocol"] != "fake" || r.Meta["tags"] != "a" {
		t.Fatalf("zenginleştirme: %+v", r)
	}
}

// OZ-002
func TestOZ002_ConcurrencyBounded(t *testing.T) {
	maxRunning.Store(0)
	tp := tpl(t, "slow", "info", "x", "mode: sleep\n    sleep_ms: 30")
	e := &Engine{Concurrency: 4}
	out, err := e.Collect(context.Background(), []*template.Template{tp}, targets(16))
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Findings) != 16 || out.Stats.Jobs != 16 {
		t.Fatalf("stats %+v", out.Stats)
	}
	if m := maxRunning.Load(); m > 4 || m < 2 {
		t.Fatalf("en çok eşzamanlı iş %d (beklenen 2..4)", m)
	}
}

// OZ-002
func TestOZ002_RateLimit(t *testing.T) {
	tp := tpl(t, "rl", "info", "x", "mode: emit")
	e := &Engine{Concurrency: 8, RateLimit: 40} // burst 40
	start := time.Now()
	out, err := e.Collect(context.Background(), []*template.Template{tp}, targets(60))
	if err != nil {
		t.Fatal(err)
	}
	// 60 iş, 40 burst, kalan 20 iş @40/s => en az ~0.45 sn
	if d := time.Since(start); d < 400*time.Millisecond {
		t.Fatalf("hız sınırı uygulanmadı: %v", d)
	}
	if len(out.Findings) != 60 {
		t.Fatal(len(out.Findings))
	}
}

// OZ-002
func TestOZ002_LimiterUnit(t *testing.T) {
	l := newLimiter(100, 1)
	start := time.Now()
	for i := 0; i < 11; i++ {
		if err := l.Wait(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if d := time.Since(start); d < 90*time.Millisecond {
		t.Fatalf("çok hızlı: %v", d)
	}
	if NewLimiter(0) != nil {
		t.Fatal("0 sınırsız (nil) olmalı")
	}
	var nilL *Limiter
	if err := nilL.Wait(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	slow := newLimiter(0.5, 1)
	_ = slow.Wait(ctx)
	go func() { time.Sleep(20 * time.Millisecond); cancel() }()
	if err := slow.Wait(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("iptal bekleniyordu: %v", err)
	}
}

// OZ-002
func TestOZ002_Filters(t *testing.T) {
	a := tpl(t, "ssh-root", "high", "ssh, linux", "mode: emit")
	b := tpl(t, "ssh-pass", "medium", "ssh", "mode: emit")
	c := tpl(t, "web-hsts", "low", "web", "mode: emit")
	d := tpl(t, "k8s-priv", "critical", "k8s, linux", "mode: emit")
	all := []*template.Template{a, b, c, d}
	ids := func(f Filters) string {
		var s []string
		for _, t := range f.Apply(all) {
			s = append(s, t.ID)
		}
		return strings.Join(s, ",")
	}
	tests := []struct {
		name string
		f    Filters
		want string
	}{
		{"none", Filters{}, "ssh-root,ssh-pass,web-hsts,k8s-priv"},
		{"tags", Filters{Tags: []string{"ssh"}}, "ssh-root,ssh-pass"},
		{"tags or", Filters{Tags: []string{"web", "k8s"}}, "web-hsts,k8s-priv"},
		{"exclude", Filters{ExcludeTags: []string{"linux"}}, "ssh-pass,web-hsts"},
		{"tag+exclude", Filters{Tags: []string{"ssh"}, ExcludeTags: []string{"linux"}}, "ssh-pass"},
		{"severity", Filters{Severities: []template.Severity{template.SeverityHigh, template.SeverityCritical}}, "ssh-root,k8s-priv"},
		{"id exact", Filters{IDs: []string{"web-hsts"}}, "web-hsts"},
		{"id glob", Filters{IDs: []string{"ssh-*"}}, "ssh-root,ssh-pass"},
		{"combined", Filters{IDs: []string{"ssh-*"}, Severities: []template.Severity{template.SeverityMedium}}, "ssh-pass"},
		{"no match", Filters{Tags: []string{"zzz"}}, ""},
		{"case-insens tag", Filters{Tags: []string{"SSH"}}, "ssh-root,ssh-pass"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := ids(tc.f); got != tc.want {
				t.Fatalf("got %q want %q", got, tc.want)
			}
		})
	}
	// motor filtreyi uygular
	e := &Engine{Filters: Filters{IDs: []string{"web-hsts"}}}
	out, _ := e.Collect(context.Background(), all, []string{"h"})
	if len(out.Findings) != 1 || out.Stats.Templates != 1 {
		t.Fatalf("%+v", out.Stats)
	}
}

// OZ-002
func TestOZ002_PanicIsCapturedAsError(t *testing.T) {
	bad := tpl(t, "bad-panic", "high", "x", "mode: panic")
	ok := tpl(t, "good", "low", "x", "mode: emit")
	e := &Engine{Concurrency: 4}
	out, err := e.Collect(context.Background(), []*template.Template{bad, ok}, targets(5))
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Findings) != 5 {
		t.Fatalf("diğer şablon çalışmaya devam etmeli: %d bulgu", len(out.Findings))
	}
	if len(out.Errors) != 5 {
		t.Fatalf("5 hata bekleniyordu: %v", out.Errors)
	}
	for _, re := range out.Errors {
		if !re.Panic || re.TemplateID != "bad-panic" || !strings.Contains(re.Error(), "şablon patladı") || !strings.Contains(re.Error(), "bad-panic.yaml:") {
			t.Fatalf("hata: %v", re)
		}
	}
}

// OZ-002
func TestOZ002_ErrorsAndCompileErrors(t *testing.T) {
	errT := tpl(t, "err-t", "info", "x", "mode: error")
	badC := tpl(t, "bad-compile", "info", "x", "mode: bad")
	stub := mustParse(t, "id: stubbed\ninfo:\n  name: s\n  severity: info\nfile:\n  - paths: [a]\n")
	out, err := (&Engine{}).Collect(context.Background(), []*template.Template{errT, badC, stub}, []string{"h1", "h2"})
	if err != nil {
		t.Fatal(err)
	}
	if out.Stats.Jobs != 2 { // yalnız err-t x 2 hedef
		t.Fatalf("jobs=%d", out.Stats.Jobs)
	}
	var compileErr, execErr int
	for _, re := range out.Errors {
		switch re.TemplateID {
		case "bad-compile":
			compileErr++
			if re.Line == 0 || re.Target != "" {
				t.Fatalf("derleme hatası bilgisi: %+v", re)
			}
		case "err-t":
			execErr++
		default:
			t.Fatalf("beklenmeyen hata: %v", re)
		}
	}
	if compileErr != 1 || execErr != 2 {
		t.Fatalf("compile=%d exec=%d", compileErr, execErr)
	}
}

func mustParse(t *testing.T, src string) *template.Template {
	t.Helper()
	tp, errs := template.Parse([]byte(src), "m.yaml")
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	return tp
}

// OZ-002
func TestOZ002_StubProtocolsAreSkippedNotErrors(t *testing.T) {
	protocols.Register(protocols.Stub{ProtoName: "stubfake"})
	defer protocols.Unregister("stubfake")
	tp := mustParse(t, "id: stub-one\ninfo:\n  name: s\n  severity: info\nstubfake:\n  - a: 1\n")
	out, _ := (&Engine{}).Collect(context.Background(), []*template.Template{tp}, []string{"h"})
	if out.Stats.Skipped != 1 || len(out.Errors) != 0 || out.Stats.Jobs != 0 {
		t.Fatalf("%+v %v", out.Stats, out.Errors)
	}
}

// OZ-002
func TestOZ002_ContextCancel(t *testing.T) {
	tp := tpl(t, "blocker", "info", "x", "mode: block")
	ctx, cancel := context.WithCancel(context.Background())
	e := &Engine{Concurrency: 2}
	done := make(chan struct{})
	var err error
	go func() {
		_, err = e.Collect(ctx, []*template.Template{tp}, targets(500))
		close(done)
	}()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("iptalden sonra motor durmadı")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err=%v", err)
	}
}

// OZ-002
func TestOZ002_CancelStopsFeedingJobs(t *testing.T) {
	calls.Store(0)
	tp := tpl(t, "many", "info", "x", "mode: sleep\n    sleep_ms: 5")
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	_, err := (&Engine{Concurrency: 2}).Collect(ctx, []*template.Template{tp}, targets(2000))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err=%v", err)
	}
	if c := calls.Load(); c >= 2000 {
		t.Fatalf("iş kuyruğu iptalden sonra da çalıştı: %d", c)
	}
}

// OZ-002
func TestOZ002_RunCallbackIsSerialized(t *testing.T) {
	tp := tpl(t, "burst", "info", "x", "mode: emit\n    count: 20")
	var inside, overlap int32
	n := 0
	e := &Engine{Concurrency: 8}
	_, _, err := e.Run(context.Background(), []*template.Template{tp}, targets(50), func(protocols.Result) {
		if atomic.AddInt32(&inside, 1) > 1 {
			atomic.StoreInt32(&overlap, 1)
		}
		n++ // yarış dedektörü: kilitsiz artış
		atomic.AddInt32(&inside, -1)
	})
	if err != nil || overlap != 0 || n != 1000 {
		t.Fatalf("err=%v overlap=%d n=%d", err, overlap, n)
	}
}

// OZ-002
func TestOZ002_NoTargetsNoJobs(t *testing.T) {
	tp := tpl(t, "t", "info", "x", "mode: emit")
	out, err := (&Engine{}).Collect(context.Background(), []*template.Template{tp}, nil)
	if err != nil || len(out.Findings) != 0 || out.Stats.Jobs != 0 {
		t.Fatalf("%v %+v", err, out.Stats)
	}
}
