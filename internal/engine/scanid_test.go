package engine

import (
	"context"
	"sync"
	"testing"

	"github.com/atg06/nobetci/internal/protocols"
	"github.com/atg06/nobetci/internal/template"
)

type idProbe struct {
	mu  *sync.Mutex
	ids *[]string
}

func (idProbe) Name() string                                { return "idprobe" }
func (p idProbe) Compile([]byte) (protocols.Request, error) { return p, nil }
func (p idProbe) Execute(_ context.Context, in protocols.Input, emit func(protocols.Result)) error {
	p.mu.Lock()
	*p.ids = append(*p.ids, in.Options.ScanID)
	p.mu.Unlock()
	return nil
}

// K-052 (K-044): motor her Run'da rastgele ScanID üretir; Run içinde sabit, Run'lar arasında farklıdır.
func TestK052_ScanIDPerRun(t *testing.T) {
	var mu sync.Mutex
	var ids []string
	protocols.Register(idProbe{&mu, &ids})
	defer protocols.Unregister("idprobe")
	src := "id: probe\ninfo:\n  name: p\n  severity: low\n  tags: t\n  remediation: x\nidprobe:\n  - {}\n"
	tp, errs := template.Parse([]byte(src), "probe.yaml")
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	e := &Engine{Concurrency: 4}
	run := func() []string {
		mu.Lock()
		ids = nil
		mu.Unlock()
		if _, _, err := e.Run(context.Background(), []*template.Template{tp}, []string{"a", "b", "c"}, func(protocols.Result) {}); err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), ids...)
	}
	r1, r2 := run(), run()
	if len(r1) != 3 || len(r2) != 3 {
		t.Fatalf("%v %v", r1, r2)
	}
	if r1[0] == "" || len(r1[0]) < 16 {
		t.Fatalf("ScanID boş/kısa: %q", r1[0])
	}
	for _, id := range r1 {
		if id != r1[0] {
			t.Fatal("Run içinde ScanID sabit olmalı")
		}
	}
	if r1[0] == r2[0] {
		t.Fatal("iki Run farklı ScanID almalı")
	}
}
