package watch

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/atg06/nobetci/internal/notify"
	"github.com/atg06/nobetci/internal/protocols"
	"github.com/atg06/nobetci/internal/template"
)

func res(id, loc, ev string) protocols.Result {
	return protocols.Result{TemplateID: id, Severity: template.SeverityMedium, Target: "t", Location: loc, Evidence: ev}
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time { c.t = c.t.Add(time.Minute); return c.t }

func TestOZ016_DiffNewAndResolvedOnly(t *testing.T) {
	a, b, c := res("a", "/x:1", "e1"), res("b", "/y", "e2"), res("c", "/z", "e3")
	// satır kayması aynı bulgudur
	a2 := res("a", "/x:9", "e1")
	d := Compare([]protocols.Result{a, b}, []protocols.Result{a2, c})
	if len(d.New) != 1 || d.New[0].TemplateID != "c" || len(d.Resolved) != 1 || d.Resolved[0].TemplateID != "b" {
		t.Fatalf("fark: %+v", d)
	}
}

func TestOZ016_RunnerRoundsWebhookAndHistory(t *testing.T) {
	var mu sync.Mutex
	var bodies []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var m map[string]any
		json.Unmarshal(b, &m)
		mu.Lock()
		bodies = append(bodies, m)
		mu.Unlock()
	}))
	defer srv.Close()
	n, _ := notify.New(srv.URL, "json")

	rounds := [][]protocols.Result{
		{res("a", "/x", "1"), res("b", "/y", "2")}, // ilk tur: baseline
		{res("a", "/x", "1"), res("c", "/z", "3")}, // c yeni, b çözüldü
		{res("a", "/x", "1"), res("c", "/z", "3")}, // fark yok -> bildirim yok
	}
	i := 0
	ck := &clock{t: time.Unix(1700000000, 0)}
	var out strings.Builder
	r := &Runner{
		Scan:     func(context.Context) ([]protocols.Result, error) { x := rounds[i]; i++; return x, nil },
		Store:    &Store{Dir: t.TempDir()},
		Notifier: n,
		Host:     "h",
		Now:      ck.now,
		Out:      &out,
	}
	ctx := context.Background()
	d1, err := r.RunOnce(ctx)
	if err != nil || len(d1.New) != 0 {
		t.Fatalf("ilk tur baseline olmalı: %+v %v", d1, err)
	}
	d2, err := r.RunOnce(ctx)
	if err != nil || len(d2.New) != 1 || len(d2.Resolved) != 1 {
		t.Fatalf("2. tur: %+v %v", d2, err)
	}
	d3, _ := r.RunOnce(ctx)
	if len(d3.New)+len(d3.Resolved) != 0 {
		t.Fatalf("3. tur fark yok: %+v", d3)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(bodies) != 1 {
		t.Fatalf("yalnız 1 webhook beklenir, %d geldi", len(bodies))
	}
	counts := bodies[0]["counts"].(map[string]any)
	if counts["new"].(float64) != 1 || counts["resolved"].(float64) != 1 {
		t.Errorf("webhook sayıları: %v", counts)
	}
	if r.Store.Count() != 3 {
		t.Errorf("3 tur dosyası beklenir: %d", r.Store.Count())
	}
	if !strings.Contains(out.String(), "ilk tur") || !strings.Contains(out.String(), "+ [medium] c") || !strings.Contains(out.String(), "- [medium] b") {
		t.Errorf("özet çıktısı: %s", out.String())
	}
}

func TestOZ016_NotifyFirstAndRotateOneByOne(t *testing.T) {
	dir := t.TempDir()
	ck := &clock{t: time.Unix(1700000000, 0)}
	foreign := filepath.Join(dir, "runs", "benim-notlarim.json")
	os.MkdirAll(filepath.Join(dir, "runs"), 0o700)
	os.WriteFile(foreign, []byte("dokunma"), 0o600)

	r := &Runner{
		Scan:        func(context.Context) ([]protocols.Result, error) { return []protocols.Result{res("a", "/x", "1")}, nil },
		Store:       &Store{Dir: dir, Keep: 3},
		NotifyFirst: true,
		Now:         ck.now,
	}
	d, _ := r.RunOnce(context.Background())
	if len(d.New) != 1 {
		t.Fatalf("notify-first: ilk tur bulgular YENİ sayılmalı: %+v", d)
	}
	for i := 0; i < 6; i++ {
		if _, err := r.RunOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	names, _ := r.Store.list()
	if len(names) != 3 {
		t.Fatalf("en çok 3 tur saklanmalı: %v", names)
	}
	if _, err := os.Stat(foreign); err != nil {
		t.Error("kendi oluşturmadığı dosya silindi")
	}
	// en yeni tur saklanan: Round 7
	last, _ := r.Store.Latest()
	if last.Round != 7 {
		t.Errorf("son tur no: %d", last.Round)
	}
	// aynı milisaniyede iki kayıt çakışmaz
	same := time.Unix(1800000000, 0)
	s := &Store{Dir: t.TempDir()}
	p1, _ := s.Save(Run{Round: 1}, same)
	p2, _ := s.Save(Run{Round: 2}, same)
	if p1 == p2 {
		t.Error("dosya adı çakışması")
	}
}

func TestOZ016_LoopFakeIntervalAndCleanExit(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ticks := make(chan time.Time)
	scans := 0
	var waited []time.Duration
	r := &Runner{
		Scan:     func(context.Context) ([]protocols.Result, error) { scans++; return nil, nil },
		Store:    &Store{Dir: t.TempDir()},
		Interval: 90 * time.Minute,
		After: func(d time.Duration) <-chan time.Time {
			waited = append(waited, d)
			return ticks
		},
	}
	done := make(chan error)
	go func() { done <- r.Loop(ctx) }()
	ticks <- time.Now() // 2. tura geç
	ticks <- time.Now() // 3. tura geç
	cancel()            // SIGINT benzeri
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("temiz çıkış beklenir: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Loop iptalde çıkmadı")
	}
	if scans < 2 || waited[0] != 90*time.Minute {
		t.Errorf("tarama=%d bekleme=%v", scans, waited)
	}
}

func TestOZ016_CancelledScanNotStored(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	r := &Runner{
		Scan: func(context.Context) ([]protocols.Result, error) {
			cancel()
			return []protocols.Result{res("a", "/x", "1")}, nil
		},
		Store: &Store{Dir: t.TempDir()},
	}
	if _, err := r.RunOnce(ctx); err == nil {
		t.Error("iptal edilen tur hata dönmeli")
	}
	if r.Store.Count() != 0 {
		t.Error("yarım tur saklanmamalı")
	}
}

// OZ-016: aynı milisaniyede kaydedilen turlar doğru sırada kalmalı ("-1" soneki ".json"dan önce sıralanmamalı).
func TestOZ016_SameMillisecondRunsKeepOrder(t *testing.T) {
	st := &Store{Dir: t.TempDir(), Keep: 10}
	at := time.Date(2026, 12, 17, 3, 0, 0, 0, time.UTC)
	for i := 1; i <= 4; i++ {
		if _, err := st.Save(Run{Round: i}, at); err != nil {
			t.Fatal(err)
		}
		last, err := st.Latest()
		if err != nil || last == nil || last.Round != i {
			t.Fatalf("tur %d: son kayıt yanlış: %+v %v", i, last, err)
		}
	}
}
