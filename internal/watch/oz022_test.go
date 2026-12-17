package watch

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/atg06/nobetci/internal/baseline"
	"github.com/atg06/nobetci/internal/protocols"
)

// OZ-022 / K-041: geçmiş dosyasına iç Meta yazılmaz; yine de parmak izi karşılaştırması kararlı kalır.
func TestOZ022_HistoryOmitsInternalMetaAndStaysStable(t *testing.T) {
	mk := func(ev string) protocols.Result {
		r := res("sec", "/x:1", ev)
		r.Meta = map[string]string{"_secret_digest": "SIRRIN-OZETI", "secret_hash": "SIRHASH", "tags": "t"}
		return r
	}
	dir := t.TempDir()
	ck := &clock{t: time.Unix(1700000000, 0)}
	r := &Runner{
		Scan:  func(context.Context) ([]protocols.Result, error) { return []protocols.Result{mk("AKIA***")}, nil },
		Store: &Store{Dir: dir}, Now: ck.now,
	}
	for i := 0; i < 2; i++ {
		d, err := r.RunOnce(context.Background())
		if err != nil || len(d.New) != 0 || len(d.Resolved) != 0 {
			t.Fatalf("tur %d: sahte fark: %+v %v", i, d, err)
		}
	}
	files, _ := filepath.Glob(filepath.Join(dir, "runs", "*.json"))
	if len(files) != 2 {
		t.Fatalf("%v", files)
	}
	for _, f := range files {
		b, _ := os.ReadFile(f)
		if strings.Contains(string(b), "SIRRIN-OZETI") || strings.Contains(string(b), "SIRHASH") || strings.Contains(string(b), "_secret_digest") {
			t.Fatalf("geçmiş iç Meta içeriyor: %s", b)
		}
	}
}

// K-052: state-dir'de kalıcı 0600 tuz; secrets parmak izleri tuzlu (baseline ile aynı mantık).
func TestK052_PersistentSaltAndSaltedFingerprints(t *testing.T) {
	mk := func(digest string) protocols.Result {
		r := res("sec", "/x:1", "AKIA***")
		r.Meta = map[string]string{"_secret_digest": digest}
		return r
	}
	run := func(dir, digest string) *Run {
		r := &Runner{
			Scan:  func(context.Context) ([]protocols.Result, error) { return []protocols.Result{mk(digest)}, nil },
			Store: &Store{Dir: dir}, Now: (&clock{t: time.Unix(1700000000, 0)}).now,
		}
		if _, err := r.RunOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
		run, err := r.Store.Latest()
		if err != nil || run == nil {
			t.Fatal(err)
		}
		return run
	}
	d1, d2 := t.TempDir(), t.TempDir()
	r1 := run(d1, "D1")
	st, err := os.Stat(filepath.Join(d1, "salt"))
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Fatalf("salt izni %v", st.Mode().Perm())
	}
	salt1, err := (&Store{Dir: d1}).Salt()
	if err != nil || len(salt1) != baseline.SaltSize {
		t.Fatalf("%v %d", err, len(salt1))
	}
	if again, _ := (&Store{Dir: d1}).Salt(); string(again) != string(salt1) {
		t.Fatal("tuz kalıcı olmalı")
	}
	if want := baseline.FingerprintSalted(mk("D1"), salt1); r1.FindingFPs[0] != want {
		t.Fatalf("parmak izi tuzlu değil: %s != %s", r1.FindingFPs[0], want)
	}
	if r1.FindingFPs[0] == baseline.Fingerprint(mk("D1")) {
		t.Fatal("tuzsuz ile aynı olmamalı")
	}
	// başka state-dir: aynı sır, farklı tuz -> farklı parmak izi
	if r2 := run(d2, "D1"); r2.FindingFPs[0] == r1.FindingFPs[0] {
		t.Fatal("farklı tuz farklı parmak izi vermeli")
	}
	// bozuk tuz dosyası hata verir
	os.WriteFile(filepath.Join(d2, "salt"), []byte("kisa"), 0o600)
	if _, err := (&Store{Dir: d2}).Salt(); err == nil {
		t.Fatal("bozuk tuz kabul edilmemeli")
	}
}
