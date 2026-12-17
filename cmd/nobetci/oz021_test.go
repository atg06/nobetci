package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/atg06/nobetci/internal/protocols"
)

// K-021 sahte protokolleri: çağrıldıkları hedefleri kaydeder.
var (
	kindMu    sync.Mutex
	kindCalls = map[string][]string{} // protokol -> hedefler
)

type kindProto struct {
	name string
	kind protocols.Kind
}

func (p kindProto) Name() string               { return p.name }
func (p kindProto) TargetKind() protocols.Kind { return p.kind }
func (p kindProto) Compile([]byte) (protocols.Request, error) {
	return kindReq{p.name}, nil
}

type kindReq struct{ name string }

func (r kindReq) Execute(_ context.Context, in protocols.Input, emit func(protocols.Result)) error {
	kindMu.Lock()
	kindCalls[r.name] = append(kindCalls[r.name], in.Target)
	kindMu.Unlock()
	emit(protocols.Result{Location: in.Target, Evidence: "x"})
	return nil
}

func init() {
	protocols.Register(kindProto{"fakelocal", protocols.KindLocal})
	protocols.Register(kindProto{"fakenet", protocols.KindNetwork})
}

func resetCalls() {
	kindMu.Lock()
	kindCalls = map[string][]string{}
	kindMu.Unlock()
}

func kindTemplates(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, p := range []string{"fakelocal", "fakenet"} {
		src := "id: k-" + p + "\ninfo:\n  name: " + p + "\n  severity: low\n" + p + ":\n  - x: 1\n"
		if err := os.WriteFile(filepath.Join(dir, p+".yaml"), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// OZ-002 / K-021: yalnız --root verilirse hiçbir ağ isteği (ağ protokolü çağrısı) yapılmaz.
func TestK021_RootOnlyNeverTouchesNetwork(t *testing.T) {
	resetCalls()
	code, _, e := exec(t, "scan", "-T", kindTemplates(t), "--root", t.TempDir(), "--silent", "-f", "jsonl")
	if code != exitOK {
		t.Fatalf("%d %s", code, e)
	}
	if n := len(kindCalls["fakenet"]); n != 0 {
		t.Fatalf("ağ protokolü %d kez çağrıldı: %v", n, kindCalls["fakenet"])
	}
	if got := kindCalls["fakelocal"]; len(got) != 1 || got[0] != "local" {
		t.Fatalf("yerel protokol 'local' hedefinde bir kez çalışmalı: %v", got)
	}
}

// K-021: ağ hedefi verilince yerel şablonlar o hedefte çalışmaz; ikisi birlikte verilebilir.
func TestK021_NetworkTargetSkipsLocalTemplates(t *testing.T) {
	resetCalls()
	code, _, e := exec(t, "scan", "-T", kindTemplates(t), "-t", "example.test", "--silent", "-f", "jsonl")
	if code != exitOK {
		t.Fatalf("%d %s", code, e)
	}
	if len(kindCalls["fakelocal"]) != 0 {
		t.Fatalf("yerel şablon ağ hedefinde çalıştı: %v", kindCalls["fakelocal"])
	}
	if got := kindCalls["fakenet"]; len(got) != 1 || got[0] != "example.test" {
		t.Fatalf("ağ şablonu: %v", got)
	}

	resetCalls()
	if code, _, e = exec(t, "scan", "-T", kindTemplates(t), "-t", "https://example.test", "--root", t.TempDir(), "--silent", "-f", "jsonl"); code != exitOK {
		t.Fatalf("%d %s", code, e)
	}
	if len(kindCalls["fakelocal"]) != 1 || kindCalls["fakelocal"][0] != "local" || len(kindCalls["fakenet"]) != 1 {
		t.Fatalf("birlikte kullanım: %v", kindCalls)
	}
}

// K-021: `-t local` eski kullanımı uyarıyla --root /'a eşlenir; yol gibi hedef reddedilir.
func TestK021_LegacyLocalTargetAndPathTargets(t *testing.T) {
	resetCalls()
	code, _, e := exec(t, "scan", "-T", kindTemplates(t), "-t", "local", "--silent", "-f", "jsonl")
	if code != exitOK || !strings.Contains(e, "eski kullanım") {
		t.Fatalf("%d %s", code, e)
	}
	if len(kindCalls["fakenet"]) != 0 || len(kindCalls["fakelocal"]) != 1 {
		t.Fatalf("%v", kindCalls)
	}
	if code, _, e = exec(t, "scan", "-T", kindTemplates(t), "-t", "/etc", "--silent"); code != exitError || !strings.Contains(e, "--root") {
		t.Fatalf("yol hedefi reddedilmeli: %d %s", code, e)
	}
}

// K-016: varsayılan hız sınırı 50; 0 sınırsız ve belgeli.
func TestK016_RateLimitDefaultAndHelp(t *testing.T) {
	if defaultRateLimit != 50 {
		t.Fatal("varsayılan -rl 50 olmalı")
	}
	_, _, e := exec(t, "scan", "-h")
	if !strings.Contains(e, "-rl float") || !strings.Contains(e, "(default 50)") || !strings.Contains(e, "0 = SINIRSIZ") {
		t.Fatalf("yardım metni:\n%s", e)
	}
}

// OZ-020: --fix-preview diff'i stderr'e / dosyaya yazar, taranan dosyayı değiştirmez (K-018).
func TestOZ020_ScanFixPreview(t *testing.T) {
	root := t.TempDir()
	p := filepath.Join(root, "etc/ssh/sshd_config")
	_ = os.MkdirAll(filepath.Dir(p), 0o755)
	orig := "Port 22\nPermitRootLogin yes\n"
	_ = os.WriteFile(p, []byte(orig), 0o600)
	tdir := t.TempDir()
	_ = os.WriteFile(filepath.Join(tdir, "t-ssh.yaml"), []byte(`id: t-ssh
info:
  name: root login
  severity: high
file:
  - path: [etc/ssh/sshd_config]
    matchers:
      - type: regex
        regex: ['(?m)^PermitRootLogin\s+yes']
fix:
  type: replace-line
  match: '^PermitRootLogin\s+yes\b.*$'
  replace: 'PermitRootLogin no'
`), 0o644)

	code, stdout, e := exec(t, "scan", "-T", tdir, "--root", root, "--silent", "-f", "jsonl", "--fix-preview")
	if code != exitOK || !strings.Contains(e, "+PermitRootLogin no") || strings.Contains(stdout, "+PermitRootLogin") {
		t.Fatalf("diff stderr'e yazılmalı: %d\nstdout=%s\nstderr=%s", code, stdout, e)
	}
	out := filepath.Join(t.TempDir(), "fix.diff")
	code, _, e = exec(t, "scan", "-T", tdir, "--root", root, "--silent", "-f", "jsonl", "--fix-preview-out", out)
	b, _ := os.ReadFile(out)
	if code != exitOK || !strings.Contains(string(b), "-PermitRootLogin yes") {
		t.Fatalf("diff dosyaya yazılmalı: %d %s %s", code, e, b)
	}
	if got, _ := os.ReadFile(p); string(got) != orig {
		t.Fatal("taranan dosya DEĞİŞMEMELİ (K-018)")
	}

	// baseline ile bastırılan bulgu için diff üretilmez
	bl := filepath.Join(t.TempDir(), "b.json")
	if code, _, e := exec(t, "baseline", "create", "-o", bl, "-T", tdir, "--root", root); code != exitOK {
		t.Fatalf("baseline: %s", e)
	}
	_, _, e = exec(t, "scan", "-T", tdir, "--root", root, "--silent", "-f", "jsonl", "--baseline", bl, "--fix-preview")
	if strings.Contains(e, "+PermitRootLogin no") {
		t.Fatalf("bastırılan bulgu için diff üretilmemeli:\n%s", e)
	}
}
