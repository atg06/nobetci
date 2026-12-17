package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	osexec "os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/atg06/nobetci/internal/protocols"
	"github.com/atg06/nobetci/internal/protocols/deps"
)

// G-15 sahte protokolü: geçici (ölümcül olmayan) hata üretir; K-034 bu tür hatayı DEĞİŞTİRMEMELİ.
type flakyProto struct{}

func (flakyProto) Name() string { return "g15flaky" }
func (flakyProto) Compile([]byte) (protocols.Request, error) {
	return flakyReq{}, nil
}

type flakyReq struct{}

func (flakyReq) Execute(context.Context, protocols.Input, func(protocols.Result)) error {
	return errors.New("geçici ağ hatası (sahte)")
}

func init() { protocols.Register(flakyProto{}) }

func g15Write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

const depsTpl = `id: g15-deps
info:
  name: g15 deps
  severity: medium
deps:
  - path: ["**/go.mod"]
`

const goModVuln = "module example.test/app\n\ngo 1.24\n\nrequire example.test/vulnmod v1.2.0\n"

// g15DepsFixture: bir kilit dosyalı kök + deps şablon dizini döndürür.
func g15DepsFixture(t *testing.T) (root, tdir string) {
	t.Helper()
	root, tdir = t.TempDir(), t.TempDir()
	g15Write(t, filepath.Join(root, "go.mod"), goModVuln)
	g15Write(t, filepath.Join(tdir, "deps.yaml"), depsTpl)
	return
}

// OZ-013 K-034: kilit dosyası var, OSV DB yok -> çıkış 2 ve `nobetci db update` önerisi.
func TestOZ013_K034_ScanMissingDBExitsTwo(t *testing.T) {
	defer deps.SetDBDir("")
	root, tdir := g15DepsFixture(t)
	missing := filepath.Join(t.TempDir(), "yok")
	empty := t.TempDir()
	for name, db := range map[string]string{"yok": missing, "boş": empty} {
		t.Run(name, func(t *testing.T) {
			deps.ResetCache()
			code, _, errs := exec_(t, "scan", "-T", tdir, "--root", root, "--db", db, "-f", "json", "--silent")
			if code != exitError {
				t.Fatalf("çıkış %d, 2 beklenirdi; stderr=%s", code, errs)
			}
			if !strings.Contains(errs, "nobetci db update") {
				t.Fatalf("stderr'de db update önerisi yok: %s", errs)
			}
		})
	}
}

// OZ-013 K-034: --allow-missing-db ile uyarıya düşer, çıkış 0; --fail-on etkilenmez.
func TestOZ013_K034_AllowMissingDBWarns(t *testing.T) {
	defer deps.SetDBDir("")
	root, tdir := g15DepsFixture(t)
	db := filepath.Join(t.TempDir(), "yok")
	deps.ResetCache()
	code, _, errs := exec_(t, "scan", "-T", tdir, "--root", root, "--db", db, "--allow-missing-db", "--fail-on", "low", "-f", "json", "--silent")
	if code != exitOK {
		t.Fatalf("çıkış %d, 0 beklenirdi; stderr=%s", code, errs)
	}
	if !strings.Contains(errs, "uyarı") || !strings.Contains(errs, "nobetci db update") || strings.Contains(errs, "hata:") {
		t.Fatalf("uyarı bekleniyordu: %s", errs)
	}
}

// OZ-013 K-034: kilit dosyası yoksa DB gerekmez; DB varsa bulgu çıkar (çıkış etkilenmez).
func TestOZ013_K034_NoLockfileOrWithDBUnaffected(t *testing.T) {
	defer deps.SetDBDir("")
	_, tdir := g15DepsFixture(t)
	noLock := t.TempDir()
	deps.ResetCache()
	if code, _, errs := exec_(t, "scan", "-T", tdir, "--root", noLock, "--db", filepath.Join(t.TempDir(), "yok"), "-f", "json", "--silent"); code != exitOK {
		t.Fatalf("kilit dosyası yokken 0 beklenirdi: %d %s", code, errs)
	}
	root, _ := g15DepsFixture(t)
	deps.ResetCache()
	code, out, errs := exec_(t, "scan", "-T", tdir, "--root", root, "--db", "../../internal/protocols/deps/testdata/osv", "-f", "json", "--silent")
	if code != exitOK || !strings.Contains(out, "NOBETCI-TEST-GO-1") {
		t.Fatalf("DB varken bulgu beklenirdi: %d %s %s", code, out, errs)
	}
}

// OZ-013 K-034: yalnız eksik-DB hatası ölümcül; diğer protokollerin geçici hatası eskisi gibi çıkış 0.
func TestOZ013_K034_OtherTransientErrorsUnchanged(t *testing.T) {
	tdir := t.TempDir()
	g15Write(t, filepath.Join(tdir, "flaky.yaml"), "id: g15-flaky\ninfo:\n  name: f\n  severity: low\ng15flaky:\n  - x: 1\n")
	code, _, errs := exec_(t, "scan", "-T", tdir, "--root", t.TempDir(), "-f", "json", "--silent")
	if code != exitOK {
		t.Fatalf("geçici hata çıkışı değiştirmemeli: %d %s", code, errs)
	}
	// --allow-missing-db da bunları etkilemez, yine 0.
	if code, _, _ := exec_(t, "scan", "-T", tdir, "--root", t.TempDir(), "--allow-missing-db", "-f", "json", "--silent"); code != exitOK {
		t.Fatalf("allow bayrağıyla da 0 beklenirdi: %d", code)
	}
}

// OZ-016 K-034: watch için aynı davranış ve aynı bayrak.
func TestOZ016_K034_WatchMissingDB(t *testing.T) {
	defer deps.SetDBDir("")
	root, tdir := g15DepsFixture(t)
	db := filepath.Join(t.TempDir(), "yok")
	args := func(extra ...string) []string {
		return append([]string{"watch", "--once", "-T", tdir, "--root", root, "--db", db, "--state-dir", t.TempDir()}, extra...)
	}
	deps.ResetCache()
	code, _, errs := exec_(t, args()...)
	if code != exitError || !strings.Contains(errs, "nobetci db update") {
		t.Fatalf("watch: çıkış %d, 2 + öneri beklenirdi: %s", code, errs)
	}
	deps.ResetCache()
	code, _, errs = exec_(t, args("--allow-missing-db")...)
	if code != exitOK || !strings.Contains(errs, "uyarı") {
		t.Fatalf("watch --allow-missing-db: çıkış %d, 0 + uyarı beklenirdi: %s", code, errs)
	}
}

// OZ-010 K-034: baseline create da aynı bayrağı/davranışı devralır (scan'e iletilir).
func TestOZ013_K034_BaselineCreateMissingDB(t *testing.T) {
	defer deps.SetDBDir("")
	root, tdir := g15DepsFixture(t)
	out := filepath.Join(t.TempDir(), "b.json")
	deps.ResetCache()
	if code, _, e := exec_(t, "baseline", "create", "-o", out, "-T", tdir, "--root", root, "--db", filepath.Join(t.TempDir(), "yok")); code != exitError {
		t.Fatalf("baseline create 2 beklenirdi: %d %s", code, e)
	}
	if _, err := os.Stat(out); err == nil {
		t.Fatal("hata durumunda baseline yazılmamalı")
	}
}

// exec_ main_test.go'daki exec yardımcısının sarmalayıcısı (os/exec içe aktarımıyla ad çakışmasını önler).
func exec_(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	return exec(t, args...)
}

// OZ-012 K-035: boş / yalnız yorum-boş satır içeren -l dosyası hata (2), --root /'a düşmez.
func TestOZ012_K035_EmptyTargetList(t *testing.T) {
	tdir, _ := g15DepsFixture(t)
	_ = tdir
	tpl := t.TempDir()
	writeTpl(t, tpl, "a.yaml", "g15-a", "low")
	for name, content := range map[string]string{
		"boş":          "",
		"yorum":        "# yalnız yorum\n# bir tane daha\n",
		"boş satırlar": "\n  \n\t\n",
		"karışık":      "# x\n\n   \n#y\n",
	} {
		list := filepath.Join(t.TempDir(), "hedef.txt")
		g15Write(t, list, content)
		for _, cmd := range [][]string{{"scan"}, {"watch", "--once", "--state-dir", t.TempDir()}, {"baseline", "create", "-o", filepath.Join(t.TempDir(), "b.json")}} {
			t.Run(name+"/"+cmd[0], func(t *testing.T) {
				args := append(append([]string{}, cmd...), "-T", tpl, "-l", list)
				code, out, errs := exec_(t, args...)
				if code != exitError || !strings.Contains(errs, "hedef yok") {
					t.Fatalf("çıkış %d, 2 + hata beklenirdi\nstdout=%s\nstderr=%s", code, out, errs)
				}
				if strings.Contains(errs, "--root /") {
					t.Fatalf("tüm dosya sistemi taramasına düşmemeli: %s", errs)
				}
			})
		}
	}
}

// OZ-012 K-035: geçerli hedef içeren -l çalışır; yorumlar/boş satırlar atlanır.
func TestOZ012_K035_ValidTargetList(t *testing.T) {
	tpl := t.TempDir()
	writeTpl(t, tpl, "a.yaml", "g15-a", "low")
	list := filepath.Join(t.TempDir(), "hedef.txt")
	g15Write(t, list, "# yorum\n\nhost-a.invalid\n")
	code, out, errs := exec_(t, "scan", "-T", tpl, "-l", list, "-f", "json", "--silent")
	if code != exitOK || !strings.Contains(out, "host-a.invalid") {
		t.Fatalf("%d out=%s err=%s", code, out, errs)
	}
	if _, err := readTargets(filepath.Join(t.TempDir(), "yok.txt")); err == nil {
		t.Fatal("olmayan dosya hata vermeli")
	}
}

// OZ-012 K-036: kaynak sürümü 2.0.0; rapor biçimlerinin hepsinde tool version.
func TestOZ012_K036_SourceVersion(t *testing.T) {
	if version != "2.0.0" {
		t.Fatalf("version = %q, 2.0.0 beklenirdi", version)
	}
	if code, out, _ := exec_(t, "version"); code != exitOK || strings.TrimSpace(out) != "nobetci 2.0.0" {
		t.Fatalf("version çıktısı: %d %q", code, out)
	}
	tpl := t.TempDir()
	writeTpl(t, tpl, "a.yaml", "g15-v", "low")
	base := []string{"scan", "-T", tpl, "-t", "host.invalid", "--silent"}

	_, js, _ := exec_(t, append(base, "-f", "json")...)
	var doc struct {
		Summary struct {
			Version string `json:"version"`
		} `json:"summary"`
	}
	if err := json.Unmarshal([]byte(js), &doc); err != nil || doc.Summary.Version != "2.0.0" {
		t.Errorf("json summary.version=%q err=%v\n%s", doc.Summary.Version, err, js)
	}
	_, sarif, _ := exec_(t, append(base, "-f", "sarif")...)
	var sd struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Version string `json:"version"`
				} `json:"driver"`
			} `json:"tool"`
		} `json:"runs"`
	}
	if err := json.Unmarshal([]byte(sarif), &sd); err != nil || len(sd.Runs) != 1 || sd.Runs[0].Tool.Driver.Version != "2.0.0" {
		t.Errorf("sarif tool.driver.version beklenen 2.0.0: %v\n%s", err, sarif)
	}
	_, html, _ := exec_(t, append(base, "-f", "html")...)
	if !strings.Contains(html, "2.0.0") {
		t.Errorf("html raporunda 2.0.0 yok")
	}
}

// OZ-012 K-036: Makefile ldflags (-X main.version) ile sürüm hâlâ ezilebilir.
func TestOZ012_K036_LdflagsOverride(t *testing.T) {
	mk, err := os.ReadFile("../../Makefile")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(mk), "-X main.version=$(VERSION)") || !strings.Contains(string(mk), "VERSION   ?= 2.0.0") {
		t.Fatal("Makefile ldflags/VERSION kuralı bozulmuş")
	}
	if testing.Short() {
		t.Skip("kısa modda derleme atlanır")
	}
	bin := filepath.Join(t.TempDir(), "nobetci-test")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	build := osexec.Command("go", "build", "-mod=vendor", "-ldflags", "-X main.version=9.9.9", "-o", bin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("derleme: %v\n%s", err, out)
	}
	out, err := osexec.Command(bin, "version").Output()
	if err != nil || strings.TrimSpace(string(out)) != "nobetci 9.9.9" {
		t.Fatalf("ldflags sürümü ezmedi: %q %v", out, err)
	}
}

// OZ-012 K-036: dört yerel protokolde (file, secrets, iac, deps) .nobetciignore + --exclude.
func TestOZ012_K036_ExcludeAllLocalProtocols(t *testing.T) {
	defer deps.SetDBDir("")
	tdir := t.TempDir()
	g15Write(t, filepath.Join(tdir, "file.yaml"), "id: g15-file\ninfo:\n  name: f\n  severity: low\nfile:\n  - path: [\"**/*.conf\"]\n    matchers:\n      - {type: word, words: [PermitRootLogin yes]}\n")
	g15Write(t, filepath.Join(tdir, "secrets.yaml"), "id: g15-secrets\ninfo:\n  name: s\n  severity: high\nsecrets:\n  - path: [\"**/*.txt\"]\n    rules:\n      - id: aws\n        regex: '\\b(AKIA[A-Z]{16})\\b'\n        group: 1\n        keywords: [akia]\n")
	g15Write(t, filepath.Join(tdir, "iac.yaml"), "id: g15-iac\ninfo:\n  name: i\n  severity: low\niac:\n  - kind: dockerfile\n    matchers:\n      - {type: regex, regex: ['(?m)^ADD https?://']}\n")
	g15Write(t, filepath.Join(tdir, "deps.yaml"), depsTpl)

	root := t.TempDir()
	for _, d := range []string{"src", "testdata", "third_party", "pkg/testdata/x"} {
		g15Write(t, filepath.Join(root, d, "app.conf"), "PermitRootLogin yes\n")
		g15Write(t, filepath.Join(root, d, "creds.txt"), "key=AK"+"IAQWERTYUIOPASDFGH\n")
		g15Write(t, filepath.Join(root, d, "Dockerfile"), "FROM alpine:3\nADD https://example.invalid/x /x\n")
		g15Write(t, filepath.Join(root, d, "go.mod"), goModVuln)
	}
	db := "../../internal/protocols/deps/testdata/osv"
	scan := func(extra ...string) map[string]map[string]bool {
		t.Helper()
		deps.ResetCache()
		args := append([]string{"scan", "-T", tdir, "--root", root, "--db", db, "-f", "json", "--silent"}, extra...)
		code, out, errs := exec_(t, args...)
		if code != exitOK {
			t.Fatalf("çıkış %d: %s", code, errs)
		}
		var doc struct {
			Findings []protocols.Result `json:"findings"`
		}
		if err := json.Unmarshal([]byte(out), &doc); err != nil {
			t.Fatal(err)
		}
		got := map[string]map[string]bool{}
		for _, f := range doc.Findings {
			if got[f.TemplateID] == nil {
				got[f.TemplateID] = map[string]bool{}
			}
			loc := strings.TrimPrefix(filepath.ToSlash(f.Location), filepath.ToSlash(root)+"/")
			if i := strings.LastIndex(loc, ":"); i > 0 {
				loc = loc[:i] // dosya:satır
			}
			dir := "."
			if i := strings.LastIndex(loc, "/"); i >= 0 {
				dir = loc[:i]
			}
			got[f.TemplateID][dir] = true
		}
		return got
	}
	ids := []string{"g15-file", "g15-secrets", "g15-iac", "deps-known-vulnerable-dependency"}

	// dışlama yok: dört protokol de her dizinde bulgu verir.
	all := scan()
	for _, id := range ids {
		for _, d := range []string{"src", "testdata", "third_party", "pkg/testdata/x"} {
			if !hasDir(all[id], d) {
				t.Fatalf("%s: %s altında bulgu bekleniyordu: %v", id, d, all[id])
			}
		}
	}

	// .nobetciignore (kökte) + --exclude (tekrarlanan ve virgülle) birlikte.
	g15Write(t, filepath.Join(root, ".nobetciignore"), "# fixture'lar\ntestdata/**\n**/testdata/**\n")
	for name, extra := range map[string][]string{
		"tekrarlı": {"--exclude", "third_party/**", "--exclude", "yok/"},
		"virgüllü": {"--exclude", "third_party/**,yok/"},
	} {
		got := scan(extra...)
		for _, id := range ids {
			if !hasDir(got[id], "src") {
				t.Errorf("[%s] %s: src bulgusu kaybolmamalı: %v", name, id, got[id])
			}
			for _, d := range []string{"testdata", "third_party", "pkg/testdata/x"} {
				if hasDir(got[id], d) {
					t.Errorf("[%s] %s: %s dışlanmalıydı: %v", name, id, d, got[id])
				}
			}
		}
	}

	// geçersiz desen çıkış 2.
	if code, _, errs := exec_(t, "scan", "-T", tdir, "--root", root, "--exclude", "!x", "--silent"); code != exitError || !strings.Contains(errs, "--exclude") {
		t.Errorf("geçersiz --exclude 2 vermeli: %d %s", code, errs)
	}
}

func hasDir(set map[string]bool, dir string) bool { return set[dir] }

// OZ-014 K-036: sbom --exclude + .nobetciignore.
func TestOZ014_K036_SBOMExclude(t *testing.T) {
	root := t.TempDir()
	g15Write(t, filepath.Join(root, "src/go.mod"), goModVuln)
	g15Write(t, filepath.Join(root, "testdata/go.mod"), "module x\n\ngo 1.24\n\nrequire example.test/baska v1.0.0\n")
	g15Write(t, filepath.Join(root, "third_party/go.mod"), "module y\n\ngo 1.24\n\nrequire example.test/ucuncu v1.0.0\n")
	_, out, _ := exec_(t, "sbom", "--root", root)
	for _, n := range []string{"vulnmod", "baska", "ucuncu"} {
		if !strings.Contains(out, n) {
			t.Fatalf("dışlamasız %s beklenirdi: %s", n, out)
		}
	}
	g15Write(t, filepath.Join(root, ".nobetciignore"), "testdata/**\n")
	_, out, _ = exec_(t, "sbom", "--root", root, "--exclude", "third_party/**")
	if !strings.Contains(out, "vulnmod") || strings.Contains(out, "baska") || strings.Contains(out, "ucuncu") {
		t.Fatalf("sbom dışlama uygulanmadı: %s", out)
	}
}

// OZ-015 K-036: fim init/check --exclude ve .nobetciignore; dışlanan dosya "silindi/eklendi" üretmez.
func TestOZ015_K036_FIMExclude(t *testing.T) {
	root := t.TempDir()
	g15Write(t, filepath.Join(root, "etc/a.conf"), "a\n")
	g15Write(t, filepath.Join(root, "etc/skip/b.conf"), "b\n")
	g15Write(t, filepath.Join(root, "etc/tmp/c.conf"), "c\n")
	snap := filepath.Join(t.TempDir(), "s.json")
	g15Write(t, filepath.Join(root, ".nobetciignore"), "etc/tmp/\n")
	code, out, e := exec_(t, "fim", "init", "--root", root, "--paths", "/etc/**", "--exclude", "etc/skip/**", "-o", snap)
	if code != exitOK || !strings.Contains(out, "(1 dosya)") {
		t.Fatalf("fim init: %d %s %s", code, out, e)
	}
	// değişiklik yok -> 0
	if code, out, e := exec_(t, "fim", "check", "--root", root, "--snapshot", snap, "-f", "json"); code != exitOK {
		t.Fatalf("fim check temiz olmalı: %d %s %s", code, out, e)
	}
	// dışlananlar değişse/silinse de bulgu yok; izlenen dosya değişirse bulgu var.
	os.WriteFile(filepath.Join(root, "etc/skip/b.conf"), []byte("DEĞİŞTİ\n"), 0o644)
	os.Remove(filepath.Join(root, "etc/tmp/c.conf"))
	if code, out, _ := exec_(t, "fim", "check", "--root", root, "--snapshot", snap, "-f", "json"); code != exitOK {
		t.Fatalf("dışlanan değişiklik bulgu üretmemeli: %d %s", code, out)
	}
	// check tarafında ek --exclude, anlık görüntüdeki kayıtları da süzer (sahte 'silindi' yok).
	if code, out, _ := exec_(t, "fim", "check", "--root", root, "--snapshot", snap, "--exclude", "etc/a.conf", "-f", "json"); code != exitOK {
		t.Fatalf("check --exclude sahte silindi üretmemeli: %d %s", code, out)
	}
	os.WriteFile(filepath.Join(root, "etc/a.conf"), []byte("DEĞİŞTİ\n"), 0o644)
	code, out, _ = exec_(t, "fim", "check", "--root", root, "--snapshot", snap, "-f", "json")
	if code != exitFindings || !strings.Contains(out, "fim-modified-content") {
		t.Fatalf("izlenen değişiklik bulgu vermeli: %d %s", code, out)
	}
}
