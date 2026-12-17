package deps

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/atg06/nobetci/internal/ignore"
	"github.com/atg06/nobetci/internal/protocols"
	"github.com/atg06/nobetci/internal/template"
)

func compile(t *testing.T, raw string) protocols.Request {
	t.Helper()
	r, err := (proto{}).Compile([]byte(raw))
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	return r
}

func run(t *testing.T, req protocols.Request, root string) ([]protocols.Result, error) {
	t.Helper()
	ResetCache()
	var out []protocols.Result
	err := req.Execute(context.Background(), protocols.Input{Target: "local", Root: root}, func(r protocols.Result) { out = append(out, r) })
	sort.Slice(out, func(i, j int) bool { return out[i].Location < out[j].Location })
	return out, err
}

func byEvidence(rs []protocols.Result, ev string) *protocols.Result {
	for i := range rs {
		if rs[i].Evidence == ev {
			return &rs[i]
		}
	}
	return nil
}

const rootDir = "testdata/root"

func dbBlock(extra string) string {
	return "db: testdata/osv\n" + extra
}

func TestOZ013_ScanAllEcosystems(t *testing.T) {
	rs, err := run(t, compile(t, dbBlock("")), rootDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 7 {
		for _, r := range rs {
			t.Logf("%s %s %v", r.Location, r.Evidence, r.Severity)
		}
		t.Fatalf("7 bulgu bekleniyordu, %d geldi", len(rs))
	}
	cases := []struct {
		ev       string
		sev      template.Severity
		loc      string
		vulnID   string
		fixed    string
		hasAlias string
	}{
		{"example.test/vulnmod@v1.2.0", template.SeverityCritical, "testdata/root/go/go.mod:6", "NOBETCI-TEST-GO-1", "1.2.5", "NOBETCI-TEST-CVE-2099-1001"},
		{"nobetci-test-lib@1.2.0", template.SeverityHigh, "testdata/root/web/package-lock.json:6", "NOBETCI-TEST-GHSA-npm1", "1.3.0", "NOBETCI-TEST-CVE-2099-1002"},
		{"@nobetci-test/scoped@0.5.0", template.SeverityLow, "testdata/root/web/package-lock.json:7", "NOBETCI-TEST-GHSA-npm2", "", ""},
		{"nobetci-test-pylib@2.0.0a1", template.SeverityMedium, "testdata/root/py/requirements.txt:1", "NOBETCI-TEST-PYSEC-1", "2.0.0", "NOBETCI-TEST-CVE-2099-1003"},
		{"nobetci-test-crate@0.3.1", template.SeverityMedium, "testdata/root/rust/Cargo.lock:4", "NOBETCI-TEST-RUSTSEC-1", "0.3.2", ""},
		{"nobetci-test/php-lib@1.0.0-RC1", template.SeverityMedium, "testdata/root/php/composer.lock:3", "NOBETCI-TEST-GHSA-php1", "1.0.0", ""},
		{"nobetci-test-gem@3.0.0.rc1", template.SeverityMedium, "testdata/root/ruby/Gemfile.lock:4", "NOBETCI-TEST-GEM-1", "3.0.0", ""},
	}
	for _, c := range cases {
		r := byEvidence(rs, c.ev)
		if r == nil {
			t.Errorf("bulgu yok: %s", c.ev)
			continue
		}
		if r.Severity != c.sev || r.Location != c.loc || r.Meta["vuln_id"] != c.vulnID || r.Meta["fixed"] != c.fixed {
			t.Errorf("%s: sev=%v loc=%s meta=%v", c.ev, r.Severity, r.Location, r.Meta)
		}
		if c.hasAlias != "" && !strings.Contains(r.Meta["aliases"], c.hasAlias) {
			t.Errorf("%s: aliases=%q", c.ev, r.Meta["aliases"])
		}
		if r.TemplateID != TemplateID || r.Target != "local" {
			t.Errorf("%s: kimlik/hedef: %q %q", c.ev, r.TemplateID, r.Target)
		}
	}
	// güvenli paketler raporlanmaz
	for _, safe := range []string{"example.test/safemod@v1.9.0", "nobetci-test-safe@9.0.0", "safe-lib@1.0.0"} {
		if byEvidence(rs, safe) != nil {
			t.Errorf("güvenli paket raporlandı: %s", safe)
		}
	}
	r := byEvidence(rs, "example.test/vulnmod@v1.2.0")
	if r.Meta["cvss"] == "" || r.Meta["cvss_score"] != "9.8" || r.Meta["summary"] != "Uydurma Go zafiyeti" || r.Meta["ecosystem"] != "Go" {
		t.Errorf("meta: %v", r.Meta)
	}
	if r2 := byEvidence(rs, "nobetci-test-lib@1.2.0"); r2.Meta["summary"] != "Uydurma npm zafiyeti çok satırlı" {
		t.Errorf("özet tek satır olmalı: %q", r2.Meta["summary"])
	}
}

func TestOZ013_EcosystemsFilter(t *testing.T) {
	rs, err := run(t, compile(t, dbBlock("ecosystems: [npm, PyPI]\n")), rootDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 3 {
		t.Fatalf("3 bulgu bekleniyordu: %d", len(rs))
	}
	for _, r := range rs {
		if e := r.Meta["ecosystem"]; e != "npm" && e != "PyPI" {
			t.Errorf("filtre dışı ekosistem: %s", e)
		}
	}
}

func TestOZ013_PathFilter(t *testing.T) {
	rs, err := run(t, compile(t, dbBlock("path: [\"**/go.mod\"]\n")), rootDir)
	if err != nil || len(rs) != 1 || rs[0].Meta["ecosystem"] != "Go" {
		t.Fatalf("%v %+v", err, rs)
	}
}

func TestOZ013_MinSeverity(t *testing.T) {
	rs, _ := run(t, compile(t, dbBlock("min-severity: high\n")), rootDir)
	if len(rs) != 2 {
		t.Fatalf("high+ için 2 bulgu bekleniyordu: %d", len(rs))
	}
	for _, r := range rs {
		if r.Severity < template.SeverityHigh {
			t.Errorf("düşük derece sızdı: %v", r.Severity)
		}
	}
}

func TestOZ013_IgnoreIDsByIDAndAlias(t *testing.T) {
	rs, _ := run(t, compile(t, dbBlock("ignore-ids: [nobetci-test-ghsa-npm1, NOBETCI-TEST-CVE-2099-1001]\n")), rootDir)
	if len(rs) != 5 {
		t.Fatalf("5 bulgu bekleniyordu: %d", len(rs))
	}
	if byEvidence(rs, "nobetci-test-lib@1.2.0") != nil || byEvidence(rs, "example.test/vulnmod@v1.2.0") != nil {
		t.Error("yok sayılan kimlikler raporlandı")
	}
}

func TestOZ013_MissingDBErrorsOnlyWhenLockfilesExist(t *testing.T) {
	req := compile(t, "db: "+filepath.Join(t.TempDir(), "yok")+"\n")
	if _, err := run(t, req, rootDir); err == nil || !strings.Contains(err.Error(), "db update") {
		t.Fatalf("db update önerili hata bekleniyordu: %v", err)
	}
	empty := t.TempDir()
	if rs, err := run(t, req, empty); err != nil || len(rs) != 0 {
		t.Errorf("kilit dosyası yokken sessiz geçmeli: %v %v", err, rs)
	}
	emptyDB := t.TempDir()
	req2 := compile(t, "db: "+emptyDB+"\n")
	if _, err := run(t, req2, rootDir); err == nil {
		t.Error("boş veritabanı hata vermeli")
	}
}

func TestOZ013_SetDBDirAndEnv(t *testing.T) {
	defer SetDBDir("")
	SetDBDir("testdata/osv")
	rs, err := run(t, compile(t, "path: [\"**/go.mod\"]\n"), rootDir)
	if err != nil || len(rs) != 1 {
		t.Fatalf("SetDBDir: %v %d", err, len(rs))
	}
	SetDBDir("")
	t.Setenv("NOBETCI_OSV_DIR", "testdata/osv")
	rs, err = run(t, compile(t, "path: [\"**/go.mod\"]\n"), rootDir)
	if err != nil || len(rs) != 1 {
		t.Fatalf("env: %v %d", err, len(rs))
	}
}

func TestOZ013_CompileErrors(t *testing.T) {
	bad := map[string]string{
		"ecosystems: [maven]":  "bilinmeyen ecosystem",
		"min-severity: kritik": "min-severity",
		"path: [\"../x\"]":     "..",
		"nope: 1":              "nope",
		"ignore-ids: [\"\"]":   "ignore-ids",
	}
	for raw, want := range bad {
		_, err := (proto{}).Compile([]byte(raw))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: hata %v, %q içermeli", raw, err, want)
		}
	}
	if _, err := (proto{}).Compile([]byte("")); err != nil {
		t.Errorf("boş blok geçerli olmalı: %v", err)
	}
}

func TestOZ013_RegisteredAndTemplateValid(t *testing.T) {
	if p, ok := protocols.Get("deps"); !ok || p.Name() != "deps" {
		t.Fatal("deps protokolü kayıtlı değil")
	}
	res, err := template.Load("../../../templates/deps", template.LoadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Errors) != 0 || len(res.Templates) != 1 {
		t.Fatalf("şablon hataları: %v (n=%d)", res.Errors, len(res.Templates))
	}
	tpl := res.Templates[0]
	if tpl.ID != TemplateID {
		t.Errorf("şablon id %q != %q", tpl.ID, TemplateID)
	}
	blocks := tpl.Protocols["deps"]
	if len(blocks) != 1 {
		t.Fatalf("deps blokları: %d", len(blocks))
	}
	if _, err := (proto{}).Compile(blocks[0].Raw); err != nil {
		t.Errorf("şablon bloğu derlenemedi: %v", err)
	}
}

func TestOZ013_SymlinkedLockfileIgnored(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "requirements.txt"), []byte("nobetci_test.pylib==1.0.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "requirements.txt"), filepath.Join(root, "requirements.txt")); err != nil {
		t.Skip("symlink desteklenmiyor")
	}
	rs, err := run(t, compile(t, dbBlock("")), root)
	if err != nil || len(rs) != 0 {
		t.Errorf("symlink takip edilmemeli: %v %v", err, rs)
	}
}

// OZ-013 K-034: eksik/boş veritabanı hatası errors.Is(ErrNoDB) ile ayırt edilir; kilit dosyası yoksa hata yok.
func TestOZ013_ErrNoDBSentinel(t *testing.T) {
	_, err := run(t, compile(t, "db: "+filepath.Join(t.TempDir(), "yok")+"\n"), rootDir)
	if !errors.Is(err, ErrNoDB) || !strings.Contains(err.Error(), "nobetci db update") {
		t.Fatalf("ErrNoDB + öneri bekleniyordu: %v", err)
	}
	_, err = run(t, compile(t, "db: "+t.TempDir()+"\n"), rootDir)
	if !errors.Is(err, ErrNoDB) {
		t.Fatalf("boş DB de ErrNoDB olmalı: %v", err)
	}
	if _, err := run(t, compile(t, "db: "+filepath.Join(t.TempDir(), "yok")+"\n"), t.TempDir()); err != nil {
		t.Fatalf("kilit dosyası yoksa hata yok: %v", err)
	}
}

// OZ-013 K-036: Options.Ignore ile dışlanan yoldaki kilit dosyası taranmaz.
func TestOZ013_IgnoreExcludesLockfiles(t *testing.T) {
	ig, err := ignore.New([]string{"web/**", "py/"})
	if err != nil {
		t.Fatal(err)
	}
	ResetCache()
	var out []protocols.Result
	in := protocols.Input{Target: "local", Root: rootDir, Options: protocols.Options{Ignore: ig}}
	if err := compile(t, dbBlock("")).Execute(context.Background(), in, func(r protocols.Result) { out = append(out, r) }); err != nil {
		t.Fatal(err)
	}
	if len(out) != 4 { // 7 - 2 (web) - 1 (py)
		t.Fatalf("4 bulgu bekleniyordu: %d", len(out))
	}
	for _, r := range out {
		if strings.Contains(r.Location, "/web/") || strings.Contains(r.Location, "/py/") {
			t.Errorf("dışlanan yol raporlandı: %s", r.Location)
		}
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// OZ-013: bozuk kilit dosyası sessiz geçmez: ErrUnparsed hatası döner, Result üretilmez, sağlam dosyalar yine taranır.
func TestOZ013_BrokenLockfileReported(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "bad", "package-lock.json"), "{ bozuk json")
	writeFile(t, filepath.Join(root, "ok", "go.mod"), "module x\n\ngo 1.24\n\nrequire example.test/vulnmod v1.2.3\n")
	rs, err := run(t, compile(t, dbBlock("")), root)
	if !errors.Is(err, ErrUnparsed) || !strings.Contains(err.Error(), "package-lock.json") {
		t.Fatalf("ErrUnparsed bekleniyordu: %v", err)
	}
	if len(rs) != 1 || rs[0].Evidence != "example.test/vulnmod@v1.2.3" {
		t.Fatalf("sağlam kilit dosyası yine taranmalı: %+v", rs)
	}
	// yalnız bozuk dosya varken de hata dönmeli
	only := t.TempDir()
	writeFile(t, filepath.Join(only, "package-lock.json"), "[[[")
	if rs, err := run(t, compile(t, dbBlock("")), only); !errors.Is(err, ErrUnparsed) || len(rs) != 0 {
		t.Fatalf("err=%v rs=%v", err, rs)
	}
}

// OZ-013: ayrıştırılamayan sürüm sessiz geçmez.
func TestOZ013_UnparsableVersionReported(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "go.mod"), "module x\n\ngo 1.24\n\nrequire example.test/weird vNOPE\n")
	_, err := run(t, compile(t, dbBlock("")), root)
	if !errors.Is(err, ErrUnparsed) || !strings.Contains(err.Error(), "example.test/weird") {
		t.Fatalf("ErrUnparsed bekleniyordu: %v", err)
	}
	// DB yokken ErrNoDB de korunur
	_, err = run(t, compile(t, "db: "+filepath.Join(t.TempDir(), "yok")+"\n"), root)
	if !errors.Is(err, ErrNoDB) || !errors.Is(err, ErrUnparsed) {
		t.Fatalf("her iki sentinel de beklenirdi: %v", err)
	}
}

// OZ-013: Go stdlib sürümleri (go1.22.0, go1.21rc2) OSV 'Go/stdlib' kaydına karşı değerlendirilir.
func TestOZ013_GoStdlibVersions(t *testing.T) {
	db := t.TempDir()
	writeFile(t, filepath.Join(db, "Go", "NOBETCI-TEST-STD-1.json"), `{"schema_version":"1.6.0","id":"NOBETCI-TEST-STD-1","summary":"stdlib test",
"affected":[{"package":{"ecosystem":"Go","name":"stdlib"},"ranges":[{"type":"SEMVER","events":[{"introduced":"1.21.0-0"},{"fixed":"1.21.4"}]}]}]}`)
	cases := []struct {
		ver  string
		hit  bool
		name string
	}{
		{"go1.21rc2", true, "rc"},
		{"go1.21", true, "no patch"},
		{"go1.21.3", true, "patch before fix"},
		{"go1.21.4", false, "fixed"},
		{"go1.22.0", false, "later minor"},
		{"go1.20.9", false, "earlier minor"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ResetCache()
			d, err := loadDB(db)
			if err != nil {
				t.Fatal(err)
			}
			got := len(d.Query("Go", "stdlib", c.ver)) > 0
			if got != c.hit {
				t.Fatalf("%s: got %v want %v", c.ver, got, c.hit)
			}
		})
	}
}
