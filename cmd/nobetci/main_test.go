package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/atg06/nobetci/internal/protocols"
	"github.com/atg06/nobetci/internal/template"
)

type fakeProto struct{}

func (fakeProto) Name() string { return "fake" }
func (fakeProto) Compile([]byte) (protocols.Request, error) {
	return fakeReq{}, nil
}

type fakeReq struct{}

func (fakeReq) Execute(ctx context.Context, in protocols.Input, emit func(protocols.Result)) error {
	emit(protocols.Result{Location: in.Target + ":1", Evidence: "kanıt root=" + in.RootOrDefault()})
	return nil
}

func init() { protocols.Register(fakeProto{}) }

func exec(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var o, e bytes.Buffer
	code := run(args, &o, &e)
	return code, o.String(), e.String()
}

func writeTpl(t *testing.T, dir, name, id, sev string) {
	t.Helper()
	src := "id: " + id + "\ninfo:\n  name: Ad " + id + "\n  severity: " + sev + "\n  tags: [t1]\nfake:\n  - x: 1\n"
	if err := os.WriteFile(filepath.Join(dir, name), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
}

// OZ-012
func TestOZ012_Version(t *testing.T) {
	code, out, _ := exec(t, "version")
	if code != 0 || !strings.HasPrefix(out, "nobetci ") {
		t.Fatalf("%d %q", code, out)
	}
}

// OZ-012
func TestOZ012_UnknownAndNoCommand(t *testing.T) {
	if code, _, _ := exec(t); code != exitError {
		t.Fatal("komutsuz çağrı 2 dönmeli")
	}
	if code, _, e := exec(t, "bogus"); code != exitError || !strings.Contains(e, "bilinmeyen komut") {
		t.Fatalf("%d %s", code, e)
	}
	if code, _, _ := exec(t, "scan", "--yok-bayrak"); code != exitError {
		t.Fatal("bilinmeyen bayrak 2 dönmeli")
	}
}

// OZ-001, OZ-012
func TestOZ012_ValidateExamples(t *testing.T) {
	code, out, e := exec(t, "validate", "-T", "../../templates")
	if code != exitOK {
		t.Fatalf("code=%d out=%s err=%s", code, out, e)
	}
	// Kütüphane (OZ-011) + 2 örnek şablon; hepsi geçerli olmalı.
	if !strings.Contains(out, "şablon geçerli, 0 hata") || strings.Contains(out, " 0 şablon geçerli") {
		t.Fatalf("çıktı: %s", out)
	}
}

// OZ-001, OZ-012
func TestOZ012_ValidateReportsLineErrors(t *testing.T) {
	dir := t.TempDir()
	bad := "id: x\ninfo:\n  name: a\n  severity: nasty\nfile:\n  - paths: [a]\n"
	_ = os.WriteFile(filepath.Join(dir, "bad.yaml"), []byte(bad), 0o644)
	code, _, e := exec(t, "validate", "-T", dir)
	if code != exitError || !strings.Contains(e, "bad.yaml:4:") {
		t.Fatalf("code=%d err=%s", code, e)
	}
	// yinelenen id
	dir2 := t.TempDir()
	writeTpl(t, dir2, "a.yaml", "same", "low")
	writeTpl(t, dir2, "b.yaml", "same", "low")
	if code, _, e := exec(t, "validate", "-T", dir2); code != exitError || !strings.Contains(e, "yinelenen") {
		t.Fatalf("code=%d err=%s", code, e)
	}
	if code, _, _ := exec(t, "validate", "-T", filepath.Join(dir, "yok")); code != exitError {
		t.Fatal("olmayan dizin 2 dönmeli")
	}
}

// OZ-012
func TestOZ012_ListTable(t *testing.T) {
	dir := t.TempDir()
	writeTpl(t, dir, "a.yaml", "alpha", "high")
	writeTpl(t, dir, "b.yaml", "beta", "low")
	code, out, _ := exec(t, "list", "-T", dir)
	if code != 0 || !strings.Contains(out, "ID") || !strings.Contains(out, "alpha") || !strings.Contains(out, "beta") || !strings.Contains(out, "2 şablon") {
		t.Fatalf("%d\n%s", code, out)
	}
	_, out, _ = exec(t, "list", "-T", dir, "--severity", "high")
	if !strings.Contains(out, "alpha") || strings.Contains(out, "beta") {
		t.Fatalf("filtre:\n%s", out)
	}
	if code, _, _ := exec(t, "list", "-T", dir, "--severity", "bogus"); code != exitError {
		t.Fatal("geçersiz severity 2")
	}
	// _examples varsayılan olarak gizli; kütüphane şablonları listelenir
	_, out, _ = exec(t, "list", "-T", "../../templates")
	if strings.Contains(out, "example-ssh-root-login") || !strings.Contains(out, "linux-ssh-permit-root-login") {
		t.Fatal(out)
	}
	_, out, _ = exec(t, "list", "-T", "../../templates", "--all")
	if !strings.Contains(out, "example-ssh-root-login") {
		t.Fatal(out)
	}
}

// OZ-012
func TestOZ012_InitCreatesAndDoesNotOverwrite(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tpl")
	code, out, _ := exec(t, "init", dir)
	if code != 0 || !strings.Contains(out, "2 dosya yazıldı") {
		t.Fatalf("%d %s", code, out)
	}
	if code, _, e := exec(t, "validate", "-T", dir); code != 0 {
		t.Fatalf("init çıktısı doğrulanmalı: %s", e)
	}
	marker := filepath.Join(dir, "ssh-root-login.yaml")
	_ = os.WriteFile(marker, []byte("benim"), 0o644)
	_, out, _ = exec(t, "init", dir)
	if b, _ := os.ReadFile(marker); string(b) != "benim" || !strings.Contains(out, "0 dosya yazıldı, 2 atlandı") {
		t.Fatalf("üzerine yazıldı! %s", out)
	}
}

// OZ-012, OZ-002
func TestOZ012_ScanExitCodesAndFailOn(t *testing.T) {
	dir := t.TempDir()
	writeTpl(t, dir, "a.yaml", "lowone", "low")
	writeTpl(t, dir, "b.yaml", "highone", "high")
	base := []string{"scan", "-T", dir, "-t", "h1", "--silent"}

	code, out, _ := exec(t, append(base, "--no-color")...)
	if code != exitOK || !strings.Contains(out, "lowone") || !strings.Contains(out, "highone") {
		t.Fatalf("fail-on olmadan 0 beklenir: %d\n%s", code, out)
	}
	if code, _, _ := exec(t, append(base, "--fail-on", "high")...); code != exitFindings {
		t.Fatalf("high eşiği: %d", code)
	}
	if code, _, _ := exec(t, append(base, "--fail-on", "critical")...); code != exitOK {
		t.Fatalf("critical eşiği aşılmadı: %d", code)
	}
	if code, _, _ := exec(t, append(base, "--severity", "low", "--fail-on", "high")...); code != exitOK {
		t.Fatalf("filtre sonrası: %d", code)
	}
	if code, _, _ := exec(t, append(base, "--fail-on", "nope")...); code != exitError {
		t.Fatal("geçersiz eşik 2")
	}
	if code, _, e := exec(t, append(base, "-f", "yok")...); code != exitError || !strings.Contains(e, "bilinmeyen biçim") {
		t.Fatalf("%d %s", code, e)
	}
	if code, _, _ := exec(t, "scan", "-T", t.TempDir(), "--silent"); code != exitError {
		t.Fatal("şablonsuz dizin 2")
	}
	// olmayan baseline dosyası hatadır (OZ-010)
	if code, _, e := exec(t, append(base, "--baseline", filepath.Join(dir, "yok.json"))...); code != exitError || !strings.Contains(e, "baseline") {
		t.Fatalf("%d %s", code, e)
	}
}

// OZ-009, OZ-012
func TestOZ012_ScanJSONToFileWithTargetList(t *testing.T) {
	dir := t.TempDir()
	writeTpl(t, dir, "a.yaml", "only", "medium")
	list := filepath.Join(dir, "targets.txt")
	_ = os.WriteFile(list, []byte("# yorum\nh2\n\nh1\nh2\n"), 0o644)
	outFile := filepath.Join(t.TempDir(), "r.json")
	kok, _ := filepath.EvalSymlinks(t.TempDir()) // K-040: kök var olan dizin, symlink çözülmüş
	code, _, e := exec(t, "scan", "-T", dir, "-l", list, "-t", "h3,h1", "-f", "json", "-o", outFile, "--root", kok, "--silent")
	if code != exitOK {
		t.Fatalf("%d %s", code, e)
	}
	b, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Summary struct {
			Targets int `json:"targets"`
			Total   int `json:"total"`
		} `json:"summary"`
		Findings []struct {
			Target   string            `json:"target"`
			Severity string            `json:"severity"`
			Evidence string            `json:"evidence"`
			Meta     map[string]string `json:"meta"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	// K-021: --root verildiği için "local" hedefi otomatik eklenir (3 ağ hedefi + local)
	if doc.Summary.Targets != 4 || doc.Summary.Total != 4 || len(doc.Findings) != 4 {
		t.Fatalf("%+v", doc.Summary)
	}
	// deterministik sıra: h1,h2,h3,local
	if doc.Findings[0].Target != "h1" || doc.Findings[2].Target != "h3" || doc.Findings[3].Target != "local" || doc.Findings[0].Severity != "medium" {
		t.Fatalf("%+v", doc.Findings)
	}
	if !strings.Contains(doc.Findings[0].Evidence, "root="+kok) || doc.Findings[0].Meta["protocol"] != "fake" {
		t.Fatalf("kök/meta aktarılmadı: %+v", doc.Findings[0])
	}
}

// OZ-002
func TestOZ002_ExceedsThreshold(t *testing.T) {
	fs := []protocols.Result{{Severity: template.SeverityLow}, {Severity: template.SeverityMedium}}
	if !exceeds(fs, template.SeverityMedium) || exceeds(fs, template.SeverityHigh) || exceeds(nil, template.SeverityInfo) {
		t.Fatal("eşik mantığı hatalı")
	}
}
