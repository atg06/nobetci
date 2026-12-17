package template

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const good = `id: demo-sshd-root
info:
  name: Root login
  author: [a, b]
  severity: High
  tags: ssh, linux
  description: d
  remediation: r
  references:
    - https://example.test/x
file:
  - paths: [etc/ssh/sshd_config]
    matchers:
      - type: regex
        regex: ['PermitRootLogin yes']
http:
  - path: /
    matchers:
      - type: status
        status: [200]
`

// OZ-001
func TestOZ001_ParseValid(t *testing.T) {
	tpl, errs := Parse([]byte(good), "t.yaml")
	if len(errs) != 0 {
		t.Fatal(errs)
	}
	if tpl.ID != "demo-sshd-root" || tpl.Info.Severity != SeverityHigh || tpl.Info.Author != "a, b" {
		t.Fatalf("%+v", tpl)
	}
	if len(tpl.Info.Tags) != 2 || tpl.Info.Tags[1] != "linux" || !tpl.HasTag("SSH") {
		t.Fatalf("tags %v", tpl.Info.Tags)
	}
	if got := strings.Join(tpl.ProtocolNames(), ","); got != "file,http" {
		t.Fatal(got)
	}
	b := tpl.Protocols["file"][0]
	if b.Line != 12 || !strings.Contains(string(b.Raw), "PermitRootLogin") {
		t.Fatalf("block %+v\n%s", b, b.Raw)
	}
}

// OZ-001
func TestOZ001_ParseErrorsHaveLines(t *testing.T) {
	tests := []struct {
		name, src, want string
		line            int
	}{
		{"missing id", "info:\n  name: x\n  severity: low\nfile:\n  - paths: [a]\n", "zorunlu alan eksik: id", 1},
		{"bad id", "id: Bad ID\ninfo:\n  name: x\n  severity: low\nfile:\n  - paths: [a]\n", "geçersiz id", 1},
		{"bad severity", "id: a\ninfo:\n  name: x\n  severity: nasty\nfile:\n  - paths: [a]\n", "info.severity", 4},
		{"missing name", "id: a\ninfo:\n  severity: low\nfile:\n  - paths: [a]\n", "info.name", 2},
		{"unknown top key", "id: a\ninfo:\n  name: x\n  severity: low\nbogus: 1\nfile:\n  - paths: [a]\n", "bilinmeyen alan \"bogus\"", 5},
		{"unknown info key", "id: a\ninfo:\n  name: x\n  severity: low\n  sevrity: low\nfile:\n  - paths: [a]\n", "info içinde bilinmeyen", 5},
		{"no protocol", "id: a\ninfo:\n  name: x\n  severity: low\n", "en az bir protokol", 1},
		{"block not map", "id: a\ninfo:\n  name: x\n  severity: low\nfile:\n  - just-a-string\n", "eşleme", 6},
		{"yaml syntax", "id: a\ninfo: [\n", "sözdizimi", 0},
		{"empty", "", "boş", 1},
		{"not a map", "- a\n- b\n", "eşleme", 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tpl, errs := Parse([]byte(tc.src), "x.yaml")
			if tpl != nil || len(errs) == 0 {
				t.Fatalf("hata bekleniyordu, tpl=%v", tpl)
			}
			var found bool
			for _, e := range errs {
				if strings.Contains(e.Msg, tc.want) {
					found = true
					if tc.line > 0 && e.Line != tc.line {
						t.Errorf("satır %d, beklenen %d (%v)", e.Line, tc.line, e)
					}
					if tc.line > 0 && !strings.HasPrefix(e.Error(), "x.yaml:") {
						t.Errorf("biçim: %s", e)
					}
				}
			}
			if !found {
				t.Fatalf("%q bulunamadı: %v", tc.want, errs)
			}
		})
	}
}

// OZ-001
func TestOZ001_SeverityOrdering(t *testing.T) {
	order := AllSeverities()
	for i := 1; i < len(order); i++ {
		if !(order[i] > order[i-1]) || !order[i].AtLeast(order[i-1]) {
			t.Fatalf("sıralama bozuk: %v", order)
		}
	}
	for _, s := range []string{"INFO", " low ", "Medium", "high", "critical"} {
		if _, err := ParseSeverity(s); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
	if _, err := ParseSeverity("urgent"); err == nil {
		t.Fatal("hata bekleniyordu")
	}
	var s Severity
	if err := s.UnmarshalText([]byte("critical")); err != nil || s != SeverityCritical {
		t.Fatal("UnmarshalText")
	}
	if b, _ := SeverityHigh.MarshalText(); string(b) != "high" {
		t.Fatal("MarshalText")
	}
}

func write(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func tplSrc(id string) string {
	return "id: " + id + "\ninfo:\n  name: n\n  severity: info\nfile:\n  - paths: [a]\n"
}

// OZ-001
func TestOZ001_LoadDirRecursiveAndDuplicates(t *testing.T) {
	root := t.TempDir()
	write(t, root, "a.yaml", tplSrc("one"))
	write(t, root, "sub/deep/b.yml", tplSrc("two"))
	write(t, root, "sub/dup.yaml", tplSrc("one"))
	write(t, root, "sub/broken.yaml", "id: x\n")
	write(t, root, "notes.txt", "ignored")
	write(t, root, "_examples/e.yaml", tplSrc("example"))

	res, err := Load(root, LoadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	for _, tp := range res.Templates {
		ids[tp.ID] = true
	}
	if len(res.Templates) != 3 || !ids["one"] || !ids["two"] || !ids["example"] {
		t.Fatalf("şablonlar: %v", ids)
	}
	var dup, broken bool
	for _, e := range res.Errors {
		if strings.Contains(e.Msg, "yinelenen şablon id") {
			dup = true
		}
		if strings.HasSuffix(e.File, "broken.yaml") {
			broken = true
		}
	}
	if !dup || !broken || len(res.Errors) < 2 {
		t.Fatalf("hatalar: %v", res.Errors)
	}

	res, _ = Load(root, LoadOptions{SkipUnderscore: true})
	for _, tp := range res.Templates {
		if tp.ID == "example" {
			t.Fatal("_examples atlanmalıydı")
		}
	}
	if _, err := Load(filepath.Join(root, "yok"), LoadOptions{}); err == nil {
		t.Fatal("olmayan yol hata vermeli")
	}
	res, err = Load(filepath.Join(root, "a.yaml"), LoadOptions{})
	if err != nil || len(res.Templates) != 1 {
		t.Fatal("tek dosya yüklenemedi")
	}
}
