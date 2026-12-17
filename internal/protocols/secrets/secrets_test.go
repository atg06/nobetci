package secrets

import (
	"context"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/atg06/nobetci/internal/ignore"
	"github.com/atg06/nobetci/internal/protocols"
)

// Tüm değerler uydurmadır; gerçek anahtar değildir.
const (
	fakeAWS    = "AK" + "IAQWERTYUIOPASDFGH"
	fakeGH     = "gh" + "p_aB3dE5gH7jK9mN1pQ3sT5vX7zA9cE1gI3kM5"
	fakePKHead = "-----BEGIN RSA " + "PRIVATE KEY-----"
)

const block = `
path: ["**/*"]
exclude: ["skipme/**"]
rules:
  - id: aws-access-key
    regex: '\b(AKIA[A-Z]{16})\b'
    group: 1
    keywords: ["akia"]
  - id: github-token
    regex: '\b(ghp_[A-Za-z0-9]{36})\b'
    group: 1
    entropy: 3.5
  - id: private-key
    regex: '-----BEGIN [A-Z ]*PRIVATE KEY-----'
  - id: generic-secret
    regex: '(?i)secret\s*=\s*"([^"]+)"'
    group: 1
    entropy: 3.5
allowlist:
  regex: ['EXAMPLEKEY']
  paths: ["docs/**"]
`

func mk(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, body := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func run(t *testing.T, blk, root string) []protocols.Result {
	t.Helper()
	req, err := Protocol{}.Compile([]byte(blk))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	var out []protocols.Result
	if err := req.Execute(context.Background(), protocols.Input{Target: "t", Root: root}, func(r protocols.Result) { out = append(out, r) }); err != nil {
		t.Fatalf("execute: %v", err)
	}
	return out
}

func TestOZ005_Entropy(t *testing.T) {
	if Entropy("") != 0 || Entropy("aaaaaaaa") != 0 {
		t.Fatal("sabit/boş dizge entropisi 0 olmalı")
	}
	if got := Entropy("abcd"); math.Abs(got-2) > 1e-9 {
		t.Fatalf("abcd = %v, 2 bekleniyordu", got)
	}
	if Entropy("password") >= Entropy("aB3dE5gH7jK9mN1p") {
		t.Fatal("rastgele dizge daha yüksek entropili olmalı")
	}
}

func TestOZ005_Detects(t *testing.T) {
	root := mk(t, map[string]string{
		"app/config.txt": "x=1\nkey = " + fakeAWS + " # c\ntoken: " + fakeGH + "\n" + fakePKHead + "\n",
	})
	res := run(t, block, root)
	if len(res) != 3 {
		t.Fatalf("3 bulgu bekleniyordu, %d geldi: %+v", len(res), res)
	}
	byRule := map[string]protocols.Result{}
	for _, r := range res {
		byRule[r.Meta["rule"]] = r
	}
	aws := byRule["aws-access-key"]
	if aws.Location != "app/config.txt:2:7" {
		t.Errorf("konum: %q", aws.Location)
	}
	if aws.Evidence != "AKIA**** (len=20)" {
		t.Errorf("kanıt: %q", aws.Evidence)
	}
	if aws.Meta["_secret_digest"] != Digest(fakeAWS) || len(aws.Meta["_secret_digest"]) != 64 {
		t.Errorf("digest: %q", aws.Meta["_secret_digest"])
	}
	if _, ok := aws.Meta["secret_hash"]; ok { // K-041
		t.Error("secret_hash Meta'da olmamalı")
	}
	if byRule["github-token"].Location != "app/config.txt:3:8" {
		t.Errorf("gh konum: %q", byRule["github-token"].Location)
	}
	if byRule["private-key"].Location != "app/config.txt:4:1" {
		t.Errorf("pk konum: %q", byRule["private-key"].Location)
	}
}

func TestOZ005_NoRawSecretInOutput(t *testing.T) {
	root := mk(t, map[string]string{"a.env": "A=" + fakeAWS + "\nB=" + fakeGH + "\n"})
	for _, r := range run(t, block, root) {
		var all strings.Builder
		all.WriteString(r.Location + r.Evidence + r.Target + r.TemplateID + r.Name)
		for k, v := range r.Meta {
			all.WriteString(k + v)
		}
		for k, vs := range r.Extracted {
			all.WriteString(k + strings.Join(vs, ""))
		}
		s := all.String()
		for _, sec := range []string{fakeAWS, fakeGH, fakeAWS[4:], fakeGH[4:]} {
			if strings.Contains(s, sec) {
				t.Fatalf("gerçek gizli değer çıktıya sızdı: %q", s)
			}
		}
	}
}

func TestOZ005_LowEntropyFalsePositives(t *testing.T) {
	root := mk(t, map[string]string{
		"a.go": `secret = "changeme"` + "\n" + `secret = "aaaaaaaaaaaa"` + "\n" + "tok " + "ghp_" + strings.Repeat("a", 36) + "\n",
	})
	if res := run(t, block, root); len(res) != 0 {
		t.Fatalf("yanlış pozitif: %+v", res)
	}
	root = mk(t, map[string]string{"a.go": `secret = "Zx9$kQ2#vL7!mP4wR8"` + "\n"})
	if res := run(t, block, root); len(res) != 1 || res[0].Meta["rule"] != "generic-secret" {
		t.Fatalf("yüksek entropili eşleşme bekleniyordu: %+v", res)
	}
}

func TestOZ005_Allowlist(t *testing.T) {
	root := mk(t, map[string]string{
		"docs/readme.txt": fakeAWS + "\n",
		"src/a.txt":       "k=AKIAEXAMPLEKEYABCDE\nk2=" + fakeAWS + "\n",
	})
	res := run(t, block, root)
	if len(res) != 1 || res[0].Location != "src/a.txt:2:4" {
		t.Fatalf("yalnız src/a.txt:2 bekleniyordu: %+v", res)
	}
}

func TestOZ005_IgnoreComment(t *testing.T) {
	root := mk(t, map[string]string{"a.txt": "k=" + fakeAWS + " # nobetci:ignore\nk=" + fakeAWS + "\n"})
	res := run(t, block, root)
	if len(res) != 1 || !strings.HasPrefix(res[0].Location, "a.txt:2:") {
		t.Fatalf("yalnız 2. satır bekleniyordu: %+v", res)
	}
}

func TestOZ005_ExcludesBinarySymlinkSize(t *testing.T) {
	outside := mk(t, map[string]string{"leak.txt": fakeAWS + "\n"})
	root := mk(t, map[string]string{
		".git/config":       fakeAWS,
		"node_modules/x.js": fakeAWS,
		"vendor/v.go":       fakeAWS,
		"app.min.js":        fakeAWS,
		"skipme/a.txt":      fakeAWS,
		"bin.dat":           "\x00\x01" + fakeAWS,
		"big.txt":           fakeAWS + strings.Repeat("\n#", 100),
		"ok/real.txt":       fakeAWS,
	})
	if err := os.Symlink(filepath.Join(outside, "leak.txt"), filepath.Join(root, "link.txt")); err != nil {
		t.Skip("symlink yok")
	}
	if err := os.Symlink(outside, filepath.Join(root, "linkdir")); err != nil {
		t.Skip("symlink yok")
	}
	res := run(t, "max-size: 100\n"+block, root)
	if len(res) != 1 || !strings.HasPrefix(res[0].Location, "ok/real.txt:") {
		t.Fatalf("yalnız ok/real.txt bekleniyordu: %+v", res)
	}
}

func TestOZ005_CompileErrors(t *testing.T) {
	bad := []string{
		"rules: []",
		"rules:\n  - id: a\n    regex: '('",
		"rules:\n  - id: a\n    regex: 'x'\n    group: 3",
		"rules:\n  - regex: 'x'",
		"rules:\n  - id: a\n    regex: 'x'\n  - id: a\n    regex: 'y'",
		"rules:\n  - id: a\n    regex: 'x'\n    entropy: -1",
		"bilinmeyen: 1\nrules:\n  - id: a\n    regex: 'x'",
		"max-size: abc\nrules:\n  - id: a\n    regex: 'x'",
	}
	for _, b := range bad {
		if _, err := (Protocol{}).Compile([]byte(b)); err == nil {
			t.Errorf("hata bekleniyordu: %q", b)
		}
	}
}

func TestOZ005_Glob(t *testing.T) {
	cases := []struct {
		pat, p string
		want   bool
	}{
		{"**/*", "a/b/c.txt", true},
		{"**/*", "c.txt", true},
		{".git/**", ".git/config", true},
		{"*.min.js", "static/a.min.js", true},
		{"vendor/**", "src/vendor/x", false},
		{"src/*.go", "src/a/b.go", false},
		{"src/**/*.go", "src/a/b.go", true},
	}
	for _, c := range cases {
		if globMatch(c.pat, c.p) != c.want {
			t.Errorf("globMatch(%q,%q) != %v", c.pat, c.p, c.want)
		}
	}
}

func TestOZ005_Registered(t *testing.T) {
	p, ok := protocols.Get("secrets")
	if !ok || p.Name() != "secrets" {
		t.Fatal("secrets kayıtlı olmalı")
	}
}

func TestOZ005_ContextCancel(t *testing.T) {
	root := mk(t, map[string]string{"a.txt": fakeAWS})
	req, _ := Protocol{}.Compile([]byte(block))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := req.Execute(ctx, protocols.Input{Root: root}, func(protocols.Result) {}); err == nil {
		t.Fatal("iptal hatası bekleniyordu")
	}
}

// OZ-005 K-036: Options.Ignore (.nobetciignore / --exclude) secrets taramasında dizinleri atlar.
func TestOZ005_IgnoreExcludes(t *testing.T) {
	root := t.TempDir()
	for _, p := range []string{"src/k.txt", "testdata/k.txt", "third_party/k.txt"} {
		full := filepath.Join(root, filepath.FromSlash(p))
		os.MkdirAll(filepath.Dir(full), 0o755)
		os.WriteFile(full, []byte("k="+fakeAWS+"\n"), 0o644)
	}
	ig, err := ignore.New([]string{"testdata/**", "third_party/"})
	if err != nil {
		t.Fatal(err)
	}
	req, err := Protocol{}.Compile([]byte(block))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	in := protocols.Input{Target: "local", Root: root, Options: protocols.Options{Ignore: ig}}
	if err := req.Execute(context.Background(), in, func(r protocols.Result) { got = append(got, r.Location) }); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || !strings.Contains(filepath.ToSlash(got[0]), "src/k.txt") {
		t.Fatalf("yalnız src/k.txt beklenirdi: %v", got)
	}
}

// K-014: 16 karakterden kısa değerlerde hiç karakter, 16+ için ilk 4 karakter.
func TestK014_MaskThreshold(t *testing.T) {
	for in, want := range map[string]string{
		"":                 "**** (len=0)",
		"hunter2":          "**** (len=7)",
		"abcdefghijkl":     "**** (len=12)",
		"abcdefghijklmno":  "**** (len=15)",
		"abcdefghijklmnop": "abcd**** (len=16)",
	} {
		if got := Mask(in); got != want {
			t.Errorf("Mask(%q)=%q, beklenen %q", in, got, want)
		}
	}
}
