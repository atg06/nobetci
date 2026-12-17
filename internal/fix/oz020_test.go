package fix

import (
	"flag"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/atg06/nobetci/internal/protocols"
	"github.com/atg06/nobetci/internal/template"
)

var update = flag.Bool("update", false, "golden dosyalarını yeniden yaz")

func golden(t *testing.T, name, got string) {
	t.Helper()
	p := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(p, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("golden yok (-update ile üret): %v", err)
	}
	if string(want) != got {
		t.Errorf("%s golden ile uyuşmuyor\n--- got ---\n%s\n--- want ---\n%s", name, got, want)
	}
}

const sshd = `# sshd
Port 22
PermitRootLogin yes
PasswordAuthentication yes
X11Forwarding yes
MaxAuthTries 10
UsePAM yes

Match User backup
    X11Forwarding no
`

func rep(m, r string) template.Fix {
	return template.Fix{Type: template.FixReplaceLine, Match: m, Replace: r}
}

func TestOZ020_ReplaceLine(t *testing.T) {
	out, ap, sk := Apply(sshd, []Edit{
		{TemplateID: "a", Fix: rep(`(?i)^(\s*)PermitRootLogin\s+yes\b.*$`, `${1}PermitRootLogin no`)},
		{TemplateID: "b", Fix: rep(`^(\s*)MaxAuthTries\s+\d+.*$`, `${1}MaxAuthTries 4`)},
	})
	if len(sk) != 0 || len(ap) != 2 {
		t.Fatalf("applied=%v skipped=%v", ap, sk)
	}
	if !strings.Contains(out, "PermitRootLogin no\n") || !strings.Contains(out, "MaxAuthTries 4\n") {
		t.Errorf("replace uygulanmadı:\n%s", out)
	}
	if ap[0].Line != 3 {
		t.Errorf("özgün satır numarası 3 beklenir: %+v", ap[0])
	}
}

func TestOZ020_ReplaceLineAllMatches(t *testing.T) {
	in := "net.ipv4.conf.all.accept_redirects = 1\nnet.ipv4.conf.default.accept_redirects = 1  # x\nfoo = 1\n"
	out, ap, _ := Apply(in, []Edit{{TemplateID: "s", Fix: rep(`^(\s*net\.ipv4\.conf\.(?:all|default)\.accept_redirects\s*=\s*)1(\s*(?:#.*)?)$`, `${1}0${2}`)}})
	want := "net.ipv4.conf.all.accept_redirects = 0\nnet.ipv4.conf.default.accept_redirects = 0  # x\nfoo = 1\n"
	if out != want || len(ap) != 2 {
		t.Errorf("out=%q applied=%v", out, ap)
	}
}

func TestOZ020_RemoveLine(t *testing.T) {
	in := "Defaults env_reset\nDefaults !authenticate\nroot ALL=(ALL) ALL\n"
	out, ap, _ := Apply(in, []Edit{{TemplateID: "s", Fix: template.Fix{Type: template.FixRemoveLine, Match: `^\s*Defaults\s+!authenticate\s*$`}}})
	if out != "Defaults env_reset\nroot ALL=(ALL) ALL\n" || len(ap) != 1 || ap[0].Line != 2 {
		t.Errorf("out=%q ap=%v", out, ap)
	}
}

func TestOZ020_AppendLine(t *testing.T) {
	fx := template.Fix{Type: template.FixAppendLine, Line: "Defaults use_pty", Match: `^\s*Defaults\s+[^#]*\buse_pty\b`}
	out, ap, _ := Apply("Defaults env_reset\n", []Edit{{TemplateID: "s", Fix: fx}})
	if out != "Defaults env_reset\nDefaults use_pty\n" || len(ap) != 1 {
		t.Errorf("out=%q", out)
	}
	// zaten varsa atlanır (idempotent)
	out2, ap2, sk2 := Apply(out, []Edit{{TemplateID: "s", Fix: fx}})
	if out2 != out || len(ap2) != 0 || len(sk2) != 1 {
		t.Errorf("idempotent değil: %q %v %v", out2, ap2, sk2)
	}
	// sonu \n'siz dosyaya ekleme
	out3, _, _ := Apply("a", []Edit{{TemplateID: "s", Fix: template.Fix{Type: template.FixAppendLine, Line: "b"}}})
	if out3 != "a\nb\n" {
		t.Errorf("out3=%q", out3)
	}
	// boş dosya
	out4, _, _ := Apply("", []Edit{{TemplateID: "s", Fix: template.Fix{Type: template.FixAppendLine, Line: "b"}}})
	if out4 != "b\n" {
		t.Errorf("out4=%q", out4)
	}
}

func TestOZ020_AppendBefore(t *testing.T) {
	fx := template.Fix{Type: template.FixAppendLine, Line: "ClientAliveInterval 300", Match: `^\s*ClientAliveInterval\s+[1-9]`, Before: `(?i)^\s*Match\s`}
	out, _, _ := Apply(sshd, []Edit{{TemplateID: "s", Fix: fx}})
	i, j := strings.Index(out, "ClientAliveInterval 300"), strings.Index(out, "Match User")
	if i < 0 || j < 0 || i > j {
		t.Errorf("satır Match bloğundan önce eklenmeliydi:\n%s", out)
	}
	// Match yoksa dosya sonu
	out2, _, _ := Apply("Port 22\n", []Edit{{TemplateID: "s", Fix: fx}})
	if out2 != "Port 22\nClientAliveInterval 300\n" {
		t.Errorf("out2=%q", out2)
	}
}

func TestOZ020_CRLFAndNoEOL(t *testing.T) {
	in := "PermitRootLogin yes\r\nPort 22\r\n"
	out, _, _ := Apply(in, []Edit{
		{TemplateID: "a", Fix: rep(`^(\s*)PermitRootLogin\s+yes.*$`, `${1}PermitRootLogin no`)},
		{TemplateID: "b", Fix: template.Fix{Type: template.FixAppendLine, Line: "X11Forwarding no"}},
	})
	if out != "PermitRootLogin no\r\nPort 22\r\nX11Forwarding no\r\n" {
		t.Errorf("CRLF korunmadı: %q", out)
	}
	out, _, _ = Apply("PermitRootLogin yes", []Edit{{TemplateID: "a", Fix: rep(`yes`, `no`)}})
	if out != "PermitRootLogin no" {
		t.Errorf("son satır \\n'siz kalmalı: %q", out)
	}
}

func TestOZ020_SkipWhenNoMatch(t *testing.T) {
	out, ap, sk := Apply("a\nb\n", []Edit{{TemplateID: "x", Fix: rep(`zzz`, `y`)}, {TemplateID: "y", Fix: template.Fix{Type: "bogus"}}})
	if out != "a\nb\n" || len(ap) != 0 || len(sk) != 2 {
		t.Errorf("out=%q ap=%v sk=%v", out, ap, sk)
	}
}

func TestOZ020_UnifiedDiffGolden(t *testing.T) {
	patched, _, _ := Apply(sshd, []Edit{
		{TemplateID: "a", Fix: rep(`(?i)^(\s*)PermitRootLogin\s+yes\b.*$`, `${1}PermitRootLogin no`)},
		{TemplateID: "b", Fix: rep(`(?i)^(\s*)PasswordAuthentication\s+yes\b.*$`, `${1}PasswordAuthentication no`)},
		{TemplateID: "c", Fix: rep(`(?i)^(\s*)MaxAuthTries\s+\d+.*$`, `${1}MaxAuthTries 4`)},
		{TemplateID: "d", Fix: template.Fix{Type: template.FixAppendLine, Line: "ClientAliveInterval 300", Before: `^Match\s`}},
	})
	d := UnifiedDiff("etc/ssh/sshd_config", sshd, patched, 3)
	golden(t, "sshd.diff", d)
	back, err := ApplyDiff(sshd, d)
	if err != nil || back != patched {
		t.Fatalf("diff geri uygulanamadı: %v\n%s", err, back)
	}
}

func TestOZ020_DiffNoChangeIsEmpty(t *testing.T) {
	if UnifiedDiff("x", "a\nb\n", "a\nb\n", 3) != "" {
		t.Error("fark yoksa boş dönmeli")
	}
}

func TestOZ020_DiffNoNewlineMarker(t *testing.T) {
	d := UnifiedDiff("x", "a\nb", "a\nc", 3)
	if strings.Count(d, `\ No newline at end of file`) != 2 {
		t.Errorf("iki işaret beklenir:\n%s", d)
	}
	if got, err := ApplyDiff("a\nb", d); err != nil || got != "a\nc" {
		t.Errorf("got=%q err=%v", got, err)
	}
	// \n eklenmesi de fark sayılır
	d2 := UnifiedDiff("x", "a", "a\n", 3)
	if d2 == "" {
		t.Error("sonuna \\n eklenmesi fark olmalı")
	}
	if got, err := ApplyDiff("a", d2); err != nil || got != "a\n" {
		t.Errorf("got=%q err=%v", got, err)
	}
}

// Rastgele metinlerde diff -> ApplyDiff yuvarlak tur; ayrıca GNU patch ile doğrulanır.
func TestOZ020_DiffRoundTripRandom(t *testing.T) {
	r := rand.New(rand.NewSource(20))
	words := []string{"alpha", "beta", "gamma", "delta", "", "eps", "zeta"}
	gen := func() string {
		n := r.Intn(25)
		var sb strings.Builder
		for i := 0; i < n; i++ {
			sb.WriteString(words[r.Intn(len(words))])
			if i < n-1 || r.Intn(4) != 0 {
				sb.WriteByte('\n')
			}
		}
		return sb.String()
	}
	_, patchErr := exec.LookPath("patch")
	for i := 0; i < 300; i++ {
		a := gen()
		b := a
		if r.Intn(3) == 0 {
			b = gen()
		} else { // küçük mutasyonlar
			ls := strings.Split(b, "\n")
			for k := 0; k < 1+r.Intn(3) && len(ls) > 0; k++ {
				j := r.Intn(len(ls))
				switch r.Intn(3) {
				case 0:
					ls[j] = words[r.Intn(len(words))] + "!"
				case 1:
					ls = append(ls[:j], ls[j+1:]...)
				default:
					ls = append(ls[:j], append([]string{"new"}, ls[j:]...)...)
				}
			}
			b = strings.Join(ls, "\n")
		}
		d := UnifiedDiff("f.txt", a, b, 3)
		got, err := ApplyDiff(a, d)
		if err != nil || got != b {
			t.Fatalf("tur %d: err=%v\n--a--\n%q\n--b--\n%q\n--got--\n%q\n--diff--\n%s", i, err, a, b, got, d)
		}
		if patchErr == nil && i%10 == 0 && a != b {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "f.txt"), []byte(a), 0o644); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("patch", "-p1", "--silent")
			cmd.Dir = dir
			cmd.Stdin = strings.NewReader(d)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("GNU patch reddetti: %v\n%s\n%s", err, out, d)
			}
			data, _ := os.ReadFile(filepath.Join(dir, "f.txt"))
			if string(data) != b {
				t.Fatalf("GNU patch sonucu farklı:\n%q\n%q", data, b)
			}
		}
	}
}

func mkTree(t *testing.T) (root string) {
	t.Helper()
	root = t.TempDir()
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(filepath.Join(root, "etc/ssh"), 0o755))
	must(os.WriteFile(filepath.Join(root, "etc/ssh/sshd_config"), []byte(sshd), 0o640))
	return root
}

func sshTemplate() *template.Template {
	return &template.Template{ID: "ssh-root", Fix: &template.Fix{Type: template.FixReplaceLine,
		Match: `(?i)^(\s*)PermitRootLogin\s+yes\b.*$`, Replace: `${1}PermitRootLogin no`}}
}

func TestOZ020_FileNeverModifiedOnDisk(t *testing.T) {
	root := mkTree(t)
	p := filepath.Join(root, "etc/ssh/sshd_config")
	before, _ := os.ReadFile(p)
	stBefore, _ := os.Stat(p)
	time.Sleep(10 * time.Millisecond)
	f := protocols.Result{TemplateID: "ssh-root", Location: p + ":3", Target: "local"}
	pv := Build(root, []protocols.Result{f}, []*template.Template{sshTemplate()})
	if len(pv.Files) != 1 || pv.Files[0].Diff == "" || !strings.Contains(pv.Files[0].Diff, "+PermitRootLogin no") {
		t.Fatalf("diff beklenir: %+v", pv)
	}
	after, _ := os.ReadFile(p)
	stAfter, _ := os.Stat(p)
	if string(before) != string(after) || !stBefore.ModTime().Equal(stAfter.ModTime()) || stBefore.Mode() != stAfter.Mode() {
		t.Fatal("dosya diskte DEĞİŞMEMELİYDİ")
	}
	entries, _ := os.ReadDir(filepath.Join(root, "etc/ssh"))
	if len(entries) != 1 {
		t.Errorf("yeni dosya oluşturulmamalı: %v", entries)
	}
	if pv.Files[0].Path != "etc/ssh/sshd_config" || !strings.HasPrefix(pv.Files[0].Diff, "--- a/etc/ssh/sshd_config\n+++ b/etc/ssh/sshd_config\n") {
		t.Errorf("başlık root'a göre olmalı:\n%s", pv.Files[0].Diff)
	}
}

func TestOZ020_RootEscapeRejected(t *testing.T) {
	root := mkTree(t)
	outside := t.TempDir()
	secret := filepath.Join(outside, "secret.conf")
	if err := os.WriteFile(secret, []byte("PermitRootLogin yes\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// .. ile kaçış
	for _, loc := range []string{
		filepath.Join(root, "..", filepath.Base(outside), "secret.conf") + ":1",
		root + "/etc/ssh/../../../../../../etc/passwd:1",
		"../../etc/passwd:1",
		secret + ":1",
		root, // root'un kendisi
	} {
		if _, err := Resolve(root, loc, nil); err == nil {
			t.Errorf("root dışı yol reddedilmeli: %s", loc)
		}
	}
	// dosya symlink'i
	link := filepath.Join(root, "etc/ssh/link.conf")
	if err := os.Symlink(secret, link); err != nil {
		t.Skip("symlink oluşturulamadı:", err)
	}
	if _, err := Resolve(root, link+":1", nil); err == nil {
		t.Error("sembolik dosya reddedilmeli")
	}
	// dizin symlink'i
	dlink := filepath.Join(root, "etc/evil")
	if err := os.Symlink(outside, dlink); err != nil {
		t.Fatal(err)
	}
	if _, err := Resolve(root, filepath.Join(dlink, "secret.conf")+":1", nil); err == nil {
		t.Error("sembolik dizin bileşeni reddedilmeli")
	}
	// Build bunları atlanmış olarak raporlar ve dış dosyayı okumaz
	tp := sshTemplate()
	pv := Build(root, []protocols.Result{
		{TemplateID: "ssh-root", Location: link + ":1"},
		{TemplateID: "ssh-root", Location: secret + ":1"},
	}, []*template.Template{tp})
	if len(pv.Files) != 0 || len(pv.Skipped) != 2 {
		t.Errorf("iki atlama beklenir: %+v", pv)
	}
	if b, _ := os.ReadFile(secret); string(b) != "PermitRootLogin yes\n" {
		t.Error("dış dosya değişmemeli")
	}
}

func TestOZ020_ResolveLocations(t *testing.T) {
	root := mkTree(t)
	p := filepath.Join(root, "etc/ssh/sshd_config")
	cases := []struct {
		loc  string
		line int
	}{{p, 0}, {p + ":7", 7}, {p + ":7:3", 7}, {p + "#2", 0}}
	for _, c := range cases {
		tg, err := Resolve(root, c.loc, nil)
		if err != nil || tg.Line != c.line || tg.Rel != "etc/ssh/sshd_config" {
			t.Errorf("%s -> %+v %v", c.loc, tg, err)
		}
	}
	tg, _ := Resolve(root, p+"#1", map[string]string{"line": "9"})
	if tg.Line != 9 {
		t.Errorf("Meta[line] beklenir: %+v", tg)
	}
	if _, err := Resolve(root, "https://example.test/x", nil); err == nil {
		t.Error("URL konumu reddedilmeli")
	}
	if _, err := Resolve(root, "", nil); err == nil {
		t.Error("boş konum reddedilmeli")
	}
}

func TestOZ020_BuildGroupsPerFileAndCountsNoFix(t *testing.T) {
	root := mkTree(t)
	p := filepath.Join(root, "etc/ssh/sshd_config")
	t2 := &template.Template{ID: "ssh-pw", Fix: &template.Fix{Type: template.FixReplaceLine,
		Match: `(?i)^(\s*)PasswordAuthentication\s+yes\b.*$`, Replace: `${1}PasswordAuthentication no`}}
	nofix := &template.Template{ID: "nofix"}
	pv := Build(root, []protocols.Result{
		{TemplateID: "ssh-root", Location: p + ":3"},
		{TemplateID: "ssh-root", Location: p + ":3"}, // yinelenen bulgu
		{TemplateID: "ssh-pw", Location: p + ":4"},
		{TemplateID: "nofix", Location: p},
	}, []*template.Template{sshTemplate(), t2, nofix})
	if len(pv.Files) != 1 || pv.NoFix != 1 || len(pv.Files[0].Applied) != 2 {
		t.Fatalf("pv=%+v", pv)
	}
	got, err := ApplyDiff(sshd, pv.Files[0].Diff)
	if err != nil || got != pv.Files[0].Patched {
		t.Errorf("diff Patched ile uyuşmuyor: %v", err)
	}
}

func TestOZ020_ReadSafeLimits(t *testing.T) {
	root := t.TempDir()
	bin := filepath.Join(root, "bin")
	os.WriteFile(bin, []byte("a\x00b"), 0o644)
	if _, err := ReadSafe(Target{Abs: bin}); err == nil {
		t.Error("ikili dosya reddedilmeli")
	}
	if _, err := ReadSafe(Target{Abs: root}); err == nil {
		t.Error("dizin reddedilmeli")
	}
}
