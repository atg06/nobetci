package file

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/atg06/nobetci/internal/ignore"
	"github.com/atg06/nobetci/internal/protocols"
)

const fixtureRoot = "testdata/root"

func run(t *testing.T, root, block string) []protocols.Result {
	t.Helper()
	req, err := proto{}.Compile([]byte(block))
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	var out []protocols.Result
	err = req.Execute(context.Background(), protocols.Input{Target: "localhost", Root: root}, func(r protocols.Result) { out = append(out, r) })
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	return out
}

// OZ-004
func TestOZ004_Registered(t *testing.T) {
	p, ok := protocols.Get("file")
	if !ok || p.Name() != "file" {
		t.Fatal("file protokolü kayıtlı değil")
	}
	if _, err := p.Compile([]byte("path: [a]\nmatchers:\n  - {type: word, words: [x]}\n")); err != nil {
		t.Fatalf("yer tutucu kalmamalı: %v", err)
	}
}

// OZ-004
func TestOZ004_Matching(t *testing.T) {
	tests := []struct {
		name     string
		block    string
		wantLocs []string // sonek
		wantEv   string
	}{
		{"regex satır numarası", "path: [etc/ssh/sshd_config]\nmatchers:\n  - type: regex\n    regex: ['(?mi)^\\s*PermitRootLogin\\s+yes\\b']\n", []string{"etc/ssh/sshd_config:3"}, "PermitRootLogin yes"},
		{"word", "path: [etc/ssh/sshd_config]\nmatchers:\n  - {type: word, words: [X11Forwarding]}\n", []string{"sshd_config:5"}, "X11Forwarding yes"},
		{"word büyük/küçük harf duyarsız", "path: [etc/ssh/sshd_config]\nmatchers:\n  - {type: word, words: [PERMITROOTLOGIN], case-insensitive: true}\n", []string{"sshd_config:3"}, "PermitRootLogin yes"},
		{"paths takma adı + glob", "paths: ['etc/**/sshd_*']\nmatchers:\n  - {type: word, words: [Port]}\n", []string{"sshd_config:2"}, "Port 22"},
		{"/etc/passwd uid 0 (root dışı)", "path: [etc/passwd]\nmatchers:\n  - type: regex\n    regex: ['(?m)^toor:[^:]*:0:']\n", []string{"etc/passwd:3"}, "toor:x:0:0"},
		{"eşleşme yok", "path: [etc/ssh/sshd_config]\nmatchers:\n  - {type: word, words: [YokBoyleBirSey]}\n", nil, ""},
		{"negative: yokluk", "path: [etc/ssh/sshd_config]\nmatchers:\n  - {type: word, words: [Protocol 2], negative: true}\n", []string{"etc/ssh/sshd_config"}, ""},
		{"and: biri yok", "path: [etc/ssh/sshd_config]\nmatchers-condition: and\nmatchers:\n  - {type: word, words: [Port]}\n  - {type: word, words: [Yok]}\n", nil, ""},
		{"or: biri var", "path: [etc/ssh/sshd_config]\nmatchers-condition: or\nmatchers:\n  - {type: word, words: [Yok]}\n  - {type: word, words: [Port]}\n", []string{"sshd_config:2"}, "Port 22"},
		{"yaml path matcher", "path: ['**/config.yaml']\nmatchers:\n  - {type: path, path: server.debug, equals: true}\n", []string{"app/config.yaml:2"}, "debug: true"},
		{"ikili dosya atlanır", "path: ['app/*.bin']\nmatchers:\n  - {type: word, words: [PermitRootLogin]}\n", nil, ""},
		{"max-size aşılırsa atlanır", "path: [etc/ssh/sshd_config]\nmax-size: 10\nmatchers:\n  - {type: word, words: [Port]}\n", nil, ""},
		{"max-size birimi", "path: [etc/ssh/sshd_config]\nmax-size: 2KB\nmatchers:\n  - {type: word, words: [Port]}\n", []string{"sshd_config:2"}, "Port 22"},
		{"olmayan dosya", "path: [etc/yok]\nmatchers:\n  - {type: word, words: [a]}\n", nil, ""},
		{"kök dışı mutlak yol Root'a bağlanır", "path: [/etc/ssh/sshd_config]\nmatchers:\n  - {type: word, words: [Port]}\n", []string{"sshd_config:2"}, "Port 22"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := run(t, fixtureRoot, tc.block)
			if len(got) != len(tc.wantLocs) {
				t.Fatalf("sonuç sayısı %d, beklenen %d: %+v", len(got), len(tc.wantLocs), got)
			}
			for i, r := range got {
				if !strings.HasSuffix(r.Location, tc.wantLocs[i]) {
					t.Errorf("Location %q, beklenen sonek %q", r.Location, tc.wantLocs[i])
				}
				if !strings.Contains(r.Evidence, tc.wantEv) {
					t.Errorf("Evidence %q, beklenen içerik %q", r.Evidence, tc.wantEv)
				}
				if r.Target != "localhost" {
					t.Errorf("Target %q", r.Target)
				}
			}
		})
	}
}

// OZ-004
func TestOZ004_Extractors(t *testing.T) {
	got := run(t, fixtureRoot, "path: [etc/ssh/sshd_config]\nmatchers:\n  - {type: word, words: [Port]}\nextractors:\n  - {type: regex, name: Port, regex: ['(?m)^Port\\s+(\\d+)'], group: 1}\n  - {type: regex, name: yesler, regex: ['(\\w+) yes'], group: 1}\n")
	if len(got) != 1 {
		t.Fatalf("%+v", got)
	}
	if got[0].Extracted["Port"][0] != "22" {
		t.Errorf("Extracted: %+v", got[0].Extracted)
	}
	if len(got[0].Extracted["yesler"]) != 2 {
		t.Errorf("Extracted: %+v", got[0].Extracted)
	}
}

// OZ-004
func TestOZ004_EvidenceClipped(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "long.txt"), []byte("a\nSECRET "+strings.Repeat("x", 500)+"\n"), 0o644)
	got := run(t, dir, "path: [long.txt]\nmatchers:\n  - {type: word, words: [SECRET]}\n")
	if len(got) != 1 || len([]rune(got[0].Evidence)) > 203 || !strings.HasSuffix(got[0].Location, "long.txt:2") {
		t.Fatalf("%+v", got)
	}
}

// OZ-004
func TestOZ004_CompileErrors(t *testing.T) {
	tests := []struct{ name, block, want string }{
		{"path yok", "matchers:\n  - {type: word, words: [a]}\n", "path gerekli"},
		{"matcher ve permissions yok", "path: [a]\n", "matchers ya da permissions"},
		{"traversal", "path: ['../etc/passwd']\nmatchers:\n  - {type: word, words: [a]}\n", "'..'"},
		{"traversal ortada", "path: ['a/../../b']\nmatchers:\n  - {type: word, words: [a]}\n", "'..'"},
		{"bozuk glob", "path: ['a[']\nmatchers:\n  - {type: word, words: [a]}\n", "geçersiz desen"},
		{"bilinmeyen alan", "path: [a]\nfoo: 1\nmatchers:\n  - {type: word, words: [a]}\n", "foo"},
		{"kötü max-size", "path: [a]\nmax-size: abc\nmatchers:\n  - {type: word, words: [a]}\n", "max-size"},
		{"kötü condition", "path: [a]\nmatchers-condition: xor\nmatchers:\n  - {type: word, words: [a]}\n", "matchers-condition"},
		{"kötü matcher", "path: [a]\nmatchers:\n  - {type: regex, regex: ['(']}\n", "regex"},
		{"kötü max-mode", "path: [a]\npermissions: {max-mode: '999'}\n", "max-mode"},
		{"boş permissions", "path: [a]\npermissions: {}\n", "permissions"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := proto{}.Compile([]byte(tc.block))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("hata %v, beklenen içerik %q", err, tc.want)
			}
		})
	}
}

// OZ-004: Root dışına çıkış denemeleri (mutlak yol, ".." Compile'da reddedilir; symlink ile kaçış çalışmaz).
func TestOZ004_RootEscape(t *testing.T) {
	base := t.TempDir()
	outside := filepath.Join(base, "outside")
	root := filepath.Join(base, "root")
	os.MkdirAll(outside, 0o755)
	os.MkdirAll(root, 0o755)
	os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("TOPSECRET\n"), 0o644)
	os.WriteFile(filepath.Join(root, "ok.txt"), []byte("TOPSECRET\n"), 0o644)

	// ".." reddi
	if _, err := (proto{}).Compile([]byte("path: ['../outside/secret.txt']\nmatchers:\n  - {type: word, words: [TOPSECRET]}\n")); err == nil {
		t.Fatal("'..' içeren desen reddedilmeli")
	}
	// Mutlak yol Root'a bağlanır: root/<base>/outside/... yok
	got := run(t, root, "path: ['"+filepath.ToSlash(filepath.Join(outside, "secret.txt"))+"']\nmatchers:\n  - {type: word, words: [TOPSECRET]}\n")
	if len(got) != 0 {
		t.Fatalf("Root dışı dosya okunmamalı: %+v", got)
	}
	// ** yalnız Root altını görür
	got = run(t, root, "path: ['**/*.txt']\nmatchers:\n  - {type: word, words: [TOPSECRET]}\n")
	if len(got) != 1 || !strings.HasSuffix(got[0].Location, "ok.txt:1") {
		t.Fatalf("yalnız ok.txt beklenir: %+v", got)
	}
}

// OZ-004
func TestOZ004_SymlinkNotFollowed(t *testing.T) {
	base := t.TempDir()
	outside := filepath.Join(base, "outside")
	root := filepath.Join(base, "root")
	os.MkdirAll(outside, 0o755)
	os.MkdirAll(filepath.Join(root, "real"), 0o755)
	os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("TOPSECRET\n"), 0o644)
	os.WriteFile(filepath.Join(root, "real", "a.txt"), []byte("TOPSECRET\n"), 0o644)
	if err := os.Symlink(filepath.Join(outside, "secret.txt"), filepath.Join(root, "link.txt")); err != nil {
		t.Skipf("symlink oluşturulamadı: %v", err)
	}
	os.Symlink(outside, filepath.Join(root, "dirlink"))
	os.Symlink(filepath.Join(root, "real"), filepath.Join(root, "reallink"))

	for _, pat := range []string{"link.txt", "dirlink/secret.txt", "dirlink/*.txt", "reallink/a.txt", "**/secret.txt", "**/link.txt"} {
		got := run(t, root, "path: ['"+pat+"']\nmatchers:\n  - {type: word, words: [TOPSECRET]}\n")
		if len(got) != 0 {
			t.Errorf("%s: symlink takip edilmemeli: %+v", pat, got)
		}
	}
	got := run(t, root, "path: ['**/*.txt']\nmatchers:\n  - {type: word, words: [TOPSECRET]}\n")
	if len(got) != 1 || !strings.HasSuffix(got[0].Location, "real/a.txt:1") {
		t.Fatalf("yalnız gerçek dosya beklenir: %+v", got)
	}
	// permissions bloğu da symlink'i görmez
	got = run(t, root, "path: ['link.txt']\npermissions: {world-readable: true}\n")
	if len(got) != 0 {
		t.Fatalf("permissions symlink: %+v", got)
	}
}

// OZ-004
func TestOZ004_Permissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows'ta izin kontrolü atlanır")
	}
	dir := t.TempDir()
	mk := func(name string, mode os.FileMode) {
		p := filepath.Join(dir, name)
		os.WriteFile(p, []byte("x\n"), 0o600)
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
	}
	mk("ww.conf", 0o666)
	mk("ok.conf", 0o640)
	mk("gw.conf", 0o660)
	mk("suid", 0o755|os.ModeSetuid)
	mk("sgid", 0o755|os.ModeSetgid)
	tests := []struct {
		name  string
		block string
		want  []string
	}{
		{"world-writable", "path: ['*.conf']\npermissions: {world-writable: true}\n", []string{"ww.conf"}},
		{"group-writable", "path: ['*.conf']\npermissions: {group-writable: true}\n", []string{"gw.conf", "ww.conf"}},
		{"max-mode 0640", "path: ['*.conf']\npermissions: {max-mode: '0640'}\n", []string{"gw.conf", "ww.conf"}},
		{"setuid", "path: ['*']\npermissions: {setuid: true}\n", []string{"suid"}},
		{"setgid", "path: ['*']\npermissions: {setgid: true}\n", []string{"sgid"}},
		{"world-writable false", "path: ['ok.conf']\npermissions: {world-writable: false}\n", []string{"ok.conf"}},
		{"izin + matcher", "path: ['*.conf']\npermissions: {world-writable: true}\nmatchers:\n  - {type: word, words: [x]}\n", []string{"ww.conf"}},
		{"izin tutar, matcher tutmaz", "path: ['*.conf']\npermissions: {world-writable: true}\nmatchers:\n  - {type: word, words: [yok]}\n", nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := run(t, dir, tc.block)
			var names []string
			for _, r := range got {
				names = append(names, filepath.Base(strings.SplitN(r.Location, ":", 2)[0]))
				if !strings.Contains(r.Evidence, "mode ") {
					t.Errorf("kanıtta mode olmalı: %q", r.Evidence)
				}
			}
			if strings.Join(names, ",") != strings.Join(tc.want, ",") {
				t.Fatalf("dosyalar %v, beklenen %v", names, tc.want)
			}
		})
	}
	// ikili dosyada da izin denetimi çalışır
	os.WriteFile(filepath.Join(dir, "bin.dat"), []byte{0, 1, 2, 3}, 0o666)
	os.Chmod(filepath.Join(dir, "bin.dat"), 0o666)
	if got := run(t, dir, "path: ['bin.dat']\npermissions: {world-writable: true}\n"); len(got) != 1 {
		t.Fatalf("ikili dosya izin denetimi: %+v", got)
	}
}

// OZ-004
func TestOZ004_Glob(t *testing.T) {
	tests := []struct {
		pat, name string
		want      bool
	}{
		{"**/Dockerfile", "Dockerfile", true},
		{"**/Dockerfile", "a/b/Dockerfile", true},
		{"a/**/c", "a/c", true},
		{"a/**/c", "a/x/y/c", true},
		{"a/*/c", "a/x/y/c", false},
		{"*.conf", "a/b.conf", false},
		{"etc/*.conf", "etc/x.conf", true},
		{"**", "a/b", true},
		{"a/**", "a", true},
		{"a?c", "abc", true},
	}
	for _, tc := range tests {
		if got := MatchGlob(splitPattern(tc.pat), strings.Split(tc.name, "/")); got != tc.want {
			t.Errorf("MatchGlob(%q,%q)=%v", tc.pat, tc.name, got)
		}
	}
}

// OZ-004
func TestOZ004_ContextCancel(t *testing.T) {
	req, _ := proto{}.Compile([]byte("path: ['**/*']\nmatchers:\n  - {type: word, words: [Port]}\n"))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := req.Execute(ctx, protocols.Input{Root: fixtureRoot}, func(protocols.Result) {})
	if err == nil {
		t.Fatal("iptal edilen bağlam hata dönmeli")
	}
}

// OZ-004
func TestOZ004_ParseSize(t *testing.T) {
	tests := []struct {
		in   any
		want int64
		bad  bool
	}{{nil, 0, false}, {100, 100, false}, {uint64(7), 7, false}, {"1MB", 1 << 20, false}, {"512 kb", 512 << 10, false}, {"2MiB", 2 << 20, false}, {"x", 0, true}, {"-1", 0, true}, {true, 0, true}}
	for _, tc := range tests {
		got, err := ParseSize(tc.in)
		if (err != nil) != tc.bad || got != tc.want {
			t.Errorf("ParseSize(%v)=%d,%v", tc.in, got, err)
		}
	}
}

// OZ-004 K-036: Options.Ignore dışlanan dosya/dizinleri Walk'ta hiç ziyaret etmez.
func TestOZ004_IgnoreExcludes(t *testing.T) {
	root := t.TempDir()
	for _, p := range []string{"src/a.conf", "testdata/b.conf", "pkg/testdata/c.conf", "x/d.log", "x/e.conf"} {
		full := filepath.Join(root, filepath.FromSlash(p))
		os.MkdirAll(filepath.Dir(full), 0o755)
		os.WriteFile(full, []byte("PermitRootLogin yes\n"), 0o644)
	}
	ig, err := ignore.New([]string{"testdata/**", "**/testdata/**", "*.log"})
	if err != nil {
		t.Fatal(err)
	}
	req, err := proto{}.Compile([]byte("path: [\"**/*\"]\nmatchers:\n  - {type: word, words: [PermitRootLogin]}\n"))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	in := protocols.Input{Target: "local", Root: root, Options: protocols.Options{Ignore: ig}}
	if err := req.Execute(context.Background(), in, func(r protocols.Result) { got = append(got, filepath.ToSlash(strings.TrimPrefix(r.Location, root))) }); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(got, " ")
	if len(got) != 2 || !strings.Contains(joined, "/src/a.conf") || !strings.Contains(joined, "/x/e.conf") {
		t.Fatalf("yalnız src/a.conf ve x/e.conf beklenirdi: %v", got)
	}
	// düz yol deseni de dışlanır
	var flat []string
	WalkIgnore(context.Background(), root, []string{"testdata/b.conf", "src/a.conf"}, ig, func(e Entry) error { flat = append(flat, e.Rel); return nil })
	if len(flat) != 1 || flat[0] != "src/a.conf" {
		t.Fatalf("düz yol dışlaması: %v", flat)
	}
}
