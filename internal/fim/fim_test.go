package fim

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/atg06/nobetci/internal/template"
)

func write(t *testing.T, root, rel, content string, mode os.FileMode) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	os.Chmod(p, mode)
}

func fakeRoot(t *testing.T) string {
	root := t.TempDir()
	write(t, root, "etc/passwd", "root:x:0:0\n", 0o644)
	write(t, root, "etc/shadow", "root:!:1\n", 0o640)
	write(t, root, "etc/ssh/sshd_config", "PermitRootLogin no\n", 0o600)
	write(t, root, "etc/motd", "hello\n", 0o644)
	write(t, root, "usr/local/bin/tool", "#!/bin/sh\n", 0o755)
	write(t, root, "usr/local/bin/sub/deep", "x", 0o755)
	return root
}

func TestOZ015_SnapshotGlobAndAtomicSave(t *testing.T) {
	root := fakeRoot(t)
	snap, _, err := Build(root, []string{"/etc/**", "/usr/local/bin/*"}, time.Unix(1700000000, 0))
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, e := range snap.Files {
		paths = append(paths, e.Path)
	}
	got := strings.Join(paths, ",")
	want := "/etc/motd,/etc/passwd,/etc/shadow,/etc/ssh/sshd_config,/usr/local/bin/tool"
	if got != want {
		t.Fatalf("yollar:\n got %s\nwant %s", got, want)
	}
	for _, e := range snap.Files {
		if len(e.SHA256) != 64 || e.Mode == "" || e.MTime == "" {
			t.Errorf("eksik alan: %+v", e)
		}
		if runtime.GOOS != "windows" && (e.UID == nil || e.GID == nil) {
			t.Errorf("uid/gid eksik: %+v", e)
		}
	}
	out := filepath.Join(t.TempDir(), "snap.json")
	if err := snap.Save(out); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(out)
	for _, k := range []string{`"version": 1`, `"created"`, `"root"`} {
		if !strings.Contains(string(data), k) {
			t.Errorf("anlık görüntü %s içermeli", k)
		}
	}
	// geçici dosya kalmamalı
	ents, _ := os.ReadDir(filepath.Dir(out))
	if len(ents) != 1 {
		t.Errorf("atomik yazım artık dosya bıraktı: %v", ents)
	}
	back, err := Load(out)
	if err != nil || len(back.Files) != len(snap.Files) {
		t.Fatalf("yükleme: %v", err)
	}
	if _, err := Load(filepath.Join(t.TempDir(), "yok.json")); err == nil {
		t.Error("olmayan dosya hata vermeli")
	}
}

func TestOZ015_CompareAddedRemovedModified(t *testing.T) {
	root := fakeRoot(t)
	snap, _, err := Build(root, []string{"/etc/**"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	// değişiklikler
	write(t, root, "etc/passwd", "root:x:0:0\nevil:x:0:0\n", 0o644) // içerik (kritik)
	os.Remove(filepath.Join(root, "etc/motd"))                      // silindi (kritik değil)
	write(t, root, "etc/newfile", "n", 0o644)                       // eklendi
	if runtime.GOOS != "windows" {
		os.Chmod(filepath.Join(root, "etc/shadow"), 0o666) // mod (kritik)
	}
	findings, _, err := Check(snap, "")
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]string{}
	sev := map[string]template.Severity{}
	for _, f := range findings {
		by[f.TemplateID+"@"+f.Location] = f.Evidence
		sev[f.TemplateID+"@"+f.Location] = f.Severity
		if f.Meta["protocol"] != "fim" || f.Target != snap.Root {
			t.Errorf("meta/target hatalı: %+v", f)
		}
	}
	checks := []struct {
		key string
		sev template.Severity
	}{
		{"fim-modified-content@/etc/passwd", template.SeverityHigh},
		{"fim-removed@/etc/motd", template.SeverityMedium},
		{"fim-added@/etc/newfile", template.SeverityLow},
	}
	if runtime.GOOS != "windows" {
		checks = append(checks, struct {
			key string
			sev template.Severity
		}{"fim-modified-mode@/etc/shadow", template.SeverityHigh})
	}
	for _, c := range checks {
		s, ok := sev[c.key]
		if !ok {
			t.Errorf("%s bulgusu yok; var olanlar: %v", c.key, by)
			continue
		}
		if s != c.sev {
			t.Errorf("%s severity=%v beklenen %v", c.key, s, c.sev)
		}
	}
	// değişmeyen dosya bulgu üretmez
	for k := range by {
		if strings.Contains(k, "sshd_config") {
			t.Errorf("değişmeyen dosya bulgusu: %s", k)
		}
	}
	// değişiklik yoksa boş
	snap2, _, _ := Build(root, []string{"/etc/**"}, time.Now())
	if f := Compare(snap2, snap2); len(f) != 0 {
		t.Errorf("fark yok: %v", f)
	}
}

func TestOZ015_SymlinkNotFollowedAndRootEscape(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink")
	}
	outside := t.TempDir()
	os.WriteFile(filepath.Join(outside, "secret"), []byte("dışarıda"), 0o644)
	root := fakeRoot(t)
	// dosya symlink'i: hedef kaydedilir, içerik okunmaz
	if err := os.Symlink(filepath.Join(outside, "secret"), filepath.Join(root, "etc/link")); err != nil {
		t.Fatal(err)
	}
	// dizin symlink'i kök dışına
	if err := os.Symlink(outside, filepath.Join(root, "escape")); err != nil {
		t.Fatal(err)
	}
	snap, warns, err := Build(root, []string{"/etc/**", "/escape/**", "/escape/secret"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var link *Entry
	for i, e := range snap.Files {
		if strings.HasPrefix(e.Path, "/escape/") {
			t.Errorf("kök dışına çıkıldı: %s", e.Path)
		}
		if e.Path == "/etc/link" {
			link = &snap.Files[i]
		}
	}
	if link == nil || link.Type != TypeSymlink || link.Link != filepath.Join(outside, "secret") || link.SHA256 != "" {
		t.Fatalf("symlink kaydı hatalı: %+v", link)
	}
	if len(warns) == 0 {
		t.Error("kök dışı yol için uyarı beklenir")
	}
	// hedef değişimi içerik değişikliği sayılır
	os.Remove(filepath.Join(root, "etc/link"))
	os.Symlink("/baska", filepath.Join(root, "etc/link"))
	f, _, _ := Check(snap, "")
	found := false
	for _, x := range f {
		if x.TemplateID == IDModifiedContent && x.Location == "/etc/link" {
			found = true
		}
	}
	if !found {
		t.Errorf("symlink hedef değişimi yakalanmadı: %v", f)
	}
}

func TestOZ015_PatternErrorsAndCritical(t *testing.T) {
	if _, _, err := Build(t.TempDir(), []string{"/etc/../x"}, time.Now()); err == nil {
		t.Error(".. yasak olmalı")
	}
	if _, _, err := Build(t.TempDir(), []string{"/etc/[x"}, time.Now()); err == nil {
		t.Error("bozuk desen hata vermeli")
	}
	for _, p := range []string{"/etc/passwd", "/etc/shadow", "/etc/sudoers", "/etc/sudoers.d/x", "/etc/ssh/sshd_config", "/home/a/.ssh/authorized_keys", "/etc/cron.d/job", "/etc/crontab", "/var/spool/cron/root"} {
		if !IsCritical(p) {
			t.Errorf("%s kritik olmalı", p)
		}
	}
	if IsCritical("/etc/motd") {
		t.Error("/etc/motd kritik değil")
	}
	if len(DefaultPaths) == 0 {
		t.Error("varsayılan yol listesi boş")
	}
}

// OZ-015 K-036: BuildExclude/.nobetciignore dışlamaları; CheckExclude eski kayıtları da süzer.
func TestOZ015_ExcludeAndIgnoreFile(t *testing.T) {
	root := t.TempDir()
	write(t, root, "etc/a.conf", "a\n", 0o644)
	write(t, root, "etc/skip/b.conf", "b\n", 0o644)
	write(t, root, "etc/tmp/c.conf", "c\n", 0o644)
	write(t, root, ".nobetciignore", "# yorum\netc/tmp/\n", 0o644)
	snap, _, err := BuildExclude(root, []string{"/etc/**"}, []string{"etc/skip/**"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Files) != 1 || snap.Files[0].Path != "/etc/a.conf" || len(snap.Exclude) != 1 {
		t.Fatalf("yalnız /etc/a.conf beklenirdi: %+v", snap)
	}
	os.WriteFile(filepath.Join(root, "etc/skip/b.conf"), []byte("X"), 0o644)
	if f, _, err := Check(snap, root); err != nil || len(f) != 0 {
		t.Fatalf("dışlanan değişiklik bulgu üretmemeli: %v %v", f, err)
	}
	// check tarafındaki ek dışlama, anlık görüntüdeki kaydı da düşürür: sahte "silindi" yok.
	if f, _, err := CheckExclude(snap, root, []string{"etc/a.conf"}); err != nil || len(f) != 0 {
		t.Fatalf("sahte silindi bulgusu: %v %v", f, err)
	}
	if _, _, err := BuildExclude(root, []string{"/etc/**"}, []string{"!x"}, time.Now()); err == nil {
		t.Fatal("geçersiz desen hata vermeli")
	}
}
