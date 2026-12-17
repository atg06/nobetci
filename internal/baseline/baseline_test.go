package baseline

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/atg06/nobetci/internal/protocols"
	"github.com/atg06/nobetci/internal/template"
)

func res(id, loc, ev string) protocols.Result {
	return protocols.Result{TemplateID: id, Severity: template.SeverityHigh, Target: "h1", Location: loc, Evidence: ev}
}

// OZ-010
func TestOZ010_FingerprintStable(t *testing.T) {
	a := Fingerprint(res("ssh-root", "/etc/ssh/sshd_config:12", "PermitRootLogin  yes"))
	if len(a) != 16 {
		t.Fatalf("uzunluk: %q", a)
	}
	// satır kayması ve boşluk farkı parmak izini değiştirmez
	if b := Fingerprint(res("ssh-root", "/etc/ssh/sshd_config:40:3", " PermitRootLogin yes\n")); a != b {
		t.Fatalf("satır kayması dayanıksız: %s %s", a, b)
	}
	// şablon, hedef, dosya, kanıt farkı değiştirir
	for name, r := range map[string]protocols.Result{
		"şablon": res("ssh-x", "/etc/ssh/sshd_config:12", "PermitRootLogin yes"),
		"dosya":  res("ssh-root", "/etc/ssh/other:12", "PermitRootLogin yes"),
		"kanıt":  res("ssh-root", "/etc/ssh/sshd_config:12", "PermitRootLogin no"),
	} {
		if Fingerprint(r) == a {
			t.Errorf("%s farkı parmak izini değiştirmeli", name)
		}
	}
	other := res("ssh-root", "/etc/ssh/sshd_config:12", "PermitRootLogin yes")
	other.Target = "h2"
	if Fingerprint(other) == a {
		t.Error("hedef farkı")
	}
	// URL konumundaki port/yol korunur
	if Fingerprint(res("t", "https://h:8443/a", "x")) == Fingerprint(res("t", "https://h:8444/a", "x")) {
		t.Error("URL portu normalize edilmemeli")
	}
}

// OZ-010 / K-041: secrets parmak izi tuzlu HMAC(tuz, digest) ile kurulur; tuz aynıysa kararlı, farklıysa farklı.
func TestOZ010_SecretFingerprintSalted(t *testing.T) {
	mk := func(loc, ev, dig string) protocols.Result {
		r := res("aws-key", loc, ev)
		r.Meta = map[string]string{SecretDigestKey: dig}
		return r
	}
	s1, s2, s3 := mk("/app/.env:3", "**** (len=20)", "aaaa"), mk("/app/.env:3", "**** (len=20)", "bbbb"), mk("/app/.env:9", "başka maske", "aaaa")
	salt1, salt2 := []byte("0123456789abcdef0123456789abcdef"), []byte("fedcba9876543210fedcba9876543210")
	if FingerprintSalted(s1, salt1) == FingerprintSalted(s2, salt1) {
		t.Fatal("farklı sırlar ayrışmalı")
	}
	if FingerprintSalted(s1, salt1) != FingerprintSalted(s3, salt1) {
		t.Fatal("aynı sır, kanıt/satır farkına rağmen aynı parmak izi (aynı tuz)")
	}
	if FingerprintSalted(s1, salt1) != FingerprintSalted(s1, salt1) {
		t.Fatal("aynı tuz kararlı olmalı")
	}
	if FingerprintSalted(s1, salt1) == FingerprintSalted(s1, salt2) {
		t.Fatal("farklı tuz farklı parmak izi vermeli")
	}
	// digest hiçbir parmak izi çıktısında düz görünmez; tuzsuz modda digest hiç kullanılmaz
	if Fingerprint(s1) != Fingerprint(mk("/app/.env:3", "**** (len=20)", "zzzz")) {
		t.Fatal("tuzsuz modda digest parmak izine girmemeli (sözlük saldırısı)")
	}
	// baseline tuzu kaydedilir ve geri yüklenince aynı parmak izi çıkar
	b := New([]protocols.Result{s1}, time.Now())
	p := filepath.Join(t.TempDir(), "b.json")
	if err := b.Save(p); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(p)
	if !strings.Contains(string(raw), `"salt"`) || strings.Contains(string(raw), "aaaa") {
		t.Fatalf("salt olmalı, digest olmamalı:\n%s", raw)
	}
	l, err := Load(p)
	if err != nil || !l.Contains(s1) || l.Contains(s2) || !l.Contains(s3) {
		t.Fatalf("yeniden yükleme: %v", err)
	}
	b2 := New([]protocols.Result{s1}, time.Now())
	if b2.Contains(s1) != true || b.Fingerprints[0].FP == b2.Fingerprints[0].FP {
		t.Fatal("her New yeni rastgele tuz üretmeli")
	}
}

// OZ-010: sürüm 1 (tuzsuz) dosyalar okunur; secrets dışı parmak izleri değişmez.
func TestOZ010_V1BackwardCompat(t *testing.T) {
	r := res("ssh-root", "/etc/ssh/sshd_config:12", "PermitRootLogin yes")
	body := `{"version":1,"created":"x","fingerprints":[{"fp":"` + Fingerprint(r) + `","template":"ssh-root"}]}`
	p := filepath.Join(t.TempDir(), "v1.json")
	_ = os.WriteFile(p, []byte(body), 0o644)
	b, err := Load(p)
	if err != nil || !b.Contains(r) {
		t.Fatalf("v1 okunmalı: %v", err)
	}
	bad := filepath.Join(t.TempDir(), "bad.json")
	_ = os.WriteFile(bad, []byte(`{"version":2,"salt":"AAAA","fingerprints":[]}`), 0o644)
	if _, err := Load(bad); err == nil {
		t.Fatal("kısa salt reddedilmeli")
	}
}

// OZ-010
func TestOZ010_CreateSaveLoadFilter(t *testing.T) {
	old := []protocols.Result{res("a", "/f:1", "e1"), res("a", "/f:2", "e1"), res("b", "/g:1", "e2")}
	b := New(old, time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC))
	if b.Len() != 2 { // aynı dosya+kanıt yinelemesi teke iner
		t.Fatalf("len=%d", b.Len())
	}
	p := filepath.Join(t.TempDir(), "b.json")
	if err := b.Save(p); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(p)
	for _, want := range []string{`"version": 2`, `"created": "2026-12-17T10:00:00Z"`, `"fp"`, `"template": "a"`, `"location": "/f"`} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("%q yok:\n%s", want, raw)
		}
	}
	got, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	now := append(old, res("c", "/h:1", "yeni"), res("b", "/g:77", "e2"))
	kept, sup := Filter(now, got)
	if sup != 4 || len(kept) != 1 || kept[0].TemplateID != "c" {
		t.Fatalf("kept=%v sup=%d", kept, sup)
	}
	if k, s := Filter(now, nil); len(k) != len(now) || s != 0 {
		t.Fatal("nil baseline her şeyi korur")
	}
}

// OZ-010
func TestOZ010_LoadErrors(t *testing.T) {
	d := t.TempDir()
	cases := map[string]string{
		"bozuk.json": "{",
		"surum.json": `{"version":9,"fingerprints":[]}`,
		"bosfp.json": `{"version":1,"fingerprints":[{"fp":""}]}`,
	}
	for name, body := range cases {
		p := filepath.Join(d, name)
		_ = os.WriteFile(p, []byte(body), 0o644)
		if _, err := Load(p); err == nil {
			t.Errorf("%s hata vermeli", name)
		}
	}
	if _, err := Load(filepath.Join(d, "yok.json")); err == nil {
		t.Error("olmayan dosya")
	}
}
