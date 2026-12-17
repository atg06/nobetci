package integration

import (
	"crypto/sha256"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/atg06/nobetci/internal/fix"
	"github.com/atg06/nobetci/internal/protocols"
	"github.com/atg06/nobetci/internal/template"
)

// libraryDirs OZ-011 kütüphanesinin kategorileri (windows/deps ayrı ajanlarca yönetilir).
var libraryDirs = []string{"linux", "web", "tls", "docker", "compose", "k8s", "secrets", "ci"}

func loadLibraryDirs(t *testing.T) []*template.Template {
	t.Helper()
	var all []*template.Template
	for _, d := range libraryDirs {
		res, err := template.Load(filepath.Join(templatesDir, d), template.LoadOptions{})
		if err != nil {
			t.Fatalf("%s yüklenemedi: %v", d, err)
		}
		for _, e := range res.Errors {
			t.Errorf("şablon hatası: %v", e)
		}
		all = append(all, res.Templates...)
	}
	return all
}

// OZ-018: tüm kütüphane sınıflandırma şemasından geçer ve alanlar gerçekçidir.
func TestOZ018_LibraryClassificationSchema(t *testing.T) {
	tpls := loadLibraryDirs(t)
	if len(tpls) < 100 {
		t.Fatalf("beklenenden az şablon: %d", len(tpls))
	}
	withCWE := 0
	for _, tp := range tpls {
		c := tp.Info.Classification
		for _, v := range c.CWE {
			if !template.ValidateCWE(v) {
				t.Errorf("%s: geçersiz CWE %q", tp.ID, v)
			}
		}
		for _, v := range c.MITRE {
			if !template.ValidateMITRE(v) {
				t.Errorf("%s: geçersiz MITRE %q", tp.ID, v)
			}
		}
		for _, v := range c.OWASP {
			if !template.ValidateOWASP(v) || !strings.HasSuffix(v, ":2021") {
				t.Errorf("%s: OWASP Top 10 2021 kodu beklenir: %q", tp.ID, v)
			}
		}
		for _, v := range c.NIST {
			if !template.ValidateNIST(v) {
				t.Errorf("%s: geçersiz NIST %q", tp.ID, v)
			}
		}
		if len(c.CWE) > 0 {
			withCWE++
		}
		seen := map[string]bool{}
		for _, v := range append(append(append([]string{}, c.CWE...), c.OWASP...), c.NIST...) {
			if seen[v] {
				t.Errorf("%s: yinelenen sınıflandırma değeri %q", tp.ID, v)
			}
			seen[v] = true
		}
	}
	ratio := float64(withCWE) * 100 / float64(len(tpls))
	t.Logf("CWE'li şablon: %d/%d (%.1f%%)", withCWE, len(tpls), ratio)
	if ratio < 90 {
		t.Errorf("şablonların en az %%90'ında CWE olmalı: %.1f%%", ratio)
	}
}

// OZ-018: belirli şablonlar için bilinen doğru CWE/OWASP eşlemeleri (gerçekçilik kilitleri).
func TestOZ018_KnownMappings(t *testing.T) {
	want := map[string]string{
		"secrets-aws-access-key-id":           "CWE-798",
		"secrets-generic-password-assignment": "CWE-798",
		"web-missing-hsts":                    "CWE-319",
		"web-cookie-missing-secure":           "CWE-614",
		"web-cookie-missing-httponly":         "CWE-1004",
		"k8s-privileged-container":            "CWE-250",
		"compose-privileged-container":        "CWE-250",
		"docker-runs-as-root":                 "CWE-250",
		"linux-passwd-permissions":            "CWE-732",
		"linux-etc-world-writable-files":      "CWE-732",
		"tls-certificate-expired":             "CWE-298",
		"tls-weak-cipher-suite":               "CWE-327",
		"tls-hostname-mismatch":               "CWE-297",
		"linux-ssh-max-auth-tries":            "CWE-307",
		"ci-gha-script-injection":             "CWE-78",
	}
	byID := map[string]*template.Template{}
	for _, tp := range loadLibraryDirs(t) {
		byID[tp.ID] = tp
	}
	for id, cwe := range want {
		tp := byID[id]
		if tp == nil {
			t.Errorf("şablon yok: %s", id)
			continue
		}
		ok := false
		for _, c := range tp.Info.Classification.CWE {
			ok = ok || c == cwe
		}
		if !ok {
			t.Errorf("%s: %s beklenir, var: %v", id, cwe, tp.Info.Classification.CWE)
		}
	}
	if o := byID["secrets-aws-access-key-id"].Info.Classification.OWASP; len(o) != 1 || o[0] != "A07:2021" {
		t.Errorf("sızan anahtar A07:2021 olmalı: %v", o)
	}
	if o := byID["tls-weak-cipher-suite"].Info.Classification.OWASP; len(o) != 1 || o[0] != "A02:2021" {
		t.Errorf("zayıf şifre A02:2021 olmalı: %v", o)
	}
}

// OZ-018: motor, sınıflandırmayı bulgu Meta'sına aktarır.
func TestOZ018_EngineCarriesClassification(t *testing.T) {
	var tp *template.Template
	for _, x := range loadLibraryDirs(t) {
		if x.ID == "linux-ssh-permit-root-login" {
			tp = x
		}
	}
	by := collect(t, []*template.Template{tp}, fakeRoot(t, badDir, true), protocols.Options{Timeout: 10 * time.Second}, "local")
	fs := by[tp.ID]
	if len(fs) == 0 {
		t.Fatal("bulgu yok")
	}
	m := fs[0].Meta
	if m["cwe"] != "CWE-250" || m["owasp"] != "A05:2021" || !strings.Contains(m["nist"], "AC-6") {
		t.Errorf("Meta sınıflandırması: %v", m)
	}
}

func treeDigest(t *testing.T, root string) string {
	t.Helper()
	h := sha256.New()
	var files []string
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			files = append(files, p)
		}
		return nil
	})
	sort.Strings(files)
	for _, p := range files {
		b, _ := os.ReadFile(p)
		st, _ := os.Lstat(p)
		fmt.Fprintf(h, "%s|%d|%o|%d|", p, len(b), st.Mode(), st.ModTime().UnixNano())
		h.Write(b)
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

// OZ-020: fix'li HER şablon kötü fixture'da geçerli, uygulanabilir bir diff üretir; dosya değişmez.
func TestOZ020_EveryFixTemplateYieldsValidDiff(t *testing.T) {
	var withFix []*template.Template
	for _, tp := range loadLibraryDirs(t) {
		if tp.Fix != nil {
			withFix = append(withFix, tp)
		}
	}
	if len(withFix) < 15 {
		t.Fatalf("en az 15 fix'li şablon beklenir: %d", len(withFix))
	}
	t.Logf("fix'li şablon sayısı: %d", len(withFix))
	_, patchErr := exec.LookPath("patch")
	opts := protocols.Options{Timeout: 10 * time.Second}
	for _, tp := range withFix {
		tp := tp
		t.Run(tp.ID, func(t *testing.T) {
			root := fakeRoot(t, badDir, true)
			before := treeDigest(t, root)
			by := collect(t, []*template.Template{tp}, root, opts, "local")
			fs := by[tp.ID]
			if len(fs) == 0 {
				t.Fatalf("kötü fixture'da bulgu yok")
			}
			pv := fix.Build(root, fs, []*template.Template{tp})
			if len(pv.Files) == 0 {
				t.Fatalf("önizleme yok: skipped=%v", pv.Skipped)
			}
			for _, f := range pv.Files {
				if f.Diff == "" || len(f.Applied) == 0 {
					t.Fatalf("%s: boş diff (skipped=%v)", f.Path, f.Skipped)
				}
				orig, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(f.Path)))
				if err != nil {
					t.Fatal(err)
				}
				if f.Redacted { // F1: gizli değer maskeli diff yalnız önizlemedir, uygulanabilirliği aranmaz
					if !strings.HasPrefix(f.Diff, fix.RedactNote+"\n") || strings.Contains(f.Diff, "fakeTokenValue0123456789abcdef") {
						t.Fatalf("%s: maskeli diff başlığı/sızıntı:\n%s", f.Path, f.Diff)
					}
				} else if got, err := fix.ApplyDiff(string(orig), f.Diff); err != nil || got != f.Patched || got == string(orig) {
					t.Fatalf("%s: diff geçersiz: %v\n%s", f.Path, err, f.Diff)
				}
				if patchErr == nil && !f.Redacted { // GNU patch ile kuru çalıştırma (kopya üzerinde)
					cp := t.TempDir()
					dst := filepath.Join(cp, filepath.FromSlash(f.Path))
					_ = os.MkdirAll(filepath.Dir(dst), 0o755)
					_ = os.WriteFile(dst, orig, 0o644)
					cmd := exec.Command("patch", "-p1", "--dry-run", "--silent")
					cmd.Dir = cp
					cmd.Stdin = strings.NewReader(f.Diff)
					if out, err := cmd.CombinedOutput(); err != nil {
						t.Fatalf("GNU patch reddetti: %v\n%s\n%s", err, out, f.Diff)
					}
				}
				// düzeltilmiş içerik aynı şablonu artık tetiklememeli (kopya kökte)
				cp := fakeRoot(t, badDir, true)
				if err := os.WriteFile(filepath.Join(cp, filepath.FromSlash(f.Path)), []byte(f.Patched), 0o644); err != nil {
					t.Fatal(err)
				}
				after := collect(t, []*template.Template{tp}, cp, opts, "local")[tp.ID]
				for _, a := range after {
					loc := a.Location
					if i := strings.LastIndex(loc, ":"); i > 0 {
						loc = loc[:i]
					}
					if strings.HasSuffix(loc, "/"+f.Path) {
						t.Errorf("düzeltmeden sonra bulgu sürüyor: %s | %s", a.Location, a.Evidence)
					}
				}
			}
			if after := treeDigest(t, root); after != before {
				t.Fatal("fix önizlemesi dosya sistemini DEĞİŞTİRDİ")
			}
		})
	}
}
