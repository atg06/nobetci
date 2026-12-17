// Package integration OZ-011 şablon kütüphanesinin uçtan uca testlerini içerir:
// sahte kök dosya sistemleri (testdata/integration/{bad,clean}) ve yerel httptest/TLS sunucuları.
// Dış ağa hiçbir istek atılmaz.
package integration

import (
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"github.com/atg06/nobetci/internal/template"

	_ "github.com/atg06/nobetci/internal/protocols/deps"
	_ "github.com/atg06/nobetci/internal/protocols/file"
	_ "github.com/atg06/nobetci/internal/protocols/http"
	_ "github.com/atg06/nobetci/internal/protocols/iac"
	_ "github.com/atg06/nobetci/internal/protocols/secrets"
	_ "github.com/atg06/nobetci/internal/protocols/tls"
	_ "github.com/atg06/nobetci/internal/protocols/winreg"
)

const (
	templatesDir = "../../templates"
	cleanDir     = "../../testdata/integration/clean"
)

// badDir is the "bad" fixture tree; TestMain materializes it (with generated fake credentials) into a temp dir.
var badDir = "../../testdata/integration/bad"

// loadTemplates şablon kütüphanesini yükler (_examples hariç).
func loadTemplates(t *testing.T) []*template.Template {
	t.Helper()
	res, err := template.Load(templatesDir, template.LoadOptions{SkipUnderscore: true})
	if err != nil {
		t.Fatalf("şablonlar yüklenemedi: %v", err)
	}
	for _, e := range res.Errors {
		t.Errorf("şablon hatası: %v", e)
	}
	return res.Templates
}

// withProtocols yalnız verilen protokol kümesini kullanan şablonları döndürür.
func withProtocols(tpls []*template.Template, names ...string) []*template.Template {
	allowed := map[string]bool{}
	for _, n := range names {
		allowed[n] = true
	}
	var out []*template.Template
	for _, tp := range tpls {
		ok := len(tp.Protocols) > 0
		for _, n := range tp.ProtocolNames() {
			if !allowed[n] {
				ok = false
			}
		}
		if ok {
			out = append(out, tp)
		}
	}
	return out
}

// copyTree src'yi dst altına kopyalar (git izin bitlerini taşımadığı için kipler sonra ayarlanır).
func copyTree(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		in, err := os.Open(p)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			return err
		}
		defer out.Close()
		_, err = io.Copy(out, in)
		return err
	})
	if err != nil {
		t.Fatalf("kopyalama: %v", err)
	}
}

// applyModes izin tabanlı şablonlar için dosya kiplerini ayarlar.
func applyModes(t *testing.T, root string, bad bool) {
	t.Helper()
	modes := map[string]os.FileMode{
		"etc/shadow":             0o640,
		"etc/gshadow":            0o640,
		"etc/passwd":             0o644,
		"etc/group":              0o644,
		"etc/sudoers":            0o440,
		"etc/sudoers.d/90-ops":   0o440,
		"etc/crontab":            0o600,
		"etc/cron.d/backup":      0o644,
		"etc/cron.daily/cleanup": 0o755,
		"etc/app/legacy.conf":    0o644,
		"tmp/helper":             0o755,
	}
	if bad {
		modes["etc/shadow"] = 0o666
		modes["etc/gshadow"] = 0o644
		modes["etc/passwd"] = 0o666
		modes["etc/group"] = 0o666
		modes["etc/sudoers"] = 0o644
		modes["etc/sudoers.d/90-ops"] = 0o666
		modes["etc/crontab"] = 0o644
		modes["etc/cron.d/backup"] = 0o664
		modes["etc/cron.daily/cleanup"] = 0o775
		modes["etc/app/legacy.conf"] = 0o666
		modes["tmp/helper"] = 0o755 | os.ModeSetuid
	}
	keys := make([]string, 0, len(modes))
	for k := range modes {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if err := os.Chmod(filepath.Join(root, filepath.FromSlash(k)), modes[k]); err != nil {
			t.Fatalf("chmod %s: %v", k, err)
		}
	}
}

// fakeRoot fixture'ı geçici dizine kopyalar ve kipleri ayarlar.
func fakeRoot(t *testing.T, src string, bad bool) string {
	t.Helper()
	dst := t.TempDir()
	copyTree(t, src, dst)
	applyModes(t, dst, bad)
	return dst
}
