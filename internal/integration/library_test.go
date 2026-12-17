package integration

import (
	"context"
	"path/filepath"
	"sort"
	"strings"
	"runtime"
	"testing"
	"time"

	"github.com/atg06/nobetci/internal/engine"
	"github.com/atg06/nobetci/internal/protocols"
	"github.com/atg06/nobetci/internal/template"
)

// OZ-011: kütüphane yüklenir, her blok derlenir, üst veri kalitesi denetlenir.
func TestOZ011_LibraryValidates(t *testing.T) {
	tpls := loadTemplates(t)
	if len(tpls) < 60 {
		t.Fatalf("en az 60 şablon beklenir, %d bulundu", len(tpls))
	}
	perDir := map[string]int{}
	seen := map[string]string{}
	for _, tp := range tpls {
		dir := filepath.Base(filepath.Dir(tp.Source))
		perDir[dir]++
		if prev, dup := seen[tp.ID]; dup {
			t.Errorf("yinelenen id %s (%s, %s)", tp.ID, prev, tp.Source)
		}
		seen[tp.ID] = tp.Source
		if !strings.HasPrefix(tp.ID, dir+"-") {
			t.Errorf("%s: id %q dizin önekiyle (%s-) başlamalı", tp.Source, tp.ID, dir)
		}
		if filepath.Base(tp.Source) != tp.ID+".yaml" {
			t.Errorf("%s: dosya adı id ile aynı olmalı", tp.Source)
		}
		in := tp.Info
		if in.Author != "nobetci" {
			t.Errorf("%s: author nobetci olmalı", tp.ID)
		}
		for field, v := range map[string]string{"name": in.Name, "description": in.Description, "remediation": in.Remediation} {
			if strings.TrimSpace(v) == "" {
				t.Errorf("%s: %s boş", tp.ID, field)
			}
			for _, r := range v {
				if r > 127 {
					t.Errorf("%s: %s ASCII (İngilizce) olmalı", tp.ID, field)
					break
				}
			}
		}
		if len(in.Tags) == 0 {
			t.Errorf("%s: tags boş", tp.ID)
		}
		if len(in.References) == 0 {
			t.Errorf("%s: references boş", tp.ID)
		}
		for _, r := range in.References {
			if !strings.HasPrefix(r, "https://") {
				t.Errorf("%s: referans https olmalı: %s", tp.ID, r)
			}
		}
		if _, err := template.ParseSeverity(in.Severity.String()); err != nil {
			t.Errorf("%s: %v", tp.ID, err)
		}
		_, skipped, errs := engine.Compile(tp)
		if skipped != 0 {
			t.Errorf("%s: %d blok atlandı (protokol uygulanmamış)", tp.ID, skipped)
		}
		for _, e := range errs {
			t.Errorf("derleme: %v", e)
		}
	}
	for _, d := range []string{"linux", "web", "tls", "docker", "compose", "k8s", "secrets", "ci"} {
		if perDir[d] == 0 {
			t.Errorf("kategori %s boş", d)
		}
	}
	t.Logf("toplam %d şablon; kategori başına: %v", len(tpls), perDir)
}

func collect(t *testing.T, tpls []*template.Template, root string, opts protocols.Options, targets ...string) map[string][]protocols.Result {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	eng := &engine.Engine{Concurrency: 4, Root: root, Options: opts}
	out, err := eng.Collect(ctx, tpls, targets)
	if err != nil {
		t.Fatalf("tarama: %v", err)
	}
	for _, e := range out.Errors {
		t.Errorf("çalıştırma hatası: %v", e)
	}
	by := map[string][]protocols.Result{}
	for _, f := range out.Findings {
		by[f.TemplateID] = append(by[f.TemplateID], f)
	}
	return by
}

func ids(tpls []*template.Template) []string {
	out := make([]string, len(tpls))
	for i, tp := range tpls {
		out[i] = tp.ID
	}
	sort.Strings(out)
	return out
}

// reportUnmatched eşleşmeyen şablonları isimle listeler ve hata verir.
func reportUnmatched(t *testing.T, kind string, tpls []*template.Template, matched map[string]bool) {
	t.Helper()
	var miss []string
	for _, id := range ids(tpls) {
		if !matched[id] {
			miss = append(miss, id)
		}
	}
	if len(miss) > 0 {
		t.Errorf("%s: kötü ortamda HİÇ eşleşmeyen %d şablon:\n  %s", kind, len(miss), strings.Join(miss, "\n  "))
	}
}

// OZ-011: file/iac/secrets şablonları kötü kökte eşleşir, temiz kökte eşleşmez.
func TestOZ011_FileIaCSecretsBadAndClean(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows: linux dosya izni sablonlari eslesemez")
	}
	tpls := withProtocols(loadTemplates(t), "file", "iac", "secrets")
	if len(tpls) < 40 {
		t.Fatalf("beklenenden az yerel şablon: %d", len(tpls))
	}
	opts := protocols.Options{Timeout: 10 * time.Second}

	bad := collect(t, tpls, fakeRoot(t, badDir, true), opts, "local")
	matched := map[string]bool{}
	for id, fs := range bad {
		matched[id] = len(fs) > 0
		for _, f := range fs {
			if f.Meta["protocol"] == "secrets" && !strings.Contains(f.Evidence, "****") {
				t.Errorf("%s: gizli kanıt maskeli değil: %q", id, f.Evidence)
			}
		}
	}
	reportUnmatched(t, "bad(file/iac/secrets)", tpls, matched)

	clean := collect(t, tpls, fakeRoot(t, cleanDir, false), opts, "local")
	for id, fs := range clean {
		for _, f := range fs {
			t.Errorf("temiz kökte yanlış pozitif: %s @ %s | %s", id, f.Location, f.Evidence)
		}
	}
	t.Logf("kötü kökte %d/%d yerel şablon eşleşti; temiz kökte %d bulgu", len(matched), len(tpls), len(clean))
}
