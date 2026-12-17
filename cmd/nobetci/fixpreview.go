package main

import (
	"fmt"
	"io"
	"strings"

	"github.com/atg06/nobetci/internal/fix"
	"github.com/atg06/nobetci/internal/protocols"
	"github.com/atg06/nobetci/internal/template"
)

// RenderFixPreview OZ-020: bulguların şablon `fix` bloklarından unified diff üretip w'ye yazar.
// K-018: hiçbir dosyaya YAZILMAZ; dosyalar yalnız okunur ve değişiklikler bellekte uygulanır.
// root, taramada kullanılan --root değeridir; yollar bu kökün dışına çıkamaz.
// Dönüş: diff üretilen dosya sayısı.
//
// scan.go entegrasyonu için öneri: `--fix-preview` bool bayrağı; taramadan sonra
// (rapordan sonra, stderr yerine stdout'a ya da -o ile aynı çıktıya) şu çağrılır:
//
//	n, err := RenderFixPreview(stdout, findings, loadedTemplates, *root)
func RenderFixPreview(w io.Writer, findings []protocols.Result, tpls []*template.Template, root string) (int, error) {
	pv := fix.Build(root, findings, tpls)
	var b strings.Builder
	b.WriteString("# Nöbetçi düzeltme önizlemesi — dosyalara YAZILMADI (yalnız diff; K-018)\n")
	n := 0
	for _, f := range pv.Files {
		if f.Diff == "" {
			for _, s := range f.Skipped {
				fmt.Fprintf(&b, "# atlandı: %s\n", s)
			}
			continue
		}
		n++
		ids := make([]string, 0, len(f.Applied))
		for _, a := range f.Applied {
			ids = append(ids, a.TemplateID)
		}
		fmt.Fprintf(&b, "\n# %s — %s\n", f.Path, strings.Join(ids, ", "))
		b.WriteString(f.Diff)
		for _, s := range f.Skipped {
			fmt.Fprintf(&b, "# atlandı: %s\n", s)
		}
	}
	for _, s := range pv.Skipped {
		fmt.Fprintf(&b, "# atlandı: %s\n", s)
	}
	if n == 0 {
		b.WriteString("# düzeltme önerisi üretilebilen bulgu yok\n")
	} else {
		fmt.Fprintf(&b, "\n# %d dosya için öneri; uygulamak için diff'i kendiniz gözden geçirip `patch -p1` ile uygulayın.\n", n)
	}
	_, err := io.WriteString(w, b.String())
	return n, err
}
