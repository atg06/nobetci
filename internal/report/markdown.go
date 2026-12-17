package report

import (
	"fmt"
	"io"
	"strings"

	"github.com/atg06/nobetci/internal/protocols"
)

func init() { Register("markdown", Markdown{}); Register("md", Markdown{}) }

// Markdown özet tablosu + dereceye göre gruplu bulgular + çözüm önerileri yazar. OZ-009
type Markdown struct{}

// mdInline tablo hücresi / başlık için satır içi özel karakterleri etkisizleştirir.
func mdInline(s string) string {
	s = oneLine(s)
	r := strings.NewReplacer(`\`, `\\`, "|", `\|`, "`", "\\`", "*", `\*`, "_", `\_`, "<", "&lt;", ">", "&gt;", "[", `\[`, "]", `\]`)
	return r.Replace(s)
}

// mdCode metni, içindeki ters tırnak dizisinden uzun bir çitle sarar.
func mdFence(s string) string {
	longest, run := 0, 0
	for _, c := range s {
		if c == '`' {
			run++
			if run > longest {
				longest = run
			}
		} else {
			run = 0
		}
	}
	fence := strings.Repeat("`", max(3, longest+1))
	return fence + "\n" + strings.TrimRight(s, "\n") + "\n" + fence + "\n"
}

func (Markdown) Write(w io.Writer, findings []protocols.Result, sum Summary) error {
	var b strings.Builder
	counts := CountBySeverity(findings)

	b.WriteString("# Nöbetçi Güvenlik Raporu\n\n")
	meta := fmt.Sprintf("%d hedef, %d şablon", sum.Targets, sum.Templates)
	if sum.Version != "" {
		meta = "Nöbetçi " + sum.Version + " — " + meta
	}
	if sum.Suppressed > 0 {
		meta += fmt.Sprintf(", %d bulgu baseline ile bastırıldı", sum.Suppressed)
	}
	b.WriteString(meta + "\n\n")
	if e := sum.Excluded; e != nil {
		fmt.Fprintf(&b, "> **Dışlanan:** %d desen, %d dosya atlandı (kaynak: `%s`). Desenler: `%s`\n\n", len(e.Patterns), e.Files, e.Source, strings.Join(e.Patterns, "`, `"))
	}

	b.WriteString("## Özet\n\n| Derece | Adet |\n|---|---:|\n")
	for _, s := range descendingSeverities() {
		fmt.Fprintf(&b, "| %s | %d |\n", strings.ToUpper(s.String()), counts[s])
	}
	fmt.Fprintf(&b, "| **TOPLAM** | **%d** |\n\n", len(findings))

	writeMDCompliance(&b, findings)

	if len(findings) == 0 {
		b.WriteString("Bulgu yok.\n\n")
	}
	for _, s := range descendingSeverities() {
		var group []protocols.Result
		for _, f := range findings {
			if f.Severity == s {
				group = append(group, f)
			}
		}
		if len(group) == 0 {
			continue
		}
		fmt.Fprintf(&b, "## %s (%d)\n\n", strings.ToUpper(s.String()), len(group))
		for _, f := range group {
			writeMDFinding(&b, f)
		}
	}

	if len(sum.Errors) > 0 {
		fmt.Fprintf(&b, "## Uyarılar ve hatalar (%d)\n\n", len(sum.Errors))
		for _, e := range sum.Errors {
			fmt.Fprintf(&b, "- %s\n", mdInline(e))
		}
		b.WriteString("\n")
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// writeMDCompliance OZ-018: çerçeve bazlı ihlal edilen kontroller (puan/yüzde yok).
func writeMDCompliance(b *strings.Builder, findings []protocols.Result) {
	rows := BuildCompliance(findings)
	if len(rows) == 0 {
		return
	}
	b.WriteString("## Uyum kapsamı\n\n")
	b.WriteString("Bulguların eşlendiği çerçeve kontrolleri. Bu tablo bir puan ya da uyum yüzdesi değildir; yalnız ihlal edilen kontrolleri gösterir.\n\n")
	b.WriteString("| Çerçeve | Kontrol | Bulgu | Şablonlar |\n|---|---|---:|---|\n")
	for _, r := range rows {
		ids := make([]string, len(r.Templates))
		for i, t := range r.Templates {
			ids[i] = "`" + strings.ReplaceAll(t, "`", "") + "`"
		}
		fmt.Fprintf(b, "| %s | %s | %d | %s |\n", mdInline(r.Framework), mdInline(r.Control), r.Findings, strings.Join(ids, ", "))
	}
	b.WriteString("\n")
}

func writeMDFinding(b *strings.Builder, f protocols.Result) {
	fmt.Fprintf(b, "### `%s` — %s\n\n", strings.ReplaceAll(f.TemplateID, "`", ""), mdInline(f.Name))
	fmt.Fprintf(b, "- **Konum:** %s\n", mdInline(locationOrTarget(f)))
	if f.Target != "" && f.Target != f.Location {
		fmt.Fprintf(b, "- **Hedef:** %s\n", mdInline(f.Target))
	}
	if tags := tagsOf(f); len(tags) > 0 {
		fmt.Fprintf(b, "- **Etiketler:** %s\n", mdInline(strings.Join(tags, ", ")))
	}
	for _, fw := range complianceFrameworks {
		if l := classList(f, fw.Key); len(l) > 0 {
			fmt.Fprintf(b, "- **%s:** %s\n", mdInline(fw.Name), mdInline(strings.Join(l, ", ")))
		}
	}
	if d := f.Meta["description"]; d != "" {
		fmt.Fprintf(b, "- **Açıklama:** %s\n", mdInline(d))
	}
	for _, k := range sortedKeys(f.Extracted) {
		fmt.Fprintf(b, "- **%s:** %s\n", mdInline(k), mdInline(strings.Join(f.Extracted[k], ", ")))
	}
	b.WriteString("\n")
	if f.Evidence != "" {
		b.WriteString("**Kanıt:**\n\n" + mdFence(f.Evidence) + "\n")
	}
	if r := f.Meta["remediation"]; r != "" {
		fmt.Fprintf(b, "**Çözüm önerisi:** %s\n\n", mdInline(r))
	}
	if refs := referencesOf(f); len(refs) > 0 {
		b.WriteString("**Referanslar:**\n\n")
		for _, r := range refs {
			fmt.Fprintf(b, "- <%s>\n", strings.NewReplacer("<", "%3C", ">", "%3E", " ", "%20").Replace(r))
		}
		b.WriteString("\n")
	}
}
