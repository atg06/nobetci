package report

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/atg06/nobetci/internal/protocols"
	"github.com/atg06/nobetci/internal/template"
)

func init() { Register("console", Console{}) }

// Console renkli terminal çıktısıdır; Summary.NoColor true ise ANSI kullanmaz. OZ-009
type Console struct{}

var sevColor = map[template.Severity]string{
	template.SeverityInfo:     "36", // cyan
	template.SeverityLow:      "32", // green
	template.SeverityMedium:   "33", // yellow
	template.SeverityHigh:     "31", // red
	template.SeverityCritical: "1;97;41",
}

type painter bool

func (p painter) c(code, s string) string {
	if !p {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func (p painter) sev(s template.Severity) string {
	return p.c(sevColor[s], strings.ToUpper(s.String()))
}

func (Console) Write(w io.Writer, findings []protocols.Result, sum Summary) error {
	p := painter(!sum.NoColor)
	sorted := append([]protocols.Result(nil), findings...)
	// en ciddi önce; eşitlikte gelen (deterministik) sıra korunur
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Severity > sorted[j].Severity })

	var b strings.Builder
	for _, f := range sorted {
		fmt.Fprintf(&b, "[%s] %s  %s\n", p.sev(f.Severity), p.c("1", f.TemplateID), f.Name)
		loc := f.Location
		if loc == "" {
			loc = f.Target
		}
		fmt.Fprintf(&b, "    %s %s", p.c("2", "konum:"), loc)
		if f.Target != "" && f.Location != "" && f.Target != f.Location {
			fmt.Fprintf(&b, "  %s", p.c("2", "(hedef: "+f.Target+")"))
		}
		b.WriteByte('\n')
		if f.Evidence != "" {
			fmt.Fprintf(&b, "    %s %s\n", p.c("2", "kanıt: "), oneLine(f.Evidence))
		}
		for _, k := range sortedKeys(f.Extracted) {
			fmt.Fprintf(&b, "    %s %s\n", p.c("2", k+":"), strings.Join(f.Extracted[k], ", "))
		}
		if r := f.Meta["remediation"]; r != "" {
			fmt.Fprintf(&b, "    %s %s\n", p.c("2", "çözüm: "), oneLine(r))
		}
		b.WriteByte('\n')
	}

	if len(sum.Errors) > 0 {
		fmt.Fprintf(&b, "%s\n", p.c("1;33", fmt.Sprintf("Uyarılar/hatalar (%d):", len(sum.Errors))))
		for _, e := range sum.Errors {
			fmt.Fprintf(&b, "  - %s\n", oneLine(e))
		}
		b.WriteByte('\n')
	}

	counts := CountBySeverity(findings)
	fmt.Fprintf(&b, "%s\n", p.c("1", "Özet"))
	fmt.Fprintf(&b, "  %-10s %s\n", "SEVERITY", "ADET")
	fmt.Fprintf(&b, "  %s\n", strings.Repeat("-", 16))
	for i := len(template.AllSeverities()) - 1; i >= 0; i-- {
		s := template.AllSeverities()[i]
		n := counts[s]
		label := fmt.Sprintf("%-10s", strings.ToUpper(s.String()))
		if n > 0 {
			label = p.c(sevColor[s], label)
		}
		fmt.Fprintf(&b, "  %s %d\n", label, n)
	}
	fmt.Fprintf(&b, "  %s\n", strings.Repeat("-", 16))
	fmt.Fprintf(&b, "  %-10s %d\n", "TOPLAM", len(findings))
	fmt.Fprintf(&b, "\n  %d hedef, %d şablon", sum.Targets, sum.Templates)
	if sum.Skipped > 0 {
		fmt.Fprintf(&b, ", %d blok atlandı (uygulanmamış protokol)", sum.Skipped)
	}
	if sum.Suppressed > 0 {
		fmt.Fprintf(&b, ", %d bulgu baseline ile bastırıldı (suppressed)", sum.Suppressed)
	}
	if sum.Duration > 0 {
		fmt.Fprintf(&b, ", %s", sum.Duration.Round(1e6))
	}
	b.WriteString("\n")
	if l := excludedLine(sum); l != "" {
		fmt.Fprintf(&b, "  %s\n", l)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func oneLine(s string) string {
	return strings.Join(strings.Fields(strings.ReplaceAll(s, "\n", " ")), " ")
}

func sortedKeys(m map[string][]string) []string {
	k := make([]string, 0, len(m))
	for x := range m {
		k = append(k, x)
	}
	sort.Strings(k)
	return k
}
