package report

import (
	"sort"
	"strconv"
	"strings"

	"github.com/atg06/nobetci/internal/protocols"
)

// OZ-018: uyum çerçeveleri. Rapor PUAN ya da YÜZDE üretmez; yalnız hangi kontrollerin
// ihlal edildiğini, kaç bulguyla ve hangi şablonlarla listeler.

// complianceFrameworks Meta anahtarı -> görünen ad, gösterim sırasıyla.
var complianceFrameworks = []struct{ Key, Name string }{
	{"cwe", "CWE"},
	{"owasp", "OWASP Top 10"},
	{"nist", "NIST SP 800-53"},
	{"cis", "CIS"},
	{"mitre", "MITRE ATT&CK"},
}

// ComplianceRow bir çerçevede ihlal edilen tek kontroldür.
type ComplianceRow struct {
	Framework string
	Control   string
	Findings  int
	Templates []string // sıralı, tekil şablon kimlikleri
}

func classList(r protocols.Result, key string) []string { return metaList(r.Meta[key], ",") }

// cweTag "CWE-798" -> "cwe-798".
func cweTag(c string) string { return strings.ToLower(c) }

// BuildCompliance bulgulardan çerçeve/kontrol bazlı ihlal tablosunu üretir (boşsa nil).
func BuildCompliance(findings []protocols.Result) []ComplianceRow {
	type key struct{ fw, ctl string }
	count := map[key]int{}
	tpls := map[key]map[string]bool{}
	for _, f := range findings {
		for _, fw := range complianceFrameworks {
			seen := map[string]bool{}
			for _, c := range classList(f, fw.Key) {
				if seen[c] {
					continue
				}
				seen[c] = true
				k := key{fw.Name, c}
				count[k]++
				if tpls[k] == nil {
					tpls[k] = map[string]bool{}
				}
				tpls[k][f.TemplateID] = true
			}
		}
	}
	order := map[string]int{}
	for i, fw := range complianceFrameworks {
		order[fw.Name] = i
	}
	var rows []ComplianceRow
	for k, n := range count {
		row := ComplianceRow{Framework: k.fw, Control: k.ctl, Findings: n}
		for id := range tpls[k] {
			row.Templates = append(row.Templates, id)
		}
		sort.Strings(row.Templates)
		rows = append(rows, row)
	}
	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if a.Framework != b.Framework {
			return order[a.Framework] < order[b.Framework]
		}
		return controlLess(a.Control, b.Control)
	})
	return rows
}

// controlLess "CWE-79" < "CWE-319" gibi sayısal doğal sıralama yapar.
func controlLess(a, b string) bool {
	pa, na := splitNum(a)
	pb, nb := splitNum(b)
	if pa != pb {
		return pa < pb
	}
	if na != nb {
		return na < nb
	}
	return a < b
}

func splitNum(s string) (string, int) {
	i := len(s)
	for i > 0 && s[i-1] >= '0' && s[i-1] <= '9' {
		i--
	}
	n, _ := strconv.Atoi(s[i:])
	if i == len(s) {
		return s, 0
	}
	return s[:i], n
}

// cweURL MITRE CWE tanım sayfası.
func cweURL(c string) string {
	return "https://cwe.mitre.org/data/definitions/" + strings.TrimPrefix(strings.ToUpper(c), "CWE-") + ".html"
}
