package report

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"github.com/atg06/nobetci/internal/protocols"
	"github.com/atg06/nobetci/internal/template"
)

func classFixture() ([]protocols.Result, Summary) {
	f := []protocols.Result{
		{TemplateID: "web-missing-hsts", Severity: template.SeverityMedium, Name: "HSTS yok", Target: "https://a.test", Location: "https://a.test/",
			Meta: map[string]string{"cwe": "CWE-319", "owasp": "A02:2021", "nist": "SC-8", "tags": "web"}},
		{TemplateID: "web-missing-hsts", Severity: template.SeverityMedium, Name: "HSTS yok", Target: "https://b.test", Location: "https://b.test/",
			Meta: map[string]string{"cwe": "CWE-319", "owasp": "A02:2021", "nist": "SC-8", "tags": "web"}},
		{TemplateID: "secrets-aws-access-key-id", Severity: template.SeverityCritical, Name: "AWS anahtarı", Target: "local", Location: "/srv/.env:3",
			Meta: map[string]string{"cwe": "CWE-798", "owasp": "A07:2021", "nist": "IA-5(7)", "mitre": "T1552.001", "cis": "Docker 4.10", "tags": "secrets"}},
		{TemplateID: "plain", Severity: template.SeverityLow, Name: "Sınıfsız", Target: "local", Location: "/x:1", Meta: map[string]string{"tags": "x"}},
	}
	return f, Summary{Version: "1.0.0", Targets: 2, Templates: 3}
}

func TestOZ018_BuildComplianceRows(t *testing.T) {
	f, _ := classFixture()
	rows := BuildCompliance(f)
	var got []string
	for _, r := range rows {
		got = append(got, r.Framework+"|"+r.Control+"|"+itoa(r.Findings)+"|"+strings.Join(r.Templates, ","))
	}
	want := []string{
		"CWE|CWE-319|2|web-missing-hsts",
		"CWE|CWE-798|1|secrets-aws-access-key-id",
		"OWASP Top 10|A02:2021|2|web-missing-hsts",
		"OWASP Top 10|A07:2021|1|secrets-aws-access-key-id",
		"NIST SP 800-53|IA-5(7)|1|secrets-aws-access-key-id",
		"NIST SP 800-53|SC-8|2|web-missing-hsts",
		"CIS|Docker 4.10|1|secrets-aws-access-key-id",
		"MITRE ATT&CK|T1552.001|1|secrets-aws-access-key-id",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("satırlar:\n%s\nbeklenen:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if BuildCompliance(nil) != nil {
		t.Error("bulgu yoksa nil beklenir")
	}
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

func TestOZ018_ComplianceNaturalOrder(t *testing.T) {
	f := []protocols.Result{
		{TemplateID: "a", Meta: map[string]string{"cwe": "CWE-1004,CWE-79,CWE-319"}},
	}
	rows := BuildCompliance(f)
	if rows[0].Control != "CWE-79" || rows[1].Control != "CWE-319" || rows[2].Control != "CWE-1004" {
		t.Errorf("sayısal sıra beklenir: %+v", rows)
	}
}

func TestOZ018_SARIFTags(t *testing.T) {
	f, s := classFixture()
	out := render(t, "sarif", f, s)
	var doc struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID         string
						Properties struct {
							Tags           []string
							Classification map[string][]string `json:"nobetci/classification"`
						}
					}
				}
			}
		}
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	tags := map[string][]string{}
	cls := map[string]map[string][]string{}
	for _, r := range doc.Runs[0].Tool.Driver.Rules {
		tags[r.ID] = r.Properties.Tags
		cls[r.ID] = r.Properties.Classification
	}
	has := func(id, tag string) bool {
		for _, t := range tags[id] {
			if t == tag {
				return true
			}
		}
		return false
	}
	if !has("web-missing-hsts", "external/cwe/cwe-319") || !has("secrets-aws-access-key-id", "external/cwe/cwe-798") {
		t.Errorf("external/cwe etiketi eksik: %v", tags)
	}
	for _, tg := range tags["plain"] {
		if strings.HasPrefix(tg, "external/") {
			t.Errorf("sınıfsız kuralda external etiketi olmamalı: %v", tags["plain"])
		}
	}
	if cls["secrets-aws-access-key-id"]["mitre"][0] != "T1552.001" || cls["secrets-aws-access-key-id"]["nist"][0] != "IA-5(7)" {
		t.Errorf("classification özellikleri: %v", cls)
	}
	if cls["plain"] != nil {
		t.Errorf("sınıfsız kuralda classification olmamalı")
	}
}

func TestOZ018_MarkdownComplianceTable(t *testing.T) {
	f, s := classFixture()
	out := render(t, "markdown", f, s)
	i := strings.Index(out, "## Uyum kapsamı")
	if i < 0 {
		t.Fatalf("Uyum kapsamı bölümü yok:\n%s", out)
	}
	sec := out[i:]
	if j := strings.Index(sec[3:], "\n## "); j >= 0 {
		sec = sec[:j+3]
	}
	for _, w := range []string{"| CWE | CWE-319 | 2 | `web-missing-hsts` |", "| OWASP Top 10 | A07:2021 | 1 |", "| MITRE ATT&CK | T1552.001 |", "| CIS | Docker 4.10 |", "| NIST SP 800-53 | IA-5(7) |"} {
		if !strings.Contains(sec, w) {
			t.Errorf("tabloda %q yok:\n%s", w, sec)
		}
	}
	if regexp.MustCompile(`\d\s*%|puan|skor`).MatchString(strings.ToLower(sec)) && !strings.Contains(sec, "puan ya da uyum yüzdesi değildir") {
		t.Errorf("puan/yüzde olmamalı:\n%s", sec)
	}
	if !strings.Contains(out, "- **CWE:** CWE-319") {
		t.Error("bulgu başına CWE satırı beklenir")
	}
}

func TestOZ018_HTMLComplianceAndBadges(t *testing.T) {
	f, s := classFixture()
	out := render(t, "html", f, s)
	for _, w := range []string{
		`id="compliance"`, `<td>CWE</td><td>CWE-319</td><td class="n">2</td>`, `<td>OWASP Top 10</td><td>A07:2021</td>`,
		`class="cls owasp" title="OWASP">A02:2021</span>`, `href="https://cwe.mitre.org/data/definitions/798.html"`, `Uyum sınıflandırması`,
		`<td>MITRE ATT&amp;CK</td><td>T1552.001</td>`,
	} {
		if !strings.Contains(out, w) {
			t.Errorf("HTML'de %q yok", w)
		}
	}
	// puan/yüzde yok: tablo gövdesinde '%' ya da 'puan' kalıbı bulunmamalı
	a := strings.Index(out, `id="compliance"`)
	b := strings.Index(out[a:], "</details>") + a
	if strings.Contains(out[a:b], "%") {
		t.Errorf("uyum tablosunda yüzde olmamalı: %s", out[a:b])
	}
	// sınıfı olmayan rapor bölüm içermez
	only := []protocols.Result{f[3]}
	if o := render(t, "html", only, s); strings.Contains(o, `id="compliance"`) || strings.Contains(o, "Uyum sınıflandırması") {
		t.Error("sınıfsız raporda uyum bölümü olmamalı")
	}
	if o := render(t, "markdown", only, s); strings.Contains(o, "Uyum kapsamı") {
		t.Error("sınıfsız markdown'da uyum bölümü olmamalı")
	}
}

func TestOZ018_HTMLEscapesClassification(t *testing.T) {
	f := []protocols.Result{{TemplateID: "x", Severity: template.SeverityLow, Name: "n", Meta: map[string]string{"cwe": "<script>alert(1)</script>"}}}
	out := render(t, "html", f, Summary{})
	if strings.Contains(out, "<script>alert(1)</script>") {
		t.Error("sınıflandırma değeri kaçışlanmalı")
	}
}
