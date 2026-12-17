package report

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/atg06/nobetci/internal/baseline"
	"github.com/atg06/nobetci/internal/protocols"
	"github.com/atg06/nobetci/internal/template"
)

var update = flag.Bool("update", false, "golden dosyalarını yeniden yaz")

func fixture() ([]protocols.Result, Summary) {
	f := []protocols.Result{
		{TemplateID: "ssh-root-login", Severity: template.SeverityHigh, Name: "SSH root girişi açık", Target: "localhost",
			Location: "/etc/ssh/sshd_config:12", Evidence: "PermitRootLogin yes",
			Meta: map[string]string{"description": "Root ile doğrudan SSH girişine izin veriliyor.", "remediation": "PermitRootLogin no yapın ve sshd'yi yeniden yükleyin.",
				"references": "https://man.openbsd.org/sshd_config\nhttps://www.cisecurity.org/benchmark/distribution_independent_linux", "tags": "ssh,linux,hardening", "protocol": "file"}},
		{TemplateID: "aws-access-key", Severity: template.SeverityCritical, Name: "AWS erişim anahtarı sızmış", Target: "localhost",
			Location: "/srv/app/.env:3:9", Evidence: "AKIA*** (maskeli)",
			Meta: map[string]string{"description": "Depoda AWS anahtarı var.", "remediation": "Anahtarı iptal edin, döndürün; gizli bilgi yöneticisi kullanın.",
				"tags": "secrets,aws", "_secret_digest": "deadbeefcafe", "references": "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html"}},
		{TemplateID: "http-missing-hsts", Severity: template.SeverityMedium, Name: "HSTS başlığı yok", Target: "https://example.test",
			Location: "https://example.test/", Evidence: "strict-transport-security: (yok)",
			Meta:      map[string]string{"remediation": "Strict-Transport-Security başlığını ekleyin.", "tags": "http,headers"},
			Extracted: map[string][]string{"server": {"nginx/1.25"}}},
		{TemplateID: "banner-info", Severity: template.SeverityInfo, Name: "Sürüm bilgisi görünüyor", Target: "https://example.test",
			Location: "https://example.test/", Evidence: "Server: nginx", Meta: map[string]string{"tags": "http"}},
		{TemplateID: "ssh-root-login", Severity: template.SeverityHigh, Name: "SSH root girişi açık", Target: "host2",
			Location: "/etc/ssh/sshd_config.d/50.conf:2", Evidence: "PermitRootLogin yes",
			Meta: map[string]string{"remediation": "PermitRootLogin no yapın.", "tags": "ssh,linux,hardening"}},
	}
	return f, Summary{Version: "1.0.0", Targets: 2, Templates: 4, Suppressed: 3, Errors: []string{"şablon atlandı: x.yaml:4 hata"}}
}

func render(t *testing.T, name string, f []protocols.Result, s Summary) string {
	t.Helper()
	r, ok := Get(name)
	if !ok {
		t.Fatalf("biçim kayıtlı değil: %s", name)
	}
	var b bytes.Buffer
	if err := r.Write(&b, f, s); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func golden(t *testing.T, name, got string) {
	t.Helper()
	p := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(p, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("golden yok (-update ile üret): %v", err)
	}
	if string(want) != got {
		t.Errorf("%s golden ile uyuşmuyor (-update ile yenile)\n--- got ---\n%.2000s", name, got)
	}
}

// OZ-009
func TestOZ009_Golden(t *testing.T) {
	f, s := fixture()
	for name, file := range map[string]string{"jsonl": "report.jsonl", "sarif": "report.sarif", "markdown": "report.md", "html": "report.html"} {
		t.Run(name, func(t *testing.T) {
			a := render(t, name, f, s)
			if b := render(t, name, f, s); a != b {
				t.Fatal("çıktı deterministik değil")
			}
			golden(t, file, a)
		})
	}
}

// OZ-009
func TestOZ009_RegisteredNames(t *testing.T) {
	got := strings.Join(Names(), ",")
	for _, n := range []string{"console", "json", "jsonl", "sarif", "markdown", "md", "html"} {
		if !strings.Contains(","+got+",", ","+n+",") {
			t.Errorf("%s kayıtlı değil: %s", n, got)
		}
	}
}

// OZ-009
func TestOZ009_JSONL(t *testing.T) {
	f, s := fixture()
	out := render(t, "jsonl", f, s)
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) != len(f) {
		t.Fatalf("%d satır", len(lines))
	}
	for i, l := range lines {
		var r protocols.Result
		if err := json.Unmarshal([]byte(l), &r); err != nil || r.TemplateID != f[i].TemplateID || r.Severity != f[i].Severity {
			t.Fatalf("satır %d: %v %s", i, err, l)
		}
	}
	if render(t, "jsonl", nil, s) != "" {
		t.Fatal("bulgu yoksa boş çıktı")
	}
	// özel karakterler tek satırda kalır
	x := render(t, "jsonl", []protocols.Result{{TemplateID: "x", Evidence: "a\nb<c>"}}, s)
	if strings.Count(x, "\n") != 1 || !strings.Contains(x, `a\nb<c>`) {
		t.Fatalf("%q", x)
	}
}

type obj = map[string]any

func get(t *testing.T, o any, path ...string) any {
	t.Helper()
	cur := o
	for _, p := range path {
		m, ok := cur.(obj)
		if !ok {
			t.Fatalf("%v: nesne değil", path)
		}
		cur, ok = m[p]
		if !ok {
			t.Fatalf("alan yok: %v", path)
		}
	}
	return cur
}

// OZ-009: SARIF 2.1.0 / GitHub code scanning için zorunlu alanlar ve eşlemeler.
func TestOZ009_SARIFSchema(t *testing.T) {
	f, s := fixture()
	var doc obj
	if err := json.Unmarshal([]byte(render(t, "sarif", f, s)), &doc); err != nil {
		t.Fatal(err)
	}
	if doc["version"] != "2.1.0" || !strings.Contains(doc["$schema"].(string), "sarif-2.1.0") {
		t.Fatalf("version/$schema: %v %v", doc["version"], doc["$schema"])
	}
	runs := doc["runs"].([]any)
	if len(runs) != 1 {
		t.Fatal("tek run beklenir")
	}
	run := runs[0].(obj)
	drv := get(t, run, "tool", "driver").(obj)
	if drv["name"] != "Nöbetçi" || drv["version"] != "1.0.0" || drv["informationUri"] == "" {
		t.Fatalf("driver: %v", drv)
	}
	rules := drv["rules"].([]any)
	if len(rules) != 4 { // 5 bulgu, 4 şablon: şablon başına bir kural
		t.Fatalf("kural sayısı %d", len(rules))
	}
	ruleIdx := map[string]int{}
	secSev := regexp.MustCompile(`^\d+\.\d$`)
	wantSev := map[string]string{"aws-access-key": "9.5", "ssh-root-login": "8.0", "http-missing-hsts": "5.5", "banner-info": "0.0"}
	for i, r := range rules {
		rule := r.(obj)
		id := rule["id"].(string)
		ruleIdx[id] = i
		for _, k := range []string{"shortDescription", "fullDescription", "help"} {
			if get(t, rule, k, "text").(string) == "" {
				t.Errorf("%s.%s.text boş", id, k)
			}
		}
		sev := get(t, rule, "properties", "security-severity").(string)
		if !secSev.MatchString(sev) || sev != wantSev[id] {
			t.Errorf("%s security-severity=%s", id, sev)
		}
		if _, ok := get(t, rule, "properties", "tags").([]any); !ok {
			t.Errorf("%s tags dizi değil", id)
		}
		if lv := get(t, rule, "defaultConfiguration", "level").(string); lv != "error" && lv != "warning" && lv != "note" {
			t.Errorf("level %s", lv)
		}
	}
	if h := get(t, rules[ruleIdx["ssh-root-login"]], "help", "text").(string); !strings.Contains(h, "PermitRootLogin no") {
		t.Errorf("help=remediation değil: %s", h)
	}

	results := run["results"].([]any)
	if len(results) != 5 {
		t.Fatalf("%d sonuç", len(results))
	}
	levels := map[string]string{"critical": "error", "high": "error", "medium": "warning", "info": "note"}
	for _, r := range results {
		res := r.(obj)
		id := res["ruleId"].(string)
		if int(res["ruleIndex"].(float64)) != ruleIdx[id] {
			t.Errorf("%s ruleIndex tutarsız", id)
		}
		sev := get(t, res, "properties", "severity").(string)
		if res["level"] != levels[sev] {
			t.Errorf("%s level=%v sev=%s", id, res["level"], sev)
		}
		if get(t, res, "message", "text").(string) == "" {
			t.Errorf("%s message boş", id)
		}
		fp := get(t, res, "partialFingerprints", SARIFFingerprintKey).(string)
		if len(fp) != 16 {
			t.Errorf("fingerprint %q", fp)
		}
		locs := res["locations"].([]any)
		pl := get(t, locs[0], "physicalLocation").(obj)
		if get(t, pl, "artifactLocation", "uri").(string) == "" {
			t.Errorf("%s uri boş", id)
		}
	}

	byRuleTarget := map[string]obj{}
	for _, r := range results {
		res := r.(obj)
		byRuleTarget[res["ruleId"].(string)+"|"+get(t, res, "properties", "target").(string)] = res
	}
	// dosya:satır -> uri + region.startLine (mutlak yol file://)
	pl := get(t, byRuleTarget["ssh-root-login|localhost"], "locations").([]any)[0].(obj)["physicalLocation"].(obj)
	if get(t, pl, "artifactLocation", "uri") != "file:///etc/ssh/sshd_config" || get(t, pl, "region", "startLine").(float64) != 12 {
		t.Errorf("dosya konumu: %v", pl)
	}
	// dosya:satır:sütun
	pl = get(t, byRuleTarget["aws-access-key|localhost"], "locations").([]any)[0].(obj)["physicalLocation"].(obj)
	if get(t, pl, "region", "startLine").(float64) != 3 || get(t, pl, "region", "startColumn").(float64) != 9 {
		t.Errorf("sütun: %v", pl)
	}
	// URL -> yalnız uri, region yok
	pl = get(t, byRuleTarget["http-missing-hsts|https://example.test"], "locations").([]any)[0].(obj)["physicalLocation"].(obj)
	if get(t, pl, "artifactLocation", "uri") != "https://example.test/" {
		t.Errorf("url: %v", pl)
	}
	if _, has := pl["region"]; has {
		t.Error("URL için region olmamalı")
	}
	// sızıntı: parmak izi baseline ile aynı, satır kaymasına dayanıklı
	if fp := get(t, byRuleTarget["ssh-root-login|localhost"], "partialFingerprints", SARIFFingerprintKey).(string); fp != baseline.Fingerprint(f[0]) {
		t.Error("SARIF parmak izi baseline ile aynı olmalı")
	}
	// uyarılar invocation bildirimi olur
	if n := get(t, run["invocations"].([]any)[0], "toolExecutionNotifications").([]any); len(n) != 1 {
		t.Errorf("bildirimler: %v", n)
	}
	// boş tarama geçerli SARIF: results [] (null değil)
	if e := render(t, "sarif", nil, Summary{}); !strings.Contains(e, `"results": []`) || !strings.Contains(e, `"rules": []`) {
		t.Errorf("boş SARIF:\n%s", e)
	}
}

// OZ-009
func TestOZ009_Markdown(t *testing.T) {
	f, s := fixture()
	out := render(t, "markdown", f, s)
	for _, want := range []string{"# Nöbetçi Güvenlik Raporu", "| CRITICAL | 1 |", "| HIGH | 2 |", "| MEDIUM | 1 |", "| LOW | 0 |", "| **TOPLAM** | **5** |",
		"## CRITICAL (1)", "## HIGH (2)", "**Çözüm önerisi:** PermitRootLogin no yapın", "<https://man.openbsd.org/sshd_config>", "3 bulgu baseline ile bastırıldı", "Uyarılar ve hatalar (1)"} {
		if !strings.Contains(out, want) {
			t.Errorf("%q yok", want)
		}
	}
	if strings.Index(out, "## CRITICAL") > strings.Index(out, "## HIGH") || strings.Index(out, "## HIGH") > strings.Index(out, "## MEDIUM") {
		t.Error("derece sırası kritikten başlamalı")
	}
	// kanıttaki çit ve tablo/başlık kaçışı
	x := render(t, "md", []protocols.Result{{TemplateID: "x", Severity: template.SeverityLow, Name: "a|b *c* <i>", Evidence: "```\nkötü\n```"}}, Summary{})
	if !strings.Contains(x, "````\n```\nkötü\n```\n````") || !strings.Contains(x, `a\|b \*c\* &lt;i&gt;`) {
		t.Errorf("kaçış:\n%s", x)
	}
	if e := render(t, "markdown", nil, Summary{}); !strings.Contains(e, "Bulgu yok.") {
		t.Error("boş rapor")
	}
}

// OZ-009: html/template kaçışı; kanıt, ad, hedef, etiket ve referanslarda zararlı içerik.
func TestOZ009_HTMLXSS(t *testing.T) {
	evil := `<script>alert(1)</script>`
	f := []protocols.Result{{
		TemplateID: "x\"><img src=x onerror=alert(2)>", Severity: template.SeverityHigh, Name: "ad " + evil,
		Target: "t" + evil, Location: "l" + evil, Evidence: "ev " + evil + "\n</pre><script>alert(3)</script>",
		Extracted: map[string][]string{"k" + evil: {evil}},
		Meta: map[string]string{"description": evil, "remediation": evil, "tags": `"><svg onload=alert(4)>,ok`,
			"references": "javascript:alert(5)\nhttps://ok.example/x?a=1&b=<script>\ndata:text/html,<script>alert(6)</script>"},
	}}
	out := render(t, "html", f, Summary{Errors: []string{evil}, Version: evil})
	// script etiketleri yalnız raporun kendi (tek) betiği olabilir
	if n := strings.Count(strings.ToLower(out), "<script"); n != 1 {
		t.Fatalf("<script sayısı %d, 1 olmalı", n)
	}
	for _, bad := range []string{evil, "<img src=x", "<svg onload", "onerror=alert(2)>", "href=\"javascript:", "href=\"data:", "</pre><script>"} {
		if strings.Contains(out, bad) {
			t.Errorf("kaçışsız içerik: %q", bad)
		}
	}
	if !strings.Contains(out, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Error("kanıt metin olarak kaçışlı görünmeli")
	}
	if !strings.Contains(out, `href="https://ok.example/x?a=1&amp;b=%3cscript%3e"`) {
		t.Errorf("güvenli bağlantı bekleniyordu")
	}
	// CSP ve dış kaynak yok
	if !strings.Contains(out, "Content-Security-Policy") {
		t.Error("CSP yok")
	}
	if regexp.MustCompile(`(?i)(src|href)\s*=\s*"https?://`).FindAllString(out, -1) == nil {
		t.Log("not: yalnız referans bağlantıları dış href taşır")
	}
}

// OZ-009: tek dosya, dış kaynak yok, gerekli arayüz parçaları.
func TestOZ009_HTMLSelfContained(t *testing.T) {
	f, s := fixture()
	out := render(t, "html", f, s)
	for _, bad := range []string{"<link ", "@import", "<iframe", "<img ", "//cdn.", "googleapis", "url(http"} {
		if strings.Contains(out, bad) {
			t.Errorf("dış kaynak izi: %q", bad)
		}
	}
	// src= yalnız yok; href= yalnız referans <a> etiketlerinde
	if strings.Contains(out, " src=") {
		t.Error("src= olmamalı")
	}
	for _, m := range regexp.MustCompile(`<[^>]*href=[^>]*>`).FindAllString(out, -1) {
		if !strings.HasPrefix(m, "<a ") {
			t.Errorf("a dışı href: %s", m)
		}
	}
	for _, want := range []string{`id="q"`, `class="bar"`, `data-sev="critical"`, `data-tag="ssh"`, "<details class=\"f critical\"", "@media print", "<style>", "<script>", "beforeprint",
		"AWS erişim anahtarı sızmış", "bulgu baseline ile bastırıldı", `lang="tr"`} {
		if !strings.Contains(out, want) {
			t.Errorf("%q yok", want)
		}
	}
	if strings.Count(out, "<details") != 5 {
		t.Errorf("5 bulgu kartı beklenir: %d", strings.Count(out, "<details"))
	}
	// kritik kart yüksekten önce gelir
	if strings.Index(out, "aws-access-key") > strings.Index(out, "ssh-root-login") {
		t.Error("kartlar derece sırasında olmalı")
	}
	if e := render(t, "html", nil, Summary{}); !strings.Contains(e, "bulgu yok") {
		t.Error("boş rapor mesajı")
	}
}

// K-041: "_secret_digest" hiçbir biçimde (json dahil) çıktıya düşmez.
func TestFixtureSecretDigestNeverRendered(t *testing.T) {
	f, s := fixture()
	for _, name := range Names() {
		out := render(t, name, f, s)
		for _, bad := range []string{"deadbeefcafe", "_secret_digest", "secret_hash"} {
			if strings.Contains(out, bad) {
				t.Errorf("%s çıktısında %q var", name, bad)
			}
		}
	}
}
