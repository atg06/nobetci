package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/atg06/nobetci/internal/protocols"
	"github.com/atg06/nobetci/internal/template"
)

// OZ-022 / K-041: "_" anahtarları ve secret_hash hiçbir raporda yer almaz.
func TestOZ022_PublicMeta(t *testing.T) {
	in := map[string]string{"_secret_digest": "d1", "_x": "y", "secret_hash": "h", "tags": "a", "root": "/r"}
	got := PublicMeta(in)
	if len(got) != 2 || got["tags"] != "a" || got["root"] != "/r" {
		t.Fatalf("%v", got)
	}
	if len(in) != 5 {
		t.Fatal("girdi değiştirilmemeli")
	}
	if PublicMeta(nil) != nil || PublicMeta(map[string]string{"_a": "1"}) != nil {
		t.Fatal("boş sonuç nil olmalı")
	}
}

func TestOZ022_NoInternalMetaInAnyFormat(t *testing.T) {
	f, s := fixture()
	f[0].Meta["_secret_digest"] = "LEAKME"
	f[0].Meta["secret_hash"] = "LEAKHASH"
	for _, name := range Names() {
		out := render(t, name, f, s)
		if strings.Contains(out, "LEAKME") || strings.Contains(out, "LEAKHASH") || strings.Contains(out, "_secret_digest") {
			t.Errorf("%s iç Meta sızdırıyor", name)
		}
	}
	if f[0].Meta["_secret_digest"] != "LEAKME" {
		t.Fatal("rapor girdiyi değiştirmemeli")
	}
}

func sarifDoc(t *testing.T, f []protocols.Result) map[string]any {
	t.Helper()
	var b bytes.Buffer
	if err := (SARIF{}).Write(&b, f, Summary{Version: "2.0.0"}); err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

// OZ-022 / K-040: yerel konum göreli + %SRCROOT%; ağ konumu dosya sayılmaz.
func TestOZ022_SARIFRelativeAndNetwork(t *testing.T) {
	f := []protocols.Result{
		{TemplateID: "r1", Severity: template.SeverityHigh, Name: "a", Target: "local", Location: "sub/Dockerfile:7",
			Meta: map[string]string{"protocol": "iac", "root": "/srv/app"}},
		{TemplateID: "r2", Severity: template.SeverityLow, Name: "b", Target: "https://h.test", Location: "h.test:443",
			Meta: map[string]string{"protocol": "tls"}},
		{TemplateID: "r3", Severity: template.SeverityLow, Name: "c", Target: "http://h.test:8080", Location: "h.test:8080",
			Meta: map[string]string{"protocol": "tls"}},
		{TemplateID: "r4", Severity: template.SeverityLow, Name: "d", Target: "https://h.test", Location: "https://h.test/x",
			Meta: map[string]string{"protocol": "http"}},
	}
	run := sarifDoc(t, f)["runs"].([]any)[0].(map[string]any)
	bases := run["originalUriBaseIds"].(map[string]any)["%SRCROOT%"].(map[string]any)
	if bases["uri"] != "file:///srv/app/" {
		t.Fatalf("%v", bases)
	}
	byRule := map[string]map[string]any{}
	for _, r := range run["results"].([]any) {
		m := r.(map[string]any)
		byRule[m["ruleId"].(string)] = m["locations"].([]any)[0].(map[string]any)["physicalLocation"].(map[string]any)
	}
	l := byRule["r1"]["artifactLocation"].(map[string]any)
	if l["uri"] != "sub/Dockerfile" || l["uriBaseId"] != "%SRCROOT%" || byRule["r1"]["region"].(map[string]any)["startLine"].(float64) != 7 {
		t.Fatalf("yerel: %v", byRule["r1"])
	}
	for id, want := range map[string]string{"r2": "https://h.test:443", "r3": "http://h.test:8080", "r4": "https://h.test/x"} {
		a := byRule[id]["artifactLocation"].(map[string]any)
		if a["uri"] != want || a["uriBaseId"] != nil || byRule[id]["region"] != nil {
			t.Errorf("%s: %v region=%v", id, a, byRule[id]["region"])
		}
	}
}

func TestOZ022_SARIFNoBaseWithoutLocalFindings(t *testing.T) {
	run := sarifDoc(t, []protocols.Result{{TemplateID: "r", Severity: template.SeverityLow, Name: "n", Target: "https://x.test",
		Location: "https://x.test/", Meta: map[string]string{"protocol": "http"}}})["runs"].([]any)[0].(map[string]any)
	if _, ok := run["originalUriBaseIds"]; ok {
		t.Fatal("yerel bulgu yokken originalUriBaseIds yazılmamalı")
	}
}
