package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/atg06/nobetci/internal/protocols"
	"github.com/atg06/nobetci/internal/template"
)

func sample() []protocols.Result {
	return []protocols.Result{
		{TemplateID: "a-low", Severity: template.SeverityLow, Name: "Düşük", Target: "h1", Location: "/etc/x:3", Evidence: "abc",
			Meta: map[string]string{"remediation": "şunu yap"}},
		{TemplateID: "b-crit", Severity: template.SeverityCritical, Name: "Kritik", Target: "h1", Location: "https://h1/", Evidence: "line1\nline2",
			Extracted: map[string][]string{"ver": {"1.2"}}},
	}
}

// OZ-009
func TestOZ009_ConsoleNoColor(t *testing.T) {
	var b bytes.Buffer
	sum := Summary{Targets: 1, Templates: 2, Duration: 1500 * time.Millisecond, Errors: []string{"bir hata"}, NoColor: true}
	if err := (Console{}).Write(&b, sample(), sum); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	if strings.Contains(out, "\x1b[") {
		t.Fatal("no-color ANSI içermemeli")
	}
	for _, want := range []string{"[CRITICAL] b-crit", "[LOW] a-low", "/etc/x:3", "kanıt:  line1 line2", "çözüm:  şunu yap", "ver: 1.2", "TOPLAM", "bir hata", "1 hedef, 2 şablon"} {
		if !strings.Contains(out, want) {
			t.Errorf("%q yok:\n%s", want, out)
		}
	}
	if strings.Index(out, "b-crit") > strings.Index(out, "a-low") {
		t.Fatal("kritik önce gelmeli")
	}
	if !strings.Contains(out, "CRITICAL   1") || !strings.Contains(out, "HIGH       0") || !strings.Contains(out, "TOPLAM     2") {
		t.Fatalf("sayım tablosu:\n%s", out)
	}
}

// OZ-009
func TestOZ009_ConsoleColor(t *testing.T) {
	var b bytes.Buffer
	if err := (Console{}).Write(&b, sample(), Summary{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "\x1b[") {
		t.Fatal("renkli çıktı ANSI içermeli")
	}
	b.Reset()
	if err := (Console{}).Write(&b, nil, Summary{NoColor: true}); err != nil || !strings.Contains(b.String(), "TOPLAM     0") {
		t.Fatalf("boş çıktı: %v %s", err, b.String())
	}
}

// OZ-009
func TestOZ009_JSON(t *testing.T) {
	var b bytes.Buffer
	if err := (JSON{}).Write(&b, sample(), Summary{Targets: 3, Duration: 2 * time.Second, Errors: []string{"e"}}); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Summary struct {
			Targets    int            `json:"targets"`
			Total      int            `json:"total"`
			DurationMS int64          `json:"duration_ms"`
			BySeverity map[string]int `json:"by_severity"`
			Errors     []string       `json:"errors"`
		} `json:"summary"`
		Findings []struct {
			TemplateID string `json:"template_id"`
			Severity   string `json:"severity"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(b.Bytes(), &doc); err != nil {
		t.Fatalf("geçersiz JSON: %v\n%s", err, b.String())
	}
	if doc.Summary.Targets != 3 || doc.Summary.Total != 2 || doc.Summary.DurationMS != 2000 || doc.Summary.BySeverity["critical"] != 1 || doc.Summary.BySeverity["high"] != 0 || len(doc.Summary.Errors) != 1 {
		t.Fatalf("özet: %+v", doc.Summary)
	}
	if len(doc.Findings) != 2 || doc.Findings[1].Severity != "critical" {
		t.Fatalf("bulgular: %+v", doc.Findings)
	}
	b.Reset()
	_ = JSON{}.Write(&b, nil, Summary{})
	if !strings.Contains(b.String(), `"findings": []`) {
		t.Fatalf("boş liste [] olmalı:\n%s", b.String())
	}
}

// OZ-009
func TestOZ009_Registry(t *testing.T) {
	for _, n := range []string{"console", "json"} {
		if _, ok := Get(n); !ok {
			t.Errorf("%s kayıtlı değil", n)
		}
	}
	if _, ok := Get("yok"); ok {
		t.Fatal("olmayan biçim")
	}
	names := strings.Join(Names(), ",")
	if !strings.Contains(names, "console") || !strings.Contains(names, "json") {
		t.Fatal(names)
	}
	defer func() {
		if recover() == nil {
			t.Fatal("yinelenen kayıt panic etmeli")
		}
	}()
	Register("json", JSON{})
}
