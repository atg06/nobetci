package integration

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/atg06/nobetci/internal/protocols"
	"github.com/atg06/nobetci/internal/report"
)

// K-020 / OZ-008: iac bulgularında ENV/environment gizli değerleri hiçbir rapor biçiminde ham çıkmaz.
func TestK020_IacEvidenceMaskedInAllFormats(t *testing.T) {
	tpls := withProtocols(loadTemplates(t), "iac", "secrets", "file")
	opts := protocols.Options{Timeout: 10 * time.Second}
	by := collect(t, tpls, fakeRoot(t, badDir, true), opts, protocols.LocalTarget)

	var all []protocols.Result
	for _, fs := range by {
		all = append(all, fs...)
	}
	envF := by["docker-secret-in-env"]
	if len(envF) == 0 {
		t.Fatal("docker-secret-in-env kötü kökte eşleşmeli")
	}
	if !strings.Contains(envF[0].Evidence, "****") || !strings.Contains(envF[0].Evidence, "(len=") {
		t.Errorf("kanıt maskeli olmalı: %q", envF[0].Evidence)
	}
	raws := []string{"fakeTokenValue0123456789abcdef", "fakeDbPass-123456"}
	for _, f := range all {
		if f.Meta["protocol"] != "iac" {
			continue
		}
		blob := f.Evidence
		for _, vs := range f.Extracted {
			blob += strings.Join(vs, "|")
		}
		for _, raw := range raws {
			if strings.Contains(blob, raw) {
				t.Errorf("%s: ham gizli değer sızdı: %q", f.TemplateID, blob)
			}
		}
	}
	for _, name := range []string{"json", "html", "sarif"} {
		rep, ok := report.Get(name)
		if !ok {
			t.Fatalf("biçim yok: %s", name)
		}
		var buf bytes.Buffer
		var iacOnly []protocols.Result
		for _, f := range all {
			if f.Meta["protocol"] == "iac" || f.Meta["protocol"] == "secrets" {
				iacOnly = append(iacOnly, f)
			}
		}
		if err := rep.Write(&buf, iacOnly, report.Summary{Version: "test", NoColor: true}); err != nil {
			t.Fatal(err)
		}
		for _, raw := range raws {
			if strings.Contains(buf.String(), raw) {
				t.Errorf("%s çıktısında ham gizli değer var: %s", name, raw)
			}
		}
	}
}
