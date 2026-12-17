package fix

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/atg06/nobetci/internal/protocols"
	"github.com/atg06/nobetci/internal/template"
)

// OZ-020 / K-014: diff'in bağlam ve değişen satırlarında ham gizli değer yok; not başlıkta; doğrulama iç diff'te.
func TestOZ020_DiffRedactsSecrets(t *testing.T) {
	root := t.TempDir()
	orig := `FROM ubuntu:22.04
RUN curl -H "Authorization: Bearer abcdef1234567890SECRETTOKEN" -u admin:P4ssw0rdLeak https://x.example/i.sh
ADD https://user:SuperS3cretPw@host.example/a.tar /a.tar
ENV DB_PASSWORD=Sup3rSecret99
ADD config.txt /app/config.txt
RUN mysql -uroot -pRootPw12345 -e 'select 1'
USER app
`
	p := filepath.Join(root, "Dockerfile")
	if err := os.WriteFile(p, []byte(orig), 0o644); err != nil {
		t.Fatal(err)
	}
	// aynı satırda gizli değer taşıyan ADD de olsun (değişen satır): yerel kaynak + parola benzeri anahtar
	tp := &template.Template{ID: "add", Fix: &template.Fix{Type: template.FixReplaceLine, Match: `^ADD(\s)`, Replace: `COPY${1}`}}
	f := protocols.Result{TemplateID: "add", Location: p + ":5", Target: "local"}
	pv := Build(root, []protocols.Result{f}, []*template.Template{tp})
	if len(pv.Files) != 1 || pv.Files[0].Diff == "" {
		t.Fatalf("diff beklenir: %+v", pv)
	}
	d := pv.Files[0].Diff
	for _, raw := range []string{"abcdef1234567890SECRETTOKEN", "P4ssw0rdLeak", "SuperS3cretPw", "Sup3rSecret99", "RootPw12345"} {
		if strings.Contains(d, raw) {
			t.Errorf("diff ham değer sızdırıyor %q:\n%s", raw, d)
		}
	}
	if !pv.Files[0].Redacted || !strings.HasPrefix(d, RedactNote+"\n--- a/Dockerfile\n") {
		t.Errorf("not başlıkta olmalı:\n%s", d)
	}
	if !strings.Contains(d, "-ADD ") || !strings.Contains(d, "+COPY ") {
		t.Errorf("değişiklik görünmeli:\n%s", d)
	}
	// iç doğrulama maskesiz diff üzerinde yapılır: Patched (ham, iç) özgün + düzeltmedir
	if !strings.Contains(pv.Files[0].Patched, "COPY config.txt") || len(pv.Skipped) != 0 || len(pv.Files[0].Skipped) != 0 {
		t.Errorf("Patched/skip: %+v", pv)
	}
}

// Gizli değer yoksa diff değişmez ve not eklenmez (ApplyDiff ile uygulanabilir kalır).
func TestOZ020_DiffUnchangedWithoutSecrets(t *testing.T) {
	d, red := RedactDiff(UnifiedDiff("x", "a\nPermitRootLogin yes\n", "a\nPermitRootLogin no\n", 3))
	if red || strings.HasPrefix(d, "#") {
		t.Fatalf("not eklenmemeli:\n%s", d)
	}
	if got, err := ApplyDiff("a\nPermitRootLogin yes\n", d); err != nil || got != "a\nPermitRootLogin no\n" {
		t.Fatalf("uygulanabilir olmalı: %v", err)
	}
}

// K-051: ad ve değerin ayrı satırlarda olduğu (k8s env) biçimde bağlam satırındaki değer de maskelenir.
func TestK051_RedactDiffSplitNameValue(t *testing.T) {
	old := "spec:\n  containers:\n    - env:\n        - name: DB_PASSWORD\n          value: fakeDbPass-123456\n        - name: MODE\n          value: plainvalue\n      privileged: true\n"
	nw := strings.Replace(old, "privileged: true", "privileged: false", 1)
	d, red := RedactDiff(UnifiedDiff("d.yaml", old, nw, 6))
	if !red || strings.Contains(d, "fakeDbPass-123456") {
		t.Fatalf("değer sızdı (red=%v):\n%s", red, d)
	}
	if !strings.Contains(d, "value: plainvalue") {
		t.Fatalf("gizli olmayan değer maskelenmemeli:\n%s", d)
	}
}
