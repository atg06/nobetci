package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/atg06/nobetci/internal/protocols"
	"github.com/atg06/nobetci/internal/template"
)

func TestOZ020_RenderFixPreview(t *testing.T) {
	root := t.TempDir()
	p := filepath.Join(root, "etc/ssh/sshd_config")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	orig := "Port 22\nPermitRootLogin yes\n"
	if err := os.WriteFile(p, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	tp, errs := template.Parse([]byte(`id: t-ssh
info:
  name: x
  severity: high
file:
  - path: [etc/ssh/sshd_config]
    matchers:
      - type: regex
        regex: ['(?m)^PermitRootLogin\s+yes']
fix:
  type: replace-line
  match: '^PermitRootLogin\s+yes\b.*$'
  replace: 'PermitRootLogin no'
`), "t.yaml")
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	var buf bytes.Buffer
	n, err := RenderFixPreview(&buf, []protocols.Result{{TemplateID: "t-ssh", Location: p + ":2"}}, []*template.Template{tp}, root)
	if err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	out := buf.String()
	for _, w := range []string{"YAZILMADI", "--- a/etc/ssh/sshd_config", "-PermitRootLogin yes", "+PermitRootLogin no", "t-ssh"} {
		if !strings.Contains(out, w) {
			t.Errorf("çıktıda %q yok:\n%s", w, out)
		}
	}
	if b, _ := os.ReadFile(p); string(b) != orig {
		t.Fatal("dosya değişmemeli")
	}
	// fix'siz bulgu: diff yok
	buf.Reset()
	n, _ = RenderFixPreview(&buf, []protocols.Result{{TemplateID: "other", Location: p}}, []*template.Template{tp}, root)
	if n != 0 || !strings.Contains(buf.String(), "bulgu yok") {
		t.Errorf("n=%d out=%s", n, buf.String())
	}
	// root dışı konum atlanır
	buf.Reset()
	n, _ = RenderFixPreview(&buf, []protocols.Result{{TemplateID: "t-ssh", Location: "/etc/passwd:1"}}, []*template.Template{tp}, root)
	if n != 0 || !strings.Contains(buf.String(), "atlandı") {
		t.Errorf("n=%d out=%s", n, buf.String())
	}
}
