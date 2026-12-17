package integration

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/atg06/nobetci/internal/protocols"
	"github.com/atg06/nobetci/internal/template"
)

// OZ-003 K-043: çok konteynerli Pod'da sertleştirilmiş konteyner çıplak olanı maskelememeli.
func TestOZ003_MultiContainerPod(t *testing.T) {
	want := []string{"k8s-allow-privilege-escalation", "k8s-capabilities-not-dropped", "k8s-resource-limits-missing",
		"k8s-run-as-non-root-missing", "k8s-read-only-root-filesystem-missing"}
	var tpls []*template.Template
	for _, tp := range loadTemplates(t) {
		for _, w := range want {
			if tp.ID == w {
				tpls = append(tpls, tp)
			}
		}
	}
	if len(tpls) != len(want) {
		t.Fatalf("şablonlar eksik: %d/%d", len(tpls), len(want))
	}
	one := func(dir string) string {
		root := t.TempDir()
		b, err := os.ReadFile(filepath.Join(dir, "srv/k8s/multi-container.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(root, "srv/k8s"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "srv/k8s/multi-container.yaml"), b, 0o644); err != nil {
			t.Fatal(err)
		}
		return root
	}
	opts := protocols.Options{Timeout: 10 * time.Second}
	bad := collect(t, tpls, one(badDir), opts, "local")
	for _, w := range want {
		fs := bad[w]
		if len(fs) == 0 {
			t.Errorf("%s: iki konteynerli bad Pod'da bulgu yok", w)
			continue
		}
		if w == "k8s-allow-privilege-escalation" && !strings.Contains(fs[0].Evidence, "allContainers[1].securityContext.allowPrivilegeEscalation (yok)") {
			t.Errorf("kanıt ihlal eden konteynerin yolunu içermiyor: %q", fs[0].Evidence)
		}
	}
	for id, fs := range collect(t, tpls, one(cleanDir), opts, "local") {
		for _, f := range fs {
			t.Errorf("clean'de yanlış pozitif: %s | %s", id, f.Evidence)
		}
	}
}
