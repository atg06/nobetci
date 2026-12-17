package main

import (
	"github.com/atg06/nobetci/internal/testfix"
	"os"
	"path/filepath"
	"strings"
	"runtime"
	"testing"
)

// OZ-011: kütüphane CLI üzerinden, sahte kök ile uçtan uca çalışır (HTML rapor + --fail-on).
// Ağ şablonları (web, tls) K-021 gereği --root ile zaten çalışmaz; izin şablonları git'in dosya kiplerini taşımaması nedeniyle
// burada hariç tutulur (kapsamlı izin testi internal/integration paketindedir).
func TestOZ011_CLIScanFakeRoot(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows: winreg sablonlari gercek kayit defterini tarar, temiz kok beklenemez")
	}
	common := []string{"scan", "-T", "../../templates", "--exclude-tags", "permissions", "--silent", "--no-color"}

	badRoot := filepath.Join(t.TempDir(), "bad")
	if err := testfix.Materialize("../../testdata/integration/bad", badRoot); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "demo.html")
	args := append(append([]string{}, common...), "--root", badRoot, "-f", "html", "-o", out, "--fail-on", "high")
	code, _, stderr := exec(t, args...)
	if code != exitFindings {
		t.Fatalf("kötü kök: çıkış kodu %d, beklenen %d; stderr=%s", code, exitFindings, stderr)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	html := string(data)
	for _, want := range []string{"<html", "linux-ssh-permit-root-login", "docker-runs-as-root", "k8s-privileged-container", "secrets-github-token", "ci-gha-script-injection"} {
		if !strings.Contains(html, want) {
			t.Errorf("HTML rapor %q içermeli", want)
		}
	}
	if strings.Contains(html, "gh"+"p_Zx8Qw2Er4Ty6Ui1Op3As5Df7Gh9Jk0LzXcVb") {
		t.Error("HTML rapor ham gizli değeri içermemeli")
	}

	args = append(append([]string{}, common...), "--root", "../../testdata/integration/clean", "-f", "jsonl", "--fail-on", "info")
	code, stdout, stderr := exec(t, args...)
	if code != exitOK || strings.TrimSpace(stdout) != "" {
		t.Fatalf("temiz kök: çıkış %d, stdout=%q stderr=%s", code, stdout, stderr)
	}
}
