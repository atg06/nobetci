// Package tools üretici betiklerin şablonlarla tutarlılığını doğrular.
package tools

import (
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
)

// K-052: templates/docker/docker-secret-in-env.yaml içindeki regex tools/gen-docker-secret-env.py
// çıktısıyla birebir aynıdır (python3 yoksa atlanır).
func TestDockerSecretEnvRegexIsGenerated(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 yok")
	}
	out, err := exec.Command(py, "-I", "gen-docker-secret-env.py").Output()
	if err != nil {
		if runtime.GOOS == "windows" {
			t.Skip("Windows: python3 gercek degil (Store yer tutucusu)")
		}
		t.Fatalf("betik çalışmadı: %v", err)
	}
	want := strings.ReplaceAll(string(out), "'", "''") // YAML tek tırnaklı dize
	if !strings.HasPrefix(string(out), "(?mi)^(?:ENV|ARG)") || strings.TrimSpace(want) != want {
		t.Fatalf("beklenmeyen çıktı: %.60q", out)
	}
	tpl, err := os.ReadFile("../templates/docker/docker-secret-in-env.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(tpl), "- '"+want+"'\n") {
		t.Fatal("şablondaki regex üretici çıktısıyla uyuşmuyor: python3 tools/gen-docker-secret-env.py ile yeniden üretin")
	}
	if !strings.Contains(string(tpl), "tools/gen-docker-secret-env.py") {
		t.Fatal("şablon başında üretici yorumu yok")
	}
}
