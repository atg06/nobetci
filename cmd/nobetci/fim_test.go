package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fimRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for rel, c := range map[string]string{"etc/passwd": "root:x:0:0\n", "etc/ssh/sshd_config": "PermitRootLogin no\n", "usr/local/bin/t": "#!/bin/sh\n"} {
		p := filepath.Join(root, rel)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func fimRun(args ...string) (int, string, string) {
	var o, e bytes.Buffer
	code := cmdFIM(args, &o, &e)
	return code, o.String(), e.String()
}

func TestOZ015_CLIInitCheck(t *testing.T) {
	root := fimRoot(t)
	snap := filepath.Join(t.TempDir(), "snapshot.json")

	code, out, errOut := fimRun("init", "--root", root, "--paths", "/etc/**,/usr/local/bin/*", "-o", snap)
	if code != exitOK || !strings.Contains(out, "3 dosya") {
		t.Fatalf("init: %d %q %q", code, out, errOut)
	}
	var doc map[string]any
	data, _ := os.ReadFile(snap)
	if err := json.Unmarshal(data, &doc); err != nil || doc["version"] != float64(1) || doc["root"] == "" || doc["created"] == "" {
		t.Fatalf("anlık görüntü alanları: %v %v", doc, err)
	}

	// değişiklik yok: temiz
	if code, out, errOut = fimRun("check", "--snapshot", snap, "-f", "jsonl"); code != exitOK || strings.TrimSpace(out) != "" {
		t.Fatalf("temiz check: %d %q %q", code, out, errOut)
	}

	// değişiklik: içerik + ekleme + silme
	os.WriteFile(filepath.Join(root, "etc/passwd"), []byte("root:x:0:0\nx:x:0:0\n"), 0o644)
	os.WriteFile(filepath.Join(root, "etc/yeni"), []byte("n"), 0o644)
	os.Remove(filepath.Join(root, "usr/local/bin/t"))
	rep := filepath.Join(t.TempDir(), "rep.json")
	code, _, errOut = fimRun("check", "--snapshot", snap, "-f", "json", "-o", rep)
	if code != exitFindings {
		t.Fatalf("check çıkış kodu %d, stderr=%s", code, errOut)
	}
	b, _ := os.ReadFile(rep)
	for _, want := range []string{"fim-modified-content", "fim-added", "fim-removed", "/etc/passwd"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("rapor %q içermeli: %s", want, b)
		}
	}
	// --fail-on critical: eşik altında kalır
	if code, _, _ = fimRun("check", "--snapshot", snap, "-f", "jsonl", "--fail-on", "critical"); code != exitOK {
		t.Errorf("fail-on critical: %d", code)
	}
}

func TestOZ015_CLIErrors(t *testing.T) {
	if code, _, _ := fimRun(); code != exitError {
		t.Error("argümansız hata kodu")
	}
	if code, _, _ := fimRun("nope"); code != exitError {
		t.Error("bilinmeyen alt komut")
	}
	if code, _, e := fimRun("check", "--snapshot", filepath.Join(t.TempDir(), "yok.json")); code != exitError || !strings.Contains(e, "hata") {
		t.Errorf("olmayan anlık görüntü: %d %s", code, e)
	}
	if code, _, _ := fimRun("check", "-f", "bilinmeyen"); code != exitError {
		t.Error("bilinmeyen biçim")
	}
}
