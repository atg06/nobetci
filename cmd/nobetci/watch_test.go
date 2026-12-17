package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

const watchTpl = `id: wt-root-login
info:
  name: Root girişi açık
  author: test
  severity: high
  tags: [ssh]
file:
  - paths:
      - etc/ssh/sshd_config
    matchers:
      - type: regex
        regex:
          - '(?mi)^\s*PermitRootLogin\s+yes\b'
`

func watchRun(args ...string) (int, string, string) {
	var o, e bytes.Buffer
	code := cmdWatch(args, &o, &e)
	return code, o.String(), e.String()
}

func TestOZ016_CLIWatchOnceWebhookAndFIM(t *testing.T) {
	tdir := t.TempDir()
	os.WriteFile(filepath.Join(tdir, "wt.yaml"), []byte(watchTpl), 0o644)
	root := fimRoot(t) // etc/passwd, etc/ssh/sshd_config (PermitRootLogin no)
	state := t.TempDir()

	var mu sync.Mutex
	var bodies []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var m map[string]any
		json.Unmarshal(b, &m)
		mu.Lock()
		bodies = append(bodies, m)
		mu.Unlock()
	}))
	defer srv.Close()

	snap := filepath.Join(t.TempDir(), "snap.json")
	if code, _, e := fimRun("init", "--root", root, "--paths", "/etc/passwd", "-o", snap); code != exitOK {
		t.Fatalf("fim init: %s", e)
	}
	base := []string{"--once", "-T", tdir, "-t", "local", "--root", root, "--state-dir", state,
		"--webhook", srv.URL + "/gizli-token", "--webhook-format", "slack", "--fim", snap}

	code, out, e := watchRun(base...)
	if code != exitOK || !strings.Contains(out, "ilk tur") {
		t.Fatalf("tur 1: %d out=%q err=%q", code, out, e)
	}
	mu.Lock()
	n := len(bodies)
	mu.Unlock()
	if n != 0 {
		t.Fatalf("ilk tur bildirim göndermemeli: %d", n)
	}

	// kötüleşme: yeni bulgu + FIM değişikliği
	os.WriteFile(filepath.Join(root, "etc/ssh/sshd_config"), []byte("PermitRootLogin yes\n"), 0o644)
	os.WriteFile(filepath.Join(root, "etc/passwd"), []byte("root:x:0:0\nevil:x:0:0\n"), 0o644)
	code, out, e = watchRun(base...)
	if code != exitOK || !strings.Contains(out, "2 yeni, 0 çözüldü") {
		t.Fatalf("tur 2: %d out=%q err=%q", code, out, e)
	}
	mu.Lock()
	if len(bodies) != 1 || bodies[0]["blocks"] == nil {
		t.Fatalf("slack webhook beklenir: %v", bodies)
	}
	mu.Unlock()
	if strings.Contains(out+e, "gizli-token") || strings.Contains(out+e, srv.URL) {
		t.Error("webhook URL'si çıktıya sızmamalı")
	}

	// tur 3: aynı durum -> sessiz; düzeltme -> tur 4 çözüldü
	if _, out, _ = watchRun(base...); !strings.Contains(out, "0 yeni, 0 çözüldü") {
		t.Errorf("tur 3: %s", out)
	}
	os.WriteFile(filepath.Join(root, "etc/ssh/sshd_config"), []byte("PermitRootLogin no\n"), 0o644)
	if _, out, _ = watchRun(base...); !strings.Contains(out, "0 yeni, 1 çözüldü") {
		t.Errorf("tur 4: %s", out)
	}
	runs, _ := filepath.Glob(filepath.Join(state, "runs", "*.json"))
	if len(runs) != 4 {
		t.Errorf("4 tur dosyası beklenir: %v", runs)
	}
}

func TestOZ016_CLIWatchFlagErrors(t *testing.T) {
	if code, _, _ := watchRun("--once", "--webhook", "ftp://x", "--state-dir", t.TempDir()); code != exitError {
		t.Error("geçersiz webhook")
	}
	if code, _, _ := watchRun("--interval", "100ms", "--state-dir", t.TempDir()); code != exitError {
		t.Error("çok kısa aralık reddedilmeli")
	}
	if code, _, _ := watchRun("--once", "-T", t.TempDir(), "--state-dir", t.TempDir()); code != exitError {
		t.Error("şablonsuz dizin hata vermeli")
	}
}
