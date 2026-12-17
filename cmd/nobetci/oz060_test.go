package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/atg06/nobetci/internal/baseline"
	"github.com/atg06/nobetci/internal/protocols"
)

// fakeSecretLine sahte (geçersiz) bir GitHub belirteci üretir; n farklı olsun diye ek alır.
func fakeSecretLine(name, tail string) string {
	return name + "=gh"+"p_Zx8Qw2Er4Ty6Ui1Op3As5Df7Gh9Jk0Lz" + tail + "\n"
}

func writeSecretRoot(t *testing.T, dir string, lines ...string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "app.env"), []byte(strings.Join(lines, "")), 0o644); err != nil {
		t.Fatal(err)
	}
}

func scanJSONFindings(t *testing.T, args ...string) (int, int, string) {
	t.Helper()
	code, out, e := exec(t, append([]string{"scan", "--silent", "--allow-missing-db", "-f", "json", "--id", "secrets-*"}, args...)...)
	var doc struct {
		Findings []map[string]any `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("json: %v\n%s\n%s", err, out, e)
	}
	return code, len(doc.Findings), e
}

// OZ-060 (Y1): create taramayla AYNI kod yolundan parmak izi hesaplar; secrets dahil 0 bulgu.
func TestOZ060_BaselineCreateSecretsSameRoot(t *testing.T) {
	root := filepath.Join(t.TempDir(), "bA")
	writeSecretRoot(t, root, fakeSecretLine("TOKEN_A", "AAAA"))
	bl := filepath.Join(t.TempDir(), "bl.json")
	if code, out, e := exec(t, "baseline", "create", "--silent", "--allow-missing-db", "--id", "secrets-*", "-o", bl, "--root", root); code != exitOK {
		t.Fatalf("%d %s %s", code, out, e)
	}
	if _, n, _ := scanJSONFindings(t, "--root", root); n == 0 {
		t.Fatal("ön koşul: secrets bulgusu beklenir")
	}
	code, n, e := scanJSONFindings(t, "--root", root, "--baseline", bl)
	if code != exitOK || n != 0 {
		t.Fatalf("aynı kökte create→scan: %d bulgu, kod %d\n%s", n, code, e)
	}
}

// OZ-060 (Y1): farklı kök, aynı içerik → 0; yeni gizli değer eklenince yalnız o çıkar.
func TestOZ060_BaselineCreateAcrossRootsAndNewSecret(t *testing.T) {
	tmp := t.TempDir()
	bA, bB := filepath.Join(tmp, "bA"), filepath.Join(tmp, "bB")
	line := fakeSecretLine("TOKEN_A", "AAAA")
	writeSecretRoot(t, bA, line)
	writeSecretRoot(t, bB, line)
	bl := filepath.Join(tmp, "bl.json")
	if code, out, e := exec(t, "baseline", "create", "--silent", "--allow-missing-db", "--id", "secrets-*", "-o", bl, "--root", bA); code != exitOK {
		t.Fatalf("%d %s %s", code, out, e)
	}
	if _, n, e := scanJSONFindings(t, "--root", bB, "--baseline", bl); n != 0 {
		t.Fatalf("bA→bB: %d bulgu\n%s", n, e)
	}
	// aynı uzunlukta YENİ sır: yalnız o çıkmalı
	writeSecretRoot(t, bB, line, fakeSecretLine("TOKEN_B", "BBBB"))
	_, n, e := scanJSONFindings(t, "--root", bB, "--baseline", bl)
	if n != 1 {
		t.Fatalf("yeni sır: 1 bulgu beklenirdi, %d\n%s", n, e)
	}
}

// OZ-060 (Y1): v1 (tuzsuz) baseline'da secrets kayıtları yok sayılır + uyarı.
func TestOZ060_BaselineV1SecretsIgnored(t *testing.T) {
	tmp := t.TempDir()
	root := filepath.Join(tmp, "r")
	writeSecretRoot(t, root, fakeSecretLine("TOKEN_A", "AAAA"))
	// eski create'in yaptığı gibi: JSON'a yazılmış (digest'siz) bulgulardan tuzsuz parmak izi
	_, out, _ := exec(t, "scan", "--silent", "--allow-missing-db", "-f", "json", "--id", "secrets-*", "--root", root)
	var sc struct {
		Findings []protocols.Result `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &sc); err != nil || len(sc.Findings) == 0 {
		t.Fatalf("%v %s", err, out)
	}
	var ents []map[string]string
	for _, f := range sc.Findings {
		ents = append(ents, map[string]string{"fp": baseline.Fingerprint(f), "template": f.TemplateID, "location": baseline.NormalizeLocation(f.Location)})
	}
	v1, _ := json.Marshal(map[string]any{"version": 1, "created": "2026-01-01T00:00:00Z", "fingerprints": ents})
	v1p := filepath.Join(tmp, "v1.json")
	if err := os.WriteFile(v1p, v1, 0o644); err != nil {
		t.Fatal(err)
	}
	_, n, e := scanJSONFindings(t, "--root", root, "--baseline", v1p)
	if n == 0 {
		t.Fatalf("v1 dosyası secrets bulgularını bastırmamalı\n%s", e)
	}
	if !strings.Contains(e, "baseline v1: secrets kayıtları yok sayıldı, `baseline create` ile yenileyin") {
		t.Fatalf("v1 uyarısı yok:\n%s", e)
	}
}

func writeIgnoreRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	writeSecretRoot(t, root, fakeSecretLine("TOKEN_A", "AAAA"))
	os.MkdirAll(filepath.Join(root, "fx"), 0o755)
	os.WriteFile(filepath.Join(root, "fx", "x.env"), []byte(fakeSecretLine("TOKEN_X", "XXXX")), 0o644)
	os.WriteFile(filepath.Join(root, ".nobetciignore"), []byte("# yorum\nfx/\n"), 0o644)
	return root
}

// OZ-061 (Y2/K-061): .nobetciignore uygulanınca stderr özeti + rapor özetinde excluded.
func TestOZ061_IgnoreFileSummary(t *testing.T) {
	root := writeIgnoreRoot(t)
	code, out, e := exec(t, "scan", "--silent", "--id", "secrets-*", "--root", root, "-f", "json")
	if code != exitOK {
		t.Fatalf("%d %s", code, e)
	}
	if !strings.Contains(e, "bilgi: .nobetciignore: 1 desen, 1 dosya atlandı") {
		t.Fatalf("stderr özeti yok:\n%s", e)
	}
	var doc struct {
		Summary struct {
			Excluded struct {
				Patterns []string `json:"patterns"`
				Files    int      `json:"files"`
				Source   string   `json:"source"`
			} `json:"excluded"`
		} `json:"summary"`
		Findings []any `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	ex := doc.Summary.Excluded
	if len(ex.Patterns) != 1 || ex.Patterns[0] != "fx/" || ex.Files != 1 || ex.Source != ".nobetciignore" || len(doc.Findings) != 1 {
		t.Fatalf("%+v %d", ex, len(doc.Findings))
	}
	// diğer biçimlerde görünür
	for f, want := range map[string]string{"console": "dışlanan", "md": "Dışlanan", "html": "Dışlanan", "sarif": "nobetci_excluded"} {
		_, o, _ := exec(t, "scan", "--silent", "--no-color", "--id", "secrets-*", "--root", root, "-f", f)
		if !strings.Contains(o, want) || !strings.Contains(o, "fx/") {
			t.Fatalf("%s çıktısında excluded yok (%q):\n%.600s", f, want, o)
		}
	}
}

// OZ-061 (Y2): --no-ignore-file .nobetciignore'u kapatır, --exclude etkilenmez.
func TestOZ061_NoIgnoreFile(t *testing.T) {
	root := writeIgnoreRoot(t)
	_, n, e := scanJSONFindings(t, "--root", root, "--no-ignore-file")
	if n != 2 {
		t.Fatalf("2 bulgu beklenirdi, %d\n%s", n, e)
	}
	if strings.Contains(e, ".nobetciignore:") {
		t.Fatalf("özet basılmamalı:\n%s", e)
	}
	_, n, _ = scanJSONFindings(t, "--root", root, "--no-ignore-file", "--exclude", "fx/")
	if n != 1 {
		t.Fatalf("--exclude etkilenmemeli: %d", n)
	}
	// watch ve sbom bayrağı tanır
	if code, _, e := exec(t, "watch", "--once", "--state-dir", t.TempDir(), "--id", "secrets-*", "--root", root, "--no-ignore-file"); code != exitOK {
		t.Fatalf("watch: %d %s", code, e)
	}
	if code, _, e := exec(t, "sbom", "--root", root, "--no-ignore-file"); code != exitOK {
		t.Fatalf("sbom: %d %s", code, e)
	}
}

func badLockRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "package-lock.json"), []byte("{bozuk json"), 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

// OZ-062 (madde 8/K-062): bozuk lockfile çıkış 2; --allow-deps-errors uyarıya düşürür.
func TestOZ062_DepsUnparsedExit2(t *testing.T) {
	root := badLockRoot(t)
	db := t.TempDir()
	// DB var (boş değil): yalnız ayrıştırma hatası görünür
	code, _, e := exec(t, "scan", "--silent", "--id", "deps-*", "--root", root, "--db", db, "--allow-missing-db")
	if code != exitError || !strings.Contains(e, "okunamayan kilit dosyası") || !strings.Contains(e, "hata:") {
		t.Fatalf("çıkış 2 beklenirdi: %d\n%s", code, e)
	}
	code, _, e = exec(t, "scan", "--silent", "--id", "deps-*", "--root", root, "--db", db, "--allow-missing-db", "--allow-deps-errors")
	if code != exitOK || !strings.Contains(e, "uyarı:") || !strings.Contains(e, "okunamayan kilit dosyası") {
		t.Fatalf("uyarıya düşmeli: %d\n%s", code, e)
	}
	// watch: bozuk lockfile tur hatası
	if code, _, e := exec(t, "watch", "--once", "--state-dir", t.TempDir(), "--id", "deps-*", "--root", root, "--db", db, "--allow-missing-db"); code != exitError {
		t.Fatalf("watch çıkış 2 beklenirdi: %d\n%s", code, e)
	}
	if code, _, e := exec(t, "watch", "--once", "--state-dir", t.TempDir(), "--id", "deps-*", "--root", root, "--db", db, "--allow-missing-db", "--allow-deps-errors"); code != exitOK {
		t.Fatalf("watch --allow-deps-errors: %d\n%s", code, e)
	}
}

// OZ-062: bozuk lockfile + DB yok → her iki hata da görünür.
func TestOZ062_DepsUnparsedAndNoDBBothShown(t *testing.T) {
	root := badLockRoot(t)
	if err := os.WriteFile(filepath.Join(root, "requirements.txt"), []byte("requests==2.0.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, e := exec(t, "scan", "--silent", "--id", "deps-*", "--root", root, "--db", filepath.Join(t.TempDir(), "yok"))
	if code != exitError {
		t.Fatalf("çıkış 2 beklenirdi: %d", code)
	}
	if !strings.Contains(e, "OSV veritabanı yok") || !strings.Contains(e, "okunamayan kilit dosyası") {
		t.Fatalf("iki hata da görünmeli:\n%s", e)
	}
}

const userinfoTpl = `id: ui-open
info:
  name: UI open
  severity: low
  tags: [t]
  remediation: x
http:
  - method: GET
    path: ['{{BaseURL}}/']
    matchers:
      - type: status
        status: [200]
`

// OZ-063 (Y3/K-063): hedef URL'deki userinfo hiçbir çıktıda görünmez; istek gerçek kimlikle gider.
func TestOZ063_TargetUserinfoMaskedEverywhere(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	}))
	defer srv.Close()
	var wh []string
	var whmu sync.Mutex
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		whmu.Lock()
		wh = append(wh, string(b))
		whmu.Unlock()
	}))
	defer hook.Close()

	tdir := t.TempDir()
	os.WriteFile(filepath.Join(tdir, "ui.yaml"), []byte(userinfoTpl), 0o644)
	target := "http://admin:PAROLA@" + strings.TrimPrefix(srv.URL, "http://")
	for _, f := range []string{"console", "json", "jsonl", "sarif", "md", "html"} {
		code, out, e := exec(t, "scan", "--silent", "--no-color", "-T", tdir, "-t", target, "-f", f)
		if code != exitOK {
			t.Fatalf("%s: %d %s", f, code, e)
		}
		if strings.Contains(out+e, "PAROLA") {
			t.Fatalf("%s: parola sızdı:\n%s\n%s", f, out, e)
		}
		if !strings.Contains(strings.ReplaceAll(out, `\`, ""), "admin:****@") && f != "sarif" && f != "jsonl" {
			t.Fatalf("%s: maskeli biçim yok:\n%.500s", f, out)
		}
	}
	state := t.TempDir()
	code, out, e := exec(t, "watch", "--once", "--notify-first", "-T", tdir, "-t", target, "--state-dir", state, "--webhook", hook.URL, "--webhook-format", "json")
	if code != exitOK {
		t.Fatalf("watch: %d %s", code, e)
	}
	all := out + e
	whmu.Lock()
	all += strings.Join(wh, "\n")
	whmu.Unlock()
	filepath.Walk(state, func(p string, fi os.FileInfo, err error) error {
		if err == nil && !fi.IsDir() {
			b, _ := os.ReadFile(p)
			all += string(b)
		}
		return nil
	})
	if strings.Contains(all, "PAROLA") {
		t.Fatalf("watch geçmişi/bildirim/çıktıda parola sızdı:\n%s", all)
	}
	if !strings.Contains(all, "admin:****@") {
		t.Fatalf("maskeli hedef beklenir:\n%s", all)
	}
}

// OZ-064 (madde 16/K-063): fazladan konumsal argüman ve boş -t hata verir (çıkış 2).
func TestOZ064_ExtraArgsAndEmptyTarget(t *testing.T) {
	root := t.TempDir()
	cases := [][]string{
		{"scan", "--root", root, "foo"},
		{"scan", "--root", root, "-t", ""},
		{"scan", "-t", ""},
		{"watch", "--once", "--state-dir", t.TempDir(), "--root", root, "foo"},
		{"watch", "--once", "--state-dir", t.TempDir(), "-t", ""},
		{"baseline", "create", "--root", root, "foo"},
		{"baseline", "create", "-t", ""},
		{"sbom", "--root", root, "foo"},
		{"fim", "init", "--root", root, "foo"},
		{"fim", "check", "foo"},
	}
	for _, c := range cases {
		code, _, e := exec(t, c...)
		if code != exitError {
			t.Errorf("%v: çıkış 2 beklenirdi, %d\n%s", c, code, e)
		}
	}
}

// OZ-067 (madde 19): db status "bütünlük doğrulanmadı" bayrağını gösterir.
func TestOZ067_DBStatusShowsUnverified(t *testing.T) {
	dir := t.TempDir()
	st := `{"ecosystems":{"npm":{"count":3,"updated":"2026-12-17T00:00:00Z","integrity_unverified":true},"Go":{"count":2,"updated":"2026-12-17T00:00:00Z"}}}`
	if err := os.WriteFile(filepath.Join(dir, ".nobetci-db.json"), []byte(st), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, e := exec(t, "db", "status", "--dir", dir)
	if code != exitOK || !strings.Contains(out, "bütünlük doğrulanmadı") || !strings.Contains(out, "doğrulandı") {
		t.Fatalf("%d\n%s\n%s", code, out, e)
	}
}
