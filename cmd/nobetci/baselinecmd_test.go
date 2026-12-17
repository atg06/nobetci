package main

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// OZ-010
func TestOZ010_CreateAndSuppress(t *testing.T) {
	dir := t.TempDir()
	writeTpl(t, dir, "a.yaml", "lowone", "low")
	writeTpl(t, dir, "b.yaml", "highone", "high")
	bl := filepath.Join(t.TempDir(), "bl.json")

	code, out, e := exec(t, "baseline", "create", "-o", bl, "-T", dir, "-t", "h1")
	if code != exitOK || !strings.Contains(out, "2 bulgu, 2 parmak izi") {
		t.Fatalf("%d %s %s", code, out, e)
	}
	raw, err := os.ReadFile(bl)
	if err != nil || !strings.Contains(string(raw), `"version": 2`) {
		t.Fatalf("%v %s", err, raw)
	}
	var doc struct {
		Salt string `json:"salt"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if sb, err := base64.StdEncoding.DecodeString(doc.Salt); err != nil || len(sb) != 32 {
		t.Fatalf("salt base64 32 bayt olmalı: %v len=%d", err, len(sb))
	}

	// aynı tarama: her şey bastırılır, --fail-on bile tetiklenmez
	code, out, e = exec(t, "scan", "-T", dir, "-t", "h1", "--silent", "--no-color", "--baseline", bl, "--fail-on", "low")
	if code != exitOK || !strings.Contains(out, "TOPLAM     0") || !strings.Contains(out, "2 bulgu baseline ile bastırıldı (suppressed)") {
		t.Fatalf("%d\n%s\n%s", code, out, e)
	}
	if strings.Contains(out, "highone") {
		t.Fatalf("bastırılmış bulgu göründü:\n%s", out)
	}

	// yeni bir şablon: yalnız o çıkar
	writeTpl(t, dir, "c.yaml", "newone", "medium")
	code, out, _ = exec(t, "scan", "-T", dir, "-t", "h1", "--silent", "--no-color", "--baseline", bl, "--fail-on", "low")
	if code != exitFindings || !strings.Contains(out, "newone") || strings.Contains(out, "lowone") || !strings.Contains(out, "2 bulgu baseline ile bastırıldı") {
		t.Fatalf("%d\n%s", code, out)
	}

	// JSON özetinde suppressed alanı
	code, out, _ = exec(t, "scan", "-T", dir, "-t", "h1", "--silent", "-f", "json", "--baseline", bl)
	if code != exitOK || !strings.Contains(out, `"suppressed": 2`) || !strings.Contains(out, `"total": 1`) {
		t.Fatalf("%d\n%s", code, out)
	}
}

// OZ-010
func TestOZ010_CreateArgsAndErrors(t *testing.T) {
	if code, _, _ := exec(t, "baseline"); code != exitError {
		t.Fatal("alt komutsuz 2")
	}
	if code, _, e := exec(t, "baseline", "yok"); code != exitError || !strings.Contains(e, "bilinmeyen baseline komutu") {
		t.Fatalf("%d %s", code, e)
	}
	dir := t.TempDir()
	writeTpl(t, dir, "a.yaml", "lowone", "low")
	if code, _, e := exec(t, "baseline", "create", "-T", dir, "-f", "json"); code != exitError || !strings.Contains(e, "kullanılamaz") {
		t.Fatalf("%d %s", code, e)
	}
	// -o=dosya biçimi ve scan hatasının iletilmesi
	bl := filepath.Join(t.TempDir(), "x.json")
	if code, _, _ := exec(t, "baseline", "create", "-o="+bl, "-T", t.TempDir()); code != exitError {
		t.Fatal("şablonsuz dizin 2 dönmeli")
	}
	if _, err := os.Stat(bl); err == nil {
		t.Fatal("hata durumunda dosya yazılmamalı")
	}
	if code, _, _ := exec(t, "baseline", "create", "--o="+bl, "-T", dir, "-t", "h1"); code != exitOK {
		t.Fatal("--o= çalışmalı")
	}
	if _, err := os.Stat(bl); err != nil {
		t.Fatal(err)
	}
}

// OZ-010
func TestOZ010_SplitOutputFlag(t *testing.T) {
	rest, out := splitOutputFlag([]string{"-T", "d", "-o", "a.json", "-t", "h"})
	if out != "a.json" || strings.Join(rest, " ") != "-T d -t h" {
		t.Fatalf("%v %s", rest, out)
	}
	if _, out := splitOutputFlag([]string{"-t", "h"}); out != defaultBaselineFile {
		t.Fatal(out)
	}
}
