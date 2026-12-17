package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for rel, body := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestOZ014_CmdSBOMToFileAndStdout(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"requirements.txt": "nobetci_test.pylib==2.0.0\nother==1.0\n",
		"svc/go.mod":       "module example.test/svc\nrequire example.test/lib v1.0.0\n",
	})
	outFile := filepath.Join(t.TempDir(), "out", "bom.json")
	var so, se bytes.Buffer
	if code := cmdSBOM([]string{"--root", root, "-o", outFile}, &so, &se); code != exitOK {
		t.Fatalf("kod %d: %s", code, se.String())
	}
	if !strings.Contains(so.String(), "3 bileşen") {
		t.Errorf("stdout: %q", so.String())
	}
	data, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		BOMFormat    string           `json:"bomFormat"`
		SpecVersion  string           `json:"specVersion"`
		SerialNumber string           `json:"serialNumber"`
		Components   []map[string]any `json:"components"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.BOMFormat != "CycloneDX" || doc.SpecVersion != "1.5" || !strings.HasPrefix(doc.SerialNumber, "urn:uuid:") || len(doc.Components) != 3 {
		t.Errorf("belge: %+v", doc)
	}

	so.Reset()
	se.Reset()
	if code := cmdSBOM([]string{"--root", root, "--path", "**/go.mod"}, &so, &se); code != exitOK {
		t.Fatalf("stdout kodu %d: %s", code, se.String())
	}
	var doc2 struct{ Components []map[string]any }
	if err := json.Unmarshal(so.Bytes(), &doc2); err != nil || len(doc2.Components) != 1 {
		t.Fatalf("stdout JSON: %v %d", err, len(doc2.Components))
	}
}

func TestOZ014_CmdSBOMErrors(t *testing.T) {
	var so, se bytes.Buffer
	if code := cmdSBOM([]string{"--root", filepath.Join(t.TempDir(), "yok")}, &so, &se); code != exitError {
		t.Errorf("var olmayan kök: kod %d", code)
	}
	se.Reset()
	if code := cmdSBOM([]string{"fazladan"}, &so, &se); code != exitError {
		t.Errorf("fazla argüman: kod %d", code)
	}
	if code := cmdSBOM([]string{"-h"}, &so, &se); code != exitOK {
		t.Errorf("-h kodu %d", code)
	}
}

func dbZip(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for n, b := range files {
		w, _ := zw.Create(n)
		w.Write([]byte(b))
	}
	zw.Close()
	return buf.Bytes()
}

func TestOZ013_CmdDBUpdateAndStatus(t *testing.T) {
	npmZip := dbZip(t, map[string]string{
		"NOBETCI-TEST-GHSA-1.json": `{"id":"NOBETCI-TEST-GHSA-1","affected":[{"package":{"ecosystem":"npm","name":"x"},"versions":["1.0.0"]}]}`,
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/npm/all.zip" {
			w.Write(npmZip)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	dir := filepath.Join(t.TempDir(), "osv")

	var so, se bytes.Buffer
	if code := cmdDB([]string{"status", "--dir", dir}, &so, &se); code != exitOK || !strings.Contains(so.String(), "db update") {
		t.Fatalf("boş status: kod %d %q", code, so.String())
	}
	so.Reset()
	if code := cmdDB([]string{"update", "--ecosystems", "npm", "--dir", dir, "--base-url", srv.URL}, &so, &se); code != exitOK {
		t.Fatalf("update kodu %d: %s", code, se.String())
	}
	if !strings.Contains(so.String(), "npm") || !strings.Contains(so.String(), "toplam 1 kayıt") {
		t.Errorf("update çıktısı: %q", so.String())
	}
	so.Reset()
	if code := cmdDB([]string{"status", "--dir", dir}, &so, &se); code != exitOK {
		t.Fatalf("status kodu %d", code)
	}
	out := so.String()
	if !strings.Contains(out, "npm") || !strings.Contains(out, "toplam 1 kayıt") || strings.Contains(out, "bilinmiyor") {
		t.Errorf("status çıktısı: %q", out)
	}

	// başarısız ekosistem -> çıkış 2
	so.Reset()
	se.Reset()
	if code := cmdDB([]string{"update", "--ecosystems", "PyPI", "--dir", dir, "--base-url", srv.URL}, &so, &se); code != exitError || !strings.Contains(se.String(), "404") {
		t.Errorf("404: kod %d %q", code, se.String())
	}
	se.Reset()
	if code := cmdDB([]string{"update", "--ecosystems", "maven", "--dir", dir, "--base-url", srv.URL}, &so, &se); code != exitError {
		t.Errorf("bilinmeyen ekosistem: kod %d", code)
	}
}

func TestOZ013_CmdDBUsage(t *testing.T) {
	var so, se bytes.Buffer
	if code := cmdDB(nil, &so, &se); code != exitError {
		t.Errorf("argümansız kod %d", code)
	}
	if code := cmdDB([]string{"bilinmez"}, &so, &se); code != exitError {
		t.Errorf("bilinmeyen alt komut kod %d", code)
	}
	if code := cmdDB([]string{"help"}, &so, &se); code != exitOK {
		t.Errorf("help kod %d", code)
	}
}
