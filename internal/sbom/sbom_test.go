package sbom

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/atg06/nobetci/internal/ignore"
)

var (
	uuidRe = regexp.MustCompile(`^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	purlRe = regexp.MustCompile(`^pkg:[a-z]+/\S+$`)
)

func fixedOpts(root string) Options {
	return Options{
		Root: root, ToolVersion: "9.9.9-test",
		Now:    func() time.Time { return time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC) },
		Serial: NewSerial,
	}
}

// validateCycloneDX15 CycloneDX 1.5 şemasının bu çıktı için zorunlu/kısıtlı alanlarını doğrular.
func validateCycloneDX15(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("geçersiz JSON: %v", err)
	}
	if doc["bomFormat"] != "CycloneDX" {
		t.Errorf("bomFormat=%v", doc["bomFormat"])
	}
	if doc["specVersion"] != "1.5" {
		t.Errorf("specVersion=%v", doc["specVersion"])
	}
	if s, _ := doc["serialNumber"].(string); !uuidRe.MatchString(s) {
		t.Errorf("serialNumber=%v", doc["serialNumber"])
	}
	if v, ok := doc["version"].(float64); !ok || v < 1 || v != float64(int(v)) {
		t.Errorf("version=%v", doc["version"])
	}
	md, _ := doc["metadata"].(map[string]any)
	if md == nil {
		t.Fatal("metadata yok")
	}
	if ts, _ := md["timestamp"].(string); ts == "" {
		t.Error("timestamp yok")
	} else if _, err := time.Parse(time.RFC3339, ts); err != nil {
		t.Errorf("timestamp RFC3339 değil: %v", err)
	}
	tools, _ := md["tools"].(map[string]any)
	tc, _ := tools["components"].([]any)
	if len(tc) == 0 {
		t.Fatal("metadata.tools.components boş")
	}
	tool := tc[0].(map[string]any)
	if tool["type"] != "application" || tool["name"] != "nobetci" {
		t.Errorf("araç: %v", tool)
	}
	comps, ok := doc["components"].([]any)
	if !ok {
		t.Fatal("components dizi değil")
	}
	types := map[string]bool{"application": true, "framework": true, "library": true, "container": true, "platform": true,
		"operating-system": true, "device": true, "device-driver": true, "firmware": true, "file": true, "machine-learning-model": true, "data": true}
	refs := map[string]bool{}
	for i, c := range comps {
		m := c.(map[string]any)
		if typ, _ := m["type"].(string); !types[typ] {
			t.Errorf("components[%d].type=%v", i, m["type"])
		}
		if n, _ := m["name"].(string); n == "" {
			t.Errorf("components[%d].name boş", i)
		}
		if p, _ := m["purl"].(string); !purlRe.MatchString(p) {
			t.Errorf("components[%d].purl=%v", i, m["purl"])
		}
		ref, _ := m["bom-ref"].(string)
		if ref == "" || refs[ref] {
			t.Errorf("components[%d].bom-ref boş ya da yinelenen: %q", i, ref)
		}
		refs[ref] = true
		if lic, ok := m["licenses"]; ok {
			arr, _ := lic.([]any)
			if len(arr) == 0 {
				t.Errorf("components[%d].licenses boş", i)
			}
			for _, l := range arr {
				lm := l.(map[string]any)
				_, hasExpr := lm["expression"]
				inner, hasLic := lm["license"].(map[string]any)
				if hasExpr == hasLic {
					t.Errorf("lisans ya ifade ya nesne olmalı: %v", lm)
				}
				if hasLic {
					_, id := inner["id"]
					_, nm := inner["name"]
					if id == nm {
						t.Errorf("license id/name'den tam biri: %v", inner)
					}
				}
			}
		}
		for _, p := range asSlice(m["properties"]) {
			pm := p.(map[string]any)
			if pm["name"] == nil || pm["value"] == nil {
				t.Errorf("property eksik alan: %v", pm)
			}
		}
	}
	deps, ok := doc["dependencies"].([]any)
	if !ok {
		t.Fatal("dependencies dizi olmalı (boş olabilir)")
	}
	for _, d := range deps {
		ref, _ := d.(map[string]any)["ref"].(string)
		if !refs[ref] {
			t.Errorf("dependencies.ref bilinmeyen bileşen: %q", ref)
		}
	}
	return doc
}

func asSlice(v any) []any { s, _ := v.([]any); return s }

func TestOZ014_CycloneDXDocument(t *testing.T) {
	bom, warns, err := Build(context.Background(), fixedOpts("testdata/root"))
	if err != nil || len(warns) != 0 {
		t.Fatalf("Build: %v %v", err, warns)
	}
	raw, err := Marshal(bom)
	if err != nil {
		t.Fatal(err)
	}
	doc := validateCycloneDX15(t, raw)
	comps := doc["components"].([]any)
	if len(comps) != 4 {
		t.Fatalf("4 bileşen bekleniyordu: %d", len(comps))
	}
	byName := map[string]map[string]any{}
	for _, c := range comps {
		m := c.(map[string]any)
		byName[m["name"].(string)] = m
	}
	lib := byName["example.test/lib"]
	if lib == nil || lib["purl"] != "pkg:golang/example.test/lib@v1.0.0" || lib["version"] != "v1.0.0" || lib["type"] != "library" {
		t.Errorf("go bileşeni: %v", lib)
	}
	sc := byName["scoped"]
	if sc == nil || sc["group"] != "@nobetci-test" || sc["purl"] != "pkg:npm/%40nobetci-test/scoped@0.5.0" {
		t.Errorf("npm kapsamlı bileşen: %v", sc)
	}
	if l := asSlice(sc["licenses"]); len(l) != 1 || l[0].(map[string]any)["expression"] != "MIT" {
		t.Errorf("lisans ifadesi: %v", sc["licenses"])
	}
	if l := asSlice(byName["weird"]["licenses"]); len(l) != 1 || l[0].(map[string]any)["license"].(map[string]any)["name"] == nil {
		t.Errorf("SPDX olmayan lisans name olarak yazılmalı: %v", byName["weird"]["licenses"])
	}
	if byName["example.test/lib"]["licenses"] != nil {
		t.Error("lisansı olmayan bileşende licenses olmamalı")
	}
	py := byName["nobetci-test-pylib"]
	if py == nil || py["purl"] != "pkg:pypi/nobetci-test-pylib@2.0.0" {
		t.Errorf("pypi bileşeni: %v", py)
	}
	md := doc["metadata"].(map[string]any)
	if md["timestamp"] != "2026-12-17T12:00:00Z" {
		t.Errorf("timestamp %v", md["timestamp"])
	}
	if mc, _ := md["component"].(map[string]any); mc == nil || mc["name"] != "root" || mc["type"] != "application" {
		t.Errorf("metadata.component: %v", md["component"])
	}
}

func TestOZ014_EmptyRootProducesValidBOM(t *testing.T) {
	bom, _, err := Build(context.Background(), fixedOpts(t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := Marshal(bom)
	doc := validateCycloneDX15(t, raw)
	if len(doc["components"].([]any)) != 0 || !strings.Contains(string(raw), `"components": []`) {
		t.Errorf("boş components dizisi bekleniyordu:\n%s", raw)
	}
}

func TestOZ014_DeterministicAndDedupe(t *testing.T) {
	o := fixedOpts("testdata/root")
	o.Serial = func() string { return "urn:uuid:11111111-1111-4111-8111-111111111111" }
	a, _, _ := Build(context.Background(), o)
	b, _, _ := Build(context.Background(), o)
	ra, _ := Marshal(a)
	rb, _ := Marshal(b)
	if string(ra) != string(rb) {
		t.Error("aynı girdi aynı çıktıyı vermeli")
	}
	if NewSerial() == NewSerial() {
		t.Error("seri numaraları benzersiz olmalı")
	}
	if !uuidRe.MatchString(NewSerial()) {
		t.Error("UUID v4 biçimi")
	}
}

func TestOZ014_PathFilter(t *testing.T) {
	o := fixedOpts("testdata/root")
	o.Globs = []string{"**/go.mod"}
	bom, _, err := Build(context.Background(), o)
	if err != nil || len(bom.Components) != 1 || bom.Components[0].Name != "example.test/lib" {
		t.Fatalf("%v %+v", err, bom.Components)
	}
}

// OZ-014 K-036: Options.Ignore dışlanan yollardaki kilit dosyalarını BOM'a almaz.
func TestOZ014_IgnoreExcludesLockfiles(t *testing.T) {
	root := t.TempDir()
	for p, mod := range map[string]string{"src/go.mod": "a", "testdata/go.mod": "b"} {
		full := filepath.Join(root, filepath.FromSlash(p))
		os.MkdirAll(filepath.Dir(full), 0o755)
		os.WriteFile(full, []byte("module m\n\ngo 1.24\n\nrequire example.test/"+mod+" v1.0.0\n"), 0o644)
	}
	ig, _ := ignore.New([]string{"testdata/**"})
	o := fixedOpts(root)
	o.Ignore = ig
	bom, _, err := Build(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := Marshal(bom)
	if !strings.Contains(string(data), "example.test/a") || strings.Contains(string(data), "example.test/b") {
		t.Fatalf("testdata dışlanmalı: %s", data)
	}
}
