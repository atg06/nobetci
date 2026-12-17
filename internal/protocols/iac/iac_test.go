package iac

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/atg06/nobetci/internal/ignore"
	"github.com/atg06/nobetci/internal/protocols"
)

const fixtureRoot = "testdata/root"

func run(t *testing.T, root, block string) []protocols.Result {
	t.Helper()
	req, err := proto{}.Compile([]byte(block))
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	var out []protocols.Result
	if err := req.Execute(context.Background(), protocols.Input{Target: "repo", Root: root}, func(r protocols.Result) { out = append(out, r) }); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	return out
}

// OZ-008
func TestOZ008_Registered(t *testing.T) {
	p, ok := protocols.Get("iac")
	if !ok {
		t.Fatal("iac kayıtlı değil")
	}
	if _, err := p.Compile([]byte("kind: dockerfile\nmatchers:\n  - {type: word, words: [FROM]}\n")); err != nil {
		t.Fatalf("yer tutucu kalmamalı: %v", err)
	}
}

// OZ-008
func TestOZ008_Dockerfile(t *testing.T) {
	tests := []struct {
		name, block string
		wantLoc     []string
		wantEv      string
	}{
		{"word talimat üzerinde (ADD, satır no)", "kind: dockerfile\nmatchers:\n  - {type: regex, regex: ['(?m)^ADD https?://']}\n", []string{"app/Dockerfile:9"}, "ADD https://example.invalid"},
		{"devam satırı birleşir, özgün satır no", "kind: dockerfile\nmatchers:\n  - {type: regex, regex: ['adduser -D app']}\n", []string{"app/Dockerfile:6"}, "RUN apk add"},
		{"son aşamanın son USER'ı root", "kind: dockerfile\nmatchers:\n  - {type: path, path: user, equals: root}\n", []string{"app/Dockerfile"}, "user=root"},
		{"latest etiketi", "kind: dockerfile\nmatchers:\n  - {type: regex, regex: ['(?m)^FROM \\S+:latest']}\n", []string{"app/Dockerfile:2"}, "FROM golang:latest"},
		{"HEALTHCHECK yok", "kind: dockerfile\nmatchers:\n  - {type: path, path: healthcheck, equals: false}\n", []string{"app/Dockerfile"}, ""},
		{"talimat listesi path", "kind: dockerfile\nmatchers:\n  - {type: path, path: 'instructions[*].cmd', equals: ADD}\n", []string{"app/Dockerfile"}, ""},
		{"from listesi", "kind: dockerfile\nmatchers:\n  - {type: path, path: 'from[*]', regex: ['^alpine']}\n", []string{"app/Dockerfile"}, ""},
		{"yorum satırı talimat sayılmaz", "kind: dockerfile\nmatchers:\n  - {type: word, words: ['fake Dockerfile']}\n", nil, ""},
		{"yol belirtilebilir", "kind: dockerfile\npath: ['app/Dockerfile']\nmatchers:\n  - {type: word, words: [EXPOSE 8080]}\n", []string{"app/Dockerfile:13"}, "EXPOSE 8080"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := run(t, fixtureRoot, tc.block)
			if len(got) != len(tc.wantLoc) {
				t.Fatalf("sonuç %d, beklenen %d: %+v", len(got), len(tc.wantLoc), got)
			}
			for i, r := range got {
				if !strings.HasSuffix(r.Location, tc.wantLoc[i]) {
					t.Errorf("Location %q, beklenen sonek %q", r.Location, tc.wantLoc[i])
				}
				if !strings.Contains(r.Evidence, tc.wantEv) {
					t.Errorf("Evidence %q, beklenen %q", r.Evidence, tc.wantEv)
				}
			}
		})
	}
}

// OZ-008
func TestOZ008_DockerfileParse(t *testing.T) {
	u := dockerUnit("FROM a AS b\nUSER x\nFROM --platform=linux/amd64 c:1\nRUN a \\\n  # c\n  && b\nHEALTHCHECK NONE\n")
	st := u.data.Structured.(map[string]any)
	if _, has := st["user"]; has {
		t.Error("son aşamada USER yok; user anahtarı olmamalı")
	}
	if st["final-from"] != "c:1" || st["stages"] != 2 || st["healthcheck"] != false {
		t.Errorf("%+v", st)
	}
	if !strings.Contains(u.body, "RUN a && b") {
		t.Errorf("body %q", u.body)
	}
	if u.lineMap[3] != 4 {
		t.Errorf("lineMap %v", u.lineMap)
	}
}

// OZ-008
func TestOZ008_Compose(t *testing.T) {
	tests := []struct {
		name, block string
		want        int
		loc         string
	}{
		{"privileged", "kind: compose\nmatchers:\n  - {type: path, path: 'services[*].privileged', equals: true}\n", 1, "docker-compose.yml:4"},
		{"latest imaj", "kind: compose\nmatchers:\n  - {type: path, path: 'services[*].image', regex: [':latest$']}\n", 1, "docker-compose.yml:3"},
		{"ortam parolası word", "kind: compose\nmatchers:\n  - {type: word, words: [POSTGRES_PASSWORD]}\n", 1, "docker-compose.yml:10"},
		{"eşleşme yok", "kind: compose\nmatchers:\n  - {type: path, path: 'services.web.network_mode', exists: true}\n", 0, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := run(t, fixtureRoot, tc.block)
			if len(got) != tc.want {
				t.Fatalf("%+v", got)
			}
			if tc.want == 1 && !strings.HasSuffix(got[0].Location, tc.loc) {
				t.Errorf("Location %q, beklenen sonek %q", got[0].Location, tc.loc)
			}
		})
	}
}

// OZ-008
func TestOZ008_Kubernetes(t *testing.T) {
	// podSpec ile tek şablon Deployment ve CronJob'ı kapsar; privileged:false olan Pod eşleşmez.
	got := run(t, fixtureRoot, "kind: kubernetes\nmatchers:\n  - {type: path, path: 'podSpec.containers[*].securityContext.privileged', equals: true}\n")
	if len(got) != 2 {
		t.Fatalf("2 sonuç beklenir: %+v", got)
	}
	want := []struct{ suffix, kind, name string }{{"k8s/manifests.yaml#1", "Deployment", "web"}, {"k8s/manifests.yaml#2", "CronJob", "nightly"}}
	for i, w := range want {
		if !strings.HasSuffix(got[i].Location, w.suffix) || got[i].Meta["kind"] != w.kind || got[i].Meta["name"] != w.name {
			t.Errorf("%d: %+v", i, got[i])
		}
		if got[i].Meta["line"] == "" || !strings.Contains(got[i].Evidence, "privileged: true") {
			t.Errorf("%d: satır/kanıt: %+v", i, got[i])
		}
	}
	if got[0].Meta["namespace"] != "prod" {
		t.Errorf("namespace: %+v", got[0].Meta)
	}
	// hostNetwork yalnız Deployment'ta
	got = run(t, fixtureRoot, "kind: kubernetes\nmatchers:\n  - {type: path, path: podSpec.hostNetwork, equals: true}\n")
	if len(got) != 1 || got[0].Meta["name"] != "web" {
		t.Fatalf("%+v", got)
	}
	// podSpec'i olmayan ConfigMap için exists:false eşleşir (doküman #0); notk8s.yaml atlanır
	got = run(t, fixtureRoot, "kind: kubernetes\nmatchers:\n  - {type: path, path: podSpec, exists: false}\n")
	if len(got) != 1 || !strings.HasSuffix(got[0].Location, "manifests.yaml#0") || got[0].Meta["kind"] != "ConfigMap" {
		t.Fatalf("%+v", got)
	}
	// allContainers + latest
	got = run(t, fixtureRoot, "kind: kubernetes\nmatchers:\n  - {type: path, path: 'allContainers[*].image', regex: [':latest$']}\n")
	if len(got) != 1 || got[0].Meta["name"] != "web" {
		t.Fatalf("%+v", got)
	}
	// word matcher doküman metni üzerinde: Pod #3 'safe'
	got = run(t, fixtureRoot, "kind: kubernetes\nmatchers:\n  - {type: word, words: ['name: safe']}\n")
	if len(got) != 1 || !strings.HasSuffix(got[0].Location, "#3") || got[0].Meta["line"] == "" {
		t.Fatalf("%+v", got)
	}
}

// OZ-008
func TestOZ008_NormalizeK8s(t *testing.T) {
	m := map[string]any{"kind": "StatefulSet", "spec": map[string]any{"template": map[string]any{"spec": map[string]any{
		"containers": []any{map[string]any{"name": "a"}}, "initContainers": []any{map[string]any{"name": "i"}}}}}}
	out := normalizeK8s(m, "StatefulSet")
	ps := out["podSpec"].(map[string]any)
	if len(ps["allContainers"].([]any)) != 2 {
		t.Fatalf("%+v", ps)
	}
	if _, mutated := m["podSpec"]; mutated {
		t.Fatal("girdi değiştirilmemeli")
	}
	if normalizeK8s(map[string]any{"kind": "Service"}, "Service")["podSpec"] != nil {
		t.Fatal("Service'te podSpec olmamalı")
	}
}

// OZ-008
func TestOZ008_YAMLAndJSON(t *testing.T) {
	got := run(t, fixtureRoot, "kind: json\npath: ['**/tsconfig.json']\nmatchers:\n  - {type: path, path: compilerOptions.strict, equals: false}\n")
	if len(got) != 1 || !strings.HasSuffix(got[0].Location, "tsconfig.json:1") {
		t.Fatalf("%+v", got)
	}
	got = run(t, fixtureRoot, "kind: yaml\npath: ['k8s/manifests.yaml']\nmatchers:\n  - {type: path, path: kind, equals: CronJob}\n")
	if len(got) != 1 || !strings.HasSuffix(got[0].Location, "manifests.yaml#2") {
		t.Fatalf("çok dokümanlı yaml: %+v", got)
	}
	got = run(t, fixtureRoot, "kind: yaml\npath: ['k8s/notk8s.yaml']\nmatchers:\n  - {type: path, path: foo, equals: bar}\n")
	if len(got) != 1 || !strings.HasSuffix(got[0].Location, "notk8s.yaml:1") {
		t.Fatalf("tek dokümanlı yaml: %+v", got)
	}
}

// OZ-008
func TestOZ008_CompileErrors(t *testing.T) {
	m := "matchers:\n  - {type: word, words: [a]}\n"
	tests := []struct{ name, block, want string }{
		{"kind yok", m, "kind gerekli"},
		{"bilinmeyen kind", "kind: terraform\n" + m, "bilinmeyen kind"},
		{"yaml için path yok", "kind: yaml\n" + m, "path gerekli"},
		{"matchers yok", "kind: dockerfile\n", "matchers gerekli"},
		{"traversal", "kind: dockerfile\npath: ['../x']\n" + m, "'..'"},
		{"bilinmeyen alan", "kind: dockerfile\nfoo: 1\n" + m, "foo"},
		{"kötü matcher", "kind: dockerfile\nmatchers:\n  - {type: nope}\n", "type"},
		{"kötü condition", "kind: dockerfile\nmatchers-condition: x\n" + m, "matchers-condition"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := proto{}.Compile([]byte(tc.block))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("hata %v, beklenen %q", err, tc.want)
			}
		})
	}
}

// OZ-008: Root dışına çıkış ve symlink
func TestOZ008_RootEscapeAndSymlink(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "root")
	outside := filepath.Join(base, "outside")
	os.MkdirAll(root, 0o755)
	os.MkdirAll(outside, 0o755)
	df := "FROM alpine:latest\nUSER root\n"
	os.WriteFile(filepath.Join(outside, "Dockerfile"), []byte(df), 0o644)
	os.WriteFile(filepath.Join(root, "Dockerfile"), []byte(df), 0o644)
	if err := os.Symlink(outside, filepath.Join(root, "linkdir")); err != nil {
		t.Skipf("symlink: %v", err)
	}
	os.Symlink(filepath.Join(outside, "Dockerfile"), filepath.Join(root, "Dockerfile.evil"))

	if _, err := (proto{}).Compile([]byte("kind: dockerfile\npath: ['../outside/Dockerfile']\nmatchers:\n  - {type: word, words: [FROM]}\n")); err == nil {
		t.Fatal("'..' reddedilmeli")
	}
	got := run(t, root, "kind: dockerfile\nmatchers:\n  - {type: word, words: [FROM]}\n")
	if len(got) != 1 || !strings.HasSuffix(got[0].Location, "root/Dockerfile:1") {
		t.Fatalf("yalnız Root içindeki gerçek Dockerfile: %+v", got)
	}
	got = run(t, root, "kind: dockerfile\npath: ['linkdir/Dockerfile']\nmatchers:\n  - {type: word, words: [FROM]}\n")
	if len(got) != 0 {
		t.Fatalf("symlink dizin takip edilmemeli: %+v", got)
	}
}

// OZ-008
func TestOZ008_DocSplit(t *testing.T) {
	docs := splitDocs("---\na: 1\n---\n# yalnız yorum\n---\nb: 2\n...\n")
	if len(docs) != 2 || docs[0].startLine != 2 || docs[1].index != 1 || docs[1].startLine != 6 {
		t.Fatalf("%+v", docs)
	}
}

// OZ-008 K-036: Options.Ignore iac taramasında dışlanan dizinleri atlar.
func TestOZ008_IgnoreExcludes(t *testing.T) {
	root := t.TempDir()
	for _, p := range []string{"app/Dockerfile", "testdata/Dockerfile", "vendor/x/Dockerfile"} {
		full := filepath.Join(root, filepath.FromSlash(p))
		os.MkdirAll(filepath.Dir(full), 0o755)
		os.WriteFile(full, []byte("FROM alpine:3\nADD https://example.invalid/x /x\n"), 0o644)
	}
	ig, err := ignore.New([]string{"testdata/**", "vendor/**"})
	if err != nil {
		t.Fatal(err)
	}
	req, err := proto{}.Compile([]byte("kind: dockerfile\nmatchers:\n  - {type: regex, regex: ['(?m)^ADD https?://']}\n"))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	in := protocols.Input{Target: "local", Root: root, Options: protocols.Options{Ignore: ig}}
	if err := req.Execute(context.Background(), in, func(r protocols.Result) { got = append(got, r.Location) }); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || !strings.Contains(filepath.ToSlash(got[0]), "app/Dockerfile") {
		t.Fatalf("yalnız app/Dockerfile beklenirdi: %v", got)
	}
}

// K-052: stage-names ve external-from.
func TestK052_DockerfileStageNamesAndExternalFrom(t *testing.T) {
	u := dockerUnit("ARG V=1\nFROM golang:1.22 AS Build\nFROM --platform=linux/amd64 scratch AS Mid\nFROM build AS x\nFROM $BASE\nFROM ${R}/app\nFROM ubuntu\n")
	st := u.data.Structured.(map[string]any)
	names := st["stage-names"].([]any)
	if len(names) != 3 || names[0] != "build" || names[1] != "mid" || names[2] != "x" {
		t.Fatalf("stage-names %v", names)
	}
	ext := st["external-from"].([]any)
	if len(ext) != 2 {
		t.Fatalf("external-from %v", ext)
	}
	first, last := ext[0].(map[string]any), ext[1].(map[string]any)
	if first["image"] != "golang:1.22" || first["line"] != 2 || last["image"] != "ubuntu" || last["line"] != 7 {
		t.Fatalf("external-from %v", ext)
	}
	empty := dockerUnit("RUN true\n").data.Structured.(map[string]any)
	if len(empty["stage-names"].([]any)) != 0 || len(empty["external-from"].([]any)) != 0 {
		t.Fatal("boş liste olmalı")
	}
}
