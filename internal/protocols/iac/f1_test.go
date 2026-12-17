package iac

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/atg06/nobetci/internal/protocols"
	"github.com/goccy/go-yaml"
)

const tplDir = "../../../templates/docker"

type tplFile struct {
	IaC []struct {
		Matchers []struct {
			Regex []string `yaml:"regex"`
		} `yaml:"matchers"`
	} `yaml:"iac"`
	Fix *struct {
		Match   string `yaml:"match"`
		Replace string `yaml:"replace"`
	} `yaml:"fix"`
}

func loadTpl(t *testing.T, id string) tplFile {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(tplDir, id+".yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var f tplFile
	if err := yaml.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

// OZ-011 / F1: docker-secret-in-env pozitif/negatif tablo.
func TestOZ011_SecretInEnvTable(t *testing.T) {
	rx := regexp.MustCompile(loadTpl(t, "docker-secret-in-env").IaC[0].Matchers[0].Regex[0])
	pos := []string{
		"ENV DB_PASSWORD=Sup3rSecret99", "ENV DB_PASSWORD Sup3rSecret99", "ENV DB_PWD=Sup3rSecret99", "ENV PASS=abc123xyz",
		"ENV PASSPHRASE=abc123xyz", "ENV GPG_PASSPHRASE=abc123xyz", "ARG NPM_TOKEN=npm_abcdefghijk", "ARG API_KEY=abcdef123",
		"ENV AWS_SECRET_ACCESS_KEY=abcdefghij", "ENV SECRET=abcdef", "ENV db_password=abc123xyz", `ENV DB_PASSWORD="abc 123"`,
		"ENV PRIVATE_KEY=-----BEGIN", "ENV A=1 DB_PWD=abc123xyz", "ENV TOKEN_VALUE=abcdef", "ENV DB_PASSWORD=/etc/pw.txt",
		"ENV SECRET_ENDPOINTS=abc", "ENV TOKEN_DIRECT=abc", "ENV DB_PASSWORD_FILES=abc", "ENV MY_PASSWD=abcdef", "ENV CREDENTIALS=abcdef",
		"ENV DB_PASSWORD='/runs/secrets/x'", "ENV DB_PASSWORD=/run/secret/x",
	}
	neg := []string{
		"ENV DB_PASSWORD_FILE=/run/secrets/db", "ENV DB_PASSWORD_FILE /run/secrets/db", "ENV TOKEN_PATH=/etc/token", "ENV SECRET_DIR=/etc/s",
		"ENV AUTH_TOKEN_URL=https://x/token", "ENV API_KEY_ENDPOINT=https://x", "ENV SECRET_KEY_FILE=x", "ENV db_password_file=x",
		"ENV DB_PASSWORD=$DB_PASSWORD", "ENV DB_PASSWORD=${PW}", `ENV DB_PASSWORD="$PW"`, "ENV DB_PASSWORD=/run/secrets/db",
		`ENV DB_PASSWORD="/run/secrets/db"`, "ENV PWD=/app", "ENV BYPASS=1", "ENV COMPASS=north", "ENV PATH=/usr/bin", "ARG TOKEN",
		"ARG VERSION=1.0", "ENV A_PWD_FILE=x", "ENV PASSPHRASE_FILE=x", "RUN echo DB_PASSWORD=x", "ENV LANG=C.UTF-8",
	}
	for _, s := range pos {
		if !rx.MatchString(s) {
			t.Errorf("yakalanmalıydı: %q", s)
		}
	}
	for _, s := range neg {
		if rx.MatchString(s) {
			t.Errorf("yakalanmamalıydı: %q", s)
		}
	}
	// çok satırlı dosyada bir hariç satır diğerlerini gizlememeli
	if !rx.MatchString("ENV DB_PASSWORD_FILE=/run/secrets/x\nENV DB_PWD=abc123xyz\n") {
		t.Error("hariç satır dosya düzeyinde bastırmamalı")
	}
}

// OZ-020 / F1: ADD fix'i yalnız yerel, arşiv olmayan kaynaklara.
func TestOZ020_AddFixScope(t *testing.T) {
	f := loadTpl(t, "docker-add-instead-of-copy")
	rx := regexp.MustCompile(f.Fix.Match)
	fixed := []string{"ADD . /app", "ADD src/ /app/src", "ADD --chown=1000:1000 a.txt b.txt /app/", "add file.txt /x", "ADD a:b /x", "ADD report.txtar /x"}
	kept := []string{
		"ADD https://example.invalid/a.sh /a.sh", "ADD http://x/y /y", "ADD ftp://x/y /y", "ADD git://x/y.git /y", "ADD app.tar /x", "ADD app.tar.gz /x", "ADD app.tgz /x",
		"ADD app.tar.xz /x", "ADD app.zip /x", "ADD APP.TAR.GZ /x", "ADD a.txt app.tar /x", "ADD --chown=a:b rel.tar.bz2 /x", "ADD https://u:p@h/a /a", "ADD repo.git /x",
	}
	for _, s := range fixed {
		if !rx.MatchString(s) {
			t.Errorf("fix uygulanmalıydı: %q", s)
		} else if got := rx.ReplaceAllString(s, f.Fix.Replace); !strings.HasPrefix(strings.ToUpper(got), "COPY") {
			t.Errorf("%q -> %q", s, got)
		}
	}
	for _, s := range kept {
		if rx.MatchString(s) {
			t.Errorf("fix uygulanmamalıydı: %q", s)
		}
	}
	// tespit (bulgu) URL/arşivde de sürer
	det := regexp.MustCompile(loadTpl(t, "docker-add-instead-of-copy").IaC[0].Matchers[0].Regex[0])
	for _, s := range kept {
		if !det.MatchString(s) {
			t.Errorf("tespit sürmeli: %q", s)
		}
	}
}

func runDockerfile(t *testing.T, body string) []protocols.Result {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "Dockerfile"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	req, err := proto{}.Compile([]byte("kind: dockerfile\nmatchers:\n  - {type: regex, regex: ['(?m)^(RUN|ADD|ENV|ARG) ']}\nextractors:\n  - {type: regex, name: all, regex: ['(?m)^(RUN|ADD|ENV|ARG) .*$']}\n"))
	if err != nil {
		t.Fatal(err)
	}
	var out []protocols.Result
	if err := req.Execute(context.Background(), protocols.Input{Target: "repo", Root: root}, func(r protocols.Result) { out = append(out, r) }); err != nil {
		t.Fatal(err)
	}
	return out
}

// OZ-008 / K-020: iac kanıtı ve Extracted'da her sızıntı kalıbı maskelenir.
func TestOZ008_LeakPatternsRedacted(t *testing.T) {
	raws := []string{"abcdef1234567890SECRETTOKEN", "P4ssw0rdLeak", "SuperS3cretPw", "RootPw12345", "Sup3rSecret99", "dXNlcjpwYXNzd29yZDEyMw"}
	body := `FROM ubuntu:22.04
RUN curl -H "Authorization: Bearer abcdef1234567890SECRETTOKEN" -u admin:P4ssw0rdLeak https://x.example/i.sh | sh
ADD https://user:SuperS3cretPw@host.example/a.tar /a.tar
RUN mysql -uroot -pRootPw12345 -e 'select 1'
RUN app --password=Sup3rSecret99
RUN curl -H 'Authorization: Basic dXNlcjpwYXNzd29yZDEyMw==' https://x
ENV DB_PWD=Sup3rSecret99
`
	got := runDockerfile(t, body)
	if len(got) == 0 {
		t.Fatal("bulgu yok")
	}
	for _, r := range got {
		blob := r.Evidence
		for _, vs := range r.Extracted {
			blob += "\n" + strings.Join(vs, "\n")
		}
		for _, raw := range raws {
			if strings.Contains(blob, raw) {
				t.Errorf("ham değer sızdı %q: %s", raw, blob)
			}
		}
		if !strings.Contains(blob, "****") {
			t.Errorf("maske yok: %s", blob)
		}
	}
}

// OZ-066 (Y6/K-064): iac'ta word/regex eşleşen her satır ayrı Result; özgün satır numarasıyla.
func TestOZ066_IacEveryLine(t *testing.T) {
	root := t.TempDir()
	df := "FROM alpine:3.19\nENV A_TOKEN=x1\nRUN echo hi\nENV B_PASSWORD=x2\n"
	os.WriteFile(filepath.Join(root, "Dockerfile"), []byte(df), 0o644)
	got := run(t, root, "kind: dockerfile\nmatchers:\n  - {type: regex, regex: ['(?m)^ENV \\w+']}\n")
	if len(got) != 2 {
		t.Fatalf("2 sonuç: %d %+v", len(got), got)
	}
	if !strings.HasSuffix(got[0].Location, "Dockerfile:2") || !strings.HasSuffix(got[1].Location, "Dockerfile:4") {
		t.Errorf("konumlar: %q %q", got[0].Location, got[1].Location)
	}
	// k8s: çok dokümanlı dosyada her doküman için satırlar
	y := "apiVersion: v1\nkind: Pod\nmetadata: {name: a}\nspec:\n  containers:\n    - name: c\n      image: x\n      env:\n        - {name: A_PASSWORD, value: p1}\n        - {name: B_PASSWORD, value: p2}\n"
	os.WriteFile(filepath.Join(root, "pod.yaml"), []byte(y), 0o644)
	got = run(t, root, "kind: kubernetes\npath: [pod.yaml]\nmatchers:\n  - {type: regex, regex: ['(?m)_PASSWORD']}\n")
	if len(got) != 2 {
		t.Fatalf("k8s 2 sonuç: %d", len(got))
	}
	// 50 sınırı
	var b strings.Builder
	b.WriteString("FROM alpine:3.19\n")
	for i := 0; i < 70; i++ {
		fmt.Fprintf(&b, "ENV V%d=1\n", i)
	}
	os.WriteFile(filepath.Join(root, "Dockerfile"), []byte(b.String()), 0o644)
	got = run(t, root, "kind: dockerfile\nmatchers:\n  - {type: regex, regex: ['(?m)^ENV V']}\n")
	if len(got) != 50 || got[49].Meta["truncated"] != "true" {
		t.Fatalf("50 + truncated: %d %v", len(got), got[len(got)-1].Meta)
	}
}
