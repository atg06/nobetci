package lockfile

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func key(p Package) string { return p.Ecosystem + "|" + p.Name + "|" + p.Version }

func keys(ps []Package) []string {
	var k []string
	for _, p := range ps {
		k = append(k, key(p))
	}
	return k
}

func find(ps []Package, name string) *Package {
	for i := range ps {
		if ps[i].Name == name {
			return &ps[i]
		}
	}
	return nil
}

func TestOZ013_GoMod(t *testing.T) {
	src := `module example.test/app

go 1.24

require github.com/a/direct v1.2.3
require (
	github.com/b/indirect v0.4.0 // indirect
	"github.com/c/quoted" v2.0.0+incompatible
	github.com/d/replaced v1.0.0
	github.com/e/local v1.0.0
	github.com/f/versioned v1.0.0
)

replace github.com/d/replaced => github.com/d/fork v1.0.1
replace github.com/e/local => ../local
replace (
	github.com/f/versioned v1.0.0 => github.com/f/versioned v1.0.5
)
exclude github.com/x/y v1.0.0
`
	ps, err := Parse("sub/go.mod", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"Go|github.com/a/direct|v1.2.3",
		"Go|github.com/b/indirect|v0.4.0",
		"Go|github.com/c/quoted|v2.0.0+incompatible",
		"Go|github.com/d/fork|v1.0.1",
		"Go|github.com/f/versioned|v1.0.5",
	}
	if got := keys(ps); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v\nwant %v", got, want)
	}
	if p := find(ps, "github.com/a/direct"); p.Line != 5 || p.File != "sub/go.mod" || p.PURL != "pkg:golang/github.com/a/direct@v1.2.3" {
		t.Errorf("a/direct: %+v", p)
	}
	if p := find(ps, "github.com/c/quoted"); p.PURL != "pkg:golang/github.com/c/quoted@v2.0.0%2Bincompatible" {
		t.Errorf("purl: %s", p.PURL)
	}
}

func TestOZ013_PackageLockV3AndV2(t *testing.T) {
	v3 := `{
  "name": "app",
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "app", "version": "1.0.0"},
    "node_modules/left-pad": {
      "version": "1.3.0",
      "license": "MIT"
    },
    "node_modules/@scope/pkg": {
      "version": "2.0.1",
      "dev": true
    },
    "node_modules/a/node_modules/left-pad": {"version": "1.1.0"},
    "node_modules/linked": {"resolved": "packages/linked", "link": true},
    "packages/ws": {"version": "9.9.9"},
    "node_modules/alias": {"name": "real-name", "version": "3.0.0"}
  }
}`
	ps, err := Parse("package-lock.json", []byte(v3))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"npm|left-pad|1.3.0", "npm|@scope/pkg|2.0.1", "npm|left-pad|1.1.0", "npm|real-name|3.0.0",
	}
	if got := keys(ps); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v\nwant %v", got, want)
	}
	if p := find(ps, "left-pad"); p.Line != 6 || p.License != "MIT" {
		t.Errorf("left-pad: %+v", p)
	}
	if p := find(ps, "@scope/pkg"); !p.Dev || p.PURL != "pkg:npm/%40scope/pkg@2.0.1" {
		t.Errorf("@scope/pkg: %+v", p)
	}
}

func TestOZ013_PackageLockV1(t *testing.T) {
	v1 := `{
  "lockfileVersion": 1,
  "dependencies": {
    "lodash": {
      "version": "4.17.20",
      "resolved": "https://registry.example.test/lodash.tgz"
    },
    "outer": {
      "version": "1.0.0",
      "dependencies": {
        "lodash": {"version": "3.10.1"},
        "gitdep": {"version": "github:foo/bar#abc"}
      }
    }
  }
}`
	ps, err := Parse("package-lock.json", []byte(v1))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"npm|lodash|4.17.20", "npm|outer|1.0.0", "npm|lodash|3.10.1"}
	if got := keys(ps); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
	if ps[0].Line != 4 || ps[2].Line != 11 {
		t.Errorf("satırlar: %d %d", ps[0].Line, ps[2].Line)
	}
}

func TestOZ013_PackageLockBadJSON(t *testing.T) {
	if _, err := Parse("package-lock.json", []byte(`{"packages": {`)); err == nil {
		t.Fatal("bozuk JSON için hata bekleniyordu")
	}
}

func TestOZ013_YarnLock(t *testing.T) {
	v1 := `# yarn lockfile v1


"@babel/code-frame@^7.0.0", "@babel/code-frame@^7.10.4":
  version "7.12.13"
  resolved "https://registry.example.test/x.tgz#abc"

minimist@^1.2.0, minimist@^1.2.5:
  version "1.2.5"
  dependencies:
    foo "^1"
`
	ps, err := Parse("yarn.lock", []byte(v1))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"npm|@babel/code-frame|7.12.13", "npm|minimist|1.2.5"}
	if got := keys(ps); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
	if ps[0].Line != 5 || ps[1].Line != 9 {
		t.Errorf("satırlar: %d %d", ps[0].Line, ps[1].Line)
	}
	berry := `__metadata:
  version: 6

"lodash@npm:^4.17.0":
  version: 4.17.21
  resolution: "lodash@npm:4.17.21"

"app@workspace:.":
  version: 0.0.0-use.local
`
	ps, err = Parse("yarn.lock", []byte(berry))
	if err != nil {
		t.Fatal(err)
	}
	if got := keys(ps); !reflect.DeepEqual(got, []string{"npm|lodash|4.17.21"}) {
		t.Fatalf("berry: %v", got)
	}
}

func TestOZ013_Requirements(t *testing.T) {
	src := `# comment
-r other.txt
--index-url https://example.test/simple
Django==3.2.4  # inline
requests[security]==2.25.1 ; python_version >= "3"
Flask_SQLAlchemy===2.5.1 \
    --hash=sha256:abc
numpy>=1.20
pandas==1.*
Pillow==8.0.0rc1
-e git+https://example.test/x.git#egg=x
`
	ps, err := Parse("requirements.txt", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"PyPI|django|3.2.4", "PyPI|requests|2.25.1", "PyPI|flask-sqlalchemy|2.5.1", "PyPI|pillow|8.0.0rc1"}
	if got := keys(ps); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
	if ps[0].Line != 4 || ps[0].PURL != "pkg:pypi/django@3.2.4" {
		t.Errorf("%+v", ps[0])
	}
}

func TestOZ013_PoetryAndCargo(t *testing.T) {
	poetry := `[[package]]
name = "Jinja2"
version = "2.11.2"
description = "A very fast template engine."

[package.dependencies]
MarkupSafe = ">=0.23"

[[package]]
name = "markupsafe"
version = "1.1.1"

[metadata]
python-versions = "^3.8"
`
	ps, err := Parse("poetry.lock", []byte(poetry))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"PyPI|jinja2|2.11.2", "PyPI|markupsafe|1.1.1"}
	if got := keys(ps); !reflect.DeepEqual(got, want) {
		t.Fatalf("poetry got %v", got)
	}
	if ps[0].Line != 2 {
		t.Errorf("satır %d", ps[0].Line)
	}

	cargo := `version = 3

[[package]]
name = "myapp"
version = "0.1.0"
dependencies = [
 "time 0.1.43",
 "regex",
]

[[package]]
name = "time"
version = "0.1.43"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "abc"

[[package]]
name = "gitdep"
version = "0.2.0"
source = "git+https://example.test/x.git#abc"
`
	ps, err = Parse("Cargo.lock", []byte(cargo))
	if err != nil {
		t.Fatal(err)
	}
	if got := keys(ps); !reflect.DeepEqual(got, []string{"crates.io|time|0.1.43"}) {
		t.Fatalf("cargo got %v", got)
	}
	if ps[0].PURL != "pkg:cargo/time@0.1.43" || ps[0].Line != 12 {
		t.Errorf("%+v", ps[0])
	}
}

func TestOZ013_PipfileLock(t *testing.T) {
	src := `{
  "_meta": {},
  "default": {
    "Django": {"version": "==2.2.10"},
    "gitpkg": {"git": "https://example.test/x.git"}
  },
  "develop": {
    "pytest": {"version": "==6.0.0"}
  }
}`
	ps, err := Parse("Pipfile.lock", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"PyPI|django|2.2.10", "PyPI|pytest|6.0.0"}
	if got := keys(ps); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
	if ps[0].Line != 4 || !ps[1].Dev {
		t.Errorf("%+v %+v", ps[0], ps[1])
	}
}

func TestOZ013_ComposerLock(t *testing.T) {
	src := `{
  "packages": [
    {
      "name": "Vendor/Pkg",
      "version": "v1.2.3",
      "license": ["MIT", "GPL-2.0-only"]
    },
    {"name": "dev/branch", "version": "dev-master"}
  ],
  "packages-dev": [
    {"name": "phpunit/phpunit", "version": "9.5.0"}
  ]
}`
	ps, err := Parse("composer.lock", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"Packagist|vendor/pkg|1.2.3", "Packagist|phpunit/phpunit|9.5.0"}
	if got := keys(ps); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
	if ps[0].Line != 4 || ps[0].License != "MIT OR GPL-2.0-only" || !ps[1].Dev || ps[0].PURL != "pkg:composer/vendor/pkg@1.2.3" {
		t.Errorf("%+v %+v", ps[0], ps[1])
	}
}

func TestOZ013_GemfileLock(t *testing.T) {
	src := `GIT
  remote: https://example.test/x.git
  specs:
    gitgem (1.0.0)

GEM
  remote: https://rubygems.org/
  specs:
    actionpack (6.0.3.1)
      rack (~> 2.0)
    nokogiri (1.10.9-x86_64-linux)
    rack (2.2.3)

PLATFORMS
  ruby

DEPENDENCIES
  actionpack
`
	ps, err := Parse("Gemfile.lock", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"RubyGems|actionpack|6.0.3.1", "RubyGems|nokogiri|1.10.9", "RubyGems|rack|2.2.3"}
	if got := keys(ps); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
	if ps[0].Line != 9 || ps[0].PURL != "pkg:gem/actionpack@6.0.3.1" {
		t.Errorf("%+v", ps[0])
	}
}

func TestOZ013_DedupeAndUnknown(t *testing.T) {
	src := "a==1.0\na==1.0\nb==2\n"
	ps, _ := Parse("requirements.txt", []byte(src))
	if len(ps) != 2 {
		t.Fatalf("yineleme elenmedi: %v", keys(ps))
	}
	if _, err := Parse("README.md", []byte("x")); err == nil {
		t.Fatal("bilinmeyen dosya için hata bekleniyordu")
	}
}

func TestOZ013_PURLEscaping(t *testing.T) {
	cases := map[string]string{
		PURL(NPM, "@a/b", "1.0.0-beta.1+x"):  "pkg:npm/%40a/b@1.0.0-beta.1%2Bx",
		PURL(Go, "github.com/x/y", "v1.0.0"): "pkg:golang/github.com/x/y@v1.0.0",
		PURL(RubyGems, "rack", ""):           "pkg:gem/rack",
	}
	for got, want := range cases {
		if got != want {
			t.Errorf("got %s want %s", got, want)
		}
	}
}

func TestOZ013_CollectWalksRootSkipsNodeModules(t *testing.T) {
	root := t.TempDir()
	write := func(rel, body string) {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("requirements.txt", "flask==1.0\n")
	write("svc/go.mod", "module x\nrequire github.com/a/b v1.0.0\n")
	write("node_modules/dep/package-lock.json", `{"dependencies":{"zzz":{"version":"1.0.0"}}}`)
	write("bad/package-lock.json", `{not json`)
	pkgs, warns, err := Collect(context.Background(), root, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"PyPI|flask|1.0", "Go|github.com/a/b|v1.0.0"}
	got := keys(pkgs)
	if len(got) != 2 {
		t.Fatalf("got %v want %v", got, want)
	}
	if len(warns) != 1 {
		t.Fatalf("uyarı sayısı %d", len(warns))
	}
	if p := find(pkgs, "github.com/a/b"); p.File != "svc/go.mod" || p.Line != 2 {
		t.Errorf("%+v", p)
	}
}
