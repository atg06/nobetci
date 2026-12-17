// Package lockfile bağımlılık kilit dosyalarını (go.mod, package-lock.json, ...) ayrıştırır. OZ-013/OZ-014
//
// Her paket OSV ekosistem adıyla (Go, npm, PyPI, crates.io, Packagist, RubyGems), sürümüyle,
// package-url (purl) değeriyle ve kaynak dosya:satır bilgisiyle döner.
package lockfile

import (
	"context"
	"fmt"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/atg06/nobetci/internal/ignore"
	"github.com/atg06/nobetci/internal/protocols/file"
)

// OSV ekosistem adları.
const (
	Go        = "Go"
	NPM       = "npm"
	PyPI      = "PyPI"
	Crates    = "crates.io"
	Packagist = "Packagist"
	RubyGems  = "RubyGems"
)

// Ecosystems desteklenen OSV ekosistemleridir (sıralı).
var Ecosystems = []string{Crates, Go, NPM, Packagist, PyPI, RubyGems}

// MaxFileSize bir kilit dosyası için okuma üst sınırıdır.
const MaxFileSize int64 = 64 << 20

// Package tek bir bağımlılık kaydıdır.
type Package struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	PURL      string `json:"purl"`
	File      string `json:"file"` // kök dizine göre "/" ayraçlı yol (Parse çağrısında verilen ad)
	Line      int    `json:"line"` // 1 tabanlı; 0 = bilinmiyor
	Dev       bool   `json:"dev,omitempty"`
	License   string `json:"license,omitempty"` // SPDX ifadesi ya da ad; kilit dosyası taşıyorsa
}

// Location "dosya:satır" döndürür.
func (p Package) Location() string {
	if p.Line > 0 {
		return fmt.Sprintf("%s:%d", p.File, p.Line)
	}
	return p.File
}

type parser func(rel string, data []byte) ([]Package, error)

var parsers = map[string]parser{
	"go.mod":              parseGoMod,
	"package-lock.json":   parsePackageLock,
	"npm-shrinkwrap.json": parsePackageLock,
	"yarn.lock":           parseYarnLock,
	"requirements.txt":    parseRequirements,
	"poetry.lock":         parsePoetryLock,
	"pipfile.lock":        parsePipfileLock,
	"cargo.lock":          parseCargoLock,
	"composer.lock":       parseComposerLock,
	"gemfile.lock":        parseGemfileLock,
}

// KnownFiles bilinen kilit dosyası adlarını (tam harf) döndürür.
func KnownFiles() []string {
	return []string{"go.mod", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "requirements.txt",
		"poetry.lock", "Pipfile.lock", "Cargo.lock", "composer.lock", "Gemfile.lock"}
}

// DefaultGlobs bilinen kilit dosyalarını her dizinde arayan desenlerdir.
func DefaultGlobs() []string {
	var g []string
	for _, n := range KnownFiles() {
		g = append(g, "**/"+n)
	}
	return g
}

// IsLockfile base adı bilinen bir kilit dosyasıysa true döner.
func IsLockfile(base string) bool {
	_, ok := parsers[strings.ToLower(base)]
	return ok
}

// Parse rel yolundaki dosyanın içeriğini ayrıştırır; ayrıştırıcı dosya adından seçilir.
func Parse(rel string, data []byte) ([]Package, error) {
	p, ok := parsers[strings.ToLower(path.Base(filepath.ToSlash(rel)))]
	if !ok {
		return nil, fmt.Errorf("%s: desteklenmeyen kilit dosyası", rel)
	}
	pkgs, err := p(filepath.ToSlash(rel), data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", rel, err)
	}
	return dedupe(pkgs), nil
}

// dedupe aynı (ad, sürüm) çiftini ilk satırıyla tek kayda indirir; sıra korunur.
func dedupe(in []Package) []Package {
	seen := map[string]bool{}
	out := in[:0:0]
	for _, p := range in {
		k := p.Ecosystem + "\x00" + p.Name + "\x00" + p.Version
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, p)
	}
	return out
}

// Collect root altında globs'a uyan kilit dosyalarını bulur ve ayrıştırır. Ayrıştırılamayan dosyalar
// warnings'e düşer (tarama durmaz). Paketler dosya, sonra dosya içi sıraya göre döner.
func Collect(ctx context.Context, root string, globs []string) (pkgs []Package, warnings []error, err error) {
	return CollectIgnore(ctx, root, globs, nil)
}

// CollectIgnore Collect gibidir; ig ile dışlanan yollardaki kilit dosyaları atlanır (ig nil olabilir).
func CollectIgnore(ctx context.Context, root string, globs []string, ig *ignore.Matcher) (pkgs []Package, warnings []error, err error) {
	if len(globs) == 0 {
		globs = DefaultGlobs()
	}
	err = file.WalkIgnore(ctx, root, globs, ig, func(e file.Entry) error {
		if !IsLockfile(path.Base(e.Rel)) {
			return nil
		}
		text, ok := file.ReadText(e, MaxFileSize)
		if !ok {
			return nil
		}
		ps, perr := Parse(e.Rel, []byte(text))
		if perr != nil {
			warnings = append(warnings, perr)
			return nil
		}
		pkgs = append(pkgs, ps...)
		return nil
	})
	return pkgs, warnings, err
}

// NormalizePyPI PEP 503 ad normalleştirmesi: küçük harf, [-_.]+ -> "-".
var pypiSep = regexp.MustCompile(`[-_.]+`)

// NormalizePyPI PyPI paket adını normalleştirir.
func NormalizePyPI(name string) string {
	return pypiSep.ReplaceAllString(strings.ToLower(strings.TrimSpace(name)), "-")
}

// NormalizeName ekosisteme göre paket adını OSV/karşılaştırma biçimine getirir.
func NormalizeName(ecosystem, name string) string {
	switch ecosystem {
	case PyPI:
		return NormalizePyPI(name)
	case Packagist:
		return strings.ToLower(name)
	}
	return name
}

func pctEscape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_' || c == '~' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func pctPath(s string) string {
	parts := strings.Split(s, "/")
	for i, p := range parts {
		parts[i] = pctEscape(p)
	}
	return strings.Join(parts, "/")
}

// PURL package-url (https://github.com/package-url/purl-spec) dizesi üretir.
func PURL(ecosystem, name, version string) string {
	typ := ""
	switch ecosystem {
	case Go:
		typ = "golang"
	case NPM:
		typ = "npm"
	case PyPI:
		typ = "pypi"
	case Crates:
		typ = "cargo"
	case Packagist:
		typ = "composer"
	case RubyGems:
		typ = "gem"
	default:
		typ = "generic"
	}
	s := "pkg:" + typ + "/" + pctPath(name)
	if version != "" {
		s += "@" + pctEscape(version)
	}
	return s
}

func newPkg(eco, name, version, file string, line int, dev bool) Package {
	return Package{Ecosystem: eco, Name: name, Version: version, PURL: PURL(eco, name, version), File: file, Line: line, Dev: dev}
}

// SortPackages ada/sürüme göre sıralar (SBOM çıktısı deterministik olsun).
func SortPackages(ps []Package) {
	sort.SliceStable(ps, func(i, j int) bool {
		a, b := ps[i], ps[j]
		if a.Ecosystem != b.Ecosystem {
			return a.Ecosystem < b.Ecosystem
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.Version < b.Version
	})
}
