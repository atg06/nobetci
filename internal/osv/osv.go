// Package osv OSV şemasındaki (https://ossf.github.io/osv-schema/) zafiyet kayıtlarını yerel bir dizinden
// yükler ve paket sürümlerini aralık/sürüm listesi kurallarıyla eşleştirir. OZ-013
//
// Dizin düzeni: <dir>/<Ekosistem>/*.json (nobetci db update bu düzeni üretir). Ağ erişimi yoktur.
package osv

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// StatusFile db update'in dizine yazdığı özet dosyasının adıdır (nokta ile başladığı için yüklenmez).
const StatusFile = ".nobetci-db.json"

// MaxRecordSize tek bir OSV kaydı için okuma üst sınırıdır.
const MaxRecordSize = 16 << 20

// SeverityEntry OSV severity[] öğesi (type: CVSS_V3 ...; score: vektör dizesi).
type SeverityEntry struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

// Package OSV affected[].package.
type Package struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Purl      string `json:"purl,omitempty"`
}

// Event aralık olayı; yalnız biri dolu olur.
type Event struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
	Limit        string `json:"limit,omitempty"`
}

// Range affected[].ranges[] öğesi.
type Range struct {
	Type   string  `json:"type"`
	Repo   string  `json:"repo,omitempty"`
	Events []Event `json:"events"`
}

// Affected OSV affected[] öğesi.
type Affected struct {
	Package           Package        `json:"package"`
	Ranges            []Range        `json:"ranges,omitempty"`
	Versions          []string       `json:"versions,omitempty"`
	EcosystemSpecific map[string]any `json:"ecosystem_specific,omitempty"`
	DatabaseSpecific  map[string]any `json:"database_specific,omitempty"`
}

// Reference OSV references[] öğesi.
type Reference struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

// Vulnerability tek bir OSV kaydıdır.
type Vulnerability struct {
	SchemaVersion    string          `json:"schema_version,omitempty"`
	ID               string          `json:"id"`
	Modified         string          `json:"modified,omitempty"`
	Published        string          `json:"published,omitempty"`
	Withdrawn        string          `json:"withdrawn,omitempty"`
	Aliases          []string        `json:"aliases,omitempty"`
	Related          []string        `json:"related,omitempty"`
	Summary          string          `json:"summary,omitempty"`
	Details          string          `json:"details,omitempty"`
	Severity         []SeverityEntry `json:"severity,omitempty"`
	Affected         []Affected      `json:"affected,omitempty"`
	References       []Reference     `json:"references,omitempty"`
	DatabaseSpecific map[string]any  `json:"database_specific,omitempty"`
}

// ParseVulnerability tek bir OSV JSON kaydını çözer.
func ParseVulnerability(data []byte) (*Vulnerability, error) {
	var v Vulnerability
	if err := json.Unmarshal(data, &v); err != nil {
		return nil, err
	}
	if strings.TrimSpace(v.ID) == "" {
		return nil, fmt.Errorf("OSV kaydında id yok")
	}
	return &v, nil
}

// CVEs takma adlar (ve kimlik) içinden CVE kimliklerini döndürür.
func (v *Vulnerability) CVEs() []string {
	var out []string
	for _, a := range append([]string{v.ID}, v.Aliases...) {
		if strings.HasPrefix(strings.ToUpper(a), "CVE-") {
			out = append(out, a)
		}
	}
	return out
}

// Match bir paket sürümünün bir kayıtla eşleşmesidir.
type Match struct {
	Vuln     *Vulnerability
	Affected *Affected
	Fixed    string // bu sürümden sonraki ilk düzeltilmiş sürüm; bilinmiyorsa boş
}

type indexKey struct{ eco, name string }

// DB bellekteki OSV veritabanıdır.
type DB struct {
	idx   map[indexKey][]*Vulnerability
	count int
	// Skipped okunamayan ya da geçersiz kayıt dosyalarının sayısı.
	Skipped int
}

// NewDB boş bir veritabanı üretir (testler ve AddVulnerability için).
func NewDB() *DB { return &DB{idx: map[indexKey][]*Vulnerability{}} }

// Len yüklenen (geri çekilmemiş) kayıt sayısıdır.
func (d *DB) Len() int { return d.count }

// normalize ekosisteme göre ad biçimi (PyPI: PEP 503, Packagist: küçük harf).
func normalize(eco, name string) string {
	switch eco {
	case "PyPI":
		return strings.Join(strings.FieldsFunc(strings.ToLower(name), func(r rune) bool { return r == '-' || r == '_' || r == '.' }), "-")
	case "Packagist":
		return strings.ToLower(name)
	}
	return name
}

// baseEcosystem "Debian:11" gibi sürüm eklerini atar.
func baseEcosystem(e string) string {
	if i := strings.IndexByte(e, ':'); i >= 0 {
		return e[:i]
	}
	return e
}

// Add kaydı dizine ekler; geri çekilmiş (withdrawn) kayıtlar yok sayılır.
func (d *DB) Add(v *Vulnerability) {
	if v == nil || v.Withdrawn != "" {
		return
	}
	seen := map[indexKey]bool{}
	for i := range v.Affected {
		p := v.Affected[i].Package
		k := indexKey{baseEcosystem(p.Ecosystem), normalize(baseEcosystem(p.Ecosystem), p.Name)}
		if k.name == "" || seen[k] {
			continue
		}
		seen[k] = true
		d.idx[k] = append(d.idx[k], v)
	}
	d.count++
}

// Load dizindeki tüm *.json kayıtlarını (alt dizinler dahil, noktayla başlayanlar hariç) yükler.
func Load(dir string) (*DB, error) {
	fi, err := os.Stat(dir)
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("%s: dizin değil", dir)
	}
	db := NewDB()
	err = filepath.WalkDir(dir, func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			if e != nil && e.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if e.IsDir() {
			if p != dir && strings.HasPrefix(e.Name(), ".") {
				return fs.SkipDir
			}
			return nil
		}
		if !e.Type().IsRegular() || !strings.HasSuffix(strings.ToLower(e.Name()), ".json") || strings.HasPrefix(e.Name(), ".") {
			return nil
		}
		info, ierr := e.Info()
		if ierr != nil || info.Size() > MaxRecordSize {
			db.Skipped++
			return nil
		}
		data, rerr := os.ReadFile(p)
		if rerr != nil {
			db.Skipped++
			return nil
		}
		v, perr := ParseVulnerability(data)
		if perr != nil {
			db.Skipped++
			return nil
		}
		db.Add(v)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return db, nil
}

// Query ekosistem/ad/sürüm için eşleşen kayıtları KİMLİĞE göre sıralı döndürür; aynı kayıt tek kez gelir.
// Sürüm ayrıştırılamıyorsa yalnız versions[] ile birebir eşleşme aranır.
func (d *DB) Query(ecosystem, name, version string) []Match {
	if d == nil {
		return nil
	}
	cands := d.idx[indexKey{ecosystem, normalize(ecosystem, name)}]
	var out []Match
	for _, v := range cands {
		for i := range v.Affected {
			a := &v.Affected[i]
			if baseEcosystem(a.Package.Ecosystem) != ecosystem || normalize(ecosystem, a.Package.Name) != normalize(ecosystem, name) {
				continue
			}
			if ok, fixed := AffectedBy(ecosystem, a, version); ok {
				out = append(out, Match{Vuln: v, Affected: a, Fixed: fixed})
				break
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Vuln.ID < out[j].Vuln.ID })
	return out
}

// AffectedBy sürüm bu affected girdisine düşüyor mu; düşüyorsa ilk düzeltilmiş sürümü de döndürür.
func AffectedBy(ecosystem string, a *Affected, version string) (bool, string) {
	for _, vs := range a.Versions {
		if vs == version {
			return true, ""
		}
		if c, err := Compare(ecosystem, "ECOSYSTEM", vs, version); err == nil && c == 0 {
			return true, ""
		}
	}
	for _, r := range a.Ranges {
		rt := strings.ToUpper(r.Type)
		if rt != "SEMVER" && rt != "ECOSYSTEM" {
			continue // GIT aralıkları sürüm eşleştirmesinde kullanılmaz
		}
		if ok, fixed := inRange(ecosystem, rt, r.Events, version); ok {
			return true, fixed
		}
	}
	return false, ""
}

type evKind int

const (
	kIntroduced evKind = iota
	kFixed
	kLast
)

type ev struct {
	kind evKind
	ver  string
}

func inRange(ecosystem, rangeType string, events []Event, version string) (bool, string) {
	var evs []ev
	for _, e := range events {
		switch {
		case e.Introduced != "":
			evs = append(evs, ev{kIntroduced, e.Introduced})
		case e.Fixed != "":
			evs = append(evs, ev{kFixed, e.Fixed})
		case e.LastAffected != "":
			evs = append(evs, ev{kLast, e.LastAffected})
		}
	}
	cmp := func(a, b string) int {
		if a == "0" {
			if b == "0" {
				return 0
			}
			return -1
		}
		if b == "0" {
			return 1
		}
		c, err := Compare(ecosystem, rangeType, a, b)
		if err != nil {
			return 2 // karşılaştırılamaz
		}
		return c
	}
	if cmp(version, "0") == 2 || (version != "0" && !parsable(ecosystem, rangeType, version)) {
		return false, ""
	}
	sort.SliceStable(evs, func(i, j int) bool {
		c := cmp(evs[i].ver, evs[j].ver)
		if c == 2 || c == 0 {
			return evs[i].kind < evs[j].kind
		}
		return c < 0
	})
	affected := false
	for _, e := range evs {
		c := cmp(version, e.ver)
		if c == 2 {
			continue
		}
		switch e.kind {
		case kIntroduced:
			if c >= 0 {
				affected = true
			}
		case kFixed:
			if c >= 0 {
				affected = false
			}
		case kLast:
			if c > 0 {
				affected = false
			}
		}
	}
	if !affected {
		return false, ""
	}
	// düzeltme: sürümden sonraki ilk olay "fixed" ise o; last_affected/introduced ise bilinmiyor
	fixed := ""
	for _, e := range evs {
		if cmp(version, e.ver) == -1 {
			if e.kind == kFixed {
				fixed = e.ver
			}
			break
		}
	}
	return true, fixed
}

func parsable(ecosystem, rangeType, v string) bool {
	_, err := Compare(ecosystem, rangeType, v, v)
	return err == nil
}

// DefaultDir varsayılan OSV dizinidir: $NOBETCI_OSV_DIR, yoksa ~/.nobetci/osv.
func DefaultDir() string {
	if d := os.Getenv("NOBETCI_OSV_DIR"); d != "" {
		return d
	}
	h, err := os.UserHomeDir()
	if err != nil {
		return filepath.Join(".nobetci", "osv")
	}
	return filepath.Join(h, ".nobetci", "osv")
}
