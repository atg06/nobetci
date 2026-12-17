// Package deps `deps` protokolünü uygular: kilit dosyalarındaki bağımlılıkları çevrimdışı OSV
// veritabanına karşı denetler (SCA). OZ-013
//
// Blok şeması:
//
//	deps:
//	  - ecosystems: [npm, PyPI]     # ops.; vars. tümü (Go, npm, PyPI, crates.io, Packagist, RubyGems)
//	    path: ["**/package-lock.json"] # ops. glob; vars. bilinen tüm kilit dosyası adları
//	    min-severity: medium        # ops.; bu dereceden düşük bulgular atlanır
//	    ignore-ids: [GHSA-xxxx]     # ops.; OSV kimliği ya da takma ad (CVE) ile bastırma
//	    db: /yol/osv                # ops.; OSV dizini (vars. SetDBDir / $NOBETCI_OSV_DIR / ~/.nobetci/osv)
//
// Her (zafiyet, paket@sürüm, kilit dosyası) için ayrı Result üretilir. Veritabanı yoksa ve kilit dosyası
// bulunmuşsa tarama sessizce geçmez: `nobetci db update` önerisiyle hata döner.
package deps

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/atg06/nobetci/internal/osv"
	"github.com/atg06/nobetci/internal/protocols"
	"github.com/atg06/nobetci/internal/protocols/file"
	"github.com/atg06/nobetci/internal/sbom/lockfile"
	"github.com/atg06/nobetci/internal/template"
	"github.com/goccy/go-yaml"
)

// TemplateID bulguların şablon kimliğidir (templates/deps/deps-known-vulnerable-dependency.yaml).
// Derece paket başına değiştiği için Result.TemplateID açıkça doldurulur.
const TemplateID = "deps-known-vulnerable-dependency"

func init() { protocols.Register(proto{}) }

// ErrNoDB kilit dosyası bulunduğu halde OSV veritabanı yok/okunamıyor/boş olduğunda döner (K-034).
// CLI yalnız bu hatayı ölümcül sayar (`--allow-missing-db` ile uyarıya düşer); diğer hatalar etkilenmez.
var ErrNoDB = errors.New("OSV veritabanı yok ya da boş")

// ErrUnparsed okunamayan kilit dosyası ya da ayrıştırılamayan sürüm bulunduğunu bildirir. Sonuç (Result)
// üretilmez; engine bunu hata özetine yazar ve geçerli kilit dosyaları yine taranır. OZ-013
var ErrUnparsed = errors.New("kilit dosyası/sürüm ayrıştırılamadı")

var (
	dirMu     sync.Mutex
	dbDirFlag string
	cache     = map[string]*osv.DB{}
)

// SetDBDir --db bayrağı gibi bir kaynaktan varsayılan OSV dizinini ayarlar (boş = $NOBETCI_OSV_DIR / ~/.nobetci/osv).
func SetDBDir(dir string) {
	dirMu.Lock()
	dbDirFlag = dir
	dirMu.Unlock()
}

func resolveDir(blockDB string) string {
	if blockDB != "" {
		return blockDB
	}
	dirMu.Lock()
	d := dbDirFlag
	dirMu.Unlock()
	if d != "" {
		return d
	}
	return osv.DefaultDir()
}

func loadDB(dir string) (*osv.DB, error) {
	dirMu.Lock()
	defer dirMu.Unlock()
	if db, ok := cache[dir]; ok {
		return db, nil
	}
	db, err := osv.Load(dir)
	if err != nil {
		return nil, err
	}
	cache[dir] = db
	return db, nil
}

// ResetCache yüklenen veritabanı önbelleğini boşaltır (testler ve db update sonrası).
func ResetCache() {
	dirMu.Lock()
	cache = map[string]*osv.DB{}
	dirMu.Unlock()
}

type proto struct{}

func (proto) Name() string { return "deps" }

// TargetKind K-021: yerel hedeflere uygulanır.
func (proto) TargetKind() protocols.Kind { return protocols.KindLocal }

type block struct {
	Ecosystems  []string `yaml:"ecosystems"`
	Path        []string `yaml:"path"`
	Paths       []string `yaml:"paths"`
	MinSeverity string   `yaml:"min-severity"`
	IgnoreIDs   []string `yaml:"ignore-ids"`
	DB          string   `yaml:"db"`
}

type request struct {
	ecos   map[string]bool
	paths  []string
	min    template.Severity
	ignore map[string]bool
	db     string
}

func canonicalEcosystem(s string) (string, bool) {
	t := strings.ToLower(strings.TrimSpace(s))
	switch t {
	case "go", "golang":
		return lockfile.Go, true
	case "npm":
		return lockfile.NPM, true
	case "pypi", "pip":
		return lockfile.PyPI, true
	case "crates.io", "cargo", "crates":
		return lockfile.Crates, true
	case "packagist", "composer":
		return lockfile.Packagist, true
	case "rubygems", "gem", "gems":
		return lockfile.RubyGems, true
	}
	return "", false
}

func (proto) Compile(raw []byte) (protocols.Request, error) {
	var b block
	if err := yaml.UnmarshalWithOptions(raw, &b, yaml.Strict()); err != nil {
		return nil, fmt.Errorf("deps bloğu: %v", err)
	}
	r := &request{ignore: map[string]bool{}, db: b.DB}
	if len(b.Ecosystems) > 0 {
		r.ecos = map[string]bool{}
		for _, e := range b.Ecosystems {
			c, ok := canonicalEcosystem(e)
			if !ok {
				return nil, fmt.Errorf("deps bloğu: bilinmeyen ecosystem %q (%s)", e, strings.Join(lockfile.Ecosystems, ", "))
			}
			r.ecos[c] = true
		}
	}
	r.paths = append(append(r.paths, b.Path...), b.Paths...)
	for _, p := range r.paths {
		if err := file.ValidatePattern(p); err != nil {
			return nil, fmt.Errorf("deps bloğu: %v", err)
		}
	}
	if b.MinSeverity != "" {
		s, err := template.ParseSeverity(b.MinSeverity)
		if err != nil {
			return nil, fmt.Errorf("deps bloğu: min-severity: %v", err)
		}
		r.min = s
	}
	for _, id := range b.IgnoreIDs {
		id = strings.ToUpper(strings.TrimSpace(id))
		if id == "" {
			return nil, fmt.Errorf("deps bloğu: ignore-ids boş öğe içeriyor")
		}
		r.ignore[id] = true
	}
	return r, nil
}

func (r *request) ignored(v *osv.Vulnerability) bool {
	if len(r.ignore) == 0 {
		return false
	}
	if r.ignore[strings.ToUpper(v.ID)] {
		return true
	}
	for _, a := range v.Aliases {
		if r.ignore[strings.ToUpper(a)] {
			return true
		}
	}
	return false
}

func (r *request) Execute(ctx context.Context, in protocols.Input, emit func(protocols.Result)) error {
	root := in.RootOrDefault()
	pkgs, warns, err := lockfile.CollectIgnore(ctx, root, r.paths, in.Options.Ignore)
	if err != nil {
		return err
	}
	var problems []string
	for _, w := range warns {
		problems = append(problems, "okunamayan kilit dosyası: "+oneLine(w.Error(), 160))
	}
	var work []lockfile.Package
	seenBad := map[string]bool{}
	for _, p := range pkgs {
		if r.ecos != nil && !r.ecos[p.Ecosystem] {
			continue
		}
		work = append(work, p)
		if _, perr := osv.Compare(p.Ecosystem, "ECOSYSTEM", p.Version, p.Version); perr != nil {
			if k := p.File + "|" + p.Name + "@" + p.Version; !seenBad[k] {
				seenBad[k] = true
				problems = append(problems, fmt.Sprintf("ayrıştırılamayan sürüm: %s@%q (%s)", p.Name, p.Version, p.File))
			}
		}
	}
	unparsed := unparsedError(problems)
	if len(work) == 0 {
		return unparsed
	}
	dir := resolveDir(r.db)
	db, err := loadDB(dir)
	if err != nil {
		return errors.Join(fmt.Errorf("%w (%s): %v; `nobetci db update` ile indirin", ErrNoDB, dir, err), unparsed)
	}
	if db.Len() == 0 {
		return errors.Join(fmt.Errorf("%w (%s); `nobetci db update` ile indirin", ErrNoDB, dir), unparsed)
	}
	for _, p := range work {
		if err := ctx.Err(); err != nil {
			return err
		}
		for _, m := range db.Query(p.Ecosystem, p.Name, p.Version) {
			if r.ignored(m.Vuln) {
				continue
			}
			sev := m.Vuln.SeverityOf(m.Affected)
			tsev := template.Severity(sev.Level)
			if !tsev.AtLeast(r.min) {
				continue
			}
			emit(buildResult(in, root, p, m, sev, tsev))
		}
	}
	return unparsed
}

// unparsedError sorunları tek hatada özetler (en çok 5 örnek); sorun yoksa nil.
func unparsedError(problems []string) error {
	if len(problems) == 0 {
		return nil
	}
	sort.Strings(problems)
	shown := problems
	more := ""
	if len(shown) > 5 {
		more = fmt.Sprintf(" (+%d daha)", len(shown)-5)
		shown = shown[:5]
	}
	return fmt.Errorf("%w: %d sorun: %s%s", ErrUnparsed, len(problems), strings.Join(shown, "; "), more)
}

func buildResult(in protocols.Input, root string, p lockfile.Package, m osv.Match, sev osv.SeverityInfo, tsev template.Severity) protocols.Result {
	loc := filepath.ToSlash(filepath.Join(root, filepath.FromSlash(p.File)))
	if p.Line > 0 {
		loc = fmt.Sprintf("%s:%d", loc, p.Line)
	}
	aliases := append([]string(nil), m.Vuln.Aliases...)
	sort.Strings(aliases)
	meta := map[string]string{
		"vuln_id":   m.Vuln.ID,
		"aliases":   strings.Join(aliases, ","),
		"fixed":     m.Fixed,
		"summary":   oneLine(m.Vuln.Summary, 300),
		"cvss":      sev.CVSS,
		"ecosystem": p.Ecosystem,
		"package":   p.Name,
		"version":   p.Version,
		"purl":      p.PURL,
	}
	if sev.Score > 0 {
		meta["cvss_score"] = fmt.Sprintf("%.1f", sev.Score)
	}
	for k, v := range meta {
		if v == "" {
			delete(meta, k)
		}
	}
	return protocols.Result{
		TemplateID: TemplateID,
		Severity:   tsev,
		Name:       fmt.Sprintf("Known vulnerable dependency: %s in %s", m.Vuln.ID, p.Name),
		Target:     in.Target,
		Location:   loc,
		Evidence:   p.Name + "@" + p.Version,
		Meta:       meta,
	}
}

func oneLine(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	return file.Clip(s, n)
}
