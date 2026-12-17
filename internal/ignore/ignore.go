// Package ignore yerel protokoller (file, secrets, iac, deps), sbom ve fim için ortak
// dışlama kurallarını uygular: Root kökündeki `.nobetciignore` dosyası ve `--exclude` desenleri. OZ-012 / K-036
//
// Söz dizimi gitignore'a benzer (olumsuzlama `!` desteklenmez):
//
//	# yorum, boş satırlar yok sayılır
//	vendor/**        glob; "/" içeren desen Root'a göre sabitlenir
//	*.log            "/" içermeyen desen her derinlikte ad üzerinde eşlenir
//	build/           sondaki "/" yalnız dizinleri eşler (altındaki her şey dışlanır)
//	**/testdata/**   "**" sıfır ya da daha çok dizindir
package ignore

import (
	"bufio"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
)

// FileName Root kökünde aranan dışlama dosyasının adıdır.
const FileName = ".nobetciignore"

type rule struct {
	segs    []string
	dirOnly bool
}

// Matcher derlenmiş dışlama kurallarıdır. nil Matcher hiçbir şeyi dışlamaz.
// Eşzamanlı kullanım güvenlidir (dışlanan yol sayacı kilitlidir).
type Matcher struct {
	rules []rule

	filePats  []string // .nobetciignore'dan gelen desenler (yorum/boşsuz)
	extraPats []string // --exclude desenleri

	mu   sync.Mutex
	hits map[string]struct{} // dışlanan benzersiz yollar (dışlanan dizin bir kez sayılır)
}

// Info dışlamanın rapora yazılan özetidir (K-061).
type Info struct {
	Patterns     []string `json:"patterns"`
	Files        int      `json:"files"`  // dışlanan benzersiz yol sayısı (dışlanan dizin kökü bir sayılır)
	Source       string   `json:"source"` // ".nobetciignore", "--exclude" ya da ".nobetciignore,--exclude"
	FilePatterns int      `json:"-"`      // .nobetciignore'dan gelen desen sayısı
}

// Info o ana dek dışlananların özetidir; kural yoksa sıfır değer döner (Patterns nil).
func (m *Matcher) Info() Info {
	if m.Empty() {
		return Info{}
	}
	m.mu.Lock()
	n := len(m.hits)
	m.mu.Unlock()
	in := Info{Files: n, FilePatterns: len(m.filePats)}
	in.Patterns = append(append([]string{}, m.filePats...), m.extraPats...)
	switch {
	case len(m.filePats) > 0 && len(m.extraPats) > 0:
		in.Source = FileName + ",--exclude"
	case len(m.filePats) > 0:
		in.Source = FileName
	default:
		in.Source = "--exclude"
	}
	return in
}

func (m *Matcher) hit(p string) {
	m.mu.Lock()
	if m.hits == nil {
		m.hits = map[string]struct{}{}
	}
	if len(m.hits) < 1<<20 {
		m.hits[p] = struct{}{}
	}
	m.mu.Unlock()
}

// patternLines yorum ve boş satırları atar.
func patternLines(lines []string) []string {
	var out []string
	for _, raw := range lines {
		line := strings.TrimSpace(strings.TrimRight(raw, "\r"))
		if line != "" && !strings.HasPrefix(line, "#") {
			out = append(out, line)
		}
	}
	return out
}

// New satırlardan Matcher üretir. Boş satır ve `#` yorumları atlanır; `!` ile başlayan ya da
// geçersiz desenler hata verir.
func New(lines []string) (*Matcher, error) {
	m := &Matcher{}
	for _, raw := range lines {
		line := strings.TrimSpace(strings.TrimRight(raw, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "!") {
			return nil, fmt.Errorf("desen %q: olumsuzlama (!) desteklenmiyor", line)
		}
		line = strings.ReplaceAll(line, "\\", "/")
		dirOnly := strings.HasSuffix(line, "/")
		line = strings.Trim(line, "/")
		anchored := strings.Contains(line, "/") || strings.HasPrefix(strings.TrimSpace(raw), "/")
		var segs []string
		for _, s := range strings.Split(line, "/") {
			if s == "" || s == "." {
				continue
			}
			if s == ".." {
				return nil, fmt.Errorf("desen %q: '..' kullanılamaz", raw)
			}
			if s != "**" {
				if _, err := path.Match(s, "x"); err != nil {
					return nil, fmt.Errorf("desen %q: geçersiz: %v", raw, err)
				}
			}
			segs = append(segs, s)
		}
		if len(segs) == 0 {
			continue
		}
		if !anchored {
			segs = append([]string{"**"}, segs...)
		}
		m.rules = append(m.rules, rule{segs: segs, dirOnly: dirOnly})
	}
	return m, nil
}

// Load root/.nobetciignore satırlarını ve extra (--exclude) desenlerini birleştirir.
// Dosya yoksa yalnız extra kullanılır; okunamayan dosya hatadır.
func Load(root string, extra []string) (*Matcher, error) { return LoadWith(root, extra, false) }

// LoadWith Load gibidir; skipFile true ise root/.nobetciignore HİÇ okunmaz (--no-ignore-file):
// güvenilmeyen depoda dosyanın bulguları gizlemesini önler. extra (--exclude) her zaman uygulanır.
func LoadWith(root string, extra []string, skipFile bool) (*Matcher, error) {
	var lines []string
	if root != "" && !skipFile {
		f, err := os.Open(filepath.Join(root, FileName))
		switch {
		case err == nil:
			defer f.Close()
			sc := bufio.NewScanner(f)
			for sc.Scan() {
				lines = append(lines, sc.Text())
			}
			if err := sc.Err(); err != nil {
				return nil, fmt.Errorf("%s: %w", FileName, err)
			}
		case !os.IsNotExist(err):
			return nil, fmt.Errorf("%s: %w", FileName, err)
		}
	}
	m, err := New(append(append([]string{}, lines...), extra...))
	if err != nil {
		return nil, fmt.Errorf("dışlama: %w", err)
	}
	m.filePats = patternLines(lines)
	m.extraPats = patternLines(extra)
	return m, nil
}

// Empty kural yoksa true.
func (m *Matcher) Empty() bool { return m == nil || len(m.rules) == 0 }

// Match Root'a göre "/" ayraçlı rel yolunun dışlanıp dışlanmadığını söyler. isDir rel'in dizin
// olduğunu bildirir. Bir üst dizin dışlanmışsa altındaki her yol da dışlanır.
func (m *Matcher) Match(rel string, isDir bool) bool {
	if m.Empty() {
		return false
	}
	rel = strings.Trim(filepath.ToSlash(rel), "/")
	if rel == "" || rel == "." {
		return false
	}
	parts := strings.Split(rel, "/")
	for i := 1; i <= len(parts); i++ {
		dir := i < len(parts) || isDir
		for _, r := range m.rules {
			if r.dirOnly && !dir {
				continue
			}
			if matchSegs(r.segs, parts[:i]) {
				m.hit(strings.Join(parts[:i], "/"))
				return true
			}
		}
	}
	return false
}

func matchSegs(pat, name []string) bool {
	if len(pat) == 0 {
		return len(name) == 0
	}
	if pat[0] == "**" {
		for len(pat) > 1 && pat[1] == "**" {
			pat = pat[1:]
		}
		if len(pat) == 1 {
			return true
		}
		for i := 0; i <= len(name); i++ {
			if matchSegs(pat[1:], name[i:]) {
				return true
			}
		}
		return false
	}
	if len(name) == 0 {
		return false
	}
	ok, err := path.Match(pat[0], name[0])
	if err != nil || !ok {
		return false
	}
	return matchSegs(pat[1:], name[1:])
}
