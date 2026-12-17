package file

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/atg06/nobetci/internal/ignore"
)

// DefaultMaxSize blok max-size vermezse kullanılan üst sınırdır (1 MiB). OZ-004
const DefaultMaxSize int64 = 1 << 20

// Entry glob ile bulunan normal (symlink olmayan) bir dosyadır.
type Entry struct {
	Rel  string      // Root'a göre, "/" ayraçlı yol
	Abs  string      // gerçek dosya sistemi yolu
	Mode fs.FileMode // Lstat kipi
	Size int64
}

// ValidatePattern glob desenini doğrular: boş olamaz, ".." içeremez.
func ValidatePattern(p string) error {
	if strings.TrimSpace(p) == "" {
		return fmt.Errorf("boş path deseni")
	}
	p = strings.ReplaceAll(p, "\\", "/")
	for _, s := range strings.Split(p, "/") {
		if s == ".." {
			return fmt.Errorf("path %q: '..' kullanılamaz (Root dışına çıkış engellenir)", p)
		}
	}
	for _, s := range splitPattern(p) {
		if _, err := path.Match(s, "x"); err != nil {
			return fmt.Errorf("path %q: geçersiz desen: %v", p, err)
		}
	}
	return nil
}

func splitPattern(p string) []string {
	p = strings.ReplaceAll(p, "\\", "/")
	var out []string
	for _, s := range strings.Split(p, "/") {
		if s == "" || s == "." {
			continue
		}
		out = append(out, s)
	}
	return out
}

func hasMeta(s string) bool { return strings.ContainsAny(s, "*?[") }

// MatchGlob desen segmentlerini ad segmentlerine karşı eşler; "**" sıfır ya da daha çok segmenttir.
func MatchGlob(pat, name []string) bool {
	if len(pat) == 0 {
		return len(name) == 0
	}
	if pat[0] == "**" {
		for len(pat) > 1 && pat[1] == "**" {
			pat = pat[1:]
		}
		for i := 0; i <= len(name); i++ {
			if MatchGlob(pat[1:], name[i:]) {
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
	return MatchGlob(pat[1:], name[1:])
}

// skipDir yürüyüşte atlanan dizin adlarıdır.
func skipDir(name string) bool { return name == ".git" || name == "node_modules" }

// resolveNoSymlink root altındaki rel segmentlerini tek tek Lstat ile çözer; symlink görürse ok=false.
func resolveNoSymlink(rootAbs string, segs []string) (string, fs.FileInfo, bool) {
	cur := rootAbs
	var info fs.FileInfo
	for _, s := range segs {
		cur = filepath.Join(cur, s)
		fi, err := os.Lstat(cur)
		if err != nil || fi.Mode()&fs.ModeSymlink != 0 {
			return "", nil, false
		}
		info = fi
	}
	return cur, info, true
}

// Walk desenlere uyan normal dosyaları (sıralı, tekrarsız) ziyaret eder. Symlink'ler takip edilmez,
// Root dışına çıkılmaz. Dizin okuma hataları sessizce atlanır.
func Walk(ctx context.Context, root string, patterns []string, fn func(Entry) error) error {
	return WalkIgnore(ctx, root, patterns, nil, fn)
}

// WalkIgnore Walk gibidir; ig ile dışlanan dosya ve dizinler (örn. .nobetciignore) hiç ziyaret edilmez. ig nil olabilir.
func WalkIgnore(ctx context.Context, root string, patterns []string, ig *ignore.Matcher, fn func(Entry) error) error {
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return err
	}
	found := map[string]Entry{}
	for _, p := range patterns {
		if err := ValidatePattern(p); err != nil {
			return err
		}
		segs := splitPattern(p)
		if len(segs) == 0 {
			continue
		}
		static := 0
		for static < len(segs) && !hasMeta(segs[static]) {
			static++
		}
		if static == len(segs) { // düz yol
			abs, fi, ok := resolveNoSymlink(rootAbs, segs)
			if ok && fi.Mode().IsRegular() && !ig.Match(strings.Join(segs, "/"), false) {
				found[strings.Join(segs, "/")] = Entry{Rel: strings.Join(segs, "/"), Abs: abs, Mode: fi.Mode(), Size: fi.Size()}
			}
			continue
		}
		startAbs, fi, ok := rootAbs, fs.FileInfo(nil), true
		if static > 0 {
			startAbs, fi, ok = resolveNoSymlink(rootAbs, segs[:static])
			if !ok || !fi.IsDir() {
				continue
			}
		}
		unlimited := false
		for _, s := range segs {
			if s == "**" {
				unlimited = true
			}
		}
		maxDepth := len(segs) - static
		werr := filepath.WalkDir(startAbs, func(p string, d fs.DirEntry, err error) error {
			if cerr := ctx.Err(); cerr != nil {
				return cerr
			}
			if err != nil {
				if d != nil && d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			if p == startAbs {
				return nil
			}
			if d.Type()&fs.ModeSymlink != 0 {
				return nil
			}
			rel, rerr := filepath.Rel(rootAbs, p)
			if rerr != nil {
				return nil
			}
			parts := strings.Split(filepath.ToSlash(rel), "/")
			if d.IsDir() {
				if skipDir(d.Name()) || ig.Match(strings.Join(parts, "/"), true) {
					return fs.SkipDir
				}
				if !unlimited && len(parts)-static >= maxDepth {
					return fs.SkipDir
				}
				return nil
			}
			if !d.Type().IsRegular() {
				return nil
			}
			if MatchGlob(segs, parts) && !ig.Match(strings.Join(parts, "/"), false) {
				info, ierr := d.Info()
				if ierr != nil {
					return nil
				}
				k := strings.Join(parts, "/")
				found[k] = Entry{Rel: k, Abs: p, Mode: info.Mode(), Size: info.Size()}
			}
			return nil
		})
		if werr != nil {
			return werr
		}
	}
	keys := make([]string, 0, len(found))
	for k := range found {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := fn(found[k]); err != nil {
			return err
		}
	}
	return nil
}

// ReadText dosyayı okur; boyut sınırını aşan, ikili ya da geçersiz UTF-8 olmayan dosyalar için ok=false döner.
func ReadText(e Entry, maxSize int64) (string, bool) {
	if maxSize <= 0 {
		maxSize = DefaultMaxSize
	}
	if e.Size > maxSize {
		return "", false
	}
	f, err := os.Open(e.Abs)
	if err != nil {
		return "", false
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return "", false
	}
	data, err := io.ReadAll(io.LimitReader(f, maxSize+1))
	if err != nil || int64(len(data)) > maxSize {
		return "", false
	}
	probe := data
	if len(probe) > 8000 {
		probe = probe[:8000]
	}
	for _, b := range probe {
		if b == 0 {
			return "", false
		}
	}
	if !utf8.Valid(data) {
		// Kesilmiş son rune'a tolerans: geçersiz bayt oranı yüksekse ikili say.
		bad := 0
		for _, r := range strings.ToValidUTF8(string(probe), "\uFFFD") {
			if r == utf8.RuneError {
				bad++
			}
		}
		if bad > len(probe)/20+1 {
			return "", false
		}
	}
	return string(data), true
}

// ParseSize "1MB", "512KB", "2MiB", "100" ya da sayı değerini bayta çevirir.
func ParseSize(v any) (int64, error) {
	switch x := v.(type) {
	case nil:
		return 0, nil
	case int:
		return int64(x), nil
	case int64:
		return x, nil
	case uint64:
		return int64(x), nil
	case float64:
		return int64(x), nil
	case string:
		s := strings.ToLower(strings.TrimSpace(x))
		mult := int64(1)
		for _, u := range []struct {
			suf string
			m   int64
		}{{"gib", 1 << 30}, {"mib", 1 << 20}, {"kib", 1 << 10}, {"gb", 1 << 30}, {"mb", 1 << 20}, {"kb", 1 << 10}, {"b", 1}} {
			if strings.HasSuffix(s, u.suf) {
				mult, s = u.m, strings.TrimSpace(strings.TrimSuffix(s, u.suf))
				break
			}
		}
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil || n < 0 {
			return 0, fmt.Errorf("geçersiz max-size %q", x)
		}
		return n * mult, nil
	}
	return 0, fmt.Errorf("geçersiz max-size türü %T", v)
}

// Clip s'yi en çok n rune'a kırpar (sonuna "..." ekler) ve baştaki/sondaki boşlukları atar.
func Clip(s string, n int) string {
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n]) + "..."
}

var cutPath = regexp.MustCompile(`\[[^\]]*\]`)

// FindLine kanıt dizelerinden gövdede en erken geçenin 1 tabanlı satırını döndürür; bulunamazsa 0.
// "yol=değer" biçimli (path eşleştirici) kanıtlar için anahtar adıyla `anahtar: değer` aranır.
func FindLine(body string, evidence []string) int {
	best := -1
	lower := ""
	for _, ev := range evidence {
		ev = strings.TrimSpace(strings.TrimSuffix(ev, "..."))
		if ev == "" {
			continue
		}
		idx := strings.Index(body, ev)
		if idx < 0 {
			if lower == "" {
				lower = strings.ToLower(body)
			}
			if i := strings.Index(lower, strings.ToLower(ev)); i >= 0 && len(lower) == len(body) {
				idx = i
			}
		}
		if idx < 0 {
			idx = keyOffset(body, ev)
		}
		if idx >= 0 && (best < 0 || idx < best) {
			best = idx
		}
	}
	if best < 0 {
		return 0
	}
	return strings.Count(body[:best], "\n") + 1
}

func keyOffset(body, ev string) int {
	i := strings.Index(ev, "=")
	if i <= 0 {
		return -1
	}
	left, val := ev[:i], ev[i+1:]
	left = cutPath.ReplaceAllString(left, "")
	if j := strings.LastIndex(left, "."); j >= 0 {
		left = left[j+1:]
	}
	if left == "" {
		return -1
	}
	k := regexp.QuoteMeta(left)
	if val != "" {
		if m := regexp.MustCompile(`(?m)^[ \t-]*["']?` + k + `["']?[ \t]*:[ \t]*["']?` + regexp.QuoteMeta(val)).FindStringIndex(body); m != nil {
			return m[0]
		}
	}
	if m := regexp.MustCompile(`(?m)^[ \t-]*["']?` + k + `["']?[ \t]*:`).FindStringIndex(body); m != nil {
		return m[0]
	}
	// satır içi (akış/JSON) biçimler: satır başı koşulu olmadan
	if m := regexp.MustCompile(`["']?\b` + k + `["']?[ \t]*:`).FindStringIndex(body); m != nil {
		return m[0]
	}
	return -1
}

// LineText body'nin 1 tabanlı satırını (kırpılmış, ≤200 karakter) döndürür.
func LineText(body string, line int) string {
	if line <= 0 {
		return ""
	}
	lines := strings.Split(body, "\n")
	if line > len(lines) {
		return ""
	}
	return Clip(strings.TrimRight(lines[line-1], "\r"), 200)
}
