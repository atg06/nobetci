// Package fix OZ-020: şablonların `fix` bloğundan BELLEKTE düzeltilmiş içerik ve unified diff üretir.
//
// K-018: bu paket hiçbir koşulda dosyaya yazmaz; dosyaları yalnız okur. Yollar --root
// dışına çıkamaz ve sembolik bağlantılar izlenmez.
package fix

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/atg06/nobetci/internal/protocols"
	"github.com/atg06/nobetci/internal/redact"
	"github.com/atg06/nobetci/internal/template"
)

// MaxFileSize önizleme için okunacak en büyük dosya boyutudur.
const MaxFileSize = 4 << 20

// Edit tek bir bulgudan gelen düzeltmedir.
type Edit struct {
	TemplateID string
	Fix        template.Fix
	Line       int // bulgunun 1 tabanlı satırı (bilgi amaçlı; düzeltme eşleşen tüm satırlara uygulanır)
}

// Applied uygulanan düzenlemeyi anlatır.
type Applied struct {
	TemplateID string
	Type       string
	Line       int // etkilenen özgün satır; append-line için 0
}

// Skip uygulanamayan düzeltmedir.
type Skip struct {
	TemplateID string
	Location   string
	Reason     string
}

func (s Skip) String() string {
	if s.Location != "" {
		return fmt.Sprintf("%s @ %s: %s", s.TemplateID, s.Location, s.Reason)
	}
	return fmt.Sprintf("%s: %s", s.TemplateID, s.Reason)
}

// Apply düzenlemeleri orig üzerinde bellekte uygular. replace-line/remove-line `match` ile
// eşleşen her satıra uygulanır; append-line dosya sonuna (ya da `before` satırından önce) ekler.
// Bildirilen satır numaraları özgün dosyaya göredir.
func Apply(orig string, edits []Edit) (string, []Applied, []Skip) {
	crlf := strings.Contains(orig, "\r\n") && strings.Count(orig, "\r\n")*2 >= strings.Count(orig, "\n")
	endsNL := strings.HasSuffix(orig, "\n")
	body := orig
	if endsNL {
		body = body[:len(body)-1]
	}
	var lines []string
	if orig != "" {
		lines = strings.Split(body, "\n")
	}
	cur := append([]string(nil), lines...)
	deleted := make([]bool, len(lines))
	var appended []string
	inserted := map[int][]string{} // satır dizini -> öncesine eklenecekler
	var applied []Applied
	var skipped []Skip

	text := func(l string) string { return strings.TrimSuffix(l, "\r") }

	for _, e := range edits {
		skip := func(why string) { skipped = append(skipped, Skip{TemplateID: e.TemplateID, Reason: why}) }
		var re *regexp.Regexp
		if e.Fix.Match != "" {
			var err error
			if re, err = regexp.Compile(e.Fix.Match); err != nil {
				skip("fix.match geçersiz: " + err.Error())
				continue
			}
		}
		switch e.Fix.Type {
		case template.FixReplaceLine, template.FixRemoveLine:
			if re == nil {
				skip("fix.match yok")
				continue
			}
			// eşleşen HER satır düzeltilir (örn. sysctl all+default, yinelenen sshd satırları)
			hit := 0
			for i := range cur {
				if deleted[i] || !re.MatchString(text(cur[i])) {
					continue
				}
				if e.Fix.Type == template.FixRemoveLine {
					deleted[i] = true
					hit++
					applied = append(applied, Applied{e.TemplateID, e.Fix.Type, i + 1})
					continue
				}
				t := text(cur[i])
				nt := re.ReplaceAllString(t, e.Fix.Replace)
				if nt == t {
					continue
				}
				if strings.HasSuffix(cur[i], "\r") {
					nt += "\r"
				}
				cur[i] = nt
				hit++
				applied = append(applied, Applied{e.TemplateID, e.Fix.Type, i + 1})
			}
			if hit == 0 {
				skip("fix.match dosyada düzeltilecek satır bulamadı")
			}
		case template.FixAppendLine:
			if e.Fix.Line == "" {
				skip("fix.line yok")
				continue
			}
			if re != nil {
				present := false
				for i := range cur {
					if !deleted[i] && re.MatchString(text(cur[i])) {
						present = true
					}
				}
				for _, a := range appended {
					if re.MatchString(text(a)) {
						present = true
					}
				}
				for _, l := range inserted {
					for _, a := range l {
						if re.MatchString(text(a)) {
							present = true
						}
					}
				}
				if present {
					skip("fix.match ile eşleşen satır zaten var")
					continue
				}
			}
			l := e.Fix.Line
			if crlf {
				l += "\r"
			}
			at := -1
			if e.Fix.Before != "" {
				if bre, err := regexp.Compile(e.Fix.Before); err == nil {
					for i := range cur {
						if !deleted[i] && bre.MatchString(text(cur[i])) {
							at = i
							break
						}
					}
				}
			}
			if at >= 0 {
				inserted[at] = append(inserted[at], l)
			} else {
				appended = append(appended, l)
			}
			applied = append(applied, Applied{e.TemplateID, e.Fix.Type, 0})
		default:
			skip("bilinmeyen fix.type " + strconv.Quote(e.Fix.Type))
		}
	}

	if len(applied) == 0 {
		return orig, nil, skipped
	}
	var out []string
	for i, l := range cur {
		out = append(out, inserted[i]...)
		if !deleted[i] {
			out = append(out, l)
		}
	}
	out = append(out, appended...)
	res := strings.Join(out, "\n")
	lastDeleted := len(lines) > 0 && deleted[len(lines)-1]
	if len(out) > 0 && (endsNL || len(appended) > 0 || lastDeleted) {
		res += "\n"
	}
	return res, applied, skipped
}

// Target bulgudan çözümlenen güvenli dosya hedefidir.
type Target struct {
	Abs  string
	Rel  string // root'a göre, "/" ayraçlı
	Line int
}

var (
	hashSuffix = regexp.MustCompile(`#[0-9]+$`)
	lineSuffix = regexp.MustCompile(`:([0-9]+)$`)
)

// Resolve bulgu konumunu (dosya[:satır][#idx]) root içinde güvenli bir dosya yoluna çözer.
// Root dışına çıkan yollar ve herhangi bir sembolik bağlantı bileşeni reddedilir.
func Resolve(root, location string, meta map[string]string) (Target, error) {
	loc := hashSuffix.ReplaceAllString(location, "")
	var nums []int
	for len(nums) < 2 { // dosya:satır[:sütun]
		m := lineSuffix.FindStringSubmatch(loc)
		if m == nil {
			break
		}
		n, _ := strconv.Atoi(m[1])
		nums = append(nums, n)
		loc = strings.TrimSuffix(loc, m[0])
	}
	line := 0
	switch len(nums) {
	case 1:
		line = nums[0]
	case 2:
		line = nums[1] // ilki sütun
	}
	if v, err := strconv.Atoi(meta["line"]); err == nil && v > 0 && line == 0 {
		line = v
	}
	if loc == "" {
		return Target{}, errors.New("bulgunun dosya konumu yok")
	}
	if strings.Contains(loc, "://") {
		return Target{}, errors.New("konum bir dosya değil")
	}
	if root == "" {
		root = "/"
	}
	rootAbs, err := filepath.Abs(filepath.Clean(root))
	if err != nil {
		return Target{}, err
	}
	locNative := filepath.FromSlash(loc)
	if !filepath.IsAbs(locNative) {
		locNative = filepath.Join(rootAbs, locNative)
	}
	abs, err := filepath.Abs(filepath.Clean(locNative))
	if err != nil {
		return Target{}, err
	}
	rel, err := filepath.Rel(rootAbs, abs)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return Target{}, fmt.Errorf("yol root dışına çıkıyor: %s", loc)
	}
	cur := rootAbs
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		cur = filepath.Join(cur, part)
		st, err := os.Lstat(cur)
		if err != nil {
			return Target{}, err
		}
		if st.Mode()&os.ModeSymlink != 0 {
			return Target{}, fmt.Errorf("sembolik bağlantı izlenmez: %s", cur)
		}
	}
	return Target{Abs: abs, Rel: filepath.ToSlash(rel), Line: line}, nil
}

// ReadSafe hedef dosyayı yalnız-okuma modunda okur (düzenli dosya, boyut sınırı, ikili değil).
func ReadSafe(t Target) (string, error) {
	lst, err := os.Lstat(t.Abs)
	if err != nil {
		return "", err
	}
	if !lst.Mode().IsRegular() {
		return "", errors.New("düzenli dosya değil")
	}
	f, err := os.Open(t.Abs) // O_RDONLY
	if err != nil {
		return "", err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !os.SameFile(lst, st) {
		return "", errors.New("dosya okunurken değişti")
	}
	if st.Size() > MaxFileSize {
		return "", fmt.Errorf("dosya %d bayttan büyük", MaxFileSize)
	}
	buf := make([]byte, st.Size())
	n, err := f.Read(buf)
	if err != nil && n != len(buf) {
		return "", err
	}
	data := string(buf[:n])
	if strings.IndexByte(data, 0) >= 0 {
		return "", errors.New("ikili dosya")
	}
	return data, nil
}

// FilePreview tek dosya için birleşik önizlemedir.
type FilePreview struct {
	Path    string // root'a göre
	Diff    string
	Patched string // bellekte düzeltilmiş içerik (diske YAZILMAZ). HAM'dır, iç kullanım içindir; hiçbir çıktıya yazdırılmamalı
	// Redacted Diff içindeki gizli değerler maskelendiyse true; bu durumda Diff
	// ApplyDiff ile uygulanamaz (yalnız önizleme) ve "# gizli değerler maskelendi" notuyla başlar.
	Redacted bool
	Applied  []Applied
	Skipped  []Skip
}

// Preview sonuçtur.
type Preview struct {
	Files   []FilePreview
	Skipped []Skip // dosyaya çözülemeyen bulgular
	NoFix   int    // fix bloğu olmayan şablonlardan gelen bulgu sayısı
}

// Build bulgular ve şablonlar için önizleme üretir. Hiçbir dosyaya yazmaz.
func Build(root string, findings []protocols.Result, tpls []*template.Template) Preview {
	byID := map[string]*template.Template{}
	for _, t := range tpls {
		byID[t.ID] = t
	}
	type group struct {
		target Target
		edits  []Edit
		seen   map[string]bool
	}
	groups := map[string]*group{}
	var pv Preview
	for _, f := range findings {
		t := byID[f.TemplateID]
		if t == nil || t.Fix == nil {
			pv.NoFix++
			continue
		}
		tg, err := Resolve(root, f.Location, f.Meta)
		if err != nil {
			pv.Skipped = append(pv.Skipped, Skip{f.TemplateID, f.Location, err.Error()})
			continue
		}
		g := groups[tg.Abs]
		if g == nil {
			g = &group{target: tg, seen: map[string]bool{}}
			groups[tg.Abs] = g
		}
		k := f.TemplateID + "@" + strconv.Itoa(tg.Line)
		if g.seen[k] {
			continue
		}
		g.seen[k] = true
		g.edits = append(g.edits, Edit{TemplateID: f.TemplateID, Fix: *t.Fix, Line: tg.Line})
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		g := groups[k]
		sort.SliceStable(g.edits, func(i, j int) bool { return g.edits[i].TemplateID < g.edits[j].TemplateID })
		orig, err := ReadSafe(g.target)
		if err != nil {
			for _, e := range g.edits {
				pv.Skipped = append(pv.Skipped, Skip{e.TemplateID, g.target.Rel, err.Error()})
			}
			continue
		}
		patched, applied, skipped := Apply(orig, g.edits)
		for i := range skipped {
			skipped[i].Location = g.target.Rel
		}
		fp := FilePreview{Path: g.target.Rel, Applied: applied, Skipped: skipped}
		if patched != orig {
			inner := UnifiedDiff(g.target.Rel, orig, patched, 3)
			// doğrulama maskelenmemiş iç diff üzerinde yapılır; çıktıya yalnız maskeli sürüm gider
			if got, err := ApplyDiff(orig, inner); err != nil || got != patched {
				for _, e := range g.edits {
					pv.Skipped = append(pv.Skipped, Skip{e.TemplateID, g.target.Rel, "diff doğrulanamadı"})
				}
				fp.Applied = nil
			} else {
				fp.Diff, fp.Redacted = RedactDiff(inner)
				fp.Patched = patched
			}
		}
		pv.Files = append(pv.Files, fp)
	}
	return pv
}

// RedactNote maskelenmiş diff'in ilk satırıdır.
const RedactNote = "# gizli değerler maskelendi"

// RedactDiff unified diff'in bağlam ve değişen satırlarını redact.Line'dan geçirir. Başlık ve
// hunk satırlarına dokunmaz. Bir şey maskelendiyse çıktının başına RedactNote eklenir ve true döner
// (K-014: ham gizli değer hiçbir çıktıya düşmez; maskeli diff ApplyDiff ile uygulanamayabilir).
func RedactDiff(diff string) (string, bool) {
	lines := strings.Split(diff, "\n")
	changed := false
	inHunk := false
	armed := false // önceki içerik satırı gizli adlı "name:" idi: sıradaki "value:" satır(lar)ı maskelenir
	for i, l := range lines {
		switch {
		case strings.HasPrefix(l, "@@"):
			inHunk, armed = true, false
		case !inHunk || l == "" || l[0] == '\\':
		default:
			c := l[1:]
			r := redact.Line(c)
			if armed {
				if v, ok := redact.ValueLine(r); ok {
					r = v
				} else if !redact.SecretNameLine(c) {
					armed = false
				}
			}
			if redact.SecretNameLine(c) {
				armed = true
			}
			if r != c {
				lines[i] = l[:1] + r
				changed = true
			}
		}
	}
	if !changed {
		return diff, false
	}
	return RedactNote + "\n" + strings.Join(lines, "\n"), true
}
