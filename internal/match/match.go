// Package match eşleştirici ve çıkarıcıları sağlar. OZ-003
package match

import (
	"fmt"
	"net/textproto"
	"regexp"
	"sort"
	"strings"
)

// Condition birleştirme mantığıdır.
type Condition string

const (
	And Condition = "and"
	Or  Condition = "or"
)

// MatchData bir yanıtın/dosyanın eşleştirilebilir görünümüdür. OZ-003
type MatchData struct {
	Body       string
	Headers    map[string][]string
	Status     int
	Structured any // yaml/json çözülmüş veri (path eşleştirici için)
}

// Header başlığı büyük/küçük harf duyarsız arar.
func (d MatchData) Header(name string) ([]string, bool) {
	if v, ok := d.Headers[name]; ok {
		return v, true
	}
	want := textproto.CanonicalMIMEHeaderKey(name)
	for k, v := range d.Headers {
		if strings.EqualFold(k, name) || textproto.CanonicalMIMEHeaderKey(k) == want {
			return v, true
		}
	}
	return nil, false
}

func (d MatchData) headerText() string {
	keys := make([]string, 0, len(d.Headers))
	for k := range d.Headers {
		keys = append(keys, k)
	}
	sortStrings(keys)
	var b strings.Builder
	for _, k := range keys {
		for _, v := range d.Headers[k] {
			b.WriteString(k + ": " + v + "\n")
		}
	}
	return b.String()
}

func (d MatchData) part(p string) (string, error) {
	switch strings.ToLower(p) {
	case "", "body":
		return d.Body, nil
	case "header", "headers":
		return d.headerText(), nil
	case "all", "response":
		return d.headerText() + "\n" + d.Body, nil
	}
	return "", fmt.Errorf("geçersiz part %q (body, header, all)", p)
}

// Matcher tek bir eşleştirme kuralıdır. YAML alan adları şablon DSL'idir. OZ-003
type Matcher struct {
	Type            string    `yaml:"type" json:"type"` // word|regex|status|size|header|path
	Part            string    `yaml:"part,omitempty" json:"part,omitempty"`
	Words           []string  `yaml:"words,omitempty" json:"words,omitempty"`
	Regex           []string  `yaml:"regex,omitempty" json:"regex,omitempty"`
	Status          []int     `yaml:"status,omitempty" json:"status,omitempty"`
	Size            []int     `yaml:"size,omitempty" json:"size,omitempty"`
	SizeOp          string    `yaml:"size-op,omitempty" json:"size_op,omitempty"` // eq (varsayılan), gt, gte, lt, lte
	Header          string    `yaml:"header,omitempty" json:"header,omitempty"`
	Path            string    `yaml:"path,omitempty" json:"path,omitempty"`
	Equals          any       `yaml:"equals,omitempty" json:"equals,omitempty"`
	Exists          *bool     `yaml:"exists,omitempty" json:"exists,omitempty"`
	Negative        bool      `yaml:"negative,omitempty" json:"negative,omitempty"`
	Condition       Condition `yaml:"condition,omitempty" json:"condition,omitempty"` // words/regex öğeleri arasında; varsayılan or
	CaseInsensitive bool      `yaml:"case-insensitive,omitempty" json:"case_insensitive,omitempty"`
	// Quantifier yalnız path eşleştiricisi içindir: any (varsayılan) = joker genişlemesinin herhangi bir öğesi
	// koşulu sağlarsa eşleşir; all = ilk (en dıştaki) [*] genişlemesinin HER öğesi sağlamalıdır. K-043
	Quantifier string `yaml:"quantifier,omitempty" json:"quantifier,omitempty"`

	c *compiled
}

type compiled struct {
	words []string
	res   []*regexp.Regexp
	path  []pathSeg
	eqs   []any
}

// Compile alanları doğrular ve regex/yol ifadelerini derler. Eşzamanlı kullanımdan önce çağrılmalıdır.
func (m *Matcher) Compile() error {
	c, err := m.build()
	if err != nil {
		return err
	}
	m.c = c
	return nil
}

func (m *Matcher) build() (*compiled, error) {
	c := &compiled{}
	if m.Condition != "" && m.Condition != And && m.Condition != Or {
		return nil, fmt.Errorf("geçersiz condition %q (and, or)", m.Condition)
	}
	if _, err := (MatchData{}).part(m.Part); err != nil {
		return nil, err
	}
	for _, r := range m.Regex {
		if m.CaseInsensitive {
			r = "(?i)" + r
		}
		re, err := regexp.Compile(r)
		if err != nil {
			return nil, fmt.Errorf("geçersiz regex %q: %v", r, err)
		}
		c.res = append(c.res, re)
	}
	for _, w := range m.Words {
		if m.CaseInsensitive {
			w = strings.ToLower(w)
		}
		c.words = append(c.words, w)
	}
	if m.Equals != nil {
		if l, ok := m.Equals.([]any); ok {
			c.eqs = l
		} else {
			c.eqs = []any{m.Equals}
		}
	}
	if m.Quantifier != "" && m.Type != "path" {
		return nil, fmt.Errorf("quantifier yalnız path eşleştirici içindir")
	}
	switch m.Type {
	case "word":
		if len(m.Words) == 0 {
			return nil, fmt.Errorf("word eşleştirici için words gerekli")
		}
	case "regex":
		if len(m.Regex) == 0 {
			return nil, fmt.Errorf("regex eşleştirici için regex gerekli")
		}
	case "status":
		if len(m.Status) == 0 {
			return nil, fmt.Errorf("status eşleştirici için status gerekli")
		}
	case "size":
		if len(m.Size) == 0 {
			return nil, fmt.Errorf("size eşleştirici için size gerekli")
		}
		switch m.SizeOp {
		case "", "eq", "gt", "gte", "lt", "lte":
		default:
			return nil, fmt.Errorf("geçersiz size-op %q", m.SizeOp)
		}
	case "header":
		if m.Header == "" {
			return nil, fmt.Errorf("header eşleştirici için header (ad) gerekli")
		}
	case "path":
		switch m.Quantifier {
		case "", "any", "all":
		default:
			return nil, fmt.Errorf("geçersiz quantifier %q (any, all)", m.Quantifier)
		}
		if m.Path == "" {
			return nil, fmt.Errorf("path eşleştirici için path gerekli")
		}
		segs, err := parsePath(m.Path)
		if err != nil {
			return nil, err
		}
		c.path = segs
		if m.Equals == nil && len(m.Regex) == 0 && m.Exists == nil {
			return nil, fmt.Errorf("path eşleştirici için equals, regex ya da exists gerekli")
		}
	case "":
		return nil, fmt.Errorf("eşleştirici type gerekli (word, regex, status, size, header, path)")
	default:
		return nil, fmt.Errorf("bilinmeyen eşleştirici type %q", m.Type)
	}
	return c, nil
}

// CompileAll tüm eşleştiricileri derler.
func CompileAll(ms []Matcher) error {
	for i := range ms {
		if err := ms[i].Compile(); err != nil {
			return fmt.Errorf("matchers[%d]: %w", i, err)
		}
	}
	return nil
}

// Match veriyi değerlendirir; (eşleşti mi, kanıt) döner. negative uygulanmış sonuçtur.
// Derlenmemiş eşleştirici geçerliyse anlık derlenir, geçersizse eşleşmez.
func (m *Matcher) Match(d MatchData) (bool, []string) {
	c := m.c
	if c == nil {
		var err error
		if c, err = m.build(); err != nil {
			return false, nil
		}
	}
	if m.Type == "path" && m.Quantifier == "all" {
		ok, ev, viol := m.evalPathAll(c, d)
		if m.Negative {
			if ok {
				return false, nil
			}
			return true, viol
		}
		return ok, ev
	}
	ok, ev := m.eval(c, d)
	if m.Negative {
		return !ok, nil
	}
	return ok, ev
}

func (m *Matcher) eval(c *compiled, d MatchData) (bool, []string) {
	cond := m.Condition
	if cond == "" {
		cond = Or
	}
	switch m.Type {
	case "word":
		text, _ := d.part(m.Part)
		return matchWords(c.words, text, m.CaseInsensitive, cond)
	case "regex":
		text, _ := d.part(m.Part)
		return matchRegexes(c.res, text, cond)
	case "status":
		for _, s := range m.Status {
			if d.Status == s {
				return true, []string{fmt.Sprintf("status %d", s)}
			}
		}
	case "size":
		n := len(d.Body)
		for _, s := range m.Size {
			if cmpSize(n, s, m.SizeOp) {
				return true, []string{fmt.Sprintf("size %d", n)}
			}
		}
	case "header":
		vals, found := d.Header(m.Header)
		exists := true
		if m.Exists != nil {
			exists = *m.Exists
		}
		if !found {
			// Exists:false istenmişse başlığın yokluğu eşleşmedir.
			if m.Exists != nil && !*m.Exists && len(c.words) == 0 && len(c.res) == 0 && c.eqs == nil {
				return true, []string{m.Header + " yok"}
			}
			return false, nil
		}
		if !exists {
			return false, nil
		}
		hasTests := len(c.words) > 0 || len(c.res) > 0 || c.eqs != nil
		if !hasTests {
			return true, []string{m.Header + ": " + strings.Join(vals, ", ")}
		}
		var ev []string
		pass := true
		joined := strings.Join(vals, ", ")
		if len(c.words) > 0 {
			ok, e := matchWords(c.words, joined, m.CaseInsensitive, cond)
			pass, ev = pass && ok, append(ev, e...)
		}
		if len(c.res) > 0 {
			ok, e := matchRegexes(c.res, joined, cond)
			pass, ev = pass && ok, append(ev, e...)
		}
		if c.eqs != nil {
			ok := false
			for _, v := range vals {
				if equalsAny(c.eqs, v, m.CaseInsensitive) {
					ok = true
				}
			}
			pass = pass && ok
			if ok {
				ev = append(ev, m.Header+": "+joined)
			}
		}
		return pass, ev
	case "path":
		return m.evalPath(c, d)
	}
	return false, nil
}

func (m *Matcher) evalPath(c *compiled, d MatchData) (bool, []string) {
	return m.testValues(c, evalPath(d.Structured, c.path), m.Path)
}

// testValues bulunan değerleri eşleştirici koşuluna göre sınar; label kanıt yolunu verir.
func (m *Matcher) testValues(c *compiled, vals []any, label string) (bool, []string) {
	if m.Exists != nil && !*m.Exists {
		if len(vals) == 0 {
			return true, []string{label + " yok"}
		}
		return false, nil
	}
	if len(vals) == 0 {
		return false, nil
	}
	if c.eqs == nil && len(c.res) == 0 {
		return true, []string{label + " var"}
	}
	var ev []string
	if c.eqs != nil {
		hit := false
		for _, v := range vals {
			if equalsAny(c.eqs, v, m.CaseInsensitive) {
				hit = true
				ev = append(ev, fmt.Sprintf("%s=%v", label, v))
			}
		}
		if !hit {
			return false, nil
		}
	}
	if len(c.res) > 0 {
		hit := false
		for _, v := range vals {
			s := fmt.Sprint(v)
			for _, re := range c.res {
				if re.MatchString(s) {
					hit = true
					ev = append(ev, fmt.Sprintf("%s=%v", label, v))
					break
				}
			}
		}
		if !hit {
			return false, nil
		}
	}
	return true, ev
}

// evalPathAll quantifier=all değerlendirmesidir. İlk [*] genişlemesinin her öğesi (kalan yol o öğeye
// göre, iç jokerler "herhangi biri") koşulu sağlamalıdır. Genişleme boşsa (dizi yok/boş ya da
// önek bulunamadı) sonuç false'tur; negative ile birleşince true olur (şablonlar bu yüzden
// "allContainers[*].image exists" koruması kullanır). Joker yoksa any ile aynıdır.
// Dönüş: (hepsi sağlıyor mu, kanıt, ilk ihlal eden öğenin kanıtı).
func (m *Matcher) evalPathAll(c *compiled, d MatchData) (bool, []string, []string) {
	w := -1
	for i, s := range c.path {
		if s.kind == segWild {
			w = i
			break
		}
	}
	if w < 0 {
		ok, ev := m.evalPath(c, d)
		if ok {
			return true, ev, nil
		}
		return false, nil, []string{m.Path + " (koşul sağlanmıyor)"}
	}
	prefix, rest := c.path[:w], c.path[w+1:]
	base := renderSegs(prefix, false)
	var holders []any
	if len(prefix) == 0 {
		holders = []any{d.Structured}
	} else {
		holders = evalPath(d.Structured, prefix)
	}
	type item struct {
		label string
		v     any
	}
	var items []item
	for _, h := range holders {
		if l, ok := asList(h); ok {
			for i, v := range l {
				items = append(items, item{fmt.Sprintf("%s[%d]", base, i), v})
			}
		} else if mp, ok := asMap(h); ok {
			keys := make([]string, 0, len(mp))
			for k := range mp {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				items = append(items, item{fmt.Sprintf("%s['%s']", base, k), mp[k]})
			}
		}
	}
	if len(items) == 0 {
		return false, nil, []string{base + "[*] boş (öğe yok)"}
	}
	var ev, viol []string
	for _, it := range items {
		var vals []any
		if len(rest) == 0 {
			vals = []any{it.v}
		} else {
			vals = evalPath(it.v, rest)
		}
		label := it.label + renderSegs(rest, true)
		ok, e := m.testValues(c, vals, label)
		if ok {
			ev = append(ev, e...)
			continue
		}
		if viol == nil {
			s := label
			if len(vals) == 0 {
				s += " (yok)"
			} else {
				s += fmt.Sprintf("=%v", vals[0])
			}
			if desc := describeItem(it.v); desc != "" {
				s += " [" + desc + "]"
			}
			viol = []string{s}
		}
	}
	if viol != nil {
		return false, nil, viol
	}
	return true, ev, nil
}

// describeItem öğe bir map ise name ve image alanlarını kanıta eklemek için özetler.
func describeItem(v any) string {
	mp, ok := asMap(v)
	if !ok {
		return ""
	}
	var parts []string
	for _, k := range []string{"name", "image"} {
		if x, ok := mp[k]; ok {
			parts = append(parts, fmt.Sprintf("%s=%v", k, x))
		}
	}
	return strings.Join(parts, " ")
}

func matchWords(words []string, text string, ci bool, cond Condition) (bool, []string) {
	if ci {
		text = strings.ToLower(text)
	}
	var ev []string
	for _, w := range words {
		if strings.Contains(text, w) {
			ev = append(ev, w)
			if cond == Or {
				return true, ev
			}
		} else if cond == And {
			return false, nil
		}
	}
	return cond == And && len(ev) == len(words), ev
}

func matchRegexes(res []*regexp.Regexp, text string, cond Condition) (bool, []string) {
	var ev []string
	for _, re := range res {
		if s := re.FindString(text); s != "" || re.MatchString(text) {
			ev = append(ev, clip(s, 200))
			if cond == Or {
				return true, ev
			}
		} else if cond == And {
			return false, nil
		}
	}
	return cond == And && len(ev) == len(res), ev
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

func cmpSize(n, want int, op string) bool {
	switch op {
	case "gt":
		return n > want
	case "gte":
		return n >= want
	case "lt":
		return n < want
	case "lte":
		return n <= want
	}
	return n == want
}

// MatchAll eşleştiricileri cond ("and"/"or"; boş = and) ile birleştirir ve kanıtları toplar.
// Eşleştirici yoksa false döner.
func MatchAll(matchers []Matcher, cond Condition, data MatchData) (bool, []string) {
	if len(matchers) == 0 {
		return false, nil
	}
	if cond == "" {
		cond = And
	}
	var ev []string
	for i := range matchers {
		ok, e := matchers[i].Match(data)
		if ok {
			ev = append(ev, e...)
			if cond == Or {
				return true, ev
			}
		} else if cond == And {
			return false, nil
		}
	}
	return cond == And, ev
}

// MaxLineHits LineHits'in matcher başına taradığı en çok eşleşme sayısıdır (kötü niyetli girdi sınırı).
const MaxLineHits = 100000

// LineHits word/regex (olumsuz olmayan, body kısmı) eşleştiricilerin text içinde eşleştiği TÜM
// satırları (1 tabanlı, sıralı, tekrarsız) döndürür. K-064: dosya başına her eşleşen satır ayrı bulgu olsun.
//
// cond and iken ve birden çok satır-eşleştirici varsa önce hepsinin AYNI satırda eşleştiği satırlar
// alınır; yoksa birleşim kullanılır. Satır-eşleştirici yoksa (path, status…) nil döner: çağıran tek
// bulguyla devam eder. Çok satıra yayılan regex eşleşmesi başladığı satıra yazılır.
func LineHits(ms []Matcher, cond Condition, text string) []int {
	if cond == "" {
		cond = And
	}
	starts := lineStarts(text)
	var sets []map[int]struct{}
	for i := range ms {
		m := &ms[i]
		if m.Negative || (m.Type != "word" && m.Type != "regex") {
			continue
		}
		if p := strings.ToLower(m.Part); p != "" && p != "body" {
			continue
		}
		c := m.c
		if c == nil {
			var err error
			if c, err = m.build(); err != nil {
				continue
			}
		}
		set := map[int]struct{}{}
		switch m.Type {
		case "regex":
			for _, re := range c.res {
				for _, loc := range re.FindAllStringIndex(text, MaxLineHits) {
					set[lineOf(starts, loc[0])] = struct{}{}
				}
			}
		case "word":
			hay := text
			if m.CaseInsensitive {
				hay = strings.ToLower(text)
				if len(hay) != len(text) {
					continue // büyük/küçük harf dönüşümü ofseti kaydırır; tek bulguya düş
				}
			}
			for _, w := range c.words {
				if w == "" {
					continue
				}
				for off, n := 0, 0; n < MaxLineHits; n++ {
					j := strings.Index(hay[off:], w)
					if j < 0 {
						break
					}
					set[lineOf(starts, off+j)] = struct{}{}
					off += j + 1
				}
			}
		}
		if len(set) > 0 {
			sets = append(sets, set)
		}
	}
	if len(sets) == 0 {
		return nil
	}
	pick := map[int]struct{}{}
	if cond == And && len(sets) > 1 {
		for l := range sets[0] {
			all := true
			for _, s := range sets[1:] {
				if _, ok := s[l]; !ok {
					all = false
					break
				}
			}
			if all {
				pick[l] = struct{}{}
			}
		}
	}
	if len(pick) == 0 {
		for _, s := range sets {
			for l := range s {
				pick[l] = struct{}{}
			}
		}
	}
	out := make([]int, 0, len(pick))
	for l := range pick {
		out = append(out, l)
	}
	sort.Ints(out)
	return out
}

// lineStarts her satırın başlangıç ofsetini verir.
func lineStarts(text string) []int {
	starts := []int{0}
	for i := 0; i < len(text); i++ {
		if text[i] == '\n' {
			starts = append(starts, i+1)
		}
	}
	return starts
}

// lineOf ofsetin 1 tabanlı satır numarasıdır.
func lineOf(starts []int, off int) int { return sort.SearchInts(starts, off+1) }
