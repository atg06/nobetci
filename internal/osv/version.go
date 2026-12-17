package osv

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Compare ekosistem kurallarına göre iki sürümü karşılaştırır (-1, 0, 1). rangeType "SEMVER" ise
// ekosistemden bağımsız semver kullanılır; "ECOSYSTEM" ya da boş ise ekosistemin kendi kuralı.
func Compare(ecosystem, rangeType, a, b string) (int, error) {
	if strings.EqualFold(rangeType, "SEMVER") {
		return CompareSemver(a, b)
	}
	switch ecosystem {
	case "PyPI":
		return ComparePEP440(a, b)
	case "RubyGems":
		return CompareGem(a, b)
	case "Packagist":
		return CompareComposer(a, b)
	default: // Go, npm, crates.io ve bilinmeyenler
		return CompareSemver(a, b)
	}
}

func cmpInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

func cmpBig(a, b string) int {
	// sayısal dizeler, taşmaya karşı uzunluk + sözlük karşılaştırması
	a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
	if len(a) != len(b) {
		return cmpInt(len(a), len(b))
	}
	return strings.Compare(a, b)
}

func cmpReleases(a, b []string) int {
	n := len(a)
	if len(b) > n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		x, y := "0", "0"
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		if c := cmpBig(x, y); c != 0 {
			return c
		}
	}
	return 0
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------- semver (Go, npm, Cargo, SEMVER)

type semver struct {
	rel []string
	pre []string // boş = kararlı sürüm
}

func parseSemver(s string) (semver, error) {
	orig := s
	s = strings.TrimSpace(s)
	s = strings.TrimLeft(s, "=v V")
	if g, ok := goToolchainSemver(s); ok {
		s = g
	}
	if i := strings.IndexByte(s, '+'); i >= 0 {
		s = s[:i]
	}
	var v semver
	rel := s
	if i := strings.IndexByte(s, '-'); i >= 0 {
		rel = s[:i]
		v.pre = strings.Split(s[i+1:], ".")
	}
	if rel == "" {
		return v, fmt.Errorf("geçersiz sürüm %q", orig)
	}
	v.rel = strings.Split(rel, ".")
	for _, p := range v.rel {
		if !isDigits(p) {
			return v, fmt.Errorf("geçersiz sürüm %q", orig)
		}
	}
	for _, p := range v.pre {
		if p == "" {
			return v, fmt.Errorf("geçersiz sürüm %q", orig)
		}
	}
	return v, nil
}

// CompareSemver semver 2.0 sırasını uygular; "v" öneki, eksik parçalar (1.2) ve 4+ parça (1.2.3.4) hoşgörülür.
func CompareSemver(a, b string) (int, error) {
	x, err := parseSemver(a)
	if err != nil {
		return 0, err
	}
	y, err := parseSemver(b)
	if err != nil {
		return 0, err
	}
	if c := cmpReleases(x.rel, y.rel); c != 0 {
		return c, nil
	}
	switch {
	case len(x.pre) == 0 && len(y.pre) == 0:
		return 0, nil
	case len(x.pre) == 0:
		return 1, nil
	case len(y.pre) == 0:
		return -1, nil
	}
	n := len(x.pre)
	if len(y.pre) < n {
		n = len(y.pre)
	}
	for i := 0; i < n; i++ {
		p, q := x.pre[i], y.pre[i]
		pd, qd := isDigits(p), isDigits(q)
		switch {
		case pd && qd:
			if c := cmpBig(p, q); c != 0 {
				return c, nil
			}
		case pd:
			return -1, nil
		case qd:
			return 1, nil
		default:
			if c := strings.Compare(p, q); c != 0 {
				return c, nil
			}
		}
	}
	return cmpInt(len(x.pre), len(y.pre)), nil
}

// ---------------------------------------------------------------- Composer

var composerRank = map[string]int{"dev": 0, "alpha": 1, "a": 1, "beta": 2, "b": 2, "rc": 3, "stable": 4, "patch": 5, "pl": 5, "p": 5}

type composerVer struct {
	rel  []string
	rank int
	num  []string
}

func parseComposer(s string) (composerVer, error) {
	orig := s
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimLeft(s, "v")
	if i := strings.IndexByte(s, '+'); i >= 0 {
		s = s[:i]
	}
	v := composerVer{rank: composerRank["stable"]}
	i := 0
	for i < len(s) && (s[i] >= '0' && s[i] <= '9' || s[i] == '.') {
		i++
	}
	relStr := strings.TrimRight(s[:i], ".")
	if relStr == "" {
		return v, fmt.Errorf("geçersiz sürüm %q", orig)
	}
	v.rel = strings.Split(relStr, ".")
	for _, p := range v.rel {
		if !isDigits(p) {
			return v, fmt.Errorf("geçersiz sürüm %q", orig)
		}
	}
	rest := strings.TrimLeft(s[i:], "-._")
	if rest == "" {
		return v, nil
	}
	j := 0
	for j < len(rest) && rest[j] >= 'a' && rest[j] <= 'z' {
		j++
	}
	word := rest[:j]
	r, ok := composerRank[word]
	if !ok || word == "stable" {
		return v, fmt.Errorf("geçersiz sürüm %q", orig)
	}
	v.rank = r
	numPart := strings.Trim(rest[j:], "-._")
	if numPart != "" {
		v.num = strings.FieldsFunc(numPart, func(r rune) bool { return r == '.' || r == '-' || r == '_' })
		for _, p := range v.num {
			if !isDigits(p) {
				return v, fmt.Errorf("geçersiz sürüm %q", orig)
			}
		}
	}
	return v, nil
}

// CompareComposer Composer sürüm sırası: dev < alpha < beta < RC < kararlı < patch.
func CompareComposer(a, b string) (int, error) {
	x, err := parseComposer(a)
	if err != nil {
		return 0, err
	}
	y, err := parseComposer(b)
	if err != nil {
		return 0, err
	}
	if c := cmpReleases(x.rel, y.rel); c != 0 {
		return c, nil
	}
	if c := cmpInt(x.rank, y.rank); c != 0 {
		return c, nil
	}
	return cmpReleases(x.num, y.num), nil
}

// ---------------------------------------------------------------- PEP 440

type pep440 struct {
	epoch   int
	rel     []string
	preKind int // 0 yok, 1 a, 2 b, 3 rc
	preNum  int
	post    int // -1 yok
	dev     int // -1 yok
	local   []string
}

func parsePEP440(s string) (pep440, error) {
	orig := s
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimPrefix(s, "v")
	v := pep440{post: -1, dev: -1}
	if i := strings.IndexByte(s, '+'); i >= 0 {
		v.local = strings.FieldsFunc(s[i+1:], func(r rune) bool { return r == '.' || r == '-' || r == '_' })
		s = s[:i]
	}
	if i := strings.IndexByte(s, '!'); i >= 0 {
		e, err := strconv.Atoi(s[:i])
		if err != nil {
			return v, fmt.Errorf("geçersiz sürüm %q", orig)
		}
		v.epoch = e
		s = s[i+1:]
	}
	i := 0
	for i < len(s) && (s[i] >= '0' && s[i] <= '9' || s[i] == '.') {
		i++
	}
	relStr := strings.TrimRight(s[:i], ".")
	if relStr == "" {
		return v, fmt.Errorf("geçersiz sürüm %q", orig)
	}
	v.rel = strings.Split(relStr, ".")
	for _, p := range v.rel {
		if !isDigits(p) {
			return v, fmt.Errorf("geçersiz sürüm %q", orig)
		}
	}
	rest := s[i:]
	bad := func() (pep440, error) { return v, fmt.Errorf("geçersiz sürüm %q", orig) }
	trimSep := func(t string) string { return strings.TrimLeft(t, "-._") }
	readNum := func(t string) (int, string, bool) {
		j := 0
		for j < len(t) && t[j] >= '0' && t[j] <= '9' {
			j++
		}
		if j == 0 {
			return 0, t, false
		}
		n, err := strconv.Atoi(t[:j])
		if err != nil {
			return 0, t, false
		}
		return n, t[j:], true
	}
	readWord := func(t string) (string, string) {
		j := 0
		for j < len(t) && t[j] >= 'a' && t[j] <= 'z' {
			j++
		}
		return t[:j], t[j:]
	}
	for rest != "" {
		// 1.0-1 gösterimi (örtük post)
		if rest[0] == '-' && len(rest) > 1 && rest[1] >= '0' && rest[1] <= '9' && v.post < 0 {
			n, r, ok := readNum(rest[1:])
			if !ok {
				return bad()
			}
			v.post, rest = n, r
			continue
		}
		rest = trimSep(rest)
		if rest == "" {
			break
		}
		word, r := readWord(rest)
		if word == "" {
			return bad()
		}
		r = trimSep(r)
		n, r2, ok := readNum(r)
		if !ok {
			n, r2 = 0, r // sayı yoksa 0 (1.0a, 1.0.post)
		}
		switch word {
		case "a", "alpha":
			v.preKind, v.preNum = 1, n
		case "b", "beta":
			v.preKind, v.preNum = 2, n
		case "c", "rc", "pre", "preview":
			v.preKind, v.preNum = 3, n
		case "post", "rev", "r":
			v.post = n
		case "dev":
			v.dev = n
		default:
			return bad()
		}
		rest = r2
	}
	return v, nil
}

func trimZeros(r []string) []string {
	n := len(r)
	for n > 1 && strings.TrimLeft(r[n-1], "0") == "" {
		n--
	}
	return r[:n]
}

// ComparePEP440 PEP 440 sürüm sırasını uygular: epoch, release, a<b<rc, post, dev, yerel kısım.
func ComparePEP440(a, b string) (int, error) {
	x, err := parsePEP440(a)
	if err != nil {
		return 0, err
	}
	y, err := parsePEP440(b)
	if err != nil {
		return 0, err
	}
	if c := cmpInt(x.epoch, y.epoch); c != 0 {
		return c, nil
	}
	if c := cmpReleases(trimZeros(x.rel), trimZeros(y.rel)); c != 0 {
		return c, nil
	}
	const inf = 1 << 30
	pre := func(v pep440) (int, int) {
		switch {
		case v.preKind == 0 && v.post < 0 && v.dev >= 0:
			return -inf, 0 // 1.0.dev1 < 1.0a1
		case v.preKind == 0:
			return inf, 0
		}
		return v.preKind, v.preNum
	}
	xk, xn := pre(x)
	yk, yn := pre(y)
	if c := cmpInt(xk, yk); c != 0 {
		return c, nil
	}
	if c := cmpInt(xn, yn); c != 0 {
		return c, nil
	}
	if c := cmpInt(x.post, y.post); c != 0 { // -1 (yok) < 0
		return c, nil
	}
	xd, yd := x.dev, y.dev
	if xd < 0 {
		xd = inf
	}
	if yd < 0 {
		yd = inf
	}
	if c := cmpInt(xd, yd); c != 0 {
		return c, nil
	}
	// yerel kısım: yok < var; sayısal bölümler harflilerden büyüktür
	switch {
	case len(x.local) == 0 && len(y.local) == 0:
		return 0, nil
	case len(x.local) == 0:
		return -1, nil
	case len(y.local) == 0:
		return 1, nil
	}
	n := len(x.local)
	if len(y.local) < n {
		n = len(y.local)
	}
	for i := 0; i < n; i++ {
		p, q := x.local[i], y.local[i]
		pd, qd := isDigits(p), isDigits(q)
		switch {
		case pd && qd:
			if c := cmpBig(p, q); c != 0 {
				return c, nil
			}
		case pd:
			return 1, nil
		case qd:
			return -1, nil
		default:
			if c := strings.Compare(p, q); c != 0 {
				return c, nil
			}
		}
	}
	return cmpInt(len(x.local), len(y.local)), nil
}

// ---------------------------------------------------------------- RubyGems

func gemSegments(s string) ([]string, error) {
	orig := s
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.ReplaceAll(s, "-", ".pre.")
	var segs []string
	i := 0
	for i < len(s) {
		c := s[i]
		switch {
		case c == '.':
			i++
		case c >= '0' && c <= '9':
			j := i
			for j < len(s) && s[j] >= '0' && s[j] <= '9' {
				j++
			}
			segs = append(segs, s[i:j])
			i = j
		case c >= 'a' && c <= 'z':
			j := i
			for j < len(s) && s[j] >= 'a' && s[j] <= 'z' {
				j++
			}
			segs = append(segs, s[i:j])
			i = j
		default:
			return nil, fmt.Errorf("geçersiz sürüm %q", orig)
		}
	}
	if len(segs) == 0 {
		return nil, fmt.Errorf("geçersiz sürüm %q", orig)
	}
	return segs, nil
}

// CompareGem Gem::Version sırası: harf içeren bölümler (ön sürüm) sayısal olandan küçüktür.
func CompareGem(a, b string) (int, error) {
	x, err := gemSegments(a)
	if err != nil {
		return 0, err
	}
	y, err := gemSegments(b)
	if err != nil {
		return 0, err
	}
	n := len(x)
	if len(y) > n {
		n = len(y)
	}
	for i := 0; i < n; i++ {
		l, r := "0", "0"
		if i < len(x) {
			l = x[i]
		}
		if i < len(y) {
			r = y[i]
		}
		if l == r {
			continue
		}
		ld, rd := isDigits(l), isDigits(r)
		switch {
		case !ld && rd:
			return -1, nil
		case ld && !rd:
			return 1, nil
		case ld && rd:
			if c := cmpBig(l, r); c != 0 {
				return c, nil
			}
		default:
			if c := strings.Compare(l, r); c != 0 {
				return c, nil
			}
		}
	}
	return 0, nil
}

var goVerRe = regexp.MustCompile(`^go(\d+)\.(\d+)(?:\.(\d+))?(?:(alpha|beta|rc)\.?(\d+))?$`)

// goToolchainSemver Go stdlib/toolchain sürüm adını ("go1.22.0", "go1.21rc2", "go1.21") semver'e çevirir:
// 1.22.0, 1.21.0-rc.2, 1.21.0. Eşleşmezse (zaten semver ise) ok=false. OZ-013
func goToolchainSemver(s string) (string, bool) {
	m := goVerRe.FindStringSubmatch(s)
	if m == nil {
		return "", false
	}
	patch := m[3]
	if patch == "" {
		patch = "0"
	}
	out := m[1] + "." + m[2] + "." + patch
	if m[4] != "" {
		out += "-" + m[4] + "." + m[5]
	}
	return out, true
}
