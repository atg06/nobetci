package match

import (
	"fmt"
	"reflect"
	"sort"
	"strconv"
	"strings"
)

func sortStrings(s []string) { sort.Strings(s) }

type pathSeg struct {
	key   string
	index int
	kind  int // 0 anahtar, 1 indeks, 2 joker
}

const (
	segKey = iota
	segIndex
	segWild
)

// parsePath "a.b[0].c[*].d" ve "a['x.y']" biçimlerini ayrıştırır. OZ-003
func parsePath(p string) ([]pathSeg, error) {
	var segs []pathSeg
	i := 0
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			segs = append(segs, pathSeg{kind: segKey, key: cur.String()})
			cur.Reset()
		}
	}
	for i < len(p) {
		switch p[i] {
		case '.':
			flush()
			i++
		case '[':
			flush()
			end := strings.IndexByte(p[i:], ']')
			if end < 0 {
				return nil, fmt.Errorf("path %q: kapanmamış '['", p)
			}
			in := p[i+1 : i+end]
			i += end + 1
			switch {
			case in == "*":
				segs = append(segs, pathSeg{kind: segWild})
			case len(in) >= 2 && (in[0] == '\'' || in[0] == '"') && in[len(in)-1] == in[0]:
				segs = append(segs, pathSeg{kind: segKey, key: in[1 : len(in)-1]})
			default:
				n, err := strconv.Atoi(in)
				if err != nil || n < 0 {
					return nil, fmt.Errorf("path %q: geçersiz indeks [%s]", p, in)
				}
				segs = append(segs, pathSeg{kind: segIndex, index: n})
			}
		default:
			cur.WriteByte(p[i])
			i++
		}
	}
	flush()
	if len(segs) == 0 {
		return nil, fmt.Errorf("path boş")
	}
	return segs, nil
}

// renderSegs yol parçalarını metne çevirir (kanıt için); öğe yoksa boş döner.
func renderSegs(segs []pathSeg, lead bool) string {
	var b strings.Builder
	for i, s := range segs {
		switch s.kind {
		case segKey:
			if strings.ContainsAny(s.key, ".[]'\"") {
				b.WriteString("['" + s.key + "']")
			} else {
				if i > 0 || lead {
					b.WriteByte('.')
				}
				b.WriteString(s.key)
			}
		case segIndex:
			fmt.Fprintf(&b, "[%d]", s.index)
		case segWild:
			b.WriteString("[*]")
		}
	}
	return b.String()
}

// evalPath yolu değerlendirir; bulunan tüm değerleri döndürür. Joker [*] dizi elemanlarını (ve map değerlerini) dolaşır.
func evalPath(root any, segs []pathSeg) []any {
	cur := []any{root}
	for _, s := range segs {
		var next []any
		for _, v := range cur {
			switch s.kind {
			case segKey:
				if m, ok := asMap(v); ok {
					if x, ok := m[s.key]; ok {
						next = append(next, x)
					}
				}
			case segIndex:
				if l, ok := asList(v); ok && s.index < len(l) {
					next = append(next, l[s.index])
				}
			case segWild:
				if l, ok := asList(v); ok {
					next = append(next, l...)
				} else if m, ok := asMap(v); ok {
					keys := make([]string, 0, len(m))
					for k := range m {
						keys = append(keys, k)
					}
					sort.Strings(keys)
					for _, k := range keys {
						next = append(next, m[k])
					}
				}
			}
		}
		cur = next
		if len(cur) == 0 {
			return nil
		}
	}
	return cur
}

func asMap(v any) (map[string]any, bool) {
	switch m := v.(type) {
	case map[string]any:
		return m, true
	case map[any]any:
		out := make(map[string]any, len(m))
		for k, x := range m {
			out[fmt.Sprint(k)] = x
		}
		return out, true
	}
	return nil, false
}

func asList(v any) ([]any, bool) {
	if l, ok := v.([]any); ok {
		return l, true
	}
	if v == nil {
		return nil, false
	}
	rv := reflect.ValueOf(v)
	if rv.Kind() == reflect.Slice {
		out := make([]any, rv.Len())
		for i := range out {
			out[i] = rv.Index(i).Interface()
		}
		return out, true
	}
	return nil, false
}

// equalsAny v, adaylardan birine eşitse true (sayı/metin/bool toleranslı).
func equalsAny(cands []any, v any, ci bool) bool {
	for _, c := range cands {
		if looseEqual(c, v, ci) {
			return true
		}
	}
	return false
}

func looseEqual(a, b any, ci bool) bool {
	if fa, ok := toFloat(a); ok {
		if fb, ok := toFloat(b); ok {
			return fa == fb
		}
	}
	sa, sb := fmt.Sprint(a), fmt.Sprint(b)
	if ci {
		return strings.EqualFold(sa, sb)
	}
	return sa == sb
}

func toFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case uint64:
		return float64(n), true
	case float64:
		return n, true
	case int32:
		return float64(n), true
	}
	return 0, false
}
