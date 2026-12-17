package fix

import (
	"fmt"
	"strings"
)

// OZ-020: stdlib ile satır tabanlı unified diff (Myers O(ND)).

type opKind byte

const (
	opEq  opKind = ' '
	opDel opKind = '-'
	opIns opKind = '+'
)

type op struct {
	kind   opKind
	text   string // satır (sonundaki \n hariç)
	a, b   int    // eski/yeni 0 tabanlı satır dizini (ilgili değilse -1)
	pa, pb int    // bu işlemden önce tüketilen eski/yeni satır sayısı
}

// splitLines metni satırlara böler. Son satırda \n yoksa noEOL true döner.
// Boş metin 0 satırdır.
func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	noEOL := false
	if strings.HasSuffix(s, "\n") {
		s = s[:len(s)-1]
	} else {
		noEOL = true
	}
	lines := strings.Split(s, "\n")
	if noEOL {
		lines[len(lines)-1] += noEOLMark // sonu \n'siz satır, \n'li aynı metinden farklı sayılır
	}
	return lines
}

const noEOLMark = "\x00"

// diffOps iki satır dizisi arasındaki en kısa düzenleme betiğini üretir.
func diffOps(a, b []string) []op {
	// ortak önek/sonek kırp
	pre := 0
	for pre < len(a) && pre < len(b) && a[pre] == b[pre] {
		pre++
	}
	suf := 0
	for suf < len(a)-pre && suf < len(b)-pre && a[len(a)-1-suf] == b[len(b)-1-suf] {
		suf++
	}
	ma, mb := a[pre:len(a)-suf], b[pre:len(b)-suf]
	var ops []op
	for i := 0; i < pre; i++ {
		ops = append(ops, op{kind: opEq, text: a[i], a: i, b: i})
	}
	for _, o := range myers(ma, mb) {
		if o.a >= 0 {
			o.a += pre
		}
		if o.b >= 0 {
			o.b += pre
		}
		ops = append(ops, o)
	}
	for i := 0; i < suf; i++ {
		ops = append(ops, op{kind: opEq, text: a[len(a)-suf+i], a: len(a) - suf + i, b: len(b) - suf + i})
	}
	return ops
}

func myers(a, b []string) []op {
	n, m := len(a), len(b)
	if n == 0 && m == 0 {
		return nil
	}
	max := n + m
	off := max
	v := make([]int, 2*max+2)
	var trace [][]int
	found := false
	for d := 0; d <= max && !found; d++ {
		snap := make([]int, len(v))
		copy(snap, v)
		trace = append(trace, snap)
		for k := -d; k <= d; k += 2 {
			var x int
			if k == -d || (k != d && v[off+k-1] < v[off+k+1]) {
				x = v[off+k+1]
			} else {
				x = v[off+k-1] + 1
			}
			y := x - k
			for x < n && y < m && a[x] == b[y] {
				x++
				y++
			}
			v[off+k] = x
			if x >= n && y >= m {
				found = true
				break
			}
		}
	}
	// geri izleme
	var rev []op
	x, y := n, m
	for d := len(trace) - 1; d >= 0; d-- {
		vv := trace[d]
		k := x - y
		var pk int
		if k == -d || (k != d && vv[off+k-1] < vv[off+k+1]) {
			pk = k + 1
		} else {
			pk = k - 1
		}
		px := vv[off+pk]
		py := px - pk
		for x > px && y > py {
			x--
			y--
			rev = append(rev, op{kind: opEq, text: a[x], a: x, b: y})
		}
		if d > 0 {
			if x == px { // ekleme
				y--
				rev = append(rev, op{kind: opIns, text: b[y], a: -1, b: y})
			} else { // silme
				x--
				rev = append(rev, op{kind: opDel, text: a[x], a: x, b: -1})
			}
		}
	}
	out := make([]op, len(rev))
	for i := range rev {
		out[len(rev)-1-i] = rev[i]
	}
	return out
}

// UnifiedDiff old ve new metinleri arasındaki unified diff'i döndürür; fark yoksa "".
// name "a/<name>" ve "b/<name>" başlıklarında kullanılır.
func UnifiedDiff(name, oldText, newText string, context int) string {
	if oldText == newText {
		return ""
	}
	if context < 0 {
		context = 3
	}
	a := splitLines(oldText)
	b := splitLines(newText)
	ops := diffOps(a, b)
	pa, pb := 0, 0
	for i := range ops {
		ops[i].pa, ops[i].pb = pa, pb
		if ops[i].a >= 0 {
			pa++
		}
		if ops[i].b >= 0 {
			pb++
		}
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "--- a/%s\n+++ b/%s\n", name, name)

	var changes []int
	for i, o := range ops {
		if o.kind != opEq {
			changes = append(changes, i)
		}
	}
	for i := 0; i < len(changes); {
		start := changes[i] - context
		if start < 0 {
			start = 0
		}
		j := i
		end := changes[i] + context
		for j+1 < len(changes) && changes[j+1]-context <= end+1 {
			j++
			end = changes[j] + context
		}
		if end >= len(ops) {
			end = len(ops) - 1
		}
		writeHunk(&sb, ops[start:end+1])
		i = j + 1
	}
	return sb.String()
}

func writeHunk(sb *strings.Builder, ops []op) {
	aCnt, bCnt := 0, 0
	for _, o := range ops {
		if o.a >= 0 {
			aCnt++
		}
		if o.b >= 0 {
			bCnt++
		}
	}
	hs := func(start, cnt int) string {
		switch cnt {
		case 0:
			return fmt.Sprintf("%d,0", start) // boş aralık: önceki satırın numarası
		case 1:
			return fmt.Sprintf("%d", start+1)
		}
		return fmt.Sprintf("%d,%d", start+1, cnt)
	}
	fmt.Fprintf(sb, "@@ -%s +%s @@\n", hs(ops[0].pa, aCnt), hs(ops[0].pb, bCnt))
	for _, o := range ops {
		sb.WriteByte(byte(o.kind))
		text := o.text
		noEOL := strings.HasSuffix(text, noEOLMark)
		if noEOL {
			text = strings.TrimSuffix(text, noEOLMark)
		}
		sb.WriteString(text)
		sb.WriteByte('\n')
		if noEOL {
			sb.WriteString("\\ No newline at end of file\n")
		}
	}
}
