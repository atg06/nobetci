package fix

import (
	"fmt"
	"strconv"
	"strings"
)

// ApplyDiff UnifiedDiff çıktısını old metne BELLEKTE uygular ve sonucu döndürür; diff'in
// özgün içerikle uyuşmadığı her durumda hata verir. Diff'lerin geçerliliğini doğrulamak içindir.
func ApplyDiff(old, diff string) (string, error) {
	oldLines := splitLines(old)
	raw := strings.Split(diff, "\n")
	if len(raw) > 0 && raw[len(raw)-1] == "" {
		raw = raw[:len(raw)-1]
	}
	// "\ No newline" işaretini önceki satıra iç işaretle katla
	var dl []string
	for _, l := range raw {
		if strings.HasPrefix(l, `\`) {
			if len(dl) == 0 {
				return "", fmt.Errorf("beklenmeyen işaret satırı")
			}
			dl[len(dl)-1] += noEOLMark
			continue
		}
		dl = append(dl, l)
	}
	var out []string
	pos := 0
	inHunk := false
	for _, l := range dl {
		switch {
		case strings.HasPrefix(l, "--- ") && !inHunk, strings.HasPrefix(l, "+++ ") && !inHunk:
		case strings.HasPrefix(l, "@@"):
			var a, ac, b, bc int
			if err := parseHunkHeader(l, &a, &ac, &b, &bc); err != nil {
				return "", err
			}
			start := a - 1
			if ac == 0 {
				start = a
			}
			if start < pos || start > len(oldLines) {
				return "", fmt.Errorf("hunk sırası/konumu geçersiz: %s", l)
			}
			out = append(out, oldLines[pos:start]...)
			pos = start
			inHunk = true
		case l == "" || !inHunk:
			return "", fmt.Errorf("beklenmeyen satır: %q", l)
		default:
			body := l[1:]
			switch l[0] {
			case ' ', '-':
				if pos >= len(oldLines) || oldLines[pos] != body {
					return "", fmt.Errorf("bağlam uyuşmuyor (eski satır %d): %q", pos+1, body)
				}
				pos++
				if l[0] == ' ' {
					out = append(out, body)
				}
			case '+':
				out = append(out, body)
			default:
				return "", fmt.Errorf("bilinmeyen diff satırı: %q", l)
			}
		}
	}
	out = append(out, oldLines[pos:]...)
	var sb strings.Builder
	for _, l := range out {
		if strings.HasSuffix(l, noEOLMark) {
			sb.WriteString(strings.TrimSuffix(l, noEOLMark))
		} else {
			sb.WriteString(l)
			sb.WriteByte('\n')
		}
	}
	return sb.String(), nil
}

func parseHunkHeader(l string, a, ac, b, bc *int) error {
	// @@ -a[,ac] +b[,bc] @@
	f := strings.Fields(l)
	if len(f) < 4 || f[0] != "@@" || f[1][0] != '-' || f[2][0] != '+' {
		return fmt.Errorf("hunk başlığı geçersiz: %q", l)
	}
	parse := func(s string, start, cnt *int) error {
		p := strings.SplitN(s[1:], ",", 2)
		v, err := strconv.Atoi(p[0])
		if err != nil {
			return err
		}
		*start, *cnt = v, 1
		if len(p) == 2 {
			if *cnt, err = strconv.Atoi(p[1]); err != nil {
				return err
			}
		}
		return nil
	}
	if err := parse(f[1], a, ac); err != nil {
		return err
	}
	return parse(f[2], b, bc)
}
