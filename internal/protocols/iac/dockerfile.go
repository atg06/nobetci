package iac

import (
	"strings"

	"github.com/atg06/nobetci/internal/match"
)

// dockerUnit Dockerfile'ı talimat listesine çözümler.
func dockerUnit(text string) unit {
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	var (
		instr     []any
		body      []string
		lineMap   []int
		from      []string
		stages    []any // küçük harfli AS adları (K-052)
		extLine   = map[string]int{}
		ext       []any // önceki aşamaya/scratch'e/değişkene atıfta bulunmayan FROM imajları
		finalFrom string
		user      string
		hasUser   bool
		health    bool
		expose    []any
	)
	for i := 0; i < len(lines); i++ {
		t := strings.TrimSpace(lines[i])
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		start := i + 1
		for strings.HasSuffix(t, "\\") && i+1 < len(lines) {
			t = strings.TrimSpace(strings.TrimSuffix(t, "\\"))
			// devam satırlarındaki yorum/boş satırlar atlanır
			for i+1 < len(lines) {
				n := strings.TrimSpace(lines[i+1])
				if n == "" || strings.HasPrefix(n, "#") {
					i++
					continue
				}
				break
			}
			if i+1 >= len(lines) {
				break
			}
			i++
			t = strings.TrimSpace(t + " " + strings.TrimSpace(lines[i]))
		}
		t = strings.TrimSpace(strings.TrimSuffix(t, "\\"))
		cmd, args, _ := strings.Cut(t, " ")
		if j := strings.IndexAny(t, " \t"); j > 0 {
			cmd, args = t[:j], strings.TrimSpace(t[j:])
		}
		cmd = strings.ToUpper(cmd)
		instr = append(instr, map[string]any{"cmd": cmd, "args": args, "line": start})
		body = append(body, strings.TrimSpace(cmd+" "+args))
		lineMap = append(lineMap, start)
		switch cmd {
		case "FROM":
			img, as := "", ""
			fs := strings.Fields(args)
			for j, f := range fs {
				if !strings.HasPrefix(f, "--") {
					img = f
					if j+2 < len(fs) && strings.EqualFold(fs[j+1], "AS") {
						as = strings.ToLower(fs[j+2])
					}
					break
				}
			}
			from = append(from, img)
			// external-from: yalnız dış imajlar (önceki aşama adı, scratch ve $değişken hariç).
			// Aşama adı karşılaştırması büyük/küçük harfe duyarsız ve yalnız ÖNCEKİ aşamalara bakar.
			if img != "" && !strings.Contains(img, "$") && !strings.EqualFold(img, "scratch") && !containsStage(stages, strings.ToLower(img)) {
				ext = append(ext, map[string]any{"image": img, "line": start})
				if _, ok := extLine[img]; !ok {
					extLine[img] = start
				}
			}
			if as != "" {
				stages = append(stages, as)
			}
			finalFrom, user, hasUser = img, "", false
		case "USER":
			user, hasUser = strings.TrimSpace(args), true
		case "HEALTHCHECK":
			if !strings.HasPrefix(strings.ToUpper(args), "NONE") {
				health = true
			}
		case "EXPOSE":
			for _, p := range strings.Fields(args) {
				expose = append(expose, p)
			}
		}
	}
	if stages == nil {
		stages = []any{}
	}
	if ext == nil {
		ext = []any{}
	}
	fromAny := make([]any, len(from))
	for i, f := range from {
		fromAny[i] = f
	}
	st := map[string]any{
		"instructions":  instr,
		"from":          fromAny,
		"final-from":    finalFrom,
		"healthcheck":   health,
		"expose":        expose,
		"stages":        len(from),
		"stage-names":   stages,
		"external-from": ext,
	}
	if hasUser {
		st["user"] = user
	}
	nb := strings.Join(body, "\n")
	return unit{body: nb, raw: text, lineMap: lineMap, data: match.MatchData{Body: nb, Structured: st}, extLine: extLine}
}

func containsStage(stages []any, name string) bool {
	for _, s := range stages {
		if s == name {
			return true
		}
	}
	return false
}
