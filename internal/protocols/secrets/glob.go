package secrets

import "strings"

// globMatch slash ayraçlı yol için glob eşleştirir. "**" sıfır ya da daha fazla
// dizin bölümüne, "*" ve "?" tek bölüm içinde eşleşir. Desen "/" içermiyorsa
// yolun herhangi bir bölümüyle (dosya adı ya da dizin adı) eşleşebilir.
func globMatch(pattern, p string) bool {
	pattern = strings.TrimPrefix(pattern, "./")
	if pattern == "" {
		return false
	}
	ps := strings.Split(pattern, "/")
	segs := strings.Split(strings.Trim(p, "/"), "/")
	if len(ps) == 1 && ps[0] != "**" {
		for _, s := range segs {
			if segMatch(ps[0], s) {
				return true
			}
		}
		return false
	}
	return matchSegs(ps, segs)
}

func matchSegs(ps, ss []string) bool {
	for len(ps) > 0 {
		if ps[0] == "**" {
			for len(ps) > 1 && ps[1] == "**" {
				ps = ps[1:]
			}
			if len(ps) == 1 {
				return true
			}
			for i := 0; i <= len(ss); i++ {
				if matchSegs(ps[1:], ss[i:]) {
					return true
				}
			}
			return false
		}
		if len(ss) == 0 || !segMatch(ps[0], ss[0]) {
			return false
		}
		ps, ss = ps[1:], ss[1:]
	}
	return len(ss) == 0
}

// segMatch tek bölümde * ve ? destekler.
func segMatch(pat, s string) bool {
	pr, sr := []rune(pat), []rune(s)
	var pi, si int
	star, mark := -1, 0
	for si < len(sr) {
		switch {
		case pi < len(pr) && (pr[pi] == '?' || pr[pi] == sr[si]):
			pi++
			si++
		case pi < len(pr) && pr[pi] == '*':
			star, mark = pi, si
			pi++
		case star >= 0:
			pi = star + 1
			mark++
			si = mark
		default:
			return false
		}
	}
	for pi < len(pr) && pr[pi] == '*' {
		pi++
	}
	return pi == len(pr)
}

func anyGlob(globs []string, p string) bool {
	for _, g := range globs {
		if globMatch(g, p) {
			return true
		}
	}
	return false
}
