package match

import (
	"strings"
	"testing"
)

func qdoc(containers ...any) MatchData {
	return MatchData{Structured: map[string]any{"spec": map[string]any{"containers": containers}}}
}

func ctr(name string, sc map[string]any) map[string]any {
	c := map[string]any{"name": name, "image": name + ":1"}
	if sc != nil {
		c["securityContext"] = sc
	}
	return c
}

// OZ-003 K-043: quantifier any|all tablo testi (negative birleşimleri dahil).
func TestOZ003_Quantifier(t *testing.T) {
	hard := map[string]any{"allowPrivilegeEscalation": false}
	soft := map[string]any{"allowPrivilegeEscalation": true}
	p := "spec.containers[*].securityContext.allowPrivilegeEscalation"
	mk := func(q string, neg bool, eq any) Matcher {
		return Matcher{Type: "path", Path: p, Equals: eq, Negative: neg, Quantifier: q}
	}
	tests := []struct {
		name string
		m    Matcher
		d    MatchData
		want bool
	}{
		// varsayılan (any) davranışı değişmez: sert konteyner çıplak olanı maskeler
		{"any default masks", mk("", true, false), qdoc(ctr("a", hard), ctr("b", nil)), false},
		{"any explicit masks", mk("any", true, false), qdoc(ctr("a", hard), ctr("b", nil)), false},
		// all, olumlu
		{"all positive every", mk("all", false, false), qdoc(ctr("a", hard), ctr("b", hard)), true},
		{"all positive one missing", mk("all", false, false), qdoc(ctr("a", hard), ctr("b", nil)), false},
		{"all positive one wrong", mk("all", false, false), qdoc(ctr("a", hard), ctr("b", soft)), false},
		// all + negative = "hepsi ayarlamış değil" (en az biri ayarlamamış)
		{"all+neg one bare", mk("all", true, false), qdoc(ctr("a", hard), ctr("b", nil)), true},
		{"all+neg one soft", mk("all", true, false), qdoc(ctr("a", hard), ctr("b", soft)), true},
		{"all+neg first bare", mk("all", true, false), qdoc(ctr("a", nil), ctr("b", hard)), true},
		{"all+neg all hardened", mk("all", true, false), qdoc(ctr("a", hard), ctr("b", hard)), false},
		{"all+neg single hardened", mk("all", true, false), qdoc(ctr("a", hard)), false},
		{"all+neg single bare", mk("all", true, false), qdoc(ctr("a", nil)), true},
		// boş genişleme: all=false; negative ile true (şablonlar image-exists koruması ekler)
		{"all empty list", mk("all", false, false), qdoc(), false},
		{"all empty list negative", mk("all", true, false), qdoc(), true},
		{"all missing prefix", mk("all", false, false), MatchData{Structured: map[string]any{"spec": map[string]any{}}}, false},
		// exists:false ile all: hiçbir konteyner ayarlamamış olmalı
		{"all exists false none set", Matcher{Type: "path", Path: p, Exists: bp(false), Quantifier: "all"}, qdoc(ctr("a", nil), ctr("b", nil)), true},
		{"all exists false one set", Matcher{Type: "path", Path: p, Exists: bp(false), Quantifier: "all"}, qdoc(ctr("a", nil), ctr("b", hard)), false},
		// iç joker "herhangi biri" kalır: capabilities.drop[*] her konteynerde ALL içermeli
		{"all inner wild ok", Matcher{Type: "path", Path: "spec.containers[*].securityContext.capabilities.drop[*]", Regex: []string{`(?i)^ALL$`}, Quantifier: "all"},
			qdoc(ctr("a", map[string]any{"capabilities": map[string]any{"drop": []any{"NET_RAW", "ALL"}}}),
				ctr("b", map[string]any{"capabilities": map[string]any{"drop": []any{"all"}}})), true},
		{"all inner wild one lacks", Matcher{Type: "path", Path: "spec.containers[*].securityContext.capabilities.drop[*]", Regex: []string{`(?i)^ALL$`}, Quantifier: "all"},
			qdoc(ctr("a", map[string]any{"capabilities": map[string]any{"drop": []any{"ALL"}}}), ctr("b", nil)), false},
		// jokersiz yol: all == any
		{"all without wildcard", Matcher{Type: "path", Path: "spec.containers[0].name", Equals: "a", Quantifier: "all"}, qdoc(ctr("a", nil)), true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.m.Compile(); err != nil {
				t.Fatal(err)
			}
			if got, _ := tc.m.Match(tc.d); got != tc.want {
				t.Fatalf("got %v want %v", got, tc.want)
			}
		})
	}
}

// OZ-003 K-043: kanıt ilk ihlal eden öğenin somut yolunu ve imajını içerir.
func TestOZ003_QuantifierEvidence(t *testing.T) {
	m := Matcher{Type: "path", Path: "spec.containers[*].securityContext.allowPrivilegeEscalation", Equals: false, Negative: true, Quantifier: "all"}
	if err := m.Compile(); err != nil {
		t.Fatal(err)
	}
	hard := map[string]any{"allowPrivilegeEscalation": false}
	ok, ev := m.Match(qdoc(ctr("a", hard), ctr("redis", nil), ctr("c", nil)))
	if !ok || len(ev) != 1 {
		t.Fatalf("ok=%v ev=%v", ok, ev)
	}
	for _, w := range []string{"spec.containers[1].securityContext.allowPrivilegeEscalation (yok)", "image=redis:1"} {
		if !strings.Contains(ev[0], w) {
			t.Fatalf("kanıtta %q yok: %q", w, ev[0])
		}
	}
	ok, ev = m.Match(qdoc(ctr("a", hard), ctr("b", map[string]any{"allowPrivilegeEscalation": true})))
	if !ok || !strings.Contains(ev[0], "containers[1].securityContext.allowPrivilegeEscalation=true") {
		t.Fatalf("ok=%v ev=%v", ok, ev)
	}
}

// OZ-003 K-043: geçersiz/yanlış yerde quantifier derleme hatasıdır.
func TestOZ003_QuantifierCompileErrors(t *testing.T) {
	for _, m := range []Matcher{
		{Type: "path", Path: "a[*]", Exists: bp(true), Quantifier: "some"},
		{Type: "word", Words: []string{"x"}, Quantifier: "all"},
	} {
		if err := m.Compile(); err == nil {
			t.Fatalf("hata bekleniyordu: %+v", m)
		}
	}
}
