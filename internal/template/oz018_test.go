package template

import (
	"strings"
	"testing"
)

func tpl(info, extra string) string {
	return "id: t-1\ninfo:\n  name: x\n  severity: low\n" + info + "\nfile:\n  - path: [etc/x]\n    matchers:\n      - type: word\n        words: [a]\n" + extra
}

func TestOZ018_ClassificationParses(t *testing.T) {
	src := tpl(`  classification:
    cwe-id: [CWE-798, CWE-259]
    cis:
      - 'Docker 4.1'
    owasp: A07:2021
    nist-800-53: ['IA-5(7)', AC-6]
    mitre-attack: [T1552.001, T1078]
`, "")
	tp, errs := Parse([]byte(src), "t.yaml")
	if len(errs) > 0 {
		t.Fatalf("hata: %v", errs)
	}
	c := tp.Info.Classification
	if len(c.CWE) != 2 || c.CWE[0] != "CWE-798" || len(c.CIS) != 1 || c.OWASP[0] != "A07:2021" ||
		len(c.NIST) != 2 || c.NIST[0] != "IA-5(7)" || len(c.MITRE) != 2 || c.IsZero() {
		t.Errorf("yanlış ayrıştırma: %+v", c)
	}
}

func TestOZ018_ClassificationValidation(t *testing.T) {
	bad := map[string]string{
		"cwe-id: [798]":                     "metin ya da metin listesi",
		"cwe-id: [cwe-798]":                 "geçersiz değer",
		"cwe-id: [CWE-]":                    "geçersiz değer",
		"mitre-attack: [T123]":              "geçersiz değer",
		"mitre-attack: [T1552.01]":          "geçersiz değer",
		"mitre-attack: [t1552]":             "geçersiz değer",
		"owasp: [A11:2021]":                 "geçersiz değer",
		"owasp: [A1:2021]":                  "geçersiz değer",
		"nist-800-53: ['ac6']":              "geçersiz değer",
		"cwe-id: {a: b}":                    "metin ya da metin listesi",
		"unknown-framework: [x]":            "bilinmeyen alan",
		"cwe-id: [CWE-1, 'CWE-2 trailing']": "geçersiz değer",
	}
	for body, want := range bad {
		_, errs := Parse([]byte(tpl("  classification:\n    "+body+"\n", "")), "t.yaml")
		if len(errs) == 0 {
			t.Errorf("%q kabul edilmemeliydi", body)
			continue
		}
		found := false
		for _, e := range errs {
			if strings.Contains(e.Msg, want) && e.Line > 0 {
				found = true
			}
		}
		if !found {
			t.Errorf("%q: %q içeren satır bilgili hata beklenir: %v", body, want, errs)
		}
	}
	for _, ok := range []string{"cwe-id: [CWE-1]", "cwe-id: CWE-798, CWE-259", "mitre-attack: [T1552, T1552.001]", "owasp: [A01:2021, A10:2021]", "nist-800-53: [AC-6, 'AC-6(1)', SC-8]", "cis: [anything goes 1.2.3]"} {
		if _, errs := Parse([]byte(tpl("  classification:\n    "+ok+"\n", "")), "t.yaml"); len(errs) > 0 {
			t.Errorf("%q geçerli olmalı: %v", ok, errs)
		}
	}
}

func TestOZ018_ClassificationOptionalAndNotMapping(t *testing.T) {
	tp, errs := Parse([]byte(tpl("", "")), "t.yaml")
	if len(errs) > 0 || !tp.Info.Classification.IsZero() {
		t.Fatalf("classification isteğe bağlı: %v", errs)
	}
	if _, errs := Parse([]byte(tpl("  classification: nope\n", "")), "t.yaml"); len(errs) == 0 {
		t.Error("eşleme olmayan classification reddedilmeli")
	}
}

func TestOZ018_ValidatorsExported(t *testing.T) {
	if !ValidateCWE("CWE-798") || ValidateCWE("CWE-79a") || !ValidateMITRE("T1078.003") || ValidateMITRE("T1078.3") ||
		!ValidateOWASP("A02:2021") || !ValidateNIST("AC-6(1)") {
		t.Error("doğrulayıcılar beklenen sonucu vermedi")
	}
}

func TestOZ020_FixSchema(t *testing.T) {
	ok := map[string]string{
		"replace":  "fix:\n  type: replace-line\n  match: '^a'\n  replace: 'b'\n",
		"replace0": "fix:\n  type: replace-line\n  match: '^a'\n  replace: ''\n",
		"append":   "fix:\n  type: append-line\n  line: 'x'\n",
		"appendg":  "fix:\n  type: append-line\n  line: 'x'\n  match: '^x'\n  before: '^Match'\n",
		"remove":   "fix:\n  type: remove-line\n  match: '^a'\n",
	}
	for name, f := range ok {
		tp, errs := Parse([]byte(tpl("", f)), "t.yaml")
		if len(errs) > 0 || tp.Fix == nil || tp.Fix.SrcLine == 0 {
			t.Errorf("%s: geçerli olmalı: %v", name, errs)
		}
	}
	bad := map[string]string{
		"type yok":          "fix:\n  match: a\n",
		"geçersiz tip":      "fix:\n  type: sed\n  match: a\n",
		"replace match yok": "fix:\n  type: replace-line\n  replace: b\n",
		"replace alanı yok": "fix:\n  type: replace-line\n  match: a\n",
		"bozuk regex":       "fix:\n  type: remove-line\n  match: '('\n",
		"remove+line":       "fix:\n  type: remove-line\n  match: a\n  line: b\n",
		"append line yok":   "fix:\n  type: append-line\n  match: a\n",
		"append+replace":    "fix:\n  type: append-line\n  line: a\n  replace: b\n",
		"before yanlış tip": "fix:\n  type: remove-line\n  match: a\n  before: b\n",
		"çok satırlı":       "fix:\n  type: append-line\n  line: \"a\\nb\"\n",
		"bilinmeyen alan":   "fix:\n  type: remove-line\n  match: a\n  sed: b\n",
		"eşleme değil":      "fix: replace\n",
	}
	for name, f := range bad {
		if _, errs := Parse([]byte(tpl("", f)), "t.yaml"); len(errs) == 0 {
			t.Errorf("%s: reddedilmeliydi", name)
		}
	}
}

func TestOZ020_FixOnlyForFileAndIaC(t *testing.T) {
	src := "id: t-2\ninfo:\n  name: x\n  severity: low\nhttp:\n  - path: ['/']\n    matchers:\n      - type: status\n        status: [200]\nfix:\n  type: remove-line\n  match: a\n"
	_, errs := Parse([]byte(src), "t.yaml")
	if len(errs) == 0 || !strings.Contains(errs[0].Msg, "file ve iac") {
		t.Errorf("http + fix reddedilmeli: %v", errs)
	}
	iac := "id: t-3\ninfo:\n  name: x\n  severity: low\niac:\n  - kind: dockerfile\n    matchers:\n      - type: regex\n        regex: ['^ADD']\nfix:\n  type: remove-line\n  match: '^ADD'\n"
	if _, errs := Parse([]byte(iac), "t.yaml"); len(errs) > 0 {
		t.Errorf("iac + fix geçerli olmalı: %v", errs)
	}
}
