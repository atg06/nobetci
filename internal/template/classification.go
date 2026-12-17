// OZ-018: uyum sınıflandırması (CWE/CIS/OWASP/NIST/MITRE) ve OZ-020: fix bloğu şeması.
package template

import (
	"regexp"
	"strings"

	"github.com/goccy/go-yaml"
	"github.com/goccy/go-yaml/ast"
)

// Classification şablonun uyum çerçevelerine eşlemesidir. Alanların hepsi isteğe bağlıdır.
// YAML anahtarları: cwe-id, cis, owasp, nist-800-53, mitre-attack.
type Classification struct {
	CWE   []string `json:"cwe,omitempty"`
	CIS   []string `json:"cis,omitempty"`
	OWASP []string `json:"owasp,omitempty"`
	NIST  []string `json:"nist,omitempty"`
	MITRE []string `json:"mitre,omitempty"`
}

// IsZero hiçbir çerçeve doldurulmamışsa true.
func (c Classification) IsZero() bool {
	return len(c.CWE)+len(c.CIS)+len(c.OWASP)+len(c.NIST)+len(c.MITRE) == 0
}

var (
	cweRe   = regexp.MustCompile(`^CWE-[0-9]+$`)
	mitreRe = regexp.MustCompile(`^T[0-9]{4}(\.[0-9]{3})?$`)
	owaspRe = regexp.MustCompile(`^A(0[1-9]|10):20[0-9]{2}$`)
	nistRe  = regexp.MustCompile(`^[A-Z]{2}-[0-9]{1,2}(\([0-9]{1,2}\))?$`)
)

// ValidateCWE "CWE-798" biçimini doğrular.
func ValidateCWE(s string) bool { return cweRe.MatchString(s) }

// ValidateMITRE "T1078" ya da "T1078.003" biçimini doğrular.
func ValidateMITRE(s string) bool { return mitreRe.MatchString(s) }

// ValidateOWASP "A02:2021" biçimini doğrular.
func ValidateOWASP(s string) bool { return owaspRe.MatchString(s) }

// ValidateNIST "AC-6" ya da "AC-6(1)" biçimini doğrular.
func ValidateNIST(s string) bool { return nistRe.MatchString(s) }

func parseClassification(kv *ast.MappingValueNode, c *Classification, ve *verrs) {
	entries, ok := mapEntries(kv.Value)
	if !ok {
		ve.add(lineOf(kv.Key), "info.classification bir eşleme olmalı")
		return
	}
	for _, e := range entries {
		key, line := keyOf(e), lineOf(e.Key)
		var v any
		if err := yaml.NodeToValue(e.Value, &v); err != nil {
			ve.add(line, "info.classification.%s okunamadı: %v", key, err)
			continue
		}
		list, ok := toStrings(v)
		if !ok {
			ve.add(line, "info.classification.%s metin ya da metin listesi olmalı", key)
			continue
		}
		check := func(valid func(string) bool, what string) []string {
			for _, s := range list {
				if !valid(s) {
					ve.add(line, "info.classification.%s: geçersiz değer %q (beklenen: %s)", key, s, what)
				}
			}
			return list
		}
		switch key {
		case "cwe-id":
			c.CWE = check(ValidateCWE, "CWE-<sayı>")
		case "cis":
			c.CIS = list
		case "owasp":
			c.OWASP = check(ValidateOWASP, "A01:2021 gibi")
		case "nist-800-53":
			c.NIST = check(ValidateNIST, "AC-6 ya da AC-6(1) gibi")
		case "mitre-attack":
			c.MITRE = check(ValidateMITRE, "T1078 ya da T1078.003")
		default:
			ve.add(line, "info.classification içinde bilinmeyen alan %q (cwe-id, cis, owasp, nist-800-53, mitre-attack)", key)
		}
	}
}

// Fix tipleri (OZ-020).
const (
	FixReplaceLine = "replace-line"
	FixAppendLine  = "append-line"
	FixRemoveLine  = "remove-line"
)

// Fix şablonun isteğe bağlı düzeltme önerisidir. Yalnız önizleme için kullanılır;
// hiçbir koşulda dosyaya yazılmaz (K-018).
type Fix struct {
	Type    string `json:"type"`
	Match   string `json:"match,omitempty"`   // düzenli ifade (RE2)
	Replace string `json:"replace,omitempty"` // replace-line: $1/${1} grupları
	Line    string `json:"line,omitempty"`    // append-line: eklenecek satır
	Before  string `json:"before,omitempty"`  // append-line: bu ifadeyle eşleşen ilk satırdan ÖNCE ekle (yoksa dosya sonu)
	SrcLine int    `json:"-"`                 // şablon dosyasındaki satır
}

func parseFix(kv *ast.MappingValueNode, f **Fix, ve *verrs) {
	entries, ok := mapEntries(kv.Value)
	if !ok {
		ve.add(lineOf(kv.Key), "fix bir eşleme olmalı")
		return
	}
	fx := &Fix{SrcLine: lineOf(kv.Key)}
	have := map[string]bool{}
	for _, e := range entries {
		key, line := keyOf(e), lineOf(e.Key)
		var v any
		if err := yaml.NodeToValue(e.Value, &v); err != nil {
			ve.add(line, "fix.%s okunamadı: %v", key, err)
			continue
		}
		s, isStr := v.(string)
		if !isStr {
			ve.add(line, "fix.%s metin olmalı", key)
			continue
		}
		have[key] = true
		switch key {
		case "type":
			fx.Type = strings.TrimSpace(s)
		case "match":
			fx.Match = s
		case "replace":
			fx.Replace = s
		case "line":
			fx.Line = s
		case "before":
			fx.Before = s
		default:
			ve.add(line, "fix içinde bilinmeyen alan %q (type, match, replace, line, before)", key)
		}
	}
	line := fx.SrcLine
	if strings.ContainsAny(fx.Replace, "\n") || strings.ContainsAny(fx.Line, "\n") {
		ve.add(line, "fix.replace ve fix.line tek satır olmalı")
	}
	for name, expr := range map[string]string{"match": fx.Match, "before": fx.Before} {
		if expr == "" {
			continue
		}
		if _, err := regexp.Compile(expr); err != nil {
			ve.add(line, "fix.%s geçersiz düzenli ifade: %v", name, err)
		}
	}
	if fx.Before != "" && fx.Type != FixAppendLine {
		ve.add(line, "fix.before yalnız append-line ile kullanılır")
	}
	switch fx.Type {
	case FixReplaceLine:
		if fx.Match == "" || !have["replace"] {
			ve.add(line, "fix.type replace-line için match ve replace gerekli")
		}
		if have["line"] {
			ve.add(line, "fix.line yalnız append-line ile kullanılır")
		}
	case FixRemoveLine:
		if fx.Match == "" {
			ve.add(line, "fix.type remove-line için match gerekli")
		}
		if have["line"] || have["replace"] {
			ve.add(line, "remove-line yalnız match alır")
		}
	case FixAppendLine:
		if strings.TrimSpace(fx.Line) == "" {
			ve.add(line, "fix.type append-line için line gerekli")
		}
		if have["replace"] {
			ve.add(line, "fix.replace append-line ile kullanılmaz")
		}
	case "":
		ve.add(line, "zorunlu alan eksik: fix.type")
	default:
		ve.add(line, "geçersiz fix.type %q (replace-line, append-line, remove-line)", fx.Type)
	}
	*f = fx
}

// checkFixProtocols fix bloğunun yalnız file/iac şablonlarında anlamlı olduğunu denetler.
func checkFixProtocols(t *Template, ve *verrs) {
	if t.Fix == nil {
		return
	}
	for p := range t.Protocols {
		if p != "file" && p != "iac" {
			ve.add(t.Fix.SrcLine, "fix yalnız file ve iac protokolleriyle kullanılabilir (şablon %q kullanıyor)", p)
			return
		}
	}
}
