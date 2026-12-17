package osv

import (
	"math"
	"strconv"
	"strings"
)

// Level kaba önem düzeyi (template.Severity ile aynı sıra: 0 info ... 4 critical).
type Level int

const (
	LevelInfo Level = iota
	LevelLow
	LevelMedium
	LevelHigh
	LevelCritical
)

func (l Level) String() string {
	return [...]string{"info", "low", "medium", "high", "critical"}[l]
}

// SeverityInfo bir kaydın önem bilgisidir.
type SeverityInfo struct {
	Level  Level
	CVSS   string  // vektör dizesi (varsa)
	Score  float64 // hesaplanan temel puan (0 = bilinmiyor)
	Source string  // "database_specific", "cvss" ya da "default"
}

func levelFromWord(s string) (Level, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return LevelCritical, true
	case "high", "important":
		return LevelHigh, true
	case "moderate", "medium":
		return LevelMedium, true
	case "low":
		return LevelLow, true
	case "none", "info", "informational":
		return LevelInfo, true
	}
	return 0, false
}

func levelFromScore(s float64) Level {
	switch {
	case s >= 9.0:
		return LevelCritical
	case s >= 7.0:
		return LevelHigh
	case s >= 4.0:
		return LevelMedium
	case s > 0:
		return LevelLow
	}
	return LevelInfo
}

func strField(m map[string]any, k string) string {
	if m == nil {
		return ""
	}
	if s, ok := m[k].(string); ok {
		return s
	}
	return ""
}

// SeverityOf önem düzeyini belirler: database_specific.severity (kayıt, sonra affected) > CVSS vektörü > medium.
func (v *Vulnerability) SeverityOf(a *Affected) SeverityInfo {
	info := SeverityInfo{Level: LevelMedium, Source: "default"}
	// CVSS bilgisini her durumda topla (Meta için)
	for _, s := range v.Severity {
		t := strings.ToUpper(s.Type)
		if !strings.HasPrefix(t, "CVSS") {
			continue
		}
		info.CVSS = s.Score
		if lvl, score, ok := ParseCVSS(s.Score); ok {
			info.Score = score
			info.Level, info.Source = lvl, "cvss"
		}
		break
	}
	cands := []string{strField(v.DatabaseSpecific, "severity")}
	if a != nil {
		cands = append(cands, strField(a.DatabaseSpecific, "severity"), strField(a.EcosystemSpecific, "severity"))
	}
	for _, c := range cands {
		if lvl, ok := levelFromWord(c); ok {
			info.Level, info.Source = lvl, "database_specific"
			return info
		}
	}
	return info
}

// ParseCVSS CVSS v3.x vektöründen temel puanı hesaplar; v4 ve v2 için kaba eşleme yapar.
// Düz sayı ("7.5") da kabul edilir.
func ParseCVSS(vec string) (Level, float64, bool) {
	vec = strings.TrimSpace(vec)
	if f, err := strconv.ParseFloat(vec, 64); err == nil && f >= 0 && f <= 10 {
		return levelFromScore(f), f, true
	}
	parts := strings.Split(vec, "/")
	if len(parts) < 2 {
		return 0, 0, false
	}
	m := map[string]string{}
	for _, p := range parts[1:] {
		if i := strings.IndexByte(p, ':'); i > 0 {
			m[p[:i]] = p[i+1:]
		}
	}
	switch {
	case strings.HasPrefix(parts[0], "CVSS:3"):
		s, ok := cvss3Score(m)
		if !ok {
			return 0, 0, false
		}
		return levelFromScore(s), s, true
	case strings.HasPrefix(parts[0], "CVSS:4"):
		return cvss4Rough(m)
	}
	return 0, 0, false
}

func roundUp1(x float64) float64 {
	i := int64(math.Round(x * 100000))
	if i%10000 == 0 {
		return float64(i) / 100000.0
	}
	return (math.Floor(float64(i)/10000) + 1) / 10.0
}

func cvss3Score(m map[string]string) (float64, bool) {
	av := map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[m["AV"]]
	ac := map[string]float64{"L": 0.77, "H": 0.44}[m["AC"]]
	ui := map[string]float64{"N": 0.85, "R": 0.62}[m["UI"]]
	cia := map[string]float64{"H": 0.56, "L": 0.22, "N": 0}
	c, okc := cia[m["C"]]
	i, oki := cia[m["I"]]
	a, oka := cia[m["A"]]
	scope := m["S"]
	if av == 0 || ac == 0 || ui == 0 || !okc || !oki || !oka || (scope != "U" && scope != "C") {
		return 0, false
	}
	var pr float64
	switch m["PR"] {
	case "N":
		pr = 0.85
	case "L":
		pr = 0.62
		if scope == "C" {
			pr = 0.68
		}
	case "H":
		pr = 0.27
		if scope == "C" {
			pr = 0.5
		}
	default:
		return 0, false
	}
	iss := 1 - (1-c)*(1-i)*(1-a)
	var impact float64
	if scope == "U" {
		impact = 6.42 * iss
	} else {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}
	expl := 8.22 * av * ac * pr * ui
	if impact <= 0 {
		return 0, true
	}
	if scope == "U" {
		return roundUp1(math.Min(impact+expl, 10)), true
	}
	return roundUp1(math.Min(1.08*(impact+expl), 10)), true
}

// cvss4Rough CVSS v4 için tam hesap yerine etki/saldırı yüzeyine dayalı kaba eşleme yapar.
func cvss4Rough(m map[string]string) (Level, float64, bool) {
	if m["AV"] == "" || m["VC"] == "" {
		return 0, 0, false
	}
	high, low := 0, 0
	for _, k := range []string{"VC", "VI", "VA"} {
		switch m[k] {
		case "H":
			high++
		case "L":
			low++
		}
	}
	easy := m["AV"] == "N" && m["PR"] == "N" && m["UI"] == "N" && m["AT"] == "N"
	switch {
	case high == 3 && easy:
		return LevelCritical, 9.3, true
	case high >= 1 && m["AV"] == "N":
		return LevelHigh, 8.0, true
	case high >= 1:
		return LevelHigh, 7.0, true
	case low >= 1:
		return LevelMedium, 5.0, true
	}
	return LevelLow, 2.0, true
}
