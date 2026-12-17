// OZ-001: şablon önem derecesi (sıralanabilir).
package template

import (
	"fmt"
	"strings"
)

// Severity sıralanabilir önem derecesidir: info < low < medium < high < critical.
type Severity int

const (
	SeverityInfo Severity = iota
	SeverityLow
	SeverityMedium
	SeverityHigh
	SeverityCritical
)

var severityNames = []string{"info", "low", "medium", "high", "critical"}

// AllSeverities artan sırada tüm dereceleri döndürür.
func AllSeverities() []Severity {
	return []Severity{SeverityInfo, SeverityLow, SeverityMedium, SeverityHigh, SeverityCritical}
}

// ParseSeverity büyük/küçük harf duyarsız ayrıştırır.
func ParseSeverity(s string) (Severity, error) {
	t := strings.ToLower(strings.TrimSpace(s))
	for i, n := range severityNames {
		if n == t {
			return Severity(i), nil
		}
	}
	return SeverityInfo, fmt.Errorf("geçersiz severity %q (info, low, medium, high, critical)", s)
}

func (s Severity) String() string {
	if s < 0 || int(s) >= len(severityNames) {
		return "unknown"
	}
	return severityNames[s]
}

// Valid derece aralığındaysa true.
func (s Severity) Valid() bool { return s >= SeverityInfo && s <= SeverityCritical }

// AtLeast s >= min ise true.
func (s Severity) AtLeast(min Severity) bool { return s >= min }

func (s Severity) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

func (s *Severity) UnmarshalText(b []byte) error {
	v, err := ParseSeverity(string(b))
	if err != nil {
		return err
	}
	*s = v
	return nil
}
