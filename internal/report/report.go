// Package report bulguları çıktı biçimlerine yazar. OZ-009
package report

import (
	"fmt"
	"io"
	"sort"
	"sync"
	"time"

	"github.com/atg06/nobetci/internal/protocols"
	"github.com/atg06/nobetci/internal/template"
)

// Excluded dışlama özetidir (K-061): .nobetciignore/--exclude ile bulguların sessizce
// gizlenmesini görünür kılar.
type Excluded struct {
	Patterns []string `json:"patterns"`
	Files    int      `json:"files"`
	Source   string   `json:"source"`
}

// Summary tarama özetidir.
type Summary struct {
	Version   string `json:"version,omitempty"`
	Targets   int    `json:"targets"`
	Templates int    `json:"templates"`
	Skipped   int    `json:"skipped_blocks,omitempty"`
	// Suppressed baseline ile bastırılan bulgu sayısıdır (OZ-010).
	Suppressed int           `json:"suppressed,omitempty"`
	Duration   time.Duration `json:"-"`
	Errors     []string      `json:"errors,omitempty"`
	NoColor    bool          `json:"-"` // yalnız console tarafından okunur
	// Excluded dışlama kuralı uygulandıysa özetidir (K-061); yoksa nil.
	Excluded *Excluded `json:"excluded,omitempty"`
}

// CountBySeverity bulguları dereceye göre sayar.
func CountBySeverity(findings []protocols.Result) map[template.Severity]int {
	m := map[template.Severity]int{}
	for _, f := range findings {
		m[f.Severity]++
	}
	return m
}

// Reporter bir çıktı biçimidir.
type Reporter interface {
	Write(w io.Writer, findings []protocols.Result, summary Summary) error
}

var (
	mu       sync.RWMutex
	registry = map[string]Reporter{}
)

// Register çıktı biçimini kaydeder; yinelenen ad panic eder.
func Register(name string, r Reporter) {
	mu.Lock()
	defer mu.Unlock()
	if _, dup := registry[name]; dup {
		panic(fmt.Sprintf("report: %q zaten kayıtlı", name))
	}
	registry[name] = r
}

// Get kayıtlı biçimi döndürür.
func Get(name string) (Reporter, bool) {
	mu.RLock()
	defer mu.RUnlock()
	r, ok := registry[name]
	return r, ok
}

// Names kayıtlı biçim adlarını sıralı döndürür.
func Names() []string {
	mu.RLock()
	defer mu.RUnlock()
	n := make([]string, 0, len(registry))
	for k := range registry {
		n = append(n, k)
	}
	sort.Strings(n)
	return n
}

// excludedLine Excluded özetinin tek satırlık Türkçe metnidir ("" = yok).
func excludedLine(sum Summary) string {
	e := sum.Excluded
	if e == nil {
		return ""
	}
	return fmt.Sprintf("dışlanan: %d desen (%s), %d dosya atlandı [%s]", len(e.Patterns), joinPatterns(e.Patterns), e.Files, e.Source)
}

func joinPatterns(p []string) string {
	const max = 8
	out := p
	more := 0
	if len(p) > max {
		out, more = p[:max], len(p)-max
	}
	s := ""
	for i, x := range out {
		if i > 0 {
			s += ", "
		}
		s += x
	}
	if more > 0 {
		s += fmt.Sprintf(" +%d", more)
	}
	return s
}
