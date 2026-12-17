package report

import (
	"encoding/json"
	"io"

	"github.com/atg06/nobetci/internal/protocols"
	"github.com/atg06/nobetci/internal/template"
)

func init() { Register("json", JSON{}) }

// JSON tek bir girintili JSON nesnesi yazar: {summary, findings}. OZ-009
type JSON struct{}

type jsonSummary struct {
	Summary
	DurationMS int64          `json:"duration_ms"`
	Total      int            `json:"total"`
	BySeverity map[string]int `json:"by_severity"`
}

type jsonDoc struct {
	Summary  jsonSummary        `json:"summary"`
	Findings []protocols.Result `json:"findings"`
}

func (JSON) Write(w io.Writer, findings []protocols.Result, sum Summary) error {
	by := map[string]int{}
	for _, s := range template.AllSeverities() {
		by[s.String()] = 0
	}
	for s, n := range CountBySeverity(findings) {
		by[s.String()] = n
	}
	findings = PublicFindings(findings)
	if findings == nil {
		findings = []protocols.Result{} // null yerine []
	}
	doc := jsonDoc{
		Summary:  jsonSummary{Summary: sum, DurationMS: sum.Duration.Milliseconds(), Total: len(findings), BySeverity: by},
		Findings: findings,
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(doc)
}
