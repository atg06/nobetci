package serve

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/atg06/nobetci/internal/protocols"
	"github.com/atg06/nobetci/internal/report"
)

type runSummary struct {
	ID       string         `json:"id"`
	Source   string         `json:"source"`
	Time     string         `json:"time"`
	Round    int            `json:"round,omitempty"`
	Total    int            `json:"total"`
	Counts   map[string]int `json:"counts"`
	New      int            `json:"new"`
	Resolved int            `json:"resolved"`
	Baseline bool           `json:"baseline"` // aynı kaynakta ilk çalıştırma: fark yok
}

type badge struct {
	Fw   string `json:"fw"`
	Text string `json:"text"`
	Href string `json:"href,omitempty"`
}

type ref struct {
	Text string `json:"text"`
	Href string `json:"href,omitempty"` // yalnız http(s)
}

type finding struct {
	FP          string              `json:"fp"`
	TemplateID  string              `json:"template_id"`
	Severity    string              `json:"severity"`
	Name        string              `json:"name"`
	Target      string              `json:"target"`
	Location    string              `json:"location"`
	Evidence    string              `json:"evidence"`
	Extracted   map[string][]string `json:"extracted,omitempty"`
	Description string              `json:"description"`
	Remediation string              `json:"remediation"`
	Protocol    string              `json:"protocol"`
	Tags        []string            `json:"tags"`
	Badges      []badge             `json:"badges"`
	References  []ref               `json:"references"`
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(true)
	_ = enc.Encode(v)
}

func notFound(w http.ResponseWriter) {
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "bulunamadı"})
}

func splitList(s, sep string) []string {
	var out []string
	for _, p := range strings.Split(s, sep) {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

var frameworks = []struct{ key, name string }{
	{"cwe", "CWE"}, {"owasp", "OWASP"}, {"nist", "NIST"}, {"cis", "CIS"}, {"mitre", "MITRE"},
}

func toFinding(r protocols.Result, fp string) finding {
	ev := r.Evidence
	if len(ev) > maxEvidence {
		ev = ev[:maxEvidence] + "\n… (kesildi)"
	}
	loc := r.Location
	if loc == "" {
		loc = r.Target
	}
	f := finding{
		FP: fp, TemplateID: r.TemplateID, Severity: r.Severity.String(),
		Name: r.Name, Target: r.Target, Location: loc, Evidence: ev, Extracted: r.Extracted,
		Description: r.Meta["description"], Remediation: r.Meta["remediation"], Protocol: r.Meta["protocol"],
		Tags: splitList(r.Meta["tags"], ","), Badges: []badge{}, References: []ref{},
	}
	if f.Tags == nil {
		f.Tags = []string{}
	}
	for _, fw := range frameworks {
		for _, c := range splitList(r.Meta[fw.key], ",") {
			b := badge{Fw: fw.name, Text: c}
			if fw.key == "cwe" {
				if n := strings.TrimPrefix(strings.ToUpper(c), "CWE-"); isDigits(n) {
					b.Href = "https://cwe.mitre.org/data/definitions/" + n + ".html"
				}
			}
			f.Badges = append(f.Badges, b)
		}
	}
	for _, t := range splitList(r.Meta["references"], "\n") {
		rf := ref{Text: t}
		if u, err := url.Parse(t); err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" {
			rf.Href = t
		}
		f.References = append(f.References, rf)
	}
	return f
}

func isDigits(s string) bool {
	if s == "" || len(s) > 7 {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func summarize(recs []*runRec, r *runRec) runSummary {
	s := runSummary{
		ID: r.ID, Source: r.Source, Time: r.Time.Format(time.RFC3339), Round: r.Round,
		Total: len(r.Findings), Counts: sevCounts(r.Findings),
	}
	prev := prevOf(recs, r)
	if prev == nil {
		s.Baseline = true
		return s
	}
	for fp := range r.fps {
		if !prev.fps[fp] {
			s.New++
		}
	}
	for fp := range prev.fps {
		if !r.fps[fp] {
			s.Resolved++
		}
	}
	return s
}

func (s *Server) apiRuns(w http.ResponseWriter, r *http.Request) {
	recs := s.store.all()
	out := make([]runSummary, 0, len(recs))
	for _, rec := range recs {
		out = append(out, summarize(recs, rec))
	}
	writeJSON(w, 200, map[string]any{"runs": out})
}

func (s *Server) apiRun(w http.ResponseWriter, r *http.Request) {
	recs := s.store.all()
	rec := s.store.get(r.PathValue("id"))
	if rec == nil {
		notFound(w)
		return
	}
	fs := make([]finding, 0, len(rec.Findings))
	for i, f := range rec.Findings {
		fs = append(fs, toFinding(f, rec.fpList[i]))
	}
	writeJSON(w, 200, map[string]any{"run": summarize(recs, rec), "findings": fs})
}

func (s *Server) apiTrend(w http.ResponseWriter, r *http.Request) {
	recs := s.store.all()
	type pt struct {
		ID     string         `json:"id"`
		Source string         `json:"source"`
		Time   string         `json:"time"`
		Total  int            `json:"total"`
		Counts map[string]int `json:"counts"`
	}
	pts := make([]pt, 0, len(recs))
	for _, rec := range recs {
		pts = append(pts, pt{rec.ID, rec.Source, rec.Time.Format(time.RFC3339), len(rec.Findings), sevCounts(rec.Findings)})
	}
	writeJSON(w, 200, map[string]any{"points": pts})
}

func (s *Server) apiCompliance(w http.ResponseWriter, r *http.Request) {
	rec := s.store.get(r.PathValue("id"))
	if rec == nil {
		notFound(w)
		return
	}
	type row struct {
		Framework string   `json:"framework"`
		Control   string   `json:"control"`
		Findings  int      `json:"findings"`
		Templates []string `json:"templates"`
	}
	rows := []row{}
	for _, c := range report.BuildCompliance(rec.Findings) {
		rows = append(rows, row{c.Framework, c.Control, c.Findings, c.Templates})
	}
	writeJSON(w, 200, map[string]any{"id": rec.ID, "rows": rows})
}

// apiDiff ?from=ID&to=ID: from'da olup to'da olmayanlar ÇÖZÜLEN, tersi YENİ.
func (s *Server) apiDiff(w http.ResponseWriter, r *http.Request) {
	a, b := s.store.get(r.URL.Query().Get("from")), s.store.get(r.URL.Query().Get("to"))
	if a == nil || b == nil {
		notFound(w)
		return
	}
	out := map[string]any{"from": a.ID, "to": b.ID}
	newF, resF := []finding{}, []finding{}
	seen := map[string]bool{}
	unchanged := 0
	for i, f := range b.Findings {
		fp := b.fpList[i]
		if seen[fp] {
			continue
		}
		seen[fp] = true
		if a.fps[fp] {
			unchanged++
		} else {
			newF = append(newF, toFinding(f, fp))
		}
	}
	seen = map[string]bool{}
	for i, f := range a.Findings {
		fp := a.fpList[i]
		if seen[fp] {
			continue
		}
		seen[fp] = true
		if !b.fps[fp] {
			resF = append(resF, toFinding(f, fp))
		}
	}
	out["new"], out["resolved"], out["unchanged"] = newF, resF, unchanged
	writeJSON(w, 200, out)
}
