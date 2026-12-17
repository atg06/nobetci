package engine

import (
	"path"
	"strings"

	"github.com/atg06/nobetci/internal/template"
)

// Filters şablon seçim ölçütleridir; boş alan "hepsi" demektir. OZ-002
type Filters struct {
	Tags        []string            // en az biri eşleşmeli
	ExcludeTags []string            // biri bile eşleşirse elenir
	Severities  []template.Severity // listedeki derecelerden biri
	IDs         []string            // tam ad ya da glob (örn. "ssh-*")
}

// Match şablon filtrelerden geçiyorsa true.
func (f Filters) Match(t *template.Template) bool {
	if len(f.Tags) > 0 && !anyTag(t, f.Tags) {
		return false
	}
	if len(f.ExcludeTags) > 0 && anyTag(t, f.ExcludeTags) {
		return false
	}
	if len(f.Severities) > 0 {
		ok := false
		for _, s := range f.Severities {
			if s == t.Info.Severity {
				ok = true
			}
		}
		if !ok {
			return false
		}
	}
	if len(f.IDs) > 0 {
		ok := false
		for _, id := range f.IDs {
			if id == t.ID {
				ok = true
			} else if m, err := path.Match(id, t.ID); err == nil && m {
				ok = true
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

func anyTag(t *template.Template, tags []string) bool {
	for _, x := range tags {
		if t.HasTag(strings.TrimSpace(x)) {
			return true
		}
	}
	return false
}

// Apply süzülmüş şablon listesini döndürür (sıra korunur).
func (f Filters) Apply(ts []*template.Template) []*template.Template {
	out := make([]*template.Template, 0, len(ts))
	for _, t := range ts {
		if f.Match(t) {
			out = append(out, t)
		}
	}
	return out
}
