package match

import (
	"fmt"
	"regexp"
	"strings"
)

// Extractor eşleşen yanıttan değer çıkarır. OZ-003
type Extractor struct {
	Type  string   `yaml:"type" json:"type"` // regex | kv
	Part  string   `yaml:"part,omitempty" json:"part,omitempty"`
	Name  string   `yaml:"name,omitempty" json:"name,omitempty"` // çıktı anahtarı; kv için aranan anahtar
	Regex []string `yaml:"regex,omitempty" json:"regex,omitempty"`
	Group int      `yaml:"group,omitempty" json:"group,omitempty"`

	res []*regexp.Regexp
}

// Compile alanları doğrular.
func (e *Extractor) Compile() error {
	e.res = nil
	if _, err := (MatchData{}).part(e.Part); err != nil {
		return err
	}
	switch e.Type {
	case "regex":
		if len(e.Regex) == 0 {
			return fmt.Errorf("regex çıkarıcı için regex gerekli")
		}
		for _, r := range e.Regex {
			re, err := regexp.Compile(r)
			if err != nil {
				return fmt.Errorf("geçersiz regex %q: %v", r, err)
			}
			if e.Group < 0 || e.Group > re.NumSubexp() {
				return fmt.Errorf("group %d, %q içinde yok", e.Group, r)
			}
			e.res = append(e.res, re)
		}
	case "kv":
		if e.Name == "" {
			return fmt.Errorf("kv çıkarıcı için name (anahtar) gerekli")
		}
	case "":
		return fmt.Errorf("çıkarıcı type gerekli (regex, kv)")
	default:
		return fmt.Errorf("bilinmeyen çıkarıcı type %q", e.Type)
	}
	return nil
}

// Key çıktı anahtarıdır.
func (e *Extractor) Key() string {
	if e.Name != "" {
		return e.Name
	}
	return "extracted"
}

// Extract değerleri döndürür (tekrarsız, bulunma sırasıyla).
func (e *Extractor) Extract(d MatchData) []string {
	if e.res == nil && e.Type == "regex" {
		if e.Compile() != nil {
			return nil
		}
	}
	var out []string
	seen := map[string]bool{}
	add := func(s string) {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	switch e.Type {
	case "regex":
		text, _ := d.part(e.Part)
		for _, re := range e.res {
			for _, m := range re.FindAllStringSubmatch(text, -1) {
				add(m[e.Group])
			}
		}
	case "kv":
		if strings.EqualFold(e.Part, "header") || strings.EqualFold(e.Part, "headers") {
			if vals, ok := d.Header(e.Name); ok {
				for _, v := range vals {
					add(v)
				}
			}
			return out
		}
		text, _ := d.part(e.Part)
		for _, line := range strings.Split(text, "\n") {
			line = strings.TrimSpace(line)
			i := strings.IndexAny(line, "=:")
			if i <= 0 {
				continue
			}
			if strings.EqualFold(strings.TrimSpace(line[:i]), e.Name) {
				add(strings.Trim(strings.TrimSpace(line[i+1:]), `"'`))
			}
		}
	}
	return out
}

// ExtractAll tüm çıkarıcıları çalıştırır; boş sonuçlar atlanır.
func ExtractAll(exs []Extractor, d MatchData) map[string][]string {
	var out map[string][]string
	for i := range exs {
		vals := exs[i].Extract(d)
		if len(vals) == 0 {
			continue
		}
		if out == nil {
			out = map[string][]string{}
		}
		out[exs[i].Key()] = append(out[exs[i].Key()], vals...)
	}
	return out
}
