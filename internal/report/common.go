package report

import (
	"sort"
	"strings"

	"github.com/atg06/nobetci/internal/protocols"
	"github.com/atg06/nobetci/internal/redact"
	"github.com/atg06/nobetci/internal/template"
)

// sortedFindings en ciddi önce, eşitlikte gelen sırayı koruyarak kopya döner.
func sortedFindings(in []protocols.Result) []protocols.Result {
	out := append([]protocols.Result(nil), in...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Severity > out[j].Severity })
	return out
}

// descendingSeverities kritikten bilgiye dereceler.
func descendingSeverities() []template.Severity {
	all := template.AllSeverities()
	out := make([]template.Severity, 0, len(all))
	for i := len(all) - 1; i >= 0; i-- {
		out = append(out, all[i])
	}
	return out
}

// metaList Meta içindeki ayraçlı listeyi (tags: virgül, references: satır) böler.
func metaList(s, sep string) []string {
	var out []string
	for _, p := range strings.Split(s, sep) {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func tagsOf(r protocols.Result) []string       { return metaList(r.Meta["tags"], ",") }
func referencesOf(r protocols.Result) []string { return metaList(r.Meta["references"], "\n") }

func locationOrTarget(r protocols.Result) string {
	if r.Location != "" {
		return r.Location
	}
	return r.Target
}

// PublicMeta Meta'nın dışarı yazılabilir kopyasını döndürür (K-041): "_" ile başlayan iç anahtarlar
// ve "secret_hash" hiçbir raporda, watch geçmişinde ya da bildirimde yer almaz. Boş sonuç nil olur.
func PublicMeta(meta map[string]string) map[string]string {
	if len(meta) == 0 {
		return nil
	}
	out := make(map[string]string, len(meta))
	for k, v := range meta {
		if strings.HasPrefix(k, "_") || k == "secret_hash" {
			continue
		}
		out[k] = v
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// PublicFindings bulguların Meta'sı PublicMeta ile süzülmüş kopyasını döndürür (girdi değişmez).
func PublicFindings(in []protocols.Result) []protocols.Result {
	if in == nil {
		return nil
	}
	out := make([]protocols.Result, len(in))
	for i, r := range in {
		r.Meta = PublicMeta(r.Meta)
		// K-063: savunma derinliği; motor zaten maskeler, dışarıdan gelen kayıtlar için de uygulanır.
		r.Target = redact.URLUserinfo(r.Target)
		r.Location = redact.URLUserinfo(r.Location)
		r.Evidence = redact.URLUserinfo(r.Evidence)
		out[i] = r
	}
	return out
}
