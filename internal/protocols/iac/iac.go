// Package iac `iac` protokolünü uygular: Dockerfile, docker-compose, Kubernetes ve genel YAML/JSON denetimi. OZ-008
//
// Blok şeması:
//
//	iac:
//	  - kind: dockerfile|compose|kubernetes|yaml|json   # zorunlu
//	    path: ["**/Dockerfile"]   # glob; dockerfile/compose/kubernetes için varsayılan vardır (paths: takma ad)
//	    max-size: 1MB
//	    matchers: [...]           # word/regex gövde üzerinde, path (type: path) yapılandırılmış veri üzerinde
//	    matchers-condition: and   # and (varsayılan) | or
//	    extractors: [...]
//
// Eşleştirme verisi:
//
//	dockerfile : Body = normalleştirilmiş talimatlar ("CMD args", devam satırları birleşik, yorumsuz, satır başı =
//	             talimat). Structured = {instructions:[{cmd,args,line}], from:[imaj...], final-from, user (son aşamanın
//	             son USER'ı; yoksa anahtar yok), healthcheck:bool, expose:[...], stages:int,
//	             stage-names:[küçük harf AS adları], external-from:[{image,line}] (önceki aşama adına, scratch'e ya da
//	             $değişkene atıfta bulunmayan FROM imajları)}. Location dosya:satır.
//	compose    : Body = ham metin, Structured = belge (services: map). Location dosya[:satır].
//	kubernetes : çok dokümanlı YAML; her doküman ayrı değerlendirilir (apiVersion+kind olmayanlar atlanır).
//	             Structured = doküman + "podSpec" (Pod, Deployment, StatefulSet, DaemonSet, ReplicaSet,
//	             ReplicationController, Job, CronJob için normalleştirilmiş pod spec) + "allContainers"
//	             (containers+initContainers+ephemeralContainers). Location dosya#doküman-index (0 tabanlı),
//	             Meta: kind, name, namespace, line (bulunabilirse).
//	yaml/json  : Structured = belge(ler); birden çok doküman varsa Location dosya#index.
package iac

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/atg06/nobetci/internal/match"
	"github.com/atg06/nobetci/internal/protocols"
	"github.com/atg06/nobetci/internal/protocols/file"
	"github.com/atg06/nobetci/internal/redact"
	"github.com/goccy/go-yaml"
)

func init() { protocols.Register(proto{}) }

type proto struct{}

func (proto) Name() string { return "iac" }

// TargetKind K-021: yerel hedeflere uygulanır.
func (proto) TargetKind() protocols.Kind { return protocols.KindLocal }

type block struct {
	Kind       string            `yaml:"kind"`
	Path       []string          `yaml:"path"`
	Paths      []string          `yaml:"paths"`
	MaxSize    any               `yaml:"max-size"`
	Matchers   []match.Matcher   `yaml:"matchers"`
	Cond       string            `yaml:"matchers-condition"`
	Extractors []match.Extractor `yaml:"extractors"`
}

type request struct {
	kind    string
	paths   []string
	maxSize int64
	ms      []match.Matcher
	cond    match.Condition
	extr    []match.Extractor
}

var defaultPaths = map[string][]string{
	"dockerfile": {"**/Dockerfile", "**/Dockerfile.*", "**/*.dockerfile", "**/Containerfile"},
	"compose":    {"**/docker-compose*.yml", "**/docker-compose*.yaml", "**/compose.yml", "**/compose.yaml", "**/compose.*.yml", "**/compose.*.yaml"},
	"kubernetes": {"**/*.yaml", "**/*.yml"},
}

func (proto) Compile(raw []byte) (protocols.Request, error) {
	var b block
	if err := yaml.UnmarshalWithOptions(raw, &b, yaml.Strict()); err != nil {
		return nil, fmt.Errorf("iac bloğu: %v", err)
	}
	r := &request{kind: strings.ToLower(b.Kind), ms: b.Matchers, extr: b.Extractors}
	switch r.kind {
	case "dockerfile", "compose", "kubernetes", "yaml", "json":
	case "":
		return nil, fmt.Errorf("iac bloğu: kind gerekli (dockerfile, compose, kubernetes, yaml, json)")
	default:
		return nil, fmt.Errorf("iac bloğu: bilinmeyen kind %q (dockerfile, compose, kubernetes, yaml, json)", b.Kind)
	}
	r.paths = append(append(r.paths, b.Path...), b.Paths...)
	if len(r.paths) == 0 {
		r.paths = defaultPaths[r.kind]
	}
	if len(r.paths) == 0 {
		return nil, fmt.Errorf("iac bloğu: kind %s için path gerekli", r.kind)
	}
	for _, p := range r.paths {
		if err := file.ValidatePattern(p); err != nil {
			return nil, fmt.Errorf("iac bloğu: %v", err)
		}
	}
	var err error
	if r.maxSize, err = file.ParseSize(b.MaxSize); err != nil {
		return nil, fmt.Errorf("iac bloğu: %v", err)
	}
	if r.cond, err = file.ParseCondition(b.Cond); err != nil {
		return nil, fmt.Errorf("iac bloğu: %v", err)
	}
	if len(r.ms) == 0 {
		return nil, fmt.Errorf("iac bloğu: matchers gerekli")
	}
	if err := file.CompileCommon(r.ms, r.extr); err != nil {
		return nil, fmt.Errorf("iac bloğu: %v", err)
	}
	return r, nil
}

// unit tek değerlendirme birimidir (dosya ya da dosya içi doküman).
type unit struct {
	body     string
	data     match.MatchData
	suffix   string            // "#idx" ya da ""
	meta     map[string]string // kind/name...
	lineBase int               // body içi satır -> dosya satırı kaydırması
	lineMap  []int             // dockerfile: normalleştirilmiş satır -> özgün satır (1 tabanlı)
	raw      string            // evidence metni için özgün dosya metni
	// extLine dockerfile: external-from imajı -> ilk FROM satırı (path kanıtı satır taşımaz).
	extLine map[string]int
}

func (r *request) Execute(ctx context.Context, in protocols.Input, emit func(protocols.Result)) error {
	max := r.maxSize
	if max == 0 {
		max = in.Options.MaxFileSize
	}
	root := in.RootOrDefault()
	return file.WalkIgnore(ctx, root, r.paths, in.Options.Ignore, func(e file.Entry) error {
		text, ok := file.ReadText(e, max)
		if !ok {
			return nil
		}
		display := filepath.ToSlash(filepath.Join(root, filepath.FromSlash(e.Rel)))
		var pending []protocols.Result // satır bulguları: kesilirse sonuncusuna truncated=true yazılır
		truncated := false
		for _, u := range r.units(e.Rel, text) {
			okm, ev := match.MatchAll(r.ms, r.cond, u.data)
			if !okm {
				continue
			}
			extracted := match.ExtractAll(r.extr, u.data)
			// K-064: word/regex eşleştirici varsa eşleşen HER satır ayrı bulgudur (dosya başına en çok 50).
			if lines := match.LineHits(r.ms, r.cond, u.body); len(lines) > 0 {
				for _, bl := range lines {
					line, ok := u.mapLine(bl)
					if !ok {
						continue
					}
					if len(pending) >= file.MaxFindingsPerFile {
						truncated = true
						break
					}
					res := protocols.Result{Target: in.Target, Location: display + u.suffix, Meta: cloneMeta(u.meta)}
					if u.suffix == "" {
						res.Location = fmt.Sprintf("%s:%d", display, line)
					} else {
						res.Meta["line"] = fmt.Sprint(line)
					}
					res.Evidence = redact.Line(file.LineText(u.raw, line)) // K-020
					res.Extracted = cloneExtr(extracted)
					redact.Map(res.Extracted)
					pending = append(pending, res)
				}
				continue
			}
			res := protocols.Result{Target: in.Target, Location: display + u.suffix, Meta: u.meta}
			if line := u.fileLine(ev); line > 0 {
				if u.suffix == "" {
					res.Location = fmt.Sprintf("%s:%d", display, line)
				} else {
					if res.Meta == nil {
						res.Meta = map[string]string{}
					}
					res.Meta["line"] = fmt.Sprint(line)
				}
				res.Evidence = file.LineText(u.raw, line)
			} else if len(ev) > 0 {
				res.Evidence = file.Clip(strings.Join(ev, "; "), 200)
			}
			res.Extracted = extracted
			res.Evidence = redact.Line(res.Evidence) // K-020
			redact.Map(res.Extracted)
			emit(res)
		}
		if truncated && len(pending) > 0 {
			pending[len(pending)-1].Meta["truncated"] = "true"
		}
		for _, p := range pending {
			emit(p)
		}
		return nil
	})
}

// mapLine unit gövdesindeki 1 tabanlı satırı özgün dosya satırına çevirir (fileLine ile aynı eşleme).
func (u unit) mapLine(l int) (int, bool) {
	if l <= 0 {
		return 0, false
	}
	if u.lineMap != nil {
		if l-1 < len(u.lineMap) {
			return u.lineMap[l-1], u.lineMap[l-1] > 0
		}
		return 0, false
	}
	return l + u.lineBase, true
}

func cloneMeta(m map[string]string) map[string]string {
	out := make(map[string]string, len(m)+2)
	for k, v := range m {
		out[k] = v
	}
	return out
}

func cloneExtr(in map[string][]string) map[string][]string {
	if in == nil {
		return nil
	}
	out := make(map[string][]string, len(in))
	for k, v := range in {
		out[k] = append([]string(nil), v...)
	}
	return out
}

// fileLine kanıttan özgün dosyadaki 1 tabanlı satırı bulur (0 = bulunamadı).
func (u unit) fileLine(ev []string) int {
	if u.extLine != nil {
		best := 0
		for _, e := range ev {
			if _, img, ok := strings.Cut(e, "]."); ok && strings.HasPrefix(e, "external-from[") {
				img = strings.TrimPrefix(img, "image=")
				if l := u.extLine[img]; l > 0 && (best == 0 || l < best) {
					best = l
				}
			}
		}
		if best > 0 {
			return best
		}
	}
	l := file.FindLine(u.body, ev)
	if l <= 0 {
		return 0
	}
	if u.lineMap != nil {
		if l-1 < len(u.lineMap) {
			return u.lineMap[l-1]
		}
		return 0
	}
	return l + u.lineBase
}

func (r *request) units(rel, text string) []unit {
	switch r.kind {
	case "dockerfile":
		return []unit{dockerUnit(text)}
	case "json":
		var v any
		if err := yaml.Unmarshal([]byte(text), &v); err != nil || v == nil {
			return nil
		}
		return []unit{{body: text, raw: text, data: match.MatchData{Body: text, Structured: v}}}
	case "compose":
		var v any
		if err := yaml.Unmarshal([]byte(text), &v); err != nil || v == nil {
			return nil
		}
		return []unit{{body: text, raw: text, data: match.MatchData{Body: text, Structured: v}}}
	}
	docs := splitDocs(text)
	var out []unit
	for _, d := range docs {
		var v any
		if err := yaml.Unmarshal([]byte(d.text), &v); err != nil || v == nil {
			continue
		}
		u := unit{body: d.text, raw: text, lineBase: d.startLine - 1}
		u.raw = text
		if r.kind == "kubernetes" {
			m, ok := v.(map[string]any)
			if !ok {
				continue
			}
			kind, _ := m["kind"].(string)
			if _, hasAPI := m["apiVersion"].(string); !hasAPI || kind == "" {
				continue
			}
			v = normalizeK8s(m, kind)
			u.meta = k8sMeta(m, kind)
			u.suffix = fmt.Sprintf("#%d", d.index)
		} else if len(docs) > 1 {
			u.suffix = fmt.Sprintf("#%d", d.index)
		}
		u.data = match.MatchData{Body: d.text, Structured: v}
		out = append(out, u)
	}
	return out
}
