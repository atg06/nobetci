// OZ-001: Şablon DSL modeli, ayrıştırma ve doğrulama.
package template

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/goccy/go-yaml"
	"github.com/goccy/go-yaml/ast"
	"github.com/goccy/go-yaml/parser"
)

// Info şablonun açıklayıcı bilgileridir.
type Info struct {
	Name        string   `json:"name"`
	Author      string   `json:"author,omitempty"`
	Severity    Severity `json:"severity"`
	Tags        []string `json:"tags,omitempty"`
	Description string   `json:"description,omitempty"`
	Remediation string   `json:"remediation,omitempty"`
	References  []string `json:"references,omitempty"`
	// Classification OZ-018: CWE/CIS/OWASP/NIST/MITRE eşlemesi (isteğe bağlı).
	Classification Classification `json:"classification,omitempty"`
}

// Block bir protokol bloğunun ham YAML'ıdır; çözümleme protokol paketine aittir.
type Block struct {
	Protocol string
	Index    int    // protokol içindeki sıra
	Line     int    // şablon dosyasındaki başlangıç satırı
	Raw      []byte // bloğun tek başına geçerli YAML'ı
}

// Template ayrıştırılmış bir şablondur.
type Template struct {
	ID     string
	Info   Info
	Source string // dosya yolu
	// Fix OZ-020: isteğe bağlı düzeltme önizleme bloğu (nil olabilir).
	Fix *Fix
	// Protocols protokol adı -> ham bloklar (file, secrets, http, tls, iac ...).
	Protocols map[string][]Block
}

// ProtocolNames şablonun kullandığı protokolleri sıralı döndürür.
func (t *Template) ProtocolNames() []string {
	n := make([]string, 0, len(t.Protocols))
	for k := range t.Protocols {
		n = append(n, k)
	}
	sort.Strings(n)
	return n
}

// HasTag etiket (büyük/küçük harf duyarsız) varsa true.
func (t *Template) HasTag(tag string) bool {
	for _, x := range t.Info.Tags {
		if strings.EqualFold(x, tag) {
			return true
		}
	}
	return false
}

var (
	protoMu    sync.RWMutex
	knownProto = map[string]bool{"file": true, "secrets": true, "http": true, "tls": true, "iac": true}
)

// AllowProtocol yeni bir protokol anahtarını şemada geçerli kılar
// (protocols.Register tarafından çağrılır).
func AllowProtocol(name string) {
	protoMu.Lock()
	knownProto[name] = true
	protoMu.Unlock()
}

func isProtocol(name string) bool {
	protoMu.RLock()
	defer protoMu.RUnlock()
	return knownProto[name]
}

func protocolList() string {
	protoMu.RLock()
	defer protoMu.RUnlock()
	n := make([]string, 0, len(knownProto))
	for k := range knownProto {
		n = append(n, k)
	}
	sort.Strings(n)
	return strings.Join(n, ", ")
}

// ValidationError satır bilgili doğrulama hatasıdır.
type ValidationError struct {
	File string
	Line int
	Msg  string
}

func (e *ValidationError) Error() string {
	switch {
	case e.File != "" && e.Line > 0:
		return fmt.Sprintf("%s:%d: %s", e.File, e.Line, e.Msg)
	case e.File != "":
		return fmt.Sprintf("%s: %s", e.File, e.Msg)
	default:
		return e.Msg
	}
}

var (
	idRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)
	lineRe = regexp.MustCompile(`\[(\d+):\d+\]`)
)

type verrs struct {
	file string
	list []*ValidationError
}

func (v *verrs) add(line int, format string, a ...any) {
	v.list = append(v.list, &ValidationError{File: v.file, Line: line, Msg: fmt.Sprintf(format, a...)})
}

func mapEntries(n ast.Node) ([]*ast.MappingValueNode, bool) {
	switch v := n.(type) {
	case *ast.MappingNode:
		return v.Values, true
	case *ast.MappingValueNode:
		return []*ast.MappingValueNode{v}, true
	}
	return nil, false
}

func lineOf(n ast.Node) int {
	if n == nil {
		return 0
	}
	if t := n.GetToken(); t != nil && t.Position != nil {
		return t.Position.Line
	}
	return 0
}

func keyOf(kv *ast.MappingValueNode) string {
	if t := kv.Key.GetToken(); t != nil {
		return t.Value
	}
	return kv.Key.String()
}

func toStrings(v any) ([]string, bool) {
	switch x := v.(type) {
	case nil:
		return nil, true
	case string:
		var out []string
		for _, p := range strings.Split(x, ",") {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
		return out, true
	case []any:
		var out []string
		for _, e := range x {
			s, ok := e.(string)
			if !ok {
				return nil, false
			}
			if s = strings.TrimSpace(s); s != "" {
				out = append(out, s)
			}
		}
		return out, true
	}
	return nil, false
}

// Parse bir şablon dosyasının içeriğini ayrıştırır ve doğrular. Hatalar satır bilgisi taşır.
func Parse(data []byte, file string) (*Template, []*ValidationError) {
	ve := &verrs{file: file}
	f, err := parser.ParseBytes(data, 0)
	if err != nil {
		line := 0
		if m := lineRe.FindStringSubmatch(err.Error()); m != nil {
			fmt.Sscanf(m[1], "%d", &line)
		}
		ve.add(line, "YAML sözdizimi hatası: %s", firstLine(err.Error()))
		return nil, ve.list
	}
	if len(f.Docs) == 0 || f.Docs[0].Body == nil {
		ve.add(1, "şablon boş")
		return nil, ve.list
	}
	if len(f.Docs) > 1 {
		ve.add(lineOf(f.Docs[1].Body), "bir dosyada yalnız bir şablon dokümanı olabilir")
	}
	entries, ok := mapEntries(f.Docs[0].Body)
	if !ok {
		ve.add(lineOf(f.Docs[0].Body), "şablon bir YAML eşlemesi (map) olmalı")
		return nil, ve.list
	}

	t := &Template{Source: file, Protocols: map[string][]Block{}}
	var haveID, haveInfo bool
	for _, kv := range entries {
		key, line := keyOf(kv), lineOf(kv.Key)
		switch {
		case key == "id":
			haveID = true
			var s string
			if err := yaml.NodeToValue(kv.Value, &s); err != nil || s == "" {
				ve.add(line, "id boş olmayan bir metin olmalı")
				continue
			}
			if !idRe.MatchString(s) {
				ve.add(line, "geçersiz id %q (küçük harf, rakam, '.', '_' ve '-' kullanın)", s)
				continue
			}
			t.ID = s
		case key == "info":
			haveInfo = true
			parseInfo(kv, &t.Info, ve)
		case key == "fix":
			parseFix(kv, &t.Fix, ve)
		case isProtocol(key):
			parseBlocks(kv, key, t, ve)
		default:
			ve.add(line, "bilinmeyen alan %q (protokoller: %s)", key, protocolList())
		}
	}
	if !haveID {
		ve.add(1, "zorunlu alan eksik: id")
	}
	if !haveInfo {
		ve.add(1, "zorunlu alan eksik: info")
	}
	if len(t.Protocols) == 0 {
		ve.add(1, "en az bir protokol bloğu gerekli (%s)", protocolList())
	}
	checkFixProtocols(t, ve)
	if len(ve.list) > 0 {
		return nil, ve.list
	}
	return t, nil
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

func parseInfo(kv *ast.MappingValueNode, info *Info, ve *verrs) {
	entries, ok := mapEntries(kv.Value)
	if !ok {
		ve.add(lineOf(kv.Key), "info bir eşleme olmalı")
		return
	}
	var haveName, haveSev bool
	for _, e := range entries {
		key, line := keyOf(e), lineOf(e.Key)
		var v any
		if err := yaml.NodeToValue(e.Value, &v); err != nil {
			ve.add(line, "info.%s okunamadı: %v", key, err)
			continue
		}
		str := func() (string, bool) {
			s, ok := v.(string)
			if !ok && v != nil {
				ve.add(line, "info.%s metin olmalı", key)
			}
			return strings.TrimSpace(s), ok
		}
		switch key {
		case "name":
			haveName = true
			if s, ok := str(); ok && s != "" {
				info.Name = s
			} else if ok {
				ve.add(line, "info.name boş olamaz")
			}
		case "author":
			l, ok := toStrings(v)
			if !ok {
				ve.add(line, "info.author metin ya da metin listesi olmalı")
			}
			info.Author = strings.Join(l, ", ")
		case "severity":
			s, ok := str()
			if !ok {
				continue
			}
			haveSev = true
			sev, err := ParseSeverity(s)
			if err != nil {
				ve.add(line, "info.severity: %v", err)
				continue
			}
			info.Severity = sev
		case "tags":
			l, ok := toStrings(v)
			if !ok {
				ve.add(line, "info.tags virgüllü metin ya da liste olmalı")
			}
			info.Tags = l
		case "description":
			info.Description, _ = str()
		case "remediation":
			info.Remediation, _ = str()
		case "references":
			l, ok := toStrings(v)
			if !ok {
				ve.add(line, "info.references metin ya da liste olmalı")
			}
			info.References = l
		case "classification":
			parseClassification(e, &info.Classification, ve)
		case "metadata":
			// serbest biçimli; yok sayılır
		default:
			ve.add(line, "info içinde bilinmeyen alan %q", key)
		}
	}
	if !haveName {
		ve.add(lineOf(kv.Key), "zorunlu alan eksik: info.name")
	}
	if !haveSev {
		ve.add(lineOf(kv.Key), "zorunlu alan eksik: info.severity")
	}
}

func parseBlocks(kv *ast.MappingValueNode, proto string, t *Template, ve *verrs) {
	var nodes []ast.Node
	if seq, ok := kv.Value.(*ast.SequenceNode); ok {
		nodes = seq.Values
	} else {
		nodes = []ast.Node{kv.Value}
	}
	if len(nodes) == 0 {
		ve.add(lineOf(kv.Key), "%s bloğu boş", proto)
		return
	}
	for _, n := range nodes {
		line := lineOf(n)
		if line == 0 {
			line = lineOf(kv.Key)
		}
		if _, ok := mapEntries(n); !ok {
			ve.add(line, "%s bloğu bir eşleme (map) olmalı", proto)
			continue
		}
		var v yaml.MapSlice
		if err := yaml.NodeToValue(n, &v); err != nil {
			ve.add(line, "%s bloğu okunamadı: %v", proto, err)
			continue
		}
		raw, err := yaml.Marshal(v)
		if err != nil {
			ve.add(line, "%s bloğu serileştirilemedi: %v", proto, err)
			continue
		}
		t.Protocols[proto] = append(t.Protocols[proto], Block{Protocol: proto, Index: len(t.Protocols[proto]), Line: line, Raw: raw})
	}
}
