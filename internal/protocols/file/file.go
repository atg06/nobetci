// Package file `file` protokolünü uygular: glob ile yerel dosyalarda eşleştirme ve dosya izni denetimi. OZ-004
//
// Blok şeması:
//
//	file:
//	  - path: [etc/ssh/sshd_config, "etc/ssh/sshd_config.d/*.conf", "**/id_rsa"]  # glob, "**" desteklenir (paths: takma ad)
//	    max-size: 1MB            # varsayılan 1MB; daha büyük dosyalar atlanır
//	    matchers: [...]          # OZ-003 eşleştiricileri (type: path için .yaml/.yml/.json dosyaları çözülür)
//	    matchers-condition: and  # and (varsayılan) | or
//	    extractors: [...]
//	    permissions:             # Unix; Windows'ta blok atlanır
//	      world-writable: true   # başkaları yazabilir (o+w)
//	      world-readable: true
//	      group-writable: true
//	      setuid: true
//	      setgid: true
//	      max-mode: "0640"       # bu maskenin dışında izin biti varsa eşleşir
//
// Yollar Input.Root'a göre çözülür; ".." yasak, symlink takip edilmez, ikili dosyalar atlanır.
package file

import (
	"context"
	"fmt"
	"io/fs"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/atg06/nobetci/internal/match"
	"github.com/atg06/nobetci/internal/protocols"
	"github.com/atg06/nobetci/internal/redact"
	"github.com/goccy/go-yaml"
)

func init() { protocols.Register(proto{}) }

type proto struct{}

func (proto) Name() string { return "file" }

// TargetKind K-021: yerel hedeflere uygulanır.
func (proto) TargetKind() protocols.Kind { return protocols.KindLocal }

// Permissions dosya izni koşullarıdır; belirtilen tüm koşullar sağlanmalıdır.
type Permissions struct {
	WorldWritable *bool  `yaml:"world-writable,omitempty"`
	WorldReadable *bool  `yaml:"world-readable,omitempty"`
	GroupWritable *bool  `yaml:"group-writable,omitempty"`
	Setuid        *bool  `yaml:"setuid,omitempty"`
	Setgid        *bool  `yaml:"setgid,omitempty"`
	MaxMode       string `yaml:"max-mode,omitempty"`

	maxMode fs.FileMode
	hasMax  bool
}

func (p *Permissions) empty() bool {
	return p.WorldWritable == nil && p.WorldReadable == nil && p.GroupWritable == nil &&
		p.Setuid == nil && p.Setgid == nil && p.MaxMode == ""
}

func (p *Permissions) compile() error {
	if p.empty() {
		return fmt.Errorf("permissions boş")
	}
	if p.MaxMode != "" {
		n, err := strconv.ParseUint(strings.TrimSpace(p.MaxMode), 8, 32)
		if err != nil || n > 07777 {
			return fmt.Errorf("geçersiz max-mode %q (sekizlik, örn. 0640)", p.MaxMode)
		}
		p.maxMode, p.hasMax = fs.FileMode(n&0o777), true
	}
	return nil
}

// check kip koşulları sağlıyorsa true ve kanıt metni döner.
func (p *Permissions) check(m fs.FileMode) (bool, string) {
	perm := m.Perm()
	tests := []struct {
		want *bool
		got  bool
	}{
		{p.WorldWritable, perm&0o002 != 0},
		{p.WorldReadable, perm&0o004 != 0},
		{p.GroupWritable, perm&0o020 != 0},
		{p.Setuid, m&fs.ModeSetuid != 0},
		{p.Setgid, m&fs.ModeSetgid != 0},
	}
	for _, t := range tests {
		if t.want != nil && *t.want != t.got {
			return false, ""
		}
	}
	if p.hasMax && perm&^p.maxMode == 0 {
		return false, ""
	}
	oct := perm
	if m&fs.ModeSetuid != 0 {
		oct |= 04000
	}
	if m&fs.ModeSetgid != 0 {
		oct |= 02000
	}
	if m&fs.ModeSticky != 0 {
		oct |= 01000
	}
	return true, fmt.Sprintf("mode %04o (%s)", uint32(oct), m.Perm().String())
}

type block struct {
	Path       []string          `yaml:"path"`
	Paths      []string          `yaml:"paths"`
	MaxSize    any               `yaml:"max-size"`
	Matchers   []match.Matcher   `yaml:"matchers"`
	Cond       string            `yaml:"matchers-condition"`
	Extractors []match.Extractor `yaml:"extractors"`
	Perm       *Permissions      `yaml:"permissions"`
}

type request struct {
	paths    []string
	maxSize  int64
	matchers []match.Matcher
	cond     match.Condition
	extr     []match.Extractor
	perm     *Permissions
	needYAML bool
}

// ParseCondition matchers-condition değerini doğrular (boş = and).
func ParseCondition(s string) (match.Condition, error) {
	switch strings.ToLower(s) {
	case "", "and":
		return match.And, nil
	case "or":
		return match.Or, nil
	}
	return "", fmt.Errorf("geçersiz matchers-condition %q (and, or)", s)
}

// CompileCommon matcher/extractor listelerini derler.
func CompileCommon(ms []match.Matcher, es []match.Extractor) error {
	if err := match.CompileAll(ms); err != nil {
		return err
	}
	for i := range es {
		if err := es[i].Compile(); err != nil {
			return fmt.Errorf("extractors[%d]: %w", i, err)
		}
	}
	return nil
}

func (proto) Compile(raw []byte) (protocols.Request, error) {
	var b block
	if err := yaml.UnmarshalWithOptions(raw, &b, yaml.Strict()); err != nil {
		return nil, fmt.Errorf("file bloğu: %v", err)
	}
	r := &request{matchers: b.Matchers, extr: b.Extractors, perm: b.Perm}
	r.paths = append(append(r.paths, b.Path...), b.Paths...)
	if len(r.paths) == 0 {
		return nil, fmt.Errorf("file bloğu: path gerekli")
	}
	for _, p := range r.paths {
		if err := ValidatePattern(p); err != nil {
			return nil, fmt.Errorf("file bloğu: %v", err)
		}
	}
	var err error
	if r.maxSize, err = ParseSize(b.MaxSize); err != nil {
		return nil, fmt.Errorf("file bloğu: %v", err)
	}
	if r.cond, err = ParseCondition(b.Cond); err != nil {
		return nil, fmt.Errorf("file bloğu: %v", err)
	}
	if err := CompileCommon(r.matchers, r.extr); err != nil {
		return nil, fmt.Errorf("file bloğu: %v", err)
	}
	if r.perm != nil {
		if err := r.perm.compile(); err != nil {
			return nil, fmt.Errorf("file bloğu: %v", err)
		}
	}
	if len(r.matchers) == 0 && r.perm == nil {
		return nil, fmt.Errorf("file bloğu: matchers ya da permissions gerekli")
	}
	for _, m := range r.matchers {
		if m.Type == "path" {
			r.needYAML = true
		}
	}
	return r, nil
}

func (r *request) Execute(ctx context.Context, in protocols.Input, emit func(protocols.Result)) error {
	if r.perm != nil && len(r.matchers) == 0 && runtime.GOOS == "windows" {
		return nil // Unix izin bitleri Windows'ta anlamsız
	}
	max := r.maxSize
	if max == 0 {
		max = in.Options.MaxFileSize
	}
	if max == 0 {
		max = DefaultMaxSize
	}
	root := in.RootOrDefault()
	return WalkIgnore(ctx, root, r.paths, in.Options.Ignore, func(e Entry) error {
		display := filepath.ToSlash(filepath.Join(root, filepath.FromSlash(e.Rel)))
		var evPerm string
		if r.perm != nil {
			if runtime.GOOS == "windows" {
				return nil
			}
			ok, ev := r.perm.check(e.Mode)
			if !ok {
				return nil
			}
			evPerm = ev
		}
		res := protocols.Result{Target: in.Target, Location: display, Meta: map[string]string{}}
		if len(r.matchers) == 0 {
			res.Evidence = evPerm
			emit(res)
			return nil
		}
		text, ok := ReadText(e, max)
		if !ok {
			return nil
		}
		data := match.MatchData{Body: text}
		if r.needYAML {
			if v, err := ParseStructured(e.Rel, text); err == nil {
				data.Structured = v
			}
		}
		okm, ev := match.MatchAll(r.matchers, r.cond, data)
		if !okm {
			return nil
		}
		extracted := match.ExtractAll(r.extr, data)
		// K-064: word/regex eşleştirici varsa eşleşen HER satır ayrı bulgudur (dosya başına en çok MaxFindingsPerFile).
		if lines := match.LineHits(r.matchers, r.cond, text); len(lines) > 0 {
			truncated := len(lines) > MaxFindingsPerFile
			if truncated {
				lines = lines[:MaxFindingsPerFile]
			}
			for i, line := range lines {
				one := protocols.Result{Target: in.Target, Location: fmt.Sprintf("%s:%d", display, line), Meta: map[string]string{}}
				one.Evidence = LineText(text, line)
				if evPerm != "" {
					if one.Evidence != "" {
						one.Evidence += " | "
					}
					one.Evidence += evPerm
				}
				one.Extracted = cloneExtracted(extracted)
				one.Evidence = redact.Line(one.Evidence) // K-020
				redact.Map(one.Extracted)
				if truncated && i == len(lines)-1 {
					one.Meta["truncated"] = "true"
				}
				emit(one)
			}
			return nil
		}
		if line := FindLine(text, ev); line > 0 {
			res.Location = fmt.Sprintf("%s:%d", display, line)
			res.Evidence = LineText(text, line)
		} else if len(ev) > 0 {
			res.Evidence = Clip(strings.Join(ev, "; "), 200)
		}
		if evPerm != "" {
			if res.Evidence != "" {
				res.Evidence += " | "
			}
			res.Evidence += evPerm
		}
		res.Extracted = extracted
		res.Evidence = redact.Line(res.Evidence) // K-020
		redact.Map(res.Extracted)
		emit(res)
		return nil
	})
}

// MaxFindingsPerFile K-064: bir dosyada word/regex eşleştiriciden üretilen en çok bulgu sayısı.
const MaxFindingsPerFile = 50

// cloneExtracted çıkarıcı sonuçlarının derin kopyasıdır (her bulgu kendi kopyasını maskeler).
func cloneExtracted(in map[string][]string) map[string][]string {
	if in == nil {
		return nil
	}
	out := make(map[string][]string, len(in))
	for k, v := range in {
		out[k] = append([]string(nil), v...)
	}
	return out
}

// ParseStructured .json/.yaml/.yml (ve uzantısız bilinmeyenler için YAML) dosyayı tek doküman olarak çözer.
func ParseStructured(name, text string) (any, error) {
	ext := strings.ToLower(filepath.Ext(name))
	if ext != ".json" && ext != ".yaml" && ext != ".yml" {
		return nil, fmt.Errorf("yapılandırılmış biçim değil")
	}
	var v any
	if err := yaml.Unmarshal([]byte(text), &v); err != nil {
		return nil, err
	}
	return v, nil
}
