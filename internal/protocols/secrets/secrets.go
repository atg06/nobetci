// Package secrets gizli bilgi sızıntısı tespiti protokolüdür. OZ-005
//
// Blok şeması:
//
//	secrets:
//	  - path: ["**/*"]            # taranacak glob'lar (vars. **/*)
//	    exclude: ["vendor/**"]    # ek hariç tutmalar (varsayılanlara eklenir)
//	    max-size: 1MB             # dosya başına üst sınır (sayı = bayt)
//	    rules:
//	      - id: aws-access-key
//	        regex: '\b(AKIA[A-Z0-9]{16})\b'
//	        group: 1              # gizli değerin yakalama grubu (vars. 0)
//	        entropy: 3.0          # min Shannon entropi (ops.)
//	        keywords: ["AKIA"]    # ön filtre, büyük/küçük harf duyarsız (ops.)
//	    allowlist:
//	      regex: ["EXAMPLE"]      # gizli değer ya da eşleşmeyle uyuşursa bastır
//	      paths: ["docs/**"]
//
// Gerçek gizli değer hiçbir çıktıya yazılmaz: Evidence maskelidir,
// Meta["_secret_digest"] sha256(gizli)'dır (iç; raporlara yazılmamalı).
package secrets

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/atg06/nobetci/internal/protocols"
	"github.com/atg06/nobetci/internal/redact"
	"github.com/goccy/go-yaml"
)

const (
	// IgnoreMarker satırı taramadan çıkarır.
	IgnoreMarker   = "nobetci:ignore"
	defaultMaxSize = 1 << 20
	maxLineBytes   = 1 << 20
)

var defaultExclude = []string{".git/**", "node_modules/**", "vendor/**", "*.min.js"}

func init() { protocols.Register(Protocol{}) }

// Protocol secrets protokolüdür.
type Protocol struct{}

func (Protocol) Name() string { return "secrets" }

// TargetKind K-021: yerel hedeflere uygulanır.
func (Protocol) TargetKind() protocols.Kind { return protocols.KindLocal }

type ruleYAML struct {
	ID       string   `yaml:"id"`
	Regex    string   `yaml:"regex"`
	Group    int      `yaml:"group"`
	Entropy  float64  `yaml:"entropy"`
	Keywords []string `yaml:"keywords"`
}

type allowYAML struct {
	Regex []string `yaml:"regex"`
	Paths []string `yaml:"paths"`
}

type blockYAML struct {
	Path      []string   `yaml:"path"`
	Exclude   []string   `yaml:"exclude"`
	Rules     []ruleYAML `yaml:"rules"`
	Allowlist allowYAML  `yaml:"allowlist"`
	MaxSize   any        `yaml:"max-size"`
}

type rule struct {
	id       string
	re       *regexp.Regexp
	group    int
	entropy  float64
	keywords []string // küçük harf
}

type request struct {
	paths      []string
	exclude    []string
	rules      []rule
	allowRe    []*regexp.Regexp
	allowPaths []string
	maxSize    int64
}

// Compile bloğu çözer ve doğrular.
func (Protocol) Compile(raw []byte) (protocols.Request, error) {
	var b blockYAML
	if err := yaml.UnmarshalWithOptions(raw, &b, yaml.Strict()); err != nil {
		return nil, fmt.Errorf("secrets: blok çözülemedi: %w", err)
	}
	if len(b.Rules) == 0 {
		return nil, fmt.Errorf("secrets: en az bir kural (rules) gerekli")
	}
	r := &request{paths: b.Path, allowPaths: b.Allowlist.Paths}
	if len(r.paths) == 0 {
		r.paths = []string{"**/*"}
	}
	r.exclude = append(append([]string{}, defaultExclude...), b.Exclude...)
	ms, err := parseSize(b.MaxSize)
	if err != nil {
		return nil, err
	}
	r.maxSize = ms
	seen := map[string]bool{}
	for i, ru := range b.Rules {
		if ru.ID == "" {
			return nil, fmt.Errorf("secrets: rules[%d]: id gerekli", i)
		}
		if seen[ru.ID] {
			return nil, fmt.Errorf("secrets: kural kimliği tekrar ediyor: %q", ru.ID)
		}
		seen[ru.ID] = true
		if ru.Regex == "" {
			return nil, fmt.Errorf("secrets: kural %q: regex gerekli", ru.ID)
		}
		re, err := regexp.Compile(ru.Regex)
		if err != nil {
			return nil, fmt.Errorf("secrets: kural %q: regex geçersiz: %w", ru.ID, err)
		}
		if ru.Group < 0 || ru.Group > re.NumSubexp() {
			return nil, fmt.Errorf("secrets: kural %q: group %d aralık dışı (0..%d)", ru.ID, ru.Group, re.NumSubexp())
		}
		if ru.Entropy < 0 {
			return nil, fmt.Errorf("secrets: kural %q: entropy negatif olamaz", ru.ID)
		}
		cr := rule{id: ru.ID, re: re, group: ru.Group, entropy: ru.Entropy}
		for _, k := range ru.Keywords {
			cr.keywords = append(cr.keywords, strings.ToLower(k))
		}
		r.rules = append(r.rules, cr)
	}
	for _, a := range b.Allowlist.Regex {
		re, err := regexp.Compile(a)
		if err != nil {
			return nil, fmt.Errorf("secrets: allowlist.regex geçersiz: %w", err)
		}
		r.allowRe = append(r.allowRe, re)
	}
	return r, nil
}

func parseSize(v any) (int64, error) {
	switch x := v.(type) {
	case nil:
		return 0, nil
	case int:
		return int64(x), nil
	case int64:
		return x, nil
	case uint64:
		return int64(x), nil
	case string:
		s := strings.ToUpper(strings.TrimSpace(x))
		mult := int64(1)
		for _, u := range []struct {
			suf string
			m   int64
		}{{"KB", 1 << 10}, {"MB", 1 << 20}, {"GB", 1 << 30}, {"B", 1}} {
			if strings.HasSuffix(s, u.suf) {
				mult, s = u.m, strings.TrimSpace(strings.TrimSuffix(s, u.suf))
				break
			}
		}
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil || n < 0 {
			return 0, fmt.Errorf("secrets: max-size geçersiz: %q", x)
		}
		return n * mult, nil
	}
	return 0, fmt.Errorf("secrets: max-size geçersiz tür")
}

// Mask gizli değeri maskeler (K-014: 16 karakterden kısa değerlerde hiç karakter gösterilmez,
// 16+ için ilk 4 karakter + "**** (len=N)"). Uygulama internal/redact paketindedir.
func Mask(secret string) string { return redact.Mask(secret) }

// Digest gizli değerin tam sha256'sıdır (hex). YALNIZ iç kullanım içindir (Meta["_secret_digest"]);
// baseline bunu yerel tuzlu HMAC ile sarar, raporlar "_" önekli Meta anahtarlarını yazmaz (K-041).
func Digest(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

// Execute Input.Root altını tarar.
func (r *request) Execute(ctx context.Context, in protocols.Input, emit func(protocols.Result)) error {
	root := in.RootOrDefault()
	limit := r.maxSize
	if limit == 0 {
		limit = in.Options.MaxFileSize
	}
	if limit == 0 {
		limit = defaultMaxSize
	}
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		if err != nil {
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil // okunamayan girdiyi atla
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return nil // symlink takip edilmez
		}
		rel, rerr := filepath.Rel(root, p)
		if rerr != nil || rel == "." {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if anyGlob(r.exclude, rel) {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if in.Options.Ignore.Match(rel, d.IsDir()) {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		if !anyGlob(r.paths, rel) || anyGlob(r.allowPaths, rel) {
			return nil
		}
		return r.scanFile(ctx, p, rel, limit, in.Target, in.Options.NoIgnoreFile, emit)
	})
}

func (r *request) scanFile(ctx context.Context, full, rel string, limit int64, target string, noMarker bool, emit func(protocols.Result)) error {
	f, err := os.Open(full)
	if err != nil {
		return nil
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || st.Size() > limit {
		return nil
	}
	br := bufio.NewReaderSize(f, 64<<10)
	head, _ := br.Peek(8000)
	if bytes.IndexByte(head, 0) >= 0 {
		return nil // ikili dosya
	}
	for ln := 1; ; ln++ {
		if ln%1024 == 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		line, rerr := readLine(br)
		if len(line) > 0 {
			r.scanLine(line, rel, ln, target, noMarker, emit)
		}
		if rerr != nil {
			return nil
		}
	}
}

// readLine satırı okur; maxLineBytes üstünü keser. Dosya sonunda err != nil döner.
func readLine(br *bufio.Reader) (string, error) {
	var buf []byte
	for {
		chunk, isPrefix, err := br.ReadLine()
		if err != nil {
			if err == io.EOF {
				return string(buf), io.EOF
			}
			return string(buf), err
		}
		if len(buf) < maxLineBytes {
			buf = append(buf, chunk...)
		}
		if !isPrefix {
			return string(buf), nil
		}
	}
}

func (r *request) scanLine(line, rel string, ln int, target string, noMarker bool, emit func(protocols.Result)) {
	if !noMarker && strings.Contains(line, IgnoreMarker) {
		return
	}
	lower := strings.ToLower(line)
	type span struct{ s, e int }
	done := map[span]bool{}
	for _, ru := range r.rules {
		if len(ru.keywords) > 0 {
			ok := false
			for _, k := range ru.keywords {
				if strings.Contains(lower, k) {
					ok = true
					break
				}
			}
			if !ok {
				continue
			}
		}
		for _, m := range ru.re.FindAllStringSubmatchIndex(line, -1) {
			s, e := m[2*ru.group], m[2*ru.group+1]
			if s < 0 || e <= s {
				continue
			}
			secret := line[s:e]
			if ru.entropy > 0 && Entropy(secret) < ru.entropy {
				continue
			}
			if r.allowed(secret, line[m[0]:m[1]]) {
				continue
			}
			sp := span{s, e}
			if done[sp] {
				continue
			}
			done[sp] = true
			col := len([]rune(line[:s])) + 1
			emit(protocols.Result{
				Target:   target,
				Location: fmt.Sprintf("%s:%d:%d", rel, ln, col),
				Evidence: Mask(secret),
				Meta:     map[string]string{"rule": ru.id, "_secret_digest": Digest(secret)},
			})
		}
	}
}

func (r *request) allowed(secret, match string) bool {
	for _, re := range r.allowRe {
		if re.MatchString(secret) || re.MatchString(match) {
			return true
		}
	}
	return false
}
