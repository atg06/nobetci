package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/atg06/nobetci/internal/engine"
	"github.com/atg06/nobetci/internal/ignore"
	"github.com/atg06/nobetci/internal/protocols"
	"github.com/atg06/nobetci/internal/protocols/deps"
	"github.com/atg06/nobetci/internal/report"
	"github.com/atg06/nobetci/internal/template"
)

// filterFlags scan ve list tarafından paylaşılan şablon seçim bayraklarıdır.
type filterFlags struct {
	tags, excludeTags, severity, ids stringList
}

func (f *filterFlags) register(fs *flag.FlagSet) {
	fs.Var(&f.tags, "tags", "yalnız bu etiketlerden birini taşıyan şablonlar (virgülle)")
	fs.Var(&f.excludeTags, "exclude-tags", "bu etiketlerden birini taşıyan şablonları hariç tut")
	fs.Var(&f.severity, "severity", "yalnız bu dereceler: info,low,medium,high,critical")
	fs.Var(&f.ids, "id", "yalnız bu şablon kimlikleri (glob desteklenir, örn. ssh-*)")
}

func (f *filterFlags) toFilters() (engine.Filters, error) {
	out := engine.Filters{Tags: f.tags, ExcludeTags: f.excludeTags, IDs: f.ids}
	for _, s := range f.severity {
		sev, err := template.ParseSeverity(s)
		if err != nil {
			return out, err
		}
		out.Severities = append(out.Severities, sev)
	}
	return out, nil
}

func joinOr(s []string, def string) string {
	if len(s) == 0 {
		return def
	}
	return strings.Join(s, ",")
}

func errf(format string, a ...any) error { return fmt.Errorf(format, a...) }

// rlHelp -rl bayrağının ortak yardım metni (K-016).
const rlHelp = "saniyedeki en çok iş/istek; ağ taramasında aşırı yükü önler (0 = SINIRSIZ, bilerek kapatmak için)"

// defaultRateLimit K-016: varsayılan hız sınırı (istek/sn).
const defaultRateLimit = 50.0

// resolveScope K-021: --root / -t / -l girdilerinden (yerel kök, hedef listesi) üretir.
//
//   - --root verilirse yerel denetim açılır ve hedef listesine "local" eklenir.
//   - -t/-l yalnız ağ hedefleridir (URL, host, host:port); yol gibi görünenler reddedilir.
//   - `-t local` eski kullanımdır: uyarıyla `--root /`'a (root verilmemişse) eşlenir.
//   - Hiçbiri verilmezse yerel denetim (--root /) varsayılır.
func resolveScope(rootSet bool, root string, targets stringList, stderr io.Writer) (string, []string, error) {
	var net []string
	local := rootSet
	for _, t := range targets {
		if strings.EqualFold(t, protocols.LocalTarget) {
			fmt.Fprintln(stderr, "uyarı: `-t local` eski kullanımdır; yerel denetim için `--root DİZİN` kullanın (şimdilik --root / olarak eşlendi)")
			local = true
			continue
		}
		if !looksNetwork(t) {
			return "", nil, fmt.Errorf("hedef %q ağ hedefi (URL, host, host:port) gibi görünmüyor; yerel dizin denetimi için --root kullanın", t)
		}
		net = append(net, t)
	}
	if !rootSet {
		root = "/"
		if len(net) > 0 && !local {
			root = ""
		}
	}
	if len(net) == 0 && !local {
		fmt.Fprintln(stderr, "bilgi: hedef/--root verilmedi; yerel denetim (--root /) yapılıyor")
		local = true
	}
	if root != "" {
		// Göreli kök mutlak yapılır: bulgu konumları ve --fix-preview yolları tutarlı kalır.
		abs, err := filepath.Abs(root)
		if err != nil {
			return "", nil, fmt.Errorf("--root: %w", err)
		}
		root = abs
		// K-040: kök mevcut bir dizin olmalı; symlink çözülür (bulgu konumları ve Meta["root"] çözülmüş yolu taşır).
		st, err := os.Stat(root)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return "", nil, fmt.Errorf("--root %q bulunamadı: dizin yok", root)
			}
			return "", nil, fmt.Errorf("--root %q okunamadı: %w", root, err)
		}
		if !st.IsDir() {
			return "", nil, fmt.Errorf("--root %q bir dosya; tek dosya değil, DİZİN verin (örn. --root %s)", root, filepath.Dir(root))
		}
		if real, err := filepath.EvalSymlinks(root); err == nil {
			root = real
		}
	}
	out := dedupe(net)
	if local {
		out = append([]string{protocols.LocalTarget}, out...)
	}
	return root, out, nil
}

// looksNetwork s'nin URL/host/host:port biçiminde olup olmadığını söyler.
func looksNetwork(s string) bool {
	if s == "" || strings.ContainsAny(s, " \t\\") {
		return false
	}
	if strings.Contains(s, "://") {
		return true
	}
	switch s[0] {
	case '/', '.', '~':
		return false
	}
	return true
}

// rootWasSet bayrak komut satırında açıkça verildi mi.
func rootWasSet(fs *flag.FlagSet) bool {
	set := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "root" {
			set = true
		}
	})
	return set
}

// excludeHelp --exclude bayrağının ortak yardım metni (K-036).
const excludeHelp = "yerel protokollerde (file/secrets/iac/deps) dışlanacak gitignore benzeri desen (tekrarlanabilir, virgülle ayrılabilir; **, dizin için sonda /); ayrıca Root/" + ignore.FileName + " okunur"

// allowMissingDBHelp --allow-missing-db bayrağının ortak yardım metni (K-034).
const allowMissingDBHelp = "OSV veritabanı yokken deps taraması hata (çıkış 2) yerine uyarı verir; bağımlılıklar DENETLENMEZ"

// checkExclude --exclude desenlerini ve root/.nobetciignore'u önceden doğrular (geçersiz desen çıkış 2).
func checkExclude(root string, exclude stringList, noIgnoreFile bool) error {
	if _, err := ignore.LoadWith(root, exclude, noIgnoreFile); err != nil {
		return err
	}
	return nil
}

// leafErrors errors.Join ile birleştirilmiş hataları parçalarına ayırır.
func leafErrors(err error) []error {
	if j, ok := err.(interface{ Unwrap() []error }); ok {
		var out []error
		for _, e := range j.Unwrap() {
			out = append(out, leafErrors(e)...)
		}
		return out
	}
	return []error{err}
}

// allowDepsErrorsHelp --allow-deps-errors bayrağının ortak yardım metni (K-062).
const allowDepsErrorsHelp = "bozuk kilit dosyası / ayrıştırılamayan sürüm hatası çıkış 2 yerine uyarı verir; ilgili bağımlılıklar DENETLENMEZ"

// reportDepsErrors K-034/K-062: deps hatalarını (eksik OSV veritabanı, ayrıştırılamayan kilit dosyası/sürüm)
// ayrı ayrı stderr'e yazar; ölümcül (çıkış 2) olan varsa true döner. Birleşik hatalar parçalanır, böylece
// bozuk kilit dosyası + eksik veritabanı durumunda ikisi de görünür.
func reportDepsErrors(errs []*engine.RunError, allowDB, allowDeps bool, stderr io.Writer) bool {
	seen := map[string]bool{}
	var fatalDB, fatalUnparsed, warnDB, warnUnparsed bool
	for _, re := range errs {
		for _, e := range leafErrors(re.Err) {
			var kind string
			switch {
			case errors.Is(e, deps.ErrNoDB):
				kind = "db"
			case errors.Is(e, deps.ErrUnparsed):
				kind = "unparsed"
			default:
				continue
			}
			if seen[e.Error()] {
				continue
			}
			seen[e.Error()] = true
			allowed := (kind == "db" && allowDB) || (kind == "unparsed" && allowDeps)
			pre := "hata"
			if allowed {
				pre = "uyarı"
			}
			fmt.Fprintf(stderr, "%s: %v\n", pre, e)
			switch {
			case kind == "db" && allowed:
				warnDB = true
			case kind == "db":
				fatalDB = true
			case allowed:
				warnUnparsed = true
			default:
				fatalUnparsed = true
			}
		}
	}
	if warnDB {
		fmt.Fprintln(stderr, "uyarı: --allow-missing-db: bağımlılık zafiyetleri DENETLENMEDİ; önce `nobetci db update` çalıştırın")
	}
	if warnUnparsed {
		fmt.Fprintln(stderr, "uyarı: --allow-deps-errors: ayrıştırılamayan kilit dosyaları/sürümler DENETLENMEDİ")
	}
	if fatalDB {
		fmt.Fprintln(stderr, "hata: bağımlılık zafiyet taraması yapılamadı; `nobetci db update` ile veritabanını indirin (bilerek atlamak için --allow-missing-db)")
	}
	if fatalUnparsed {
		fmt.Fprintln(stderr, "hata: bazı kilit dosyaları/sürümler ayrıştırılamadı; düzeltin ya da bilerek atlamak için --allow-deps-errors verin")
	}
	return fatalDB || fatalUnparsed
}

// noIgnoreFileHelp --no-ignore-file bayrağının ortak yardım metni (K-061).
const noIgnoreFileHelp = "Root/" + ignore.FileName + " dosyasını ve satır içi nobetci:ignore işaretlerini YOK SAY (güvenilmeyen depo/fork PR için); --exclude etkilenmez"

// reportExcluded K-061: .nobetciignore uygulandıysa stderr'e özet yazar ve rapor özeti için Excluded döner.
func reportExcluded(info ignore.Info, stderr io.Writer) *report.Excluded {
	if info.Patterns == nil {
		return nil
	}
	if info.FilePatterns > 0 {
		fmt.Fprintf(stderr, "bilgi: %s: %d desen, %d dosya atlandı\n", ignore.FileName, info.FilePatterns, info.Files)
	}
	return &report.Excluded{Patterns: info.Patterns, Files: info.Files, Source: info.Source}
}
