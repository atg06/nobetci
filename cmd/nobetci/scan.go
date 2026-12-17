package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/atg06/nobetci/internal/baseline"
	"github.com/atg06/nobetci/internal/engine"
	"github.com/atg06/nobetci/internal/protocols"
	"github.com/atg06/nobetci/internal/protocols/deps"
	"github.com/atg06/nobetci/internal/report"
	"github.com/atg06/nobetci/internal/template"
)

// cmdScan OZ-012: scan komutu.
func cmdScan(args []string, stdout, stderr io.Writer) int {
	return runScan(args, stdout, stderr, nil)
}

// runScan scan'in gövdesidir. capture verilirse bulgular (baseline süzgecinden sonra, bellekteki
// ham Result'lar: _secret_digest dahil) rapordan önce ona iletilir; baseline create bu sayede
// parmak izini scan ile AYNI koddan hesaplar (OZ-060).
func runScan(args []string, stdout, stderr io.Writer, capture func([]protocols.Result)) int {
	fs := newFlagSet("scan", stderr)
	var (
		targets   stringList
		exclude   stringList
		listFile  = fs.String("l", "", "hedeflerin satır satır yazıldığı dosya")
		root      = fs.String("root", "", "YEREL denetim kökü (file/secrets/iac/deps/winreg şablonları; hedef adı otomatik `local`)")
		tdir      = fs.String("T", "", tdirHelp)
		conc      = fs.Int("c", engine.DefaultConcurrency, "eşzamanlı iş sayısı")
		rl        = fs.Float64("rl", defaultRateLimit, rlHelp)
		timeout   = fs.Duration("timeout", 10*time.Second, "protokol işlem zaman aşımı")
		out       = fs.String("o", "", "çıktıyı dosyaya yaz (varsayılan: stdout)")
		format    = fs.String("f", "console", "çıktı biçimi: "+strings.Join(report.Names(), "|"))
		failOn    = fs.String("fail-on", "", "bu derece ve üstünde bulgu varsa çıkış kodu 1 (info|low|medium|high|critical)")
		basePath  = fs.String("baseline", "", "baseline dosyası; içindeki bulgular bastırılır (bkz. baseline create)")
		dbDir     = fs.String("db", "", "OSV veritabanı dizini (deps şablonları; vars. $NOBETCI_OSV_DIR ya da ~/.nobetci/osv)")
		fixPrev   = fs.Bool("fix-preview", false, "OZ-020: raporun ardından düzeltme önerilerini diff olarak stderr'e yaz (dosyaya YAZMAZ)")
		fixOut    = fs.String("fix-preview-out", "", "düzeltme diff'ini bu dosyaya yaz (--fix-preview'i örtük açar)")
		allowDB   = fs.Bool("allow-missing-db", false, allowMissingDBHelp)
		allowDeps = fs.Bool("allow-deps-errors", false, allowDepsErrorsHelp)
		noIgnF    = fs.Bool("no-ignore-file", false, noIgnoreFileHelp)
		noColor   = fs.Bool("no-color", false, "renkli çıktıyı kapat")
		silent    = fs.Bool("silent", false, "banner basma")
		ff        filterFlags
	)
	fs.Var(&targets, "t", "AĞ hedefi: URL, host ya da host:port (tekrarlanabilir, virgülle ayrılabilir); yerel dizin için --root")
	fs.Var(&exclude, "exclude", excludeHelp)
	ff.register(fs)
	if ok, code := parseStrict(fs, args, stderr); !ok {
		return code
	}

	fail := func(err error) int {
		fmt.Fprintf(stderr, "hata: %v\n", err)
		return exitError
	}

	if err := validateRunFlags(*conc, *rl, *timeout); err != nil {
		return fail(err)
	}
	var threshold template.Severity
	if *failOn != "" {
		s, err := template.ParseSeverity(*failOn)
		if err != nil {
			return fail(fmt.Errorf("--fail-on: %w", err))
		}
		threshold = s
	}
	reporter, ok := report.Get(*format)
	if !ok {
		return fail(fmt.Errorf("bilinmeyen biçim %q (mevcut: %s)", *format, strings.Join(report.Names(), ", ")))
	}
	filters, err := ff.toFilters()
	if err != nil {
		return fail(err)
	}
	if *listFile != "" {
		more, err := readTargets(*listFile)
		if err != nil {
			return fail(err)
		}
		targets = append(targets, more...)
	}
	rootDir, scanTargets, err := resolveScope(rootWasSet(fs), *root, dedupe(targets), stderr)
	if err != nil {
		return fail(err)
	}
	targets = scanTargets
	if err := checkExclude(rootDir, exclude, *noIgnF); err != nil {
		return fail(fmt.Errorf("--exclude: %w", err))
	}
	if *dbDir != "" {
		deps.SetDBDir(*dbDir) // OZ-013
	}

	if !*silent && isTerminal(stderr) {
		printBanner(stderr, !*noColor && os.Getenv("NO_COLOR") == "")
	}

	loaded, tname, err := loadTemplates(*tdir, tdirSet(fs), template.LoadOptions{SkipUnderscore: true})
	if err != nil {
		return fail(fmt.Errorf("şablonlar yüklenemedi: %w", err))
	}
	for _, e := range loaded.Errors {
		fmt.Fprintf(stderr, "uyarı: şablon atlandı: %v\n", e)
	}
	if len(loaded.Templates) == 0 {
		return fail(fmt.Errorf("%s altında geçerli şablon yok", tname))
	}

	var base *baseline.Baseline
	if *basePath != "" {
		base, err = baseline.Load(*basePath)
		if err != nil {
			return fail(err)
		}
		if base.LegacySecrets() {
			fmt.Fprintln(stderr, baseline.LegacyWarning)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	eng := &engine.Engine{
		Concurrency: *conc,
		RateLimit:   *rl,
		Filters:     filters,
		Root:        rootDir,
		Options:     protocols.Options{Timeout: *timeout, Exclude: exclude, NoIgnoreFile: *noIgnF},
	}
	res, runErr := eng.Collect(ctx, loaded.Templates, targets)
	if runErr != nil {
		fmt.Fprintf(stderr, "tarama kesildi: %v\n", runErr)
	}
	findings := res.Findings
	suppressed := 0
	if base != nil {
		findings, suppressed = baseline.Filter(findings, base)
	}

	if capture != nil {
		capture(findings)
	}

	sum := report.Summary{
		Version:   version,
		Targets:   len(targets),
		Templates: res.Stats.Templates,
		Skipped:   res.Stats.Skipped,
		Duration:  res.Stats.Duration,

		Suppressed: suppressed,
		Excluded:   reportExcluded(res.Stats.Excluded, stderr),
	}
	for _, e := range loaded.Errors {
		sum.Errors = append(sum.Errors, e.Error())
	}
	for _, e := range res.Errors {
		sum.Errors = append(sum.Errors, e.Error())
	}

	var w io.Writer = stdout
	if *out != "" {
		f, err := os.Create(*out)
		if err != nil {
			return fail(err)
		}
		defer f.Close()
		w = f
	}
	sum.NoColor = *noColor || os.Getenv("NO_COLOR") != "" || *out != "" || !isTerminal(stdout)
	if err := reporter.Write(w, findings, sum); err != nil {
		return fail(fmt.Errorf("rapor yazılamadı: %w", err))
	}
	if *out != "" {
		fmt.Fprintf(stderr, "rapor yazıldı: %s\n", *out)
	}

	if *fixPrev || *fixOut != "" {
		if err := writeFixPreview(*fixOut, stderr, findings, loaded.Templates, rootDir); err != nil {
			return fail(fmt.Errorf("düzeltme önizlemesi: %w", err))
		}
	}

	if runErr != nil {
		return exitError
	}
	if reportDepsErrors(res.Errors, *allowDB, *allowDeps, stderr) {
		return exitError // K-034
	}
	if *failOn != "" && exceeds(findings, threshold) {
		return exitFindings
	}
	return exitOK
}

// writeFixPreview OZ-020: diff'i dosyaya ya da stderr'e yazar; taranan dosyalara asla yazmaz (K-018).
func writeFixPreview(path string, stderr io.Writer, findings []protocols.Result, tpls []*template.Template, root string) error {
	if root == "" {
		fmt.Fprintln(stderr, "uyarı: --fix-preview yerel denetim (--root) gerektirir; atlandı")
		return nil
	}
	var w io.Writer = stderr
	if path != "" {
		f, err := os.Create(path)
		if err != nil {
			return err
		}
		defer f.Close()
		w = f
	}
	n, err := RenderFixPreview(w, findings, tpls, root)
	if err == nil && path != "" {
		fmt.Fprintf(stderr, "düzeltme önizlemesi yazıldı: %s (%d dosya)\n", path, n)
	}
	return err
}

// exceeds en az bir bulgu eşik ve üstündeyse true.
func exceeds(findings []protocols.Result, threshold template.Severity) bool {
	for _, f := range findings {
		if f.Severity.AtLeast(threshold) {
			return true
		}
	}
	return false
}

func readTargets(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		// K-035: boş hedef listesi sessizce --root /'a düşmemeli.
		return nil, fmt.Errorf("-l %s: hedef yok (dosya boş ya da yalnız yorum/boş satır içeriyor)", path)
	}
	return out, nil
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
