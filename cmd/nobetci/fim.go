package main

import (
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/atg06/nobetci/internal/fim"
	"github.com/atg06/nobetci/internal/report"
	"github.com/atg06/nobetci/internal/template"
)

const defaultFIMFile = ".nobetci-fim.json"

const fimUsage = `Kullanım: nobetci fim <init|check> [seçenekler]

  init    kritik dosyaların sha256+mod+sahip anlık görüntüsünü alır
          nobetci fim init --root / --paths "/etc/**,/usr/local/bin/*" -o snapshot.json
          --exclude DESEN ve Root/.nobetciignore ile yollar dışlanabilir (anlık görüntüde saklanır)
          (--paths verilmezse Linux için varsayılan kritik yol listesi kullanılır)
  check   anlık görüntüyü şimdiki durumla karşılaştırır; eklenen/silinen/değişen
          dosyalar bulgu olarak raporlanır (-f, -o, --fail-on)
          nobetci fim check --snapshot snapshot.json [--root R]

Değişiklik varsa çıkış kodu 1 (--fail-on ile değiştirilebilir), hata 2.`

// cmdFIM OZ-015: fim alt komutları.
func cmdFIM(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprintln(stdout, fimUsage)
		if len(args) == 0 {
			return exitError
		}
		return exitOK
	}
	switch args[0] {
	case "init":
		return fimInit(args[1:], stdout, stderr)
	case "check":
		return fimCheck(args[1:], stdout, stderr)
	}
	fmt.Fprintf(stderr, "bilinmeyen fim komutu %q\n\n%s\n", args[0], fimUsage)
	return exitError
}

func fimInit(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("fim init", stderr)
	var paths, exclude stringList
	root := fs.String("root", "/", "kök dizin; yollar buna göre çözülür")
	out := fs.String("o", defaultFIMFile, "anlık görüntü dosyası")
	fs.Var(&paths, "paths", "izlenecek glob yolları (virgülle; ** desteklenir; varsayılan: kritik Linux dosyaları)")
	fs.Var(&exclude, "exclude", excludeHelp)
	if ok, code := parseStrict(fs, args, stderr); !ok {
		return code
	}
	snap, warns, err := fim.BuildExclude(*root, paths, exclude, time.Now())
	if err != nil {
		fmt.Fprintf(stderr, "hata: %v\n", err)
		return exitError
	}
	for _, w := range warns {
		fmt.Fprintf(stderr, "uyarı: %s\n", w)
	}
	if err := snap.Save(*out); err != nil {
		fmt.Fprintf(stderr, "hata: %v\n", err)
		return exitError
	}
	fmt.Fprintf(stdout, "fim anlık görüntüsü yazıldı: %s (%d dosya)\n", *out, len(snap.Files))
	return exitOK
}

func fimCheck(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("fim check", stderr)
	snapPath := fs.String("snapshot", defaultFIMFile, "anlık görüntü dosyası")
	root := fs.String("root", "", "kök dizin (varsayılan: anlık görüntüdeki root)")
	out := fs.String("o", "", "çıktıyı dosyaya yaz (varsayılan: stdout)")
	format := fs.String("f", "console", "çıktı biçimi: "+strings.Join(report.Names(), "|"))
	failOn := fs.String("fail-on", "low", "bu derece ve üstünde bulgu varsa çıkış kodu 1 (info|low|medium|high|critical)")
	noColor := fs.Bool("no-color", false, "renkli çıktıyı kapat")
	var exclude stringList
	fs.Var(&exclude, "exclude", excludeHelp+" (anlık görüntüdeki desenlere eklenir)")
	if ok, code := parseStrict(fs, args, stderr); !ok {
		return code
	}
	fail := func(err error) int {
		fmt.Fprintf(stderr, "hata: %v\n", err)
		return exitError
	}
	threshold, err := template.ParseSeverity(*failOn)
	if err != nil {
		return fail(fmt.Errorf("--fail-on: %w", err))
	}
	reporter, ok := report.Get(*format)
	if !ok {
		return fail(fmt.Errorf("bilinmeyen biçim %q (mevcut: %s)", *format, strings.Join(report.Names(), ", ")))
	}
	snap, err := fim.Load(*snapPath)
	if err != nil {
		return fail(err)
	}
	start := time.Now()
	findings, warns, err := fim.CheckExclude(snap, *root, exclude)
	if err != nil {
		return fail(err)
	}
	sum := report.Summary{Version: version, Targets: 1, Duration: time.Since(start)}
	for _, w := range warns {
		fmt.Fprintf(stderr, "uyarı: %s\n", w)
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
	if exceeds(findings, threshold) {
		return exitFindings
	}
	return exitOK
}
