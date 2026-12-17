package main

import (
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/atg06/nobetci/internal/baseline"
	"github.com/atg06/nobetci/internal/protocols"
)

const defaultBaselineFile = ".nobetci-baseline.json"

const baselineUsage = `Kullanım: nobetci baseline create [-o dosya] <scan bayrakları>

  create   taramayı çalıştırır ve bulguların parmak izlerini baseline dosyasına yazar
           (varsayılan: ` + defaultBaselineFile + `). Sonraki taramalarda
           'scan --baseline dosya' ile bu bulgular bastırılır; yalnız yeni bulgular çıkar.

Örnek: nobetci baseline create -o .nobetci-baseline.json -T ./templates -t localhost`

// cmdBaseline OZ-010: baseline alt komutları.
func cmdBaseline(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprintln(stdout, baselineUsage)
		if len(args) == 0 {
			return exitError
		}
		return exitOK
	}
	if args[0] != "create" {
		fmt.Fprintf(stderr, "bilinmeyen baseline komutu %q\n\n%s\n", args[0], baselineUsage)
		return exitError
	}
	return baselineCreate(args[1:], stdout, stderr)
}

// splitOutputFlag -o/--o bayrağını (ayrı ya da =li) ayıklar; kalan bayraklar scan'e gider.
func splitOutputFlag(args []string) (rest []string, out string) {
	out = defaultBaselineFile
	for i := 0; i < len(args); i++ {
		a := args[i]
		name, val, hasVal := strings.Cut(strings.TrimLeft(a, "-"), "=")
		if strings.HasPrefix(a, "-") && name == "o" {
			if hasVal {
				out = val
			} else if i+1 < len(args) {
				i++
				out = args[i]
			}
			continue
		}
		rest = append(rest, a)
	}
	return rest, out
}

func baselineCreate(args []string, stdout, stderr io.Writer) int {
	for _, a := range args {
		if n := strings.TrimLeft(a, "-"); strings.HasPrefix(a, "-") && (n == "h" || n == "help") {
			// OZ-012: yardım taramayı çalıştırmaz; scan bayrakları stderr'e listelenir.
			fmt.Fprintln(stdout, baselineUsage)
			cmdScan([]string{"-h"}, io.Discard, stderr)
			return exitOK
		}
	}
	rest, outPath := splitOutputFlag(args)
	for _, a := range rest {
		if n := strings.TrimLeft(a, "-"); strings.HasPrefix(a, "-") && (n == "baseline" || strings.HasPrefix(n, "baseline=") || n == "f" || n == "fail-on" || strings.HasPrefix(n, "f=") || strings.HasPrefix(n, "fail-on=")) {
			fmt.Fprintf(stderr, "hata: baseline create ile %s kullanılamaz\n", a)
			return exitError
		}
	}
	// OZ-060: bulgular bellekteki []Result'tan, scan ile aynı kod yolundan (baseline.Fingerprint) alınır;
	// JSON'a yazıp geri okumak _secret_digest'i kaybettirirdi. stdout'a hiçbir şey sızmaz.
	var findings []protocols.Result
	scanArgs := append(append([]string{}, rest...), "-f", "json", "--silent", "--no-color")
	if code := runScan(scanArgs, io.Discard, stderr, func(f []protocols.Result) { findings = f }); code != exitOK {
		return code
	}
	b := baseline.New(findings, time.Now())
	if err := b.Save(outPath); err != nil {
		fmt.Fprintf(stderr, "hata: %v\n", err)
		return exitError
	}
	fmt.Fprintf(stdout, "baseline yazıldı: %s (%d bulgu, %d parmak izi)\n", outPath, len(findings), b.Len())
	return exitOK
}
