package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/atg06/nobetci/internal/ignore"
	"github.com/atg06/nobetci/internal/sbom"
)

const sbomUsage = `Kullanım: nobetci sbom [--root DİZİN] [-o bom.json] [--path glob]...

Kilit dosyalarından (go.mod, package-lock.json, yarn.lock, requirements.txt, poetry.lock,
Pipfile.lock, Cargo.lock, composer.lock, Gemfile.lock) CycloneDX 1.5 JSON SBOM üretir.

  --root    taranacak kök dizin (vars. .)
  -o        çıktı dosyası (vars. - = stdout)
  --path    yalnız bu glob'lara uyan kilit dosyaları (tekrarlanabilir, virgülle)
  --no-ignore-file  Root/.nobetciignore dosyasını yok say (--exclude etkilenmez)
  --exclude dışlanacak gitignore benzeri desen (tekrarlanabilir, virgülle); ayrıca Root/.nobetciignore okunur`

// cmdSBOM OZ-014: `nobetci sbom` alt komutu.
func cmdSBOM(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("sbom", stderr)
	fs.Usage = func() { fmt.Fprintln(stderr, sbomUsage) }
	root := fs.String("root", ".", "taranacak kök dizin")
	out := fs.String("o", "-", "çıktı dosyası (- = stdout)")
	var globs, exclude stringList
	fs.Var(&globs, "path", "kilit dosyası glob'ları")
	fs.Var(&exclude, "exclude", excludeHelp)
	noIgnF := fs.Bool("no-ignore-file", false, noIgnoreFileHelp)
	if ok, code := parseFlags(fs, args); !ok {
		return code
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "beklenmeyen argüman %q\n\n%s\n", fs.Arg(0), sbomUsage)
		return exitError
	}
	if st, err := os.Stat(*root); err != nil || !st.IsDir() {
		fmt.Fprintf(stderr, "hata: --root %q okunabilir bir dizin değil\n", *root)
		return exitError
	}
	ig, err := ignore.LoadWith(*root, exclude, *noIgnF)
	if err != nil {
		fmt.Fprintf(stderr, "hata: --exclude: %v\n", err)
		return exitError
	}
	bom, warns, err := sbom.Build(context.Background(), sbom.Options{Root: *root, Globs: globs, Ignore: ig, ToolVersion: version})
	if err != nil {
		fmt.Fprintf(stderr, "hata: %v\n", err)
		return exitError
	}
	reportExcluded(ig.Info(), stderr)
	for _, w := range warns {
		fmt.Fprintf(stderr, "uyarı: %v\n", w)
	}
	data, err := sbom.Marshal(bom)
	if err != nil {
		fmt.Fprintf(stderr, "hata: %v\n", err)
		return exitError
	}
	if *out == "-" || *out == "" {
		if _, err := stdout.Write(data); err != nil {
			fmt.Fprintf(stderr, "hata: %v\n", err)
			return exitError
		}
		return exitOK
	}
	if err := os.MkdirAll(filepath.Dir(*out), 0o755); err != nil {
		fmt.Fprintf(stderr, "hata: %v\n", err)
		return exitError
	}
	if err := os.WriteFile(*out, data, 0o644); err != nil {
		fmt.Fprintf(stderr, "hata: %v\n", err)
		return exitError
	}
	fmt.Fprintf(stdout, "%d bileşen -> %s\n", len(bom.Components), strings.TrimSpace(*out))
	return exitOK
}
