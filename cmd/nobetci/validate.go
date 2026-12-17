package main

import (
	"fmt"
	"io"

	"github.com/atg06/nobetci/internal/engine"
	"github.com/atg06/nobetci/internal/template"
)

// cmdValidate OZ-001/OZ-012: şablonları şema ve protokol düzeyinde doğrular.
func cmdValidate(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("validate", stderr)
	tdir := fs.String("T", "", tdirHelp+"; konumsal argümanlar da yol olarak verilebilir")
	if ok, code := parseFlags(fs, args); !ok {
		return code
	}
	paths := fs.Args()
	if len(paths) == 0 && *tdir != "" {
		paths = []string{*tdir}
	}
	if len(paths) == 0 {
		paths = []string{""} // gömülü kütüphane
	}

	var nTpl, nErr, nSkipped int
	seen := map[string]string{}
	for _, p := range paths {
		res, _, err := loadTemplates(p, p != "", template.LoadOptions{})
		if err != nil {
			fmt.Fprintf(stderr, "hata: %v\n", err)
			return exitError
		}
		for _, e := range res.Errors {
			fmt.Fprintf(stderr, "HATA  %v\n", e)
			nErr++
		}
		for _, t := range res.Templates {
			if prev, dup := seen[t.ID]; dup {
				fmt.Fprintf(stderr, "HATA  %s: yinelenen şablon id %q (ilk tanım: %s)\n", t.Source, t.ID, prev)
				nErr++
				continue
			}
			seen[t.ID] = t.Source
			_, skipped, errs := engine.Compile(t)
			nSkipped += skipped
			for _, e := range errs {
				fmt.Fprintf(stderr, "HATA  %v\n", e)
			}
			if len(errs) > 0 {
				nErr += len(errs)
				continue
			}
			nTpl++
		}
	}
	fmt.Fprintf(stdout, "%d şablon geçerli, %d hata", nTpl, nErr)
	if nSkipped > 0 {
		fmt.Fprintf(stdout, " (%d blok protokol uygulaması bekliyor, yalnız şema doğrulandı)", nSkipped)
	}
	fmt.Fprintln(stdout)
	if nErr > 0 {
		return exitError
	}
	return exitOK
}
