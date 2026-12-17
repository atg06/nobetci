package main

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/atg06/nobetci/internal/template"
)

// cmdList OZ-012: yüklenen şablonları tablo olarak listeler.
func cmdList(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("list", stderr)
	tdir := fs.String("T", "", tdirHelp)
	all := fs.Bool("all", false, "_ ile başlayan dizinleri (örnekler) de dahil et")
	var ff filterFlags
	ff.register(fs)
	if ok, code := parseFlags(fs, args); !ok {
		return code
	}
	filters, err := ff.toFilters()
	if err != nil {
		fmt.Fprintf(stderr, "hata: %v\n", err)
		return exitError
	}
	res, _, err := loadTemplates(*tdir, tdirSet(fs), template.LoadOptions{SkipUnderscore: !*all})
	if err != nil {
		fmt.Fprintf(stderr, "hata: %v\n", err)
		return exitError
	}
	for _, e := range res.Errors {
		fmt.Fprintf(stderr, "uyarı: %v\n", e)
	}
	tpls := filters.Apply(res.Templates)
	tw := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tSEVERITY\tPROTOKOL\tETİKETLER\tAD")
	for _, t := range tpls {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", t.ID, t.Info.Severity, strings.Join(t.ProtocolNames(), ","), joinOr(t.Info.Tags, "-"), t.Info.Name)
	}
	tw.Flush()
	fmt.Fprintf(stdout, "\n%d şablon\n", len(tpls))
	return exitOK
}
