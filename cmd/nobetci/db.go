package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/atg06/nobetci/internal/osv"
)

const dbUsage = `Kullanım: nobetci db <update|status> [seçenekler]

  update   OSV'nin herkese açık dökümünü (<base>/<Ekosistem>/all.zip) indirip açar
             --ecosystems npm,PyPI,...   vars. ` + "Go,npm,PyPI,crates.io,Packagist,RubyGems" + `
             --dir DİZİN                 vars. $NOBETCI_OSV_DIR ya da ~/.nobetci/osv
             --base-url URL              vars. $NOBETCI_OSV_URL ya da OSV genel deposu
  status   yüklü kayıt sayısını ve son güncelleme tarihini yazar (--dir)`

// cmdDB OZ-013: `nobetci db update|status` alt komutları.
func cmdDB(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprintln(stdout, dbUsage)
		if len(args) == 0 {
			return exitError
		}
		return exitOK
	}
	switch args[0] {
	case "update":
		return dbUpdate(args[1:], stdout, stderr)
	case "status":
		return dbStatus(args[1:], stdout, stderr)
	}
	fmt.Fprintf(stderr, "bilinmeyen db komutu %q\n\n%s\n", args[0], dbUsage)
	return exitError
}

func dbUpdate(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("db update", stderr)
	var ecos stringList
	fs.Var(&ecos, "ecosystems", "ekosistemler (virgülle)")
	dir := fs.String("dir", "", "OSV dizini")
	base := fs.String("base-url", "", "döküm taban adresi")
	if ok, code := parseFlags(fs, args); !ok {
		return code
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "beklenmeyen argüman %q\n", fs.Arg(0))
		return exitError
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	target := *dir
	if target == "" {
		target = osv.DefaultDir()
	}
	res, err := osv.Update(ctx, osv.UpdateOptions{Dir: target, BaseURL: *base, Ecosystems: ecos})
	total := 0
	for _, r := range res {
		if r.Err != nil {
			fmt.Fprintf(stderr, "HATA  %v\n", r.Err)
			continue
		}
		total += r.Count
		fmt.Fprintf(stdout, "%-10s %d kayıt\n", r.Ecosystem, r.Count)
	}
	if err != nil {
		fmt.Fprintf(stderr, "hata: %v\n", err)
		return exitError
	}
	fmt.Fprintf(stdout, "toplam %d kayıt -> %s\n", total, target)
	return exitOK
}

func dbStatus(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("db status", stderr)
	dir := fs.String("dir", "", "OSV dizini")
	if ok, code := parseFlags(fs, args); !ok {
		return code
	}
	target := *dir
	if target == "" {
		target = osv.DefaultDir()
	}
	fmt.Fprintf(stdout, "OSV dizini: %s\n", target)
	st := osv.ReadStatus(target)
	files := osv.CountFiles(target)
	if len(st.Ecosystems) == 0 && len(files) == 0 {
		fmt.Fprintln(stdout, "veritabanı yok; `nobetci db update` ile indirin")
		return exitOK
	}
	seen := map[string]bool{}
	for k := range st.Ecosystems {
		seen[k] = true
	}
	for k := range files {
		seen[k] = true
	}
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "EKOSİSTEM\tKAYIT\tGÜNCELLENME\tBÜTÜNLÜK")
	total := 0
	unverified := false
	for _, eco := range osv.SortedKeys(seen) {
		n := files[eco]
		upd := "bilinmiyor"
		integ := "-"
		if s, ok := st.Ecosystems[eco]; ok {
			integ = "doğrulandı"
			if s.IntegrityUnverified {
				integ = "bütünlük doğrulanmadı"
				unverified = true
			}
			if n == 0 {
				n = s.Count
			}
			if t, err := time.Parse(time.RFC3339, s.Updated); err == nil {
				upd = t.Format("2006-01-02 15:04 MST")
			}
		}
		total += n
		fmt.Fprintf(tw, "%s\t%d\t%s\t%s\n", eco, n, upd, integ)
	}
	tw.Flush()
	fmt.Fprintf(stdout, "toplam %s kayıt\n", strings.TrimSpace(fmt.Sprint(total)))
	if unverified {
		fmt.Fprintln(stdout, "uyarı: bazı ekosistemler için bütünlük doğrulanmadı (sunucu x-goog-hash vermedi)")
	}
	return exitOK
}
