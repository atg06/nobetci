package main

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/atg06/nobetci/templates"
)

// cmdInit OZ-012: örnek şablon dizini oluşturur; var olan dosyaların üzerine yazmaz.
// K-042: --all gömülü kütüphanenin tamamını (kategori dizinleriyle) diske çıkarır.
func cmdInit(args []string, stdout, stderr io.Writer) int {
	fset := newFlagSet("init", stderr)
	all := fset.Bool("all", false, "yalnız örnekleri değil, gömülü şablon kütüphanesinin TAMAMINI kategori dizinleriyle çıkar")
	fset.Usage = func() {
		fmt.Fprintln(stderr, "Kullanım: nobetci init [--all] [DİZİN]")
		fmt.Fprintln(stderr, "\nÖrnek şablonları DİZİN'e (vars. ./templates) yazar; var olan dosyaların üzerine YAZMAZ.")
		fmt.Fprintln(stderr, "\nSeçenekler:")
		fset.PrintDefaults()
	}
	if ok, code := parseFlags(fset, args); !ok {
		return code
	}
	dir := "templates"
	if fset.NArg() > 0 {
		dir = fset.Arg(0)
	}
	written, skipped := 0, 0
	err := fs.WalkDir(templates.Library, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		ext := strings.ToLower(path.Ext(p))
		if ext != ".yaml" && ext != ".yml" {
			return nil
		}
		var dst string
		if *all {
			dst = filepath.Join(dir, filepath.FromSlash(p))
		} else {
			if !strings.HasPrefix(p, "_examples/") {
				return nil
			}
			dst = filepath.Join(dir, filepath.Base(p))
		}
		if _, err := os.Stat(dst); err == nil {
			fmt.Fprintf(stdout, "atlandı (var): %s\n", dst)
			skipped++
			return nil
		}
		data, err := templates.Library.ReadFile(p)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(dst, data, 0o644); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "oluşturuldu: %s\n", dst)
		written++
		return nil
	})
	if err != nil {
		fmt.Fprintf(stderr, "hata: %v\n", err)
		return exitError
	}
	fmt.Fprintf(stdout, "%d dosya yazıldı, %d atlandı. Sonraki adım: nobetci validate -T %s\n", written, skipped, dir)
	return exitOK
}
