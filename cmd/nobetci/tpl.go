package main

import (
	"flag"
	"fmt"
	"time"

	"github.com/atg06/nobetci/internal/template"
	"github.com/atg06/nobetci/templates"
)

// tdirHelp -T bayrağının ortak yardım metni (K-042).
const tdirHelp = "şablon dizini ya da dosyası (verilmezse İKİLİYE GÖMÜLÜ kütüphane; ./templates sessizce okunmaz)"

// embeddedLabel gömülü şablonların kaynak adı önekidir.
const embeddedLabel = "gömülü"

// tdirSet -T bayrağı komut satırında açıkça verildi mi.
func tdirSet(fs *flag.FlagSet) bool {
	set := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "T" {
			set = true
		}
	})
	return set
}

// loadTemplates K-042: -T verilmişse diskten, verilmemişse gömülü kütüphaneden yükler.
// Dönüşteki ad hata iletilerinde kullanılır.
func loadTemplates(tdir string, explicit bool, opts template.LoadOptions) (*template.LoadResult, string, error) {
	if explicit {
		res, err := template.Load(tdir, opts)
		return res, tdir, err
	}
	res, err := template.LoadFS(templates.Library, embeddedLabel, opts)
	return res, "gömülü kütüphane", err
}

// validateRunFlags -c / -rl / --timeout değerlerini doğrular (çıkış 2 için hata döner).
func validateRunFlags(conc int, rl float64, timeout time.Duration) error {
	if conc < 1 {
		return fmt.Errorf("-c en az 1 olmalı (verilen: %d)", conc)
	}
	if rl < 0 {
		return fmt.Errorf("-rl negatif olamaz (verilen: %g; 0 = sınırsız)", rl)
	}
	if timeout.Seconds() <= 0 {
		return fmt.Errorf("--timeout sıfırdan büyük olmalı")
	}
	return nil
}
