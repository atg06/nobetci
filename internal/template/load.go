// OZ-001: dizinden özyinelemeli şablon yükleme.
package template

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// LoadOptions yükleme davranışını ayarlar.
type LoadOptions struct {
	// SkipUnderscore true ise "_" ile başlayan dizinler (örn. _examples) atlanır.
	SkipUnderscore bool
}

// LoadResult yükleme sonucunu taşır: hatalı şablon diğerlerini engellemez.
type LoadResult struct {
	Templates []*Template
	Errors    []*ValidationError
	Files     int // okunmaya çalışılan dosya sayısı
}

// LoadFile tek bir dosyayı yükler.
func LoadFile(path string) (*Template, []*ValidationError) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, []*ValidationError{{File: path, Msg: err.Error()}}
	}
	return Parse(data, path)
}

// Load bir dosya ya da dizini (özyinelemeli .yaml/.yml) yükler.
// Yinelenen id ikinci dosyada hata olarak raporlanır.
func Load(path string, opts LoadOptions) (*LoadResult, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	res := &LoadResult{}
	seen := map[string]string{}
	add := func(p string) {
		res.Files++
		t, errs := LoadFile(p)
		if len(errs) > 0 {
			res.Errors = append(res.Errors, errs...)
			return
		}
		if prev, dup := seen[t.ID]; dup {
			res.Errors = append(res.Errors, &ValidationError{File: p, Line: 1,
				Msg: fmt.Sprintf("yinelenen şablon id %q (ilk tanım: %s)", t.ID, prev)})
			return
		}
		seen[t.ID] = p
		res.Templates = append(res.Templates, t)
	}
	if !st.IsDir() {
		add(path)
		return res, nil
	}
	err = filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if opts.SkipUnderscore && p != path && strings.HasPrefix(d.Name(), "_") {
				return filepath.SkipDir
			}
			return nil
		}
		ext := strings.ToLower(filepath.Ext(p))
		if ext == ".yaml" || ext == ".yml" {
			add(p)
		}
		return nil
	})
	return res, err
}
