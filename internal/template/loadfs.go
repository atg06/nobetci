// K-042: gömülü (fs.FS) şablon kütüphanesinden yükleme.
package template

import (
	"fmt"
	"io/fs"
	"path"
	"strings"
)

// LoadFS fsys içindeki (özyinelemeli .yaml/.yml) şablonları yükler. Kaynak adları "label/dizin/dosya.yaml"
// biçimindedir (örn. "gömülü/linux/x.yaml"). Davranış Load ile aynıdır.
func LoadFS(fsys fs.FS, label string, opts LoadOptions) (*LoadResult, error) {
	res := &LoadResult{}
	seen := map[string]string{}
	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if opts.SkipUnderscore && p != "." && strings.HasPrefix(d.Name(), "_") {
				return fs.SkipDir
			}
			return nil
		}
		ext := strings.ToLower(path.Ext(p))
		if ext != ".yaml" && ext != ".yml" {
			return nil
		}
		res.Files++
		src := label + "/" + p
		data, err := fs.ReadFile(fsys, p)
		if err != nil {
			res.Errors = append(res.Errors, &ValidationError{File: src, Msg: err.Error()})
			return nil
		}
		t, errs := Parse(data, src)
		if len(errs) > 0 {
			res.Errors = append(res.Errors, errs...)
			return nil
		}
		if prev, dup := seen[t.ID]; dup {
			res.Errors = append(res.Errors, &ValidationError{File: src, Line: 1,
				Msg: fmt.Sprintf("yinelenen şablon id %q (ilk tanım: %s)", t.ID, prev)})
			return nil
		}
		seen[t.ID] = src
		res.Templates = append(res.Templates, t)
		return nil
	})
	return res, err
}
