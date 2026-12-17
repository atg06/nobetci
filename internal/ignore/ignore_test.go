package ignore

import (
	"os"
	"path/filepath"
	"testing"
)

// OZ-012 / K-036
func TestOZ012_IgnoreMatcher(t *testing.T) {
	m, err := New([]string{"# yorum", "", "testdata/**", "**/testdata/**", "vendor/**", "*.log", "build/", "/kok.txt", "a/*/c.txt"})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		p     string
		isDir bool
		want  bool
	}{
		{"testdata/x.go", false, true},
		{"pkg/testdata/deep/x.go", false, true},
		{"vendor/a/b.go", false, true},
		{"src/vendor/a.go", false, false}, // vendor/** Root'a sabit
		{"a.log", false, true},
		{"x/y/z.log", false, true},
		{"build", true, true},
		{"build", false, false}, // dizin soneki yalnız dizin
		{"build/out.bin", false, true},
		{"src/build/out.bin", false, true},
		{"kok.txt", false, true},
		{"alt/kok.txt", false, false},
		{"a/b/c.txt", false, true},
		{"a/b/d.txt", false, false},
		{"main.go", false, false},
		{"", true, false},
	}
	for _, c := range cases {
		if got := m.Match(c.p, c.isDir); got != c.want {
			t.Errorf("Match(%q,%v)=%v, beklenen %v", c.p, c.isDir, got, c.want)
		}
	}
	var nilM *Matcher
	if nilM.Match("a", false) || !nilM.Empty() {
		t.Fatal("nil Matcher hiçbir şeyi dışlamamalı")
	}
}

// OZ-012 / K-036
func TestOZ012_IgnoreErrorsAndLoad(t *testing.T) {
	if _, err := New([]string{"!a"}); err == nil {
		t.Fatal("olumsuzluk hata vermeli")
	}
	if _, err := New([]string{"../x"}); err == nil {
		t.Fatal(".. hata vermeli")
	}
	if _, err := New([]string{"[x"}); err == nil {
		t.Fatal("geçersiz glob hata vermeli")
	}
	dir := t.TempDir()
	if m, err := Load(dir, nil); err != nil || !m.Empty() {
		t.Fatalf("dosya yoksa boş Matcher: %v %v", m, err)
	}
	if err := os.WriteFile(filepath.Join(dir, FileName), []byte("# c\nfoo/**\r\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	m, err := Load(dir, []string{"bar/"})
	if err != nil {
		t.Fatal(err)
	}
	if !m.Match("foo/x", false) || !m.Match("bar/y", false) || m.Match("baz/y", false) {
		t.Fatal("dosya + extra desenleri birleşmeli")
	}
}
