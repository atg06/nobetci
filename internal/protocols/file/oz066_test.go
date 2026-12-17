package file

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// OZ-066 (Y6/K-064): word/regex eşleşen HER satır ayrı Result; path matcher tek sonuç kalır.
func TestOZ066_EveryMatchingLineIsAResult(t *testing.T) {
	root := t.TempDir()
	body := "a=1\nENV A=x1\nb=2\nENV B=x2\nENV A=x1\nENV C=x3\n"
	if err := os.WriteFile(filepath.Join(root, "f.txt"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	got := run(t, root, "path: [f.txt]\nmatchers:\n  - {type: regex, regex: ['(?m)^ENV \\w=']}\n")
	if len(got) != 4 {
		t.Fatalf("4 sonuç beklenirdi (2,4,5,6. satırlar): %d %+v", len(got), got)
	}
	for i, ln := range []int{2, 4, 5, 6} {
		if !strings.HasSuffix(got[i].Location, fmt.Sprintf("f.txt:%d", ln)) {
			t.Errorf("%d. sonuç konumu %q", i, got[i].Location)
		}
	}
	// word matcher
	got = run(t, root, "path: [f.txt]\nmatchers:\n  - {type: word, words: ['ENV ']}\n")
	if len(got) != 4 {
		t.Fatalf("word: 4 sonuç: %d", len(got))
	}
	// baseline parmak izi satırsız: aynı kanıtlı iki satır tek fp'ye iner, farklı kanıt ayrı fp alır
	fps := map[string]bool{}
	for _, r := range got {
		fps[fpOf(r.TemplateID+"|"+r.Target+"|"+strings.SplitN(r.Location, ":", 2)[0]+"|"+r.Evidence)] = true
	}
	if len(fps) != 3 {
		t.Errorf("3 farklı kanıt (2 aynı): %d", len(fps))
	}
	// eşleşmeyen dosya sonuç vermez
	if got := run(t, root, "path: [f.txt]\nmatchers:\n  - {type: word, words: ['YOK']}\n"); len(got) != 0 {
		t.Fatal("eşleşme yok")
	}
}

func fpOf(s string) string { return s }

// OZ-066: dosya başına en çok 50; aşılırsa son Result Meta truncated=true.
func TestOZ066_CapAndTruncated(t *testing.T) {
	root := t.TempDir()
	var b strings.Builder
	for i := 0; i < 120; i++ {
		fmt.Fprintf(&b, "token_%d=v\n", i)
	}
	os.WriteFile(filepath.Join(root, "big.txt"), []byte(b.String()), 0o644)
	got := run(t, root, "path: [big.txt]\nmatchers:\n  - {type: regex, regex: ['(?m)^token_']}\n")
	if len(got) != 50 {
		t.Fatalf("50 sonuç beklenirdi: %d", len(got))
	}
	if got[49].Meta["truncated"] != "true" || got[0].Meta["truncated"] != "" {
		t.Fatalf("yalnız sonuncuda truncated=true: %v / %v", got[49].Meta, got[0].Meta)
	}
	// tam 50 eşleşme: truncated yok
	os.WriteFile(filepath.Join(root, "big.txt"), []byte(strings.Repeat("token_x\n", 50)), 0o644)
	got = run(t, root, "path: [big.txt]\nmatchers:\n  - {type: regex, regex: ['(?m)^token_']}\n")
	if len(got) != 50 || got[49].Meta["truncated"] != "" {
		t.Fatalf("tam 50'de truncated olmamalı: %d %v", len(got), got[49].Meta)
	}
}

// OZ-066: path matcher yapısal kalır (tek sonuç).
func TestOZ066_PathMatcherSingle(t *testing.T) {
	root := t.TempDir()
	os.WriteFile(filepath.Join(root, "c.yaml"), []byte("a:\n  - x\n  - x\n"), 0o644)
	got := run(t, root, "path: [c.yaml]\nmatchers:\n  - {type: path, path: 'a[*]', equals: x}\n")
	if len(got) != 1 {
		t.Fatalf("tek sonuç: %d", len(got))
	}
}
