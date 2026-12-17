package file

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// OZ-004 / K-020: file kanıtı ve Extracted'da gizli değer maskelenir.
func TestK020_FileEvidenceRedacted(t *testing.T) {
	root := t.TempDir()
	body := "[client]\nuser=root\npassword=Sup3rSecret99\nurl=https://u:SuperS3cretPw@h.example/x\nhdr=Authorization: Bearer abcdef1234567890SECRETTOKEN\ncmd=curl -u admin:P4ssw0rdLeak x\n"
	if err := os.WriteFile(filepath.Join(root, "app.ini"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	raws := []string{"Sup3rSecret99", "SuperS3cretPw", "abcdef1234567890SECRETTOKEN", "P4ssw0rdLeak"}
	for _, rx := range []string{"(?m)^password=", "(?m)^url=", "(?m)^hdr=", "(?m)^cmd="} {
		got := run(t, root, "path: [app.ini]\nmatchers:\n  - {type: regex, regex: ['"+rx+"']}\nextractors:\n  - {type: regex, name: line, regex: ['(?m)^.*$']}\n")
		if len(got) != 1 {
			t.Fatalf("%s: %d bulgu", rx, len(got))
		}
		blob := got[0].Evidence + "\n" + strings.Join(got[0].Extracted["line"], "\n")
		for _, raw := range raws {
			if strings.Contains(blob, raw) {
				t.Errorf("%s: ham değer sızdı %q:\n%s", rx, raw, blob)
			}
		}
		if !strings.Contains(got[0].Evidence, "****") {
			t.Errorf("%s: kanıt maskeli olmalı: %q", rx, got[0].Evidence)
		}
	}
}
