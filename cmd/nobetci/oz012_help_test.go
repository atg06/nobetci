package main

import (
	"os"
	"strings"
	"testing"
)

// OZ-012: her komutta -h/--help yardım yazıp 0 ile çıkmalı; tarama/dosya yazma çalışmamalı.
func TestOZ012_HelpAllCommands(t *testing.T) {
	cmds := [][]string{
		{"scan"}, {"validate"}, {"list"}, {"init"}, {"sbom"},
		{"db"}, {"db", "update"}, {"db", "status"},
		{"fim"}, {"fim", "init"}, {"fim", "check"},
		{"watch"}, {"serve"},
		{"baseline"}, {"baseline", "create"},
		{"version"}, {"help"},
	}
	for _, c := range cmds {
		for _, h := range []string{"-h", "--help"} {
			args := append(append([]string{}, c...), h)
			name := strings.Join(args, " ")
			t.Run(name, func(t *testing.T) {
				dir := t.TempDir()
				t.Chdir(dir)
				code, out, errs := exec(t, args...)
				if code != exitOK {
					t.Fatalf("çıkış %d, 0 beklenirdi\nstdout=%s\nstderr=%s", code, out, errs)
				}
				all := out + errs
				if !strings.Contains(all, "Kullanım") && !strings.Contains(all, "Usage") && !strings.Contains(all, "-h") && !strings.Contains(all, "nobetci") {
					t.Fatalf("yardım metni yok: %q", all)
				}
				for _, bad := range []string{"hata:", "okunamadı", "tarama çıktısı", "şablonlar yüklenemedi", "bilinmeyen"} {
					if strings.Contains(all, bad) {
						t.Fatalf("yardımda hata ifadesi %q: %s", bad, all)
					}
				}
				ents, _ := os.ReadDir(dir)
				if len(ents) != 0 {
					t.Fatalf("yardım dosya üretmemeli: %v", ents)
				}
			})
		}
	}
}
