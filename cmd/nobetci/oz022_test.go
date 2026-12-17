package main

import (
	"os"
	"path/filepath"
	"strings"
	"runtime"
	"testing"
)

const fxDockerfile = "FROM ubuntu:latest\nADD http://x/y /y\n"

func mkFx(t *testing.T, content string) string {
	t.Helper()
	d, _ := filepath.EvalSymlinks(t.TempDir())
	if err := os.WriteFile(filepath.Join(d, "Dockerfile"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return d
}

// OZ-022 / K-040: baseline bir dizinde üretilir, aynı içerikli başka dizinde 0 yeni bulgu.
func TestOZ022_BaselineIsPortableAcrossRoots(t *testing.T) {
	a, b := mkFx(t, fxDockerfile), mkFx(t, fxDockerfile)
	bl := filepath.Join(t.TempDir(), "bl.json")
	if code, out, e := exec(t, "baseline", "create", "-o", bl, "--root", a, "--silent", "--id", "docker-*"); code != exitOK || strings.Contains(out, "0 bulgu") {
		t.Fatalf("%d %s %s", code, out, e)
	}
	code, out, e := exec(t, "scan", "--root", b, "--baseline", bl, "--id", "docker-*", "-f", "jsonl", "--silent")
	if code != exitOK || strings.TrimSpace(out) != "" {
		t.Fatalf("başka kökte yeni bulgu çıkmamalı: %d\n%s\n%s", code, out, e)
	}
	// konumlar göreli ve ileri eğik çizgili
	_, out, _ = exec(t, "scan", "--root", b, "--id", "docker-latest-tag", "-f", "jsonl", "--silent")
	if !strings.Contains(out, `"location":"Dockerfile:1"`) || !strings.Contains(out, `"root":"`) {
		t.Fatalf("göreli konum/Meta root yok:\n%s", out)
	}
}

// OZ-022
func TestOZ022_RootValidationAndSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows: Meta root yolu / ile normalize edilir, test yerel ayiracla karsilastirir")
	}
	d := mkFx(t, fxDockerfile)
	if code, _, e := exec(t, "scan", "--root", filepath.Join(d, "yok"), "--silent"); code != exitError || !strings.Contains(e, "bulunamadı") {
		t.Fatalf("%d %s", code, e)
	}
	if code, _, e := exec(t, "scan", "--root", filepath.Join(d, "Dockerfile"), "--silent"); code != exitError || !strings.Contains(e, "bir dosya") {
		t.Fatalf("%d %s", code, e)
	}
	link := filepath.Join(t.TempDir(), "ln")
	if err := os.Symlink(d, link); err != nil {
		t.Skip("symlink yok:", err)
	}
	_, out, _ := exec(t, "scan", "--root", link, "--id", "docker-latest-tag", "-f", "jsonl", "--silent")
	if !strings.Contains(out, `"root":"`+d+`"`) {
		t.Fatalf("Meta root çözülmüş yol olmalı (%s):\n%s", d, out)
	}
}

// OZ-022
func TestOZ022_RunFlagValidation(t *testing.T) {
	d := mkFx(t, fxDockerfile)
	for _, a := range [][]string{{"-c", "0"}, {"-c", "-3"}, {"-rl", "-1"}, {"--timeout", "0s"}, {"--timeout", "-5s"}} {
		args := append([]string{"scan", "--root", d, "--silent"}, a...)
		if code, _, e := exec(t, args...); code != exitError || e == "" {
			t.Errorf("%v: %d %s", a, code, e)
		}
	}
	if code, _, e := exec(t, "scan", "--root", d, "--silent", "-rl", "0", "-c", "1", "--timeout", "1s", "-f", "json"); code != exitOK {
		t.Fatalf("-rl 0 geçerli: %d %s", code, e)
	}
}

// OZ-022: init -h yardım yazar.
func TestOZ022_InitHelp(t *testing.T) {
	code, _, e := exec(t, "init", "-h")
	if code != exitOK || !strings.Contains(e, "Kullanım: nobetci init") || !strings.Contains(e, "-all") {
		t.Fatalf("%d %s", code, e)
	}
}

// OZ-022 / K-042: -T verilmezse gömülü kütüphane; ./templates sessizce okunmaz; depo dışında çalışır.
func TestOZ022_EmbeddedLibrary(t *testing.T) {
	cwd, _ := os.Getwd()
	work := t.TempDir()
	// ./templates var ama geçersiz/farklı: okunmamalı
	_ = os.MkdirAll(filepath.Join(work, "templates"), 0o755)
	writeTpl(t, filepath.Join(work, "templates"), "x.yaml", "sadece-yerel", "low")
	if err := os.Chdir(work); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(cwd)
	d := mkFx(t, fxDockerfile)
	code, out, e := exec(t, "scan", "--root", d, "-f", "jsonl", "--silent")
	if code != exitOK || !strings.Contains(out, "docker-latest-tag") || strings.Contains(out, "sadece-yerel") {
		t.Fatalf("%d\n%s\n%s", code, out, e)
	}
	if code, out, _ := exec(t, "list"); code != exitOK || !strings.Contains(out, "docker-latest-tag") || strings.Contains(out, "sadece-yerel") {
		t.Fatalf("list gömülüyü kullanmalı: %d\n%.300s", code, out)
	}
	if code, out, e := exec(t, "validate"); code != exitOK || !strings.Contains(out, "0 hata") {
		t.Fatalf("validate gömülü: %d %s %s", code, out, e)
	}
	// -T açıkça verilirse disk
	if code, out, _ := exec(t, "list", "-T", "templates"); code != exitOK || !strings.Contains(out, "sadece-yerel") {
		t.Fatalf("-T diski kullanmalı: %s", out)
	}
}

// OZ-022 / K-042: init --all tüm kütüphaneyi kategori dizinleriyle çıkarır ve validate geçer.
func TestOZ022_InitAll(t *testing.T) {
	dst := filepath.Join(t.TempDir(), "lib")
	if code, _, e := exec(t, "init", "--all", dst); code != exitOK {
		t.Fatalf("%d %s", code, e)
	}
	if _, err := os.Stat(filepath.Join(dst, "docker")); err != nil {
		t.Fatalf("kategori dizini yok: %v", err)
	}
	if code, out, e := exec(t, "validate", "-T", dst); code != exitOK || !strings.Contains(out, "0 hata") {
		t.Fatalf("%d %s %s", code, out, e)
	}
	// ikinci çalıştırma üzerine yazmaz
	if _, out, _ := exec(t, "init", "--all", dst); !strings.Contains(out, "0 dosya yazıldı") {
		t.Fatalf("üzerine yazmamalı: %.200s", out)
	}
}
