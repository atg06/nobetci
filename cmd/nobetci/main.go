// Nöbetçi: YAML şablonlu savunma odaklı güvenlik duruş denetim motoru. OZ-012
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
)

// version ldflags ile ezilebilir: -ldflags "-X main.version=2.0.1" (Makefile VERSION). K-036
var version = "2.0.0"

// Çıkış kodları.
const (
	exitOK       = 0 // temiz
	exitFindings = 1 // --fail-on eşiği aşıldı
	exitError    = 2 // hata
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

const usageText = `Kullanım: nobetci <komut> [seçenekler]

Komutlar:
  scan       şablonları hedeflere karşı çalıştırır
  validate   şablonları doğrular (satır bilgili hatalar)
  list       yüklenen şablonları tablo olarak listeler
  init       örnek şablon dizini oluşturur
  sbom       CycloneDX 1.5 SBOM üretir (OZ-014)
  db         db update|status: çevrimdışı OSV veritabanı (OZ-013)
  fim        fim init|check: dosya bütünlüğü anlık görüntüsü (OZ-015)
  watch      periyodik tarama; yalnız YENİ/ÇÖZÜLEN bulgular (OZ-016)
  serve      yerel salt-okunur panel; yalnız 127.0.0.1 (OZ-019)
  baseline   baseline create: bilinen bulguların parmak izini kaydeder
  version    sürümü yazar

Hedefler: 'scan --root DİZİN' yerel denetim (file/secrets/iac/deps/winreg şablonları),
          'scan -t URL|host' / '-l DOSYA' ağ hedefleri (http/tls şablonları); birlikte verilebilir.
Hız sınırı: -rl varsayılan 50 istek/sn; -rl 0 sınırsızdır.

Çıkış kodları: 0 temiz, 1 --fail-on eşiği aşıldı, 2 hata.
Ayrıntı için: nobetci <komut> -h`

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, usageText)
		return exitError
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "scan":
		return cmdScan(rest, stdout, stderr)
	case "validate":
		return cmdValidate(rest, stdout, stderr)
	case "list":
		return cmdList(rest, stdout, stderr)
	case "init":
		return cmdInit(rest, stdout, stderr)
	case "sbom":
		return cmdSBOM(rest, stdout, stderr)
	case "db":
		return cmdDB(rest, stdout, stderr)
	case "fim":
		return cmdFIM(rest, stdout, stderr)
	case "watch":
		return cmdWatch(rest, stdout, stderr)
	case "serve":
		return cmdServe(rest, stdout, stderr)
	case "baseline":
		return cmdBaseline(rest, stdout, stderr)
	case "version", "-v", "--version":
		fmt.Fprintf(stdout, "nobetci %s\n", version)
		return exitOK
	case "help", "-h", "--help":
		fmt.Fprintln(stdout, usageText)
		return exitOK
	}
	fmt.Fprintf(stderr, "bilinmeyen komut %q\n\n%s\n", cmd, usageText)
	return exitError
}

// stringList tekrarlanabilir ve virgülle ayrılabilir bayrak değeridir.
type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error {
	if strings.TrimSpace(strings.ReplaceAll(v, ",", "")) == "" {
		return fmt.Errorf("boş değer verilemez")
	}
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			*s = append(*s, p)
		}
	}
	return nil
}

// newFlagSet hata/yardım çıktısını stderr'e yönlendiren bir FlagSet üretir.
func newFlagSet(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

// parseFlags bayrakları ayrıştırır; (devam, çıkış kodu) döner.
func parseFlags(fs *flag.FlagSet, args []string) (bool, int) {
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return false, exitOK
		}
		return false, exitError
	}
	return true, 0
}

// parseStrict parseFlags gibidir; ayrıca fazladan konumsal argümanı hata sayar (K-063):
// `scan --root x foo` sessizce yok sayılmaz.
func parseStrict(fs *flag.FlagSet, args []string, stderr io.Writer) (bool, int) {
	if ok, code := parseFlags(fs, args); !ok {
		return false, code
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "hata: beklenmeyen argüman %q (bayraklar konumsal argüman almaz; yerel dizin için --root, ağ hedefi için -t)\n", fs.Arg(0))
		return false, exitError
	}
	return true, 0
}

// isTerminal w gerçek bir terminal mi (renk/banner kararı için).
func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}
