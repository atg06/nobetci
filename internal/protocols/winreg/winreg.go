// Package winreg `winreg` protokolünü uygular: Windows kayıt defterinde SALT-OKUNUR değer denetimi. OZ-017
//
// Blok şeması:
//
//	winreg:
//	  - key: 'HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'  # HKLM|HKCU|HKCR|HKU|HKCC (ya da HKEY_*) ile başlar
//	    value: SMB1                  # değer adı (zorunlu)
//	    missing-is: evaluate         # evaluate (varsayılan): değer yokken de eşleştiriciler çalışır (exists=false)
//	                                 # skip: değer yoksa bulgu üretilmez
//	    matchers: [...]              # Structured: {exists: bool, type: "REG_DWORD", data: "0x1", dword: 1}
//	                                 # Body: "REG_DWORD 0x1" (word/regex eşleştiricileri için)
//	    matchers-condition: and      # and (varsayılan) | or
//
// Uygulama yalnız `%SystemRoot%\System32\reg.exe query "<KEY>" /v <VALUE> /reg:64` çalıştırır; başka alt
// komut ya da bayrak çalıştırılamaz (bkz. ValidateArgs). /reg:64 her sorguya eklenir (32-bit işlemde
// WOW64 yönlendirmesiyle yanlış görünüme bakılmasın). Windows dışında, sahte Runner enjekte edilmedikçe,
// Execute hiçbir şey yayınlamadan nil döner.
//
// Hata ayrımı (K-044): reg.exe hem "yok" hem "erişim reddedildi" için çıkış kodu 1 verir; yerelleştirilmiş
// metinle güvenilir ayrım mümkün değildir. Bu yüzden yalnız çıkış 1 VE bilinen bir "bulunamadı" ifadesi
// birlikteyse değer "yok" sayılır; diğer her başarısızlık (tanınmayan dil, erişim reddi, başka çıkış kodu)
// hata döndürür ve bulgu ÜRETİLMEZ (yanlış pozitif yerine yanlış negatif + görünür hata).
package winreg

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/atg06/nobetci/internal/match"
	"github.com/atg06/nobetci/internal/protocols"
	"github.com/goccy/go-yaml"
)

func init() { protocols.Register(proto{}) }

type proto struct{}

func (proto) Name() string { return "winreg" }

// TargetKind K-021: yerel hedeflere uygulanır.
func (proto) TargetKind() protocols.Kind { return protocols.KindLocal }

// ErrForbidden izin verilmeyen bir reg.exe çağrısı denendiğinde döner.
var ErrForbidden = errors.New("winreg: izin verilmeyen reg.exe çağrısı")

// allowedSubcommands reg.exe'nin çalıştırılabilen TEK alt komut kümesidir (sabit liste).
var allowedSubcommands = map[string]bool{"query": true}

var hiveRe = regexp.MustCompile(`(?i)^(HKLM|HKCU|HKCR|HKU|HKCC|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_CLASSES_ROOT|HKEY_USERS|HKEY_CURRENT_CONFIG)\\[^\r\n"]+$`)

// Reg64Flag beyaz listedeki tek ek bayraktır; her sorguya eklenir.
const Reg64Flag = "/reg:64"

// QueryArgs bir sorgunun tek geçerli argüman dizisini üretir.
func QueryArgs(key, value string) []string {
	return []string{"query", key, "/v", value, Reg64Flag}
}

// ValidateArgs reg.exe argümanlarının tam olarak `query <KEY> /v <VALUE> /reg:64` olduğunu doğrular.
func ValidateArgs(args []string) error {
	if len(args) == 0 || !allowedSubcommands[strings.ToLower(args[0])] {
		return fmt.Errorf("%w: yalnız query çalıştırılabilir", ErrForbidden)
	}
	if len(args) != 5 || !strings.EqualFold(args[2], "/v") || !strings.EqualFold(args[4], Reg64Flag) {
		return fmt.Errorf("%w: biçim `query <KEY> /v <VALUE> /reg:64` olmalı", ErrForbidden)
	}
	if !hiveRe.MatchString(args[1]) {
		return fmt.Errorf("%w: geçersiz anahtar %q", ErrForbidden, args[1])
	}
	if v := args[3]; v == "" || strings.HasPrefix(v, "/") || strings.HasPrefix(v, "-") || strings.ContainsAny(v, "\r\n\"") {
		return fmt.Errorf("%w: geçersiz değer adı %q", ErrForbidden, v)
	}
	return nil
}

// Runner reg.exe çalıştırıcısıdır; testlerde sahtesi enjekte edilir.
// args her zaman ValidateArgs'tan geçmiş olur. exit reg.exe çıkış kodudur (0 = başarı).
type Runner interface {
	Run(ctx context.Context, args []string) (output string, exit int, err error)
}

// ExecRunner gerçek reg.exe'yi çalıştırır (yalnız Windows'ta anlamlıdır).
type ExecRunner struct{}

var sysRootRe = regexp.MustCompile(`^[A-Za-z]:\\[^\r\n"]*$`)

// regExePath reg.exe tam yolunu verir: %SystemRoot%\System32\reg.exe; ortam değişkeni yoksa ya da
// mutlak bir sürücü yolu değilse C:\Windows\System32\reg.exe (PATH araması yapılmaz).
func regExePath(getenv func(string) string) string {
	root := strings.TrimRight(getenv("SystemRoot"), `\`)
	if root == "" || !sysRootRe.MatchString(root) {
		root = `C:\Windows`
	}
	return root + `\System32\reg.exe`
}

// notFoundMarkers reg.exe'nin "anahtar/değer bulunamadı" iletisinin bilinen yerelleştirmelerinden küçük harfli
// ifade parçalarıdır. Hepsi yalnız "yok" anlamına gelir; erişim reddi iletileriyle çakışmaz.
var notFoundMarkers = [][]string{
	{"unable to find the specified registry key or value"}, // en
	{"kay", "bulam"},                       // tr: "...kayıt defteri anahtarını veya değerini bulamadı/bulamıyor"
	{"registrierungsschl", "nicht finden"}, // de
	{"pas pu trouver", "registre"},         // fr
	{"no pudo encontrar", "registro"},      // es
}

// folds küçük harfe çevrilmiş iki biçim döndürür: genel ve Türkçe (İ->i, I->ı) katlama.
func folds(s string) [2]string {
	return [2]string{strings.ToLower(s), strings.ToLower(strings.NewReplacer("İ", "i", "I", "ı").Replace(s))}
}

// isNotFound çıktı bilinen bir "bulunamadı" iletisi mi.
func isNotFound(out string) bool {
	for _, l := range folds(out) {
		for _, ms := range notFoundMarkers {
			all := true
			for _, m := range ms {
				if !strings.Contains(l, m) {
					all = false
					break
				}
			}
			if all {
				return true
			}
		}
	}
	return false
}

// isAccessDenied yalnız daha açıklayıcı hata iletisi içindir (davranışı değiştirmez).
func isAccessDenied(out string) bool {
	for _, l := range folds(out) {
		for _, m := range []string{"access is denied", "engellendi", "reddedildi", "zugriff verweigert", "refus", "acceso denegado", "denied"} {
			if strings.Contains(l, m) {
				return true
			}
		}
	}
	return false
}

// Run argümanları doğrular ve reg.exe'yi çalıştırır.
func (ExecRunner) Run(ctx context.Context, args []string) (string, int, error) {
	if err := ValidateArgs(args); err != nil {
		return "", 0, err
	}
	cmd := exec.CommandContext(ctx, regExePath(os.Getenv), args...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return out.String(), ee.ExitCode(), nil
	}
	if err != nil {
		return "", 0, err
	}
	return out.String(), 0, nil
}

var (
	mu       sync.RWMutex
	custom   Runner
	osNameFn = func() string { return runtime.GOOS }
)

// SetRunner sahte/özel bir Runner enjekte eder (OS denetimini devre dışı bırakır); geri alma işlevi döner.
func SetRunner(r Runner) (restore func()) {
	mu.Lock()
	prev := custom
	custom = r
	mu.Unlock()
	return func() { mu.Lock(); custom = prev; mu.Unlock() }
}

func activeRunner() (Runner, bool) {
	mu.RLock()
	defer mu.RUnlock()
	if custom != nil {
		return custom, true
	}
	if osNameFn() == "windows" {
		return ExecRunner{}, true
	}
	return nil, false
}

// Value ayrıştırılmış bir kayıt defteri değeridir.
type Value struct {
	Name  string
	Type  string // REG_DWORD, REG_SZ, ...
	Data  string // reg.exe'nin yazdığı biçimde
	DWord int64  // yalnız REG_DWORD / REG_QWORD için anlamlı
	IsNum bool
}

var valueLineRe = regexp.MustCompile(`^\s+(.+?)\s+(REG_[A-Z_]+)(?:\s+(.*))?$`)
var hexRe = regexp.MustCompile(`^0[xX][0-9a-fA-F]+$`)

// ParseOutput `reg query KEY /v NAME` çıktısını ayrıştırır; değer bulunamazsa (nil, nil) döner.
func ParseOutput(out, name string) (*Value, error) {
	for _, line := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		m := valueLineRe.FindStringSubmatch(strings.TrimRight(line, " \t\r"))
		if m == nil || !strings.EqualFold(strings.TrimSpace(m[1]), name) {
			continue
		}
		v := &Value{Name: m[1], Type: m[2], Data: strings.TrimSpace(m[3])}
		if v.Type == "REG_DWORD" || v.Type == "REG_QWORD" {
			if !hexRe.MatchString(v.Data) {
				return nil, fmt.Errorf("geçersiz %s verisi %q", v.Type, v.Data)
			}
			n, err := strconv.ParseUint(v.Data[2:], 16, 64)
			if err != nil {
				return nil, fmt.Errorf("geçersiz %s verisi %q: %v", v.Type, v.Data, err)
			}
			v.DWord, v.IsNum = int64(n), true
		}
		return v, nil
	}
	return nil, nil
}

type block struct {
	Key       string          `yaml:"key"`
	Value     string          `yaml:"value"`
	MissingIs string          `yaml:"missing-is"`
	Matchers  []match.Matcher `yaml:"matchers"`
	Cond      string          `yaml:"matchers-condition"`
}

type request struct {
	key, value string
	skipMiss   bool
	matchers   []match.Matcher
	cond       match.Condition
}

func (proto) Compile(raw []byte) (protocols.Request, error) {
	var b block
	if err := yaml.UnmarshalWithOptions(raw, &b, yaml.Strict()); err != nil {
		return nil, fmt.Errorf("winreg bloğu: %v", err)
	}
	if err := ValidateArgs(QueryArgs(b.Key, b.Value)); err != nil {
		return nil, fmt.Errorf("winreg bloğu: key/value: %v", err)
	}
	r := &request{key: b.Key, value: b.Value, matchers: b.Matchers}
	switch strings.ToLower(b.MissingIs) {
	case "", "evaluate":
	case "skip":
		r.skipMiss = true
	default:
		return nil, fmt.Errorf("winreg bloğu: geçersiz missing-is %q (evaluate, skip)", b.MissingIs)
	}
	switch strings.ToLower(b.Cond) {
	case "", "and":
		r.cond = match.And
	case "or":
		r.cond = match.Or
	default:
		return nil, fmt.Errorf("winreg bloğu: geçersiz matchers-condition %q (and, or)", b.Cond)
	}
	if len(r.matchers) == 0 {
		return nil, fmt.Errorf("winreg bloğu: matchers gerekli")
	}
	if err := match.CompileAll(r.matchers); err != nil {
		return nil, fmt.Errorf("winreg bloğu: %v", err)
	}
	return r, nil
}

func (r *request) Execute(ctx context.Context, in protocols.Input, emit func(protocols.Result)) error {
	runner, ok := activeRunner()
	if !ok {
		return nil // Windows dışı: sessizce atla
	}
	if in.Options.Limiter != nil {
		if err := in.Options.Limiter.Wait(ctx); err != nil {
			return err
		}
	}
	timeout := in.Options.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	args := QueryArgs(r.key, r.value)
	if err := ValidateArgs(args); err != nil {
		return err
	}
	out, exit, err := runner.Run(cctx, args)
	if err != nil {
		return fmt.Errorf("reg query %s: %v", r.key, err)
	}
	var val *Value
	if exit == 0 {
		if val, err = ParseOutput(out, r.value); err != nil {
			return fmt.Errorf("reg query %s: %v", r.key, err)
		}
	} else if exit == 1 && isNotFound(out) {
		// değer/anahtar yok: val == nil
	} else if isAccessDenied(out) {
		return fmt.Errorf("reg query %s: erişim reddedildi (çıkış %d)", r.key, exit)
	} else {
		return fmt.Errorf("reg query %s: reg.exe başarısız (çıkış %d), \"yok\" olarak yorumlanamadı: %s", r.key, exit, oneLine(out, 120))
	}
	if val == nil && r.skipMiss {
		return nil
	}
	st := map[string]any{"exists": val != nil}
	data := match.MatchData{Structured: st}
	res := protocols.Result{Target: in.Target, Location: r.key + `\` + r.value, Meta: map[string]string{}}
	if val != nil {
		st["type"], st["data"] = val.Type, val.Data
		if val.IsNum {
			st["dword"] = val.DWord
		}
		res.Evidence = strings.TrimSpace(val.Type + " " + val.Data)
		data.Body = res.Evidence
	} else {
		res.Evidence = "(value not present)"
	}
	if ok, _ := match.MatchAll(r.matchers, r.cond, data); !ok {
		return nil
	}
	emit(res)
	return nil
}

func oneLine(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}
