package winreg

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/atg06/nobetci/internal/protocols"
)

// OZ-017: gerçek reg.exe çıktı örnekleri.
func TestOZ017_ParseOutput(t *testing.T) {
	cases := []struct {
		name, out, value string
		wantType, data   string
		num              int64
		isNum, found     bool
	}{
		{"dword0", "\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters\r\n    SMB1    REG_DWORD    0x0\r\n\r\n", "SMB1", "REG_DWORD", "0x0", 0, true, true},
		{"dword-ff", "\nHKLM\\X\n    NoDriveTypeAutoRun    REG_DWORD    0xff\n", "nodrivetypeautorun", "REG_DWORD", "0xff", 255, true, true},
		{"qword", "\nK\n    Big    REG_QWORD    0x100000000\n", "Big", "REG_QWORD", "0x100000000", 4294967296, true, true},
		{"sz", "\nK\n    AutoAdminLogon    REG_SZ    1\n", "AutoAdminLogon", "REG_SZ", "1", 0, false, true},
		{"sz-spaces", "\nK\n    ProductName    REG_SZ    Windows 10 Pro\n", "ProductName", "REG_SZ", "Windows 10 Pro", 0, false, true},
		{"sz-empty", "\nK\n    Empty    REG_SZ    \n", "Empty", "REG_SZ", "", 0, false, true},
		{"expand", "\nK\n    Path    REG_EXPAND_SZ    %SystemRoot%\\system32\n", "Path", "REG_EXPAND_SZ", "%SystemRoot%\\system32", 0, false, true},
		{"multi", "\nK\n    Depend    REG_MULTI_SZ    RPCSS\\0Tcpip\n", "Depend", "REG_MULTI_SZ", "RPCSS\\0Tcpip", 0, false, true},
		{"name-space", "\nK\n    Some Value    REG_DWORD    0x1\n", "Some Value", "REG_DWORD", "0x1", 1, true, true},
		{"default", "\nK\n    (Default)    REG_SZ    hello\n", "(Default)", "REG_SZ", "hello", 0, false, true},
		{"other-value", "\nK\n    Other    REG_DWORD    0x1\n", "SMB1", "", "", 0, false, false},
		{"error", "ERROR: The system was unable to find the specified registry key or value.\n", "SMB1", "", "", 0, false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v, err := ParseOutput(c.out, c.value)
			if err != nil {
				t.Fatal(err)
			}
			if !c.found {
				if v != nil {
					t.Fatalf("bulunmamalıydı: %+v", v)
				}
				return
			}
			if v == nil {
				t.Fatal("değer bulunamadı")
			}
			if v.Type != c.wantType || v.Data != c.data || v.IsNum != c.isNum || (c.isNum && v.DWord != c.num) {
				t.Errorf("beklenmeyen: %+v", v)
			}
		})
	}
	if _, err := ParseOutput("\nK\n    X    REG_DWORD    zzz\n", "X"); err == nil {
		t.Error("bozuk DWORD hata vermeli")
	}
}

// OZ-017: komut beyaz listesi: yalnız `query KEY /v VALUE`.
func TestOZ017_ArgWhitelist(t *testing.T) {
	ok := []string{"query", `HKLM\SYSTEM\Foo`, "/v", "Bar", "/reg:64"}
	if err := ValidateArgs(ok); err != nil {
		t.Fatalf("geçerli çağrı reddedildi: %v", err)
	}
	if err := ValidateArgs([]string{"QUERY", `hkcu\Software\X`, "/V", "Y", "/REG:64"}); err != nil {
		t.Errorf("büyük/küçük harf: %v", err)
	}
	bad := [][]string{
		nil, {},
		{"add", `HKLM\X`, "/v", "Y", "/d", "1"}, {"delete", `HKLM\X`, "/v", "Y"}, {"export", `HKLM\X`, "o.reg"},
		{"import", "a.reg"}, {"save", `HKLM\X`, "a.hiv"}, {"restore", `HKLM\X`, "a.hiv"}, {"load", `HKLM\X`, "a.hiv"},
		{"unload", `HKLM\X`}, {"copy", `HKLM\X`, `HKLM\Y`}, {"compare", `HKLM\X`, `HKLM\Y`}, {"flags", `HKLM\X`},
		{"query"}, {"query", `HKLM\X`}, {"query", `HKLM\X`, "/s"}, {"query", `HKLM\X`, "/v", "Y", "/s"},
		{"query", `HKLM\X`, "/ve", "Y"}, {"query", `HKLM\X`, "/f", "Y"},
		{"query", "/s", "/v", "Y"}, {"query", `C:\Windows`, "/v", "Y"}, {"query", `HKLM\X`, "/v", "/y"},
		{"query", `HKLM\X`, "/v", "", "/reg:64"}, {"query", "HKLM\\X\nHKLM\\Y", "/v", "Y", "/reg:64"}, {"query", `HKLM`, "/v", "Y", "/reg:64"},
		{"query", `HKLM\X`, "/v", "Y"},                  // /reg:64 zorunlu
		{"query", `HKLM\X`, "/v", "Y", "/reg:32"},       // yalnız 64
		{"query", `HKLM\X`, "/v", "Y", "/reg:64", "/s"}, // fazladan bayrak
		{"query", `HKLM\X`, "/v", "Y", "/s"},
		{"query", `HKLM\X`, "/v", "/y", "/reg:64"}, {"query", "/s", "/v", "Y", "/reg:64"}, {"query", `C:\Windows`, "/v", "Y", "/reg:64"},
	}
	for _, a := range bad {
		if err := ValidateArgs(a); !errors.Is(err, ErrForbidden) {
			t.Errorf("%v reddedilmeliydi, err=%v", a, err)
		}
	}
	if _, _, err := (ExecRunner{}).Run(context.Background(), []string{"delete", `HKLM\X`, "/v", "Y"}); !errors.Is(err, ErrForbidden) {
		t.Errorf("ExecRunner delete çalıştırmamalı: %v", err)
	}
}

func TestOZ017_CompileValidation(t *testing.T) {
	good := "key: 'HKLM\\SYSTEM\\X'\nvalue: Y\nmatchers:\n  - type: path\n    path: dword\n    equals: 1\n"
	if _, err := (proto{}).Compile([]byte(good)); err != nil {
		t.Fatal(err)
	}
	bads := map[string]string{
		"anahtar yok":   "value: Y\nmatchers:\n  - type: path\n    path: exists\n    equals: true\n",
		"hive dışı":     "key: 'C:\\X'\nvalue: Y\nmatchers:\n  - type: path\n    path: exists\n    equals: true\n",
		"matcher yok":   "key: 'HKLM\\X'\nvalue: Y\n",
		"bilinmeyen":    "key: 'HKLM\\X'\nvalue: Y\ncommand: delete\nmatchers:\n  - type: word\n    words: [a]\n",
		"missing-is":    "key: 'HKLM\\X'\nvalue: Y\nmissing-is: zzz\nmatchers:\n  - type: word\n    words: [a]\n",
		"bayrak değeri": "key: 'HKLM\\X'\nvalue: /s\nmatchers:\n  - type: word\n    words: [a]\n",
	}
	for n, y := range bads {
		if _, err := (proto{}).Compile([]byte(y)); err == nil {
			t.Errorf("%s: hata beklenir", n)
		}
	}
}

// OZ-017: reg.exe tam yolu %SystemRoot% ortam değişkeninden; yoksa/geçersizse C:\Windows.
func TestOZ017_RegExePath(t *testing.T) {
	env := func(v string) func(string) string { return func(string) string { return v } }
	cases := map[string]string{
		`D:\WINNT`:          `D:\WINNT\System32\reg.exe`,
		`C:\Windows\`:       `C:\Windows\System32\reg.exe`,
		``:                  `C:\Windows\System32\reg.exe`,
		`..\evil`:           `C:\Windows\System32\reg.exe`,
		`\\sunucu\paylasim`: `C:\Windows\System32\reg.exe`,
		`relative\path`:     `C:\Windows\System32\reg.exe`,
	}
	for in, want := range cases {
		if got := regExePath(env(in)); got != want {
			t.Errorf("SystemRoot=%q: got %q want %q", in, got, want)
		}
	}
}

type fakeRunner struct {
	out  string
	exit int
	args []string
}

func (f *fakeRunner) Run(_ context.Context, args []string) (string, int, error) {
	f.args = args
	return f.out, f.exit, nil
}

func execBlock(t *testing.T, missingIs string, f *fakeRunner) ([]string, error) {
	t.Helper()
	y := "key: 'HKLM\\SYSTEM\\X'\nvalue: Y\n" + missingIs + "matchers:\n  - type: path\n    path: exists\n    equals: false\n"
	req, err := (proto{}).Compile([]byte(y))
	if err != nil {
		t.Fatal(err)
	}
	defer SetRunner(f)()
	var got []string
	err = req.Execute(context.Background(), protocols.Input{Target: "local"}, func(r protocols.Result) { got = append(got, r.Evidence) })
	return got, err
}

// OZ-017: hata ayrımı çıkış koduna ve fail-safe kuralına dayanır: yalnız çıkış 1 + bilinen "bulunamadı" => yok.
func TestOZ017_ErrorClassification(t *testing.T) {
	tests := []struct {
		name    string
		out     string
		exit    int
		wantErr bool
		wantHit bool // exists:false bulgusu (missing-is: evaluate)
	}{
		{"en bulunamadı", "ERROR: The system was unable to find the specified registry key or value.\r\n", 1, false, true},
		{"tr bulunamadı", "HATA: Sistem belirtilen kay\x8dt defteri anahtar\x8dn\x8d veya de\x8ferini bulamad\x8d.\r\n", 1, false, true},
		{"tr bulunamadı (utf8)", "HATA: Sistem belirtilen kayıt defteri anahtarını veya değerini bulamadı.", 1, false, true},
		{"de bulunamadı", "FEHLER: Das System kann den angegebenen Registrierungsschlüssel oder -wert nicht finden.", 1, false, true},
		{"en erişim reddi", "ERROR: Access is denied.\r\n", 1, true, false},
		{"tr erişim reddi", "HATA: Erişim engellendi.\r\n", 1, true, false},
		{"tr erişim reddi (oem)", "HATA: Eri\x9fim engellendi.\r\n", 1, true, false},
		{"tanınmayan dil", "FEHLER: unbekannt xyz\r\n", 1, true, false},
		{"boş çıktı çıkış 1", "", 1, true, false},
		{"bulunamadı ama çıkış 2", "ERROR: The system was unable to find the specified registry key or value.", 2, true, false},
		{"bulunamadı ama çıkış 5", "ERROR: The system was unable to find the specified registry key or value.", 5, true, false},
		{"başarı", "\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\X\r\n    Y    REG_DWORD    0x1\r\n", 0, false, false},
		{"başarı ama değer görünmüyor", "\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\X\r\n", 0, false, true},
	}
	for _, mi := range []string{"", "missing-is: skip\n"} {
		for _, tc := range tests {
			t.Run(tc.name+"/"+strings.TrimSpace(mi), func(t *testing.T) {
				f := &fakeRunner{out: tc.out, exit: tc.exit}
				got, err := execBlock(t, mi, f)
				if (err != nil) != tc.wantErr {
					t.Fatalf("err=%v wantErr=%v", err, tc.wantErr)
				}
				if tc.wantErr && len(got) != 0 {
					t.Fatalf("hata durumunda bulgu üretilmemeli: %v", got)
				}
				want := tc.wantHit && mi == ""
				if !tc.wantErr && (len(got) > 0) != want {
					t.Fatalf("bulgu=%v want=%v", got, want)
				}
				if len(f.args) != 5 || f.args[4] != "/reg:64" {
					t.Fatalf("/reg:64 eksik: %v", f.args)
				}
			})
		}
	}
}
