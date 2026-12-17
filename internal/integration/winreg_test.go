package integration

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/atg06/nobetci/internal/protocols"
	"github.com/atg06/nobetci/internal/protocols/winreg"
	"github.com/atg06/nobetci/internal/template"
)

// fakeReg sahte reg.exe: yalnız "query KEY /v VALUE" yanıtlar; kaydı olmayan değer için çıkış kodu 1 döner.
type fakeReg struct {
	mu    sync.Mutex
	vals  map[string]string // "key|value" (küçük harf) -> "TYPE  DATA"
	calls [][]string
}

func newFakeReg(kvs ...[4]string) *fakeReg {
	f := &fakeReg{vals: map[string]string{}}
	for _, kv := range kvs {
		f.vals[strings.ToLower(kv[0]+"|"+kv[1])] = kv[2] + "    " + kv[3]
	}
	return f
}

func (f *fakeReg) Run(_ context.Context, args []string) (string, int, error) {
	f.mu.Lock()
	f.calls = append(f.calls, append([]string(nil), args...))
	f.mu.Unlock()
	if err := winreg.ValidateArgs(args); err != nil {
		return "", 0, err
	}
	v, ok := f.vals[strings.ToLower(args[1]+"|"+args[3])]
	if !ok {
		return "ERROR: The system was unable to find the specified registry key or value.\r\n", 1, nil
	}
	return "\r\n" + args[1] + "\r\n    " + args[3] + "    " + v + "\r\n\r\n", 0, nil
}

func kv(key, val, typ, data string) [4]string { return [4]string{key, val, typ, data} }
func dw(key, val, data string) [4]string      { return [4]string{key, val, "REG_DWORD", data} }

const (
	kSys  = `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`
	kLsa  = `HKLM\SYSTEM\CurrentControlSet\Control\Lsa`
	kDef  = `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender`
	kSrv  = `HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters`
	kWks  = `HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters`
	kFW   = `HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall`
	kFWL  = `HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy`
	kInst = `HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer`
)

type winCase struct {
	id         string
	bad        [][4]string
	good       [][4]string
	absentBad  bool // değer yokluğu da bulgu mu (missing-is: evaluate + exists:false)
	absentGood bool // değer yokluğu güvenli mi (sorgulanan hiçbir değer yok)
}

var winCases = []winCase{
	{id: "windows-smb1-server-enabled", bad: [][4]string{dw(kSrv, "SMB1", "0x1")}, good: [][4]string{dw(kSrv, "SMB1", "0x0")}, absentGood: true},
	{id: "windows-smb1-client-enabled", bad: [][4]string{dw(`HKLM\SYSTEM\CurrentControlSet\Services\mrxsmb10`, "Start", "0x2")}, good: [][4]string{dw(`HKLM\SYSTEM\CurrentControlSet\Services\mrxsmb10`, "Start", "0x4")}, absentGood: true},
	{id: "windows-uac-disabled", bad: [][4]string{dw(kSys, "EnableLUA", "0x0")}, good: [][4]string{dw(kSys, "EnableLUA", "0x1")}, absentGood: true},
	{id: "windows-uac-admin-no-prompt", bad: [][4]string{dw(kSys, "ConsentPromptBehaviorAdmin", "0x0")}, good: [][4]string{dw(kSys, "ConsentPromptBehaviorAdmin", "0x2")}, absentGood: true},
	{id: "windows-rdp-nla-disabled", bad: [][4]string{dw(`HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp`, "UserAuthentication", "0x0")}, good: [][4]string{dw(`HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp`, "UserAuthentication", "0x1")}, absentGood: true},
	{id: "windows-rdp-enabled", bad: [][4]string{dw(`HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server`, "fDenyTSConnections", "0x0")}, good: [][4]string{dw(`HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server`, "fDenyTSConnections", "0x1")}, absentGood: true},
	{id: "windows-llmnr-enabled", bad: [][4]string{dw(`HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient`, "EnableMulticast", "0x1")}, good: [][4]string{dw(`HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient`, "EnableMulticast", "0x0")}, absentBad: true},
	{id: "windows-wpad-autodiscovery-enabled", bad: [][4]string{dw(`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp`, "DisableWpad", "0x0")}, good: [][4]string{dw(`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp`, "DisableWpad", "0x1")}, absentBad: true},
	{id: "windows-wdigest-plaintext-credentials", bad: [][4]string{dw(`HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest`, "UseLogonCredential", "0x1")}, good: [][4]string{dw(`HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest`, "UseLogonCredential", "0x0")}, absentGood: true},
	{id: "windows-lsa-protection-disabled", bad: [][4]string{dw(kLsa, "RunAsPPL", "0x0")}, good: [][4]string{dw(kLsa, "RunAsPPL", "0x1")}, absentBad: true},
	{id: "windows-credential-guard-not-configured", bad: [][4]string{dw(kLsa, "LsaCfgFlags", "0x0")}, good: [][4]string{dw(kLsa, "LsaCfgFlags", "0x1")}, absentBad: true},
	{id: "windows-vbs-not-enabled", bad: [][4]string{dw(`HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard`, "EnableVirtualizationBasedSecurity", "0x0")}, good: [][4]string{dw(`HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard`, "EnableVirtualizationBasedSecurity", "0x1")}, absentBad: true},
	{id: "windows-defender-realtime-disabled-by-policy", bad: [][4]string{dw(kDef+`\Real-Time Protection`, "DisableRealtimeMonitoring", "0x1")}, good: [][4]string{dw(kDef+`\Real-Time Protection`, "DisableRealtimeMonitoring", "0x0")}, absentGood: true},
	{id: "windows-defender-disabled-by-policy", bad: [][4]string{dw(kDef, "DisableAntiSpyware", "0x1")}, good: [][4]string{dw(kDef, "DisableAntiSpyware", "0x0")}, absentGood: true},
	{id: "windows-defender-pua-protection-disabled", bad: [][4]string{dw(kDef, "PUAProtection", "0x0")}, good: [][4]string{dw(kDef, "PUAProtection", "0x1")}, absentGood: true},
	{id: "windows-firewall-profile-disabled", bad: [][4]string{dw(kFW+`\PublicProfile`, "EnableFirewall", "0x0")}, good: [][4]string{
		dw(kFW+`\DomainProfile`, "EnableFirewall", "0x1"), dw(kFW+`\StandardProfile`, "EnableFirewall", "0x1"), dw(kFW+`\PublicProfile`, "EnableFirewall", "0x1"),
		dw(kFWL+`\DomainProfile`, "EnableFirewall", "0x1"), dw(kFWL+`\StandardProfile`, "EnableFirewall", "0x1"), dw(kFWL+`\PublicProfile`, "EnableFirewall", "0x1")}, absentGood: true},
	{id: "windows-autorun-not-disabled", bad: [][4]string{dw(`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer`, "NoDriveTypeAutoRun", "0x91")}, good: [][4]string{dw(`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer`, "NoDriveTypeAutoRun", "0xff")}, absentBad: true},
	{id: "windows-remote-registry-service-enabled", bad: [][4]string{dw(`HKLM\SYSTEM\CurrentControlSet\Services\RemoteRegistry`, "Start", "0x3")}, good: [][4]string{dw(`HKLM\SYSTEM\CurrentControlSet\Services\RemoteRegistry`, "Start", "0x4")}, absentGood: true},
	{id: "windows-powershell-scriptblock-logging-disabled", bad: [][4]string{dw(`HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging`, "EnableScriptBlockLogging", "0x0")}, good: [][4]string{dw(`HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging`, "EnableScriptBlockLogging", "0x1")}, absentBad: true},
	{id: "windows-anonymous-sam-enumeration-allowed", bad: [][4]string{dw(kLsa, "RestrictAnonymousSAM", "0x0")}, good: [][4]string{dw(kLsa, "RestrictAnonymousSAM", "0x1")}, absentGood: true},
	{id: "windows-anonymous-shares-enumeration-allowed", bad: [][4]string{dw(kLsa, "RestrictAnonymous", "0x0")}, good: [][4]string{dw(kLsa, "RestrictAnonymous", "0x1")}, absentBad: true},
	{id: "windows-everyone-includes-anonymous", bad: [][4]string{dw(kLsa, "EveryoneIncludesAnonymous", "0x1")}, good: [][4]string{dw(kLsa, "EveryoneIncludesAnonymous", "0x0")}, absentGood: true},
	{id: "windows-ntlmv1-allowed", bad: [][4]string{dw(kLsa, "LmCompatibilityLevel", "0x1")}, good: [][4]string{dw(kLsa, "LmCompatibilityLevel", "0x5")}, absentGood: true},
	{id: "windows-lm-hash-storage-enabled", bad: [][4]string{dw(kLsa, "NoLMHash", "0x0")}, good: [][4]string{dw(kLsa, "NoLMHash", "0x1")}, absentGood: true},
	{id: "windows-smb-server-signing-not-required", bad: [][4]string{dw(kSrv, "RequireSecuritySignature", "0x0")}, good: [][4]string{dw(kSrv, "RequireSecuritySignature", "0x1")}, absentBad: true},
	{id: "windows-smb-client-signing-not-required", bad: [][4]string{dw(kWks, "RequireSecuritySignature", "0x0")}, good: [][4]string{dw(kWks, "RequireSecuritySignature", "0x1")}, absentBad: true},
	{id: "windows-automatic-updates-disabled-by-policy", bad: [][4]string{dw(`HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU`, "NoAutoUpdate", "0x1")}, good: [][4]string{dw(`HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU`, "NoAutoUpdate", "0x0")}, absentGood: true},
	{id: "windows-autologon-enabled", bad: [][4]string{kv(`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`, "AutoAdminLogon", "REG_SZ", "1")}, good: [][4]string{kv(`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`, "AutoAdminLogon", "REG_SZ", "0")}, absentGood: true},
	{id: "windows-always-install-elevated", bad: [][4]string{dw(`HKCU\SOFTWARE\Policies\Microsoft\Windows\Installer`, "AlwaysInstallElevated", "0x1")}, good: [][4]string{dw(kInst, "AlwaysInstallElevated", "0x0")}, absentGood: true},
}

func windowsTemplates(t *testing.T) map[string]*template.Template {
	t.Helper()
	out := map[string]*template.Template{}
	res, err := template.Load(filepath.Join(templatesDir, "windows"), template.LoadOptions{SkipUnderscore: true})
	if err != nil {
		t.Fatalf("windows şablonları yüklenemedi: %v", err)
	}
	for _, e := range res.Errors {
		t.Errorf("şablon hatası: %v", e)
	}
	for _, tp := range res.Templates {
		if !strings.HasPrefix(tp.ID, "windows-") || tp.Info.Author != "nobetci" || len(tp.Info.References) == 0 {
			t.Errorf("%s: id öneki/author/references hatalı", tp.ID)
		}
		out[tp.ID] = tp
	}
	return out
}

func runWin(t *testing.T, tp *template.Template, f *fakeReg) []protocols.Result {
	t.Helper()
	defer winreg.SetRunner(f)()
	return collect(t, []*template.Template{tp}, t.TempDir(), protocols.Options{Timeout: 5 * time.Second}, "local")[tp.ID]
}

// OZ-017: şablon kütüphanesi doğrulanır ve her şablon için test vakası vardır.
func TestOZ017_WindowsTemplatesCoverage(t *testing.T) {
	tpls := windowsTemplates(t)
	if len(tpls) < 20 {
		t.Fatalf("en az 20 windows şablonu beklenir, %d bulundu", len(tpls))
	}
	covered := map[string]bool{}
	for _, c := range winCases {
		covered[c.id] = true
		if tpls[c.id] == nil {
			t.Errorf("test vakası var ama şablon yok: %s", c.id)
		}
	}
	for id := range tpls {
		if !covered[id] {
			t.Errorf("şablon için TestOZ017 vakası yok: %s", id)
		}
	}
}

// OZ-017: kötü yapılandırmada eşleşir, iyi yapılandırmada eşleşmez; yokluk davranışı şablona göre doğrulanır.
func TestOZ017_TemplatesBadAndGood(t *testing.T) {
	tpls := windowsTemplates(t)
	for _, c := range winCases {
		tp := tpls[c.id]
		if tp == nil {
			continue
		}
		t.Run(c.id, func(t *testing.T) {
			bad := runWin(t, tp, newFakeReg(c.bad...))
			if len(bad) == 0 {
				t.Fatalf("kötü yapılandırmada bulgu yok")
			}
			if bad[0].Location == "" || !strings.Contains(bad[0].Location, `\`) || bad[0].Evidence == "" {
				t.Errorf("konum/kanıt eksik: %+v", bad[0])
			}
			if bad[0].Meta["protocol"] != "winreg" {
				t.Errorf("protocol meta: %v", bad[0].Meta)
			}
			if good := runWin(t, tp, newFakeReg(c.good...)); len(good) != 0 {
				t.Errorf("iyi yapılandırmada yanlış pozitif: %+v", good)
			}
			absent := runWin(t, tp, newFakeReg())
			switch {
			case c.absentBad && len(absent) == 0:
				t.Errorf("değer yokken bulgu beklenir")
			case !c.absentBad && len(absent) != 0:
				t.Errorf("değer yokken bulgu beklenmez: %+v", absent)
			}
		})
	}
}

// OZ-017: şablonlar yalnız `query` çalıştırır.
func TestOZ017_TemplatesOnlyQuery(t *testing.T) {
	f := newFakeReg()
	restore := winreg.SetRunner(f)
	defer restore()
	for id, tp := range windowsTemplates(t) {
		collect(t, []*template.Template{tp}, t.TempDir(), protocols.Options{Timeout: 5 * time.Second}, "local")
		_ = id
	}
	if len(f.calls) < 20 {
		t.Fatalf("beklenenden az çağrı: %d", len(f.calls))
	}
	for _, c := range f.calls {
		if len(c) != 5 || c[0] != "query" || c[2] != "/v" || c[4] != "/reg:64" {
			t.Errorf("izin verilmeyen çağrı: %v", c)
		}
	}
}

// OZ-017: Windows dışında, sahte Runner yokken hiçbir şey yayınlanmaz ve hata üretilmez.
func TestOZ017_SkippedOutsideWindows(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("yalnız Windows dışı")
	}
	for _, tp := range windowsTemplates(t) {
		if got := collect(t, []*template.Template{tp}, t.TempDir(), protocols.Options{}, "localhost"); len(got) != 0 {
			t.Errorf("%s: Windows dışında bulgu üretildi: %v", tp.ID, got)
		}
	}
}

// OZ-017: windows şablon dizini var ve boş değil.
func TestOZ017_TemplateDirExists(t *testing.T) {
	ents, err := os.ReadDir(filepath.Join(templatesDir, "windows"))
	if err != nil || len(ents) < 20 {
		t.Fatalf("templates/windows: %v (%d dosya)", err, len(ents))
	}
}
