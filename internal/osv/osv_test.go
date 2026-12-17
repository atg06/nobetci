package osv

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/md5"
	"encoding/base64"
	"encoding/json"
	"hash/crc32"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func mustVuln(t *testing.T, js string) *Vulnerability {
	t.Helper()
	v, err := ParseVulnerability([]byte(js))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

const rangeVuln = `{
  "id": "NOBETCI-TEST-GHSA-aaaa-bbbb-cccc",
  "aliases": ["NOBETCI-TEST-CVE-2099-0001"],
  "summary": "uydurma zafiyet",
  "affected": [{
    "package": {"ecosystem": "npm", "name": "demo-lib"},
    "ranges": [{"type": "SEMVER", "events": [
      {"introduced": "1.0.0"}, {"fixed": "1.4.2"},
      {"introduced": "2.0.0"}, {"last_affected": "2.1.5"},
      {"introduced": "3.0.0-beta.1"}, {"fixed": "3.0.0"}
    ]}],
    "versions": ["0.9.0"]
  }]
}`

func TestOZ013_AffectedRanges(t *testing.T) {
	v := mustVuln(t, rangeVuln)
	a := &v.Affected[0]
	cases := []struct {
		ver      string
		affected bool
		fixed    string
	}{
		{"0.5.0", false, ""},
		{"0.9.0", true, ""}, // versions[] ile
		{"1.0.0", true, "1.4.2"},
		{"1.4.1", true, "1.4.2"},
		{"1.4.2", false, ""},
		{"1.9.0", false, ""},
		{"2.0.0", true, ""},
		{"2.1.5", true, ""},
		{"2.1.6", false, ""},
		{"3.0.0-beta.2", true, "3.0.0"},
		{"3.0.0", false, ""},
		{"v1.2.0", true, "1.4.2"},
		{"not-a-version", false, ""},
	}
	for _, c := range cases {
		ok, fixed := AffectedBy("npm", a, c.ver)
		if ok != c.affected || fixed != c.fixed {
			t.Errorf("%s: got (%v,%q) want (%v,%q)", c.ver, ok, fixed, c.affected, c.fixed)
		}
	}
}

func TestOZ013_AffectedEcosystemRanges(t *testing.T) {
	pypi := mustVuln(t, `{"id":"NOBETCI-TEST-PYSEC-1","affected":[{"package":{"ecosystem":"PyPI","name":"Demo_Pkg"},
	  "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0.0rc1"}]}]}]}`)
	cases := []struct {
		ver  string
		want bool
	}{{"1.9.9", true}, {"2.0.0.dev3", true}, {"2.0.0a1", true}, {"2.0.0rc1", false}, {"2.0.0", false}, {"0.1", true}}
	for _, c := range cases {
		if ok, _ := AffectedBy("PyPI", &pypi.Affected[0], c.ver); ok != c.want {
			t.Errorf("PyPI %s: %v want %v", c.ver, ok, c.want)
		}
	}
	gem := mustVuln(t, `{"id":"NOBETCI-TEST-GEM-1","affected":[{"package":{"ecosystem":"RubyGems","name":"demo"},
	  "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.0.0"}]}]}]}`)
	if ok, f := AffectedBy("RubyGems", &gem.Affected[0], "3.0.0.rc1"); !ok || f != "3.0.0" {
		t.Errorf("gem rc: %v %q", ok, f)
	}
	if ok, _ := AffectedBy("RubyGems", &gem.Affected[0], "3.0.0"); ok {
		t.Error("gem 3.0.0 etkilenmemeli")
	}
	// GIT aralıkları sürüm eşleştirmesine katılmaz
	git := mustVuln(t, `{"id":"NOBETCI-TEST-GIT","affected":[{"package":{"ecosystem":"Go","name":"x"},
	  "ranges":[{"type":"GIT","repo":"https://example.test/x","events":[{"introduced":"0"}]}]}]}`)
	if ok, _ := AffectedBy("Go", &git.Affected[0], "v1.0.0"); ok {
		t.Error("GIT aralığı eşleşmemeli")
	}
}

func TestOZ013_EventOrderIndependent(t *testing.T) {
	// olaylar sırasız verilse de sonuç aynı olmalı
	v := mustVuln(t, `{"id":"NOBETCI-TEST-ORD","affected":[{"package":{"ecosystem":"Go","name":"example.test/m"},
	  "ranges":[{"type":"SEMVER","events":[{"fixed":"1.5.0"},{"introduced":"1.0.0"}]}]}]}`)
	if ok, f := AffectedBy("Go", &v.Affected[0], "v1.2.0"); !ok || f != "1.5.0" {
		t.Errorf("%v %q", ok, f)
	}
	if ok, _ := AffectedBy("Go", &v.Affected[0], "v0.9.0"); ok {
		t.Error("v0.9.0 etkilenmemeli")
	}
}

func TestOZ013_DBQueryAndWithdrawn(t *testing.T) {
	db := NewDB()
	db.Add(mustVuln(t, rangeVuln))
	db.Add(mustVuln(t, `{"id":"NOBETCI-TEST-WD","withdrawn":"2024-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"npm","name":"demo-lib"},"versions":["1.0.0"]}]}`))
	db.Add(mustVuln(t, `{"id":"NOBETCI-TEST-PY","affected":[{"package":{"ecosystem":"PyPI","name":"Flask-SQLAlchemy"},"versions":["2.5.1"]}]}`))
	if db.Len() != 2 {
		t.Fatalf("Len=%d", db.Len())
	}
	if m := db.Query("npm", "demo-lib", "1.1.0"); len(m) != 1 || m[0].Vuln.ID != "NOBETCI-TEST-GHSA-aaaa-bbbb-cccc" || m[0].Fixed != "1.4.2" {
		t.Errorf("npm: %+v", m)
	}
	if m := db.Query("npm", "other", "1.1.0"); len(m) != 0 {
		t.Errorf("başka paket eşleşti")
	}
	if m := db.Query("PyPI", "flask_sqlalchemy", "2.5.1"); len(m) != 1 {
		t.Errorf("PyPI ad normalleştirme: %+v", m)
	}
	if m := db.Query("Go", "demo-lib", "1.1.0"); len(m) != 0 {
		t.Errorf("ekosistem karışmamalı")
	}
	var nilDB *DB
	if nilDB.Query("npm", "x", "1") != nil {
		t.Error("nil DB")
	}
}

func TestOZ013_Severity(t *testing.T) {
	cases := []struct {
		name string
		js   string
		want Level
		src  string
	}{
		{"db-specific", `{"id":"X","database_specific":{"severity":"HIGH"},"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"}]}`, LevelHigh, "database_specific"},
		{"moderate", `{"id":"X","database_specific":{"severity":"MODERATE"}}`, LevelMedium, "database_specific"},
		{"critical-word", `{"id":"X","database_specific":{"severity":"CRITICAL"}}`, LevelCritical, "database_specific"},
		{"cvss31-critical", `{"id":"X","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}`, LevelCritical, "cvss"},
		{"cvss31-high", `{"id":"X","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}]}`, LevelHigh, "cvss"},
		{"cvss30-medium", `{"id":"X","severity":[{"type":"CVSS_V3","score":"CVSS:3.0/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N"}]}`, LevelMedium, "cvss"},
		{"cvss-low", `{"id":"X","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"}]}`, LevelLow, "cvss"},
		{"cvss4", `{"id":"X","severity":[{"type":"CVSS_V4","score":"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}]}`, LevelCritical, "cvss"},
		{"affected-specific", `{"id":"X","affected":[{"package":{"ecosystem":"Go","name":"a"},"ecosystem_specific":{"severity":"low"}}]}`, LevelLow, "database_specific"},
		{"none", `{"id":"X"}`, LevelMedium, "default"},
		{"bad-vector", `{"id":"X","severity":[{"type":"CVSS_V3","score":"garbage"}]}`, LevelMedium, "default"},
	}
	for _, c := range cases {
		v := mustVuln(t, c.js)
		var a *Affected
		if len(v.Affected) > 0 {
			a = &v.Affected[0]
		}
		got := v.SeverityOf(a)
		if got.Level != c.want || got.Source != c.src {
			t.Errorf("%s: got %v/%s want %v/%s", c.name, got.Level, got.Source, c.want, c.src)
		}
	}
	// bilinen CVSS 3.1 puanı: AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H = 9.8
	if _, s, ok := ParseCVSS("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"); !ok || s != 9.8 {
		t.Errorf("puan %v", s)
	}
	// AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H = 10.0
	if _, s, _ := ParseCVSS("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"); s != 10.0 {
		t.Errorf("scope changed puan %v", s)
	}
	// AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N = 5.4
	if _, s, _ := ParseCVSS("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N"); s != 5.4 {
		t.Errorf("puan %v", s)
	}
	if lvl, s, ok := ParseCVSS("7.5"); !ok || lvl != LevelHigh || s != 7.5 {
		t.Errorf("sayı: %v %v %v", lvl, s, ok)
	}
	if got := LevelHigh.String(); got != "high" {
		t.Error(got)
	}
}

func TestOZ013_CVEs(t *testing.T) {
	v := mustVuln(t, `{"id":"NOBETCI-TEST-GHSA-1","aliases":["NOBETCI-TEST-CVE-1","CVE-2099-1234"]}`)
	if got := v.CVEs(); len(got) != 1 || got[0] != "CVE-2099-1234" {
		t.Errorf("%v", got)
	}
	if _, err := ParseVulnerability([]byte(`{"summary":"id yok"}`)); err == nil {
		t.Error("id olmayan kayıt reddedilmeli")
	}
}

func writeRec(t *testing.T, dir, eco, name, body string) {
	t.Helper()
	d := filepath.Join(dir, eco)
	if err := os.MkdirAll(d, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, name), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestOZ013_LoadDir(t *testing.T) {
	dir := t.TempDir()
	writeRec(t, dir, "npm", "a.json", rangeVuln)
	writeRec(t, dir, "npm", "broken.json", `{not json`)
	writeRec(t, dir, "npm", "noid.json", `{"summary":"x"}`)
	writeRec(t, dir, "npm", "readme.txt", "x")
	writeRec(t, dir, "Go", "g.json", `{"id":"NOBETCI-TEST-GO-1","affected":[{"package":{"ecosystem":"Go","name":"example.test/m"},"versions":["1.0.0"]}]}`)
	_ = os.WriteFile(filepath.Join(dir, StatusFile), []byte(`{"ecosystems":{}}`), 0o644)
	db, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if db.Len() != 2 || db.Skipped != 2 {
		t.Errorf("Len=%d Skipped=%d", db.Len(), db.Skipped)
	}
	if _, err := Load(filepath.Join(dir, "yok")); err == nil {
		t.Error("var olmayan dizin için hata bekleniyordu")
	}
}

func fakeZip(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(body))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestOZ013_UpdateFromHTTPTest(t *testing.T) {
	zips := map[string][]byte{
		"/npm/all.zip": fakeZip(t, map[string]string{
			"NOBETCI-TEST-GHSA-1.json": `{"id":"NOBETCI-TEST-GHSA-1","affected":[{"package":{"ecosystem":"npm","name":"demo"},"versions":["1.0.0"]}]}`,
			"NOBETCI-TEST-GHSA-2.json": `{"id":"NOBETCI-TEST-GHSA-2","affected":[{"package":{"ecosystem":"npm","name":"demo2"},"versions":["1.0.0"]}]}`,
			"../../evil.json":          `{"id":"NOBETCI-TEST-EVIL","affected":[]}`,
			"notes.txt":                "yok sayılır",
			"bad.json":                 "{",
		}),
		"/PyPI/all.zip": fakeZip(t, map[string]string{
			"NOBETCI-TEST-PYSEC-1.json": `{"id":"NOBETCI-TEST-PYSEC-1","affected":[{"package":{"ecosystem":"PyPI","name":"demo"},"versions":["1.0"]}]}`,
		}),
	}
	var hits []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits = append(hits, r.URL.Path)
		z, ok := zips[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(z)
	}))
	defer srv.Close()

	dir := t.TempDir()
	fixed := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	res, err := Update(context.Background(), UpdateOptions{
		Dir: dir, BaseURL: srv.URL, Ecosystems: []string{"npm", "pypi"}, Now: func() time.Time { return fixed },
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 2 || res[0].Count != 3 || res[1].Count != 1 {
		t.Fatalf("sonuç: %+v", res)
	}
	// "../../evil.json" taban adına indirgenir ve dizin dışına yazılmaz
	if _, err := os.Stat(filepath.Join(dir, "npm", "evil.json")); err != nil {
		t.Errorf("evil.json taban adıyla npm/ altında olmalı: %v", err)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(dir), "evil.json")); err == nil {
		t.Error("dizin gezinmesi: dosya dizin dışına yazıldı")
	}
	if strings.Join(hits, ",") != "/npm/all.zip,/PyPI/all.zip" {
		t.Errorf("istekler: %v", hits)
	}
	db, err := Load(dir)
	if err != nil || db.Len() != 4 {
		t.Fatalf("Load: %v len=%d", err, db.Len())
	}
	st := ReadStatus(dir)
	if st.Ecosystems["npm"].Count != 3 || st.Ecosystems["PyPI"].Updated != fixed.Format(time.RFC3339) {
		t.Errorf("durum: %+v", st)
	}
	if files := CountFiles(dir); files["npm"] != 3 || files["PyPI"] != 1 {
		t.Errorf("CountFiles: %v", files)
	}
	// geçici indirme dosyası kalmamalı
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".download-") {
			t.Errorf("geçici dosya kaldı: %s", e.Name())
		}
	}
}

func TestOZ013_UpdateErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/Go/all.zip" {
			w.Write([]byte("zip değil"))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	dir := t.TempDir()
	if _, err := Update(context.Background(), UpdateOptions{Dir: dir, BaseURL: srv.URL, Ecosystems: []string{"bilinmeyen"}}); err == nil {
		t.Error("bilinmeyen ekosistem reddedilmeli")
	}
	res, err := Update(context.Background(), UpdateOptions{Dir: dir, BaseURL: srv.URL, Ecosystems: []string{"npm", "Go"}})
	if err == nil {
		t.Fatal("hata bekleniyordu")
	}
	if len(res) != 2 || res[0].Err == nil || !strings.Contains(res[0].Err.Error(), "404") || res[1].Err == nil {
		t.Errorf("sonuçlar: %+v", res)
	}
	if st := ReadStatus(dir); len(st.Ecosystems) != 0 {
		t.Errorf("başarısız ekosistemler durumda görünmemeli: %+v", st)
	}
}

func TestOZ013_CanonicalEcosystem(t *testing.T) {
	for in, want := range map[string]string{"npm": "npm", "PYPI": "PyPI", "cargo": "crates.io", "golang": "Go", "composer": "Packagist", "gem": "RubyGems", "CRATES.IO": "crates.io"} {
		if got, ok := CanonicalEcosystem(in); !ok || got != want {
			t.Errorf("%s -> %s,%v", in, got, ok)
		}
	}
	if _, ok := CanonicalEcosystem("maven"); ok {
		t.Error("maven desteklenmiyor")
	}
}

func TestOZ013_StatusJSONShape(t *testing.T) {
	dir := t.TempDir()
	st := &Status{Ecosystems: map[string]EcoStatus{"npm": {Count: 1, Updated: "2026-12-17T00:00:00Z"}}}
	if err := writeStatus(dir, st); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(filepath.Join(dir, StatusFile))
	var back Status
	if err := json.Unmarshal(data, &back); err != nil || back.Ecosystems["npm"].Count != 1 {
		t.Errorf("%v %+v", err, back)
	}
}

// OZ-013: BaseURL https olmalı (loopback http hariç).
func TestOZ013_BaseURLHTTPS(t *testing.T) {
	dir := t.TempDir()
	for _, bad := range []string{"http://example.com", "http://10.1.2.3:80", "ftp://x"} {
		if _, err := Update(context.Background(), UpdateOptions{Dir: dir, BaseURL: bad, Ecosystems: []string{"npm"}}); err == nil {
			t.Errorf("%q reddedilmeli", bad)
		}
	}
	for _, ok := range []string{"https://x.example", "http://127.0.0.1:1", "http://localhost:1", "http://[::1]:1"} {
		if err := checkBaseURL(ok); err != nil {
			t.Errorf("%q kabul edilmeli: %v", ok, err)
		}
	}
}

// OZ-013: symlink hedefe yazılmaz.
func TestOZ013_SymlinkTargetNotWritten(t *testing.T) {
	z := fakeZip(t, map[string]string{"A.json": `{"id":"A","affected":[]}`, "B.json": `{"id":"B","affected":[]}`})
	zp := filepath.Join(t.TempDir(), "z.zip")
	os.WriteFile(zp, z, 0o644)
	dest := filepath.Join(t.TempDir(), "npm")
	os.MkdirAll(dest, 0o755)
	victim := filepath.Join(t.TempDir(), "victim.txt")
	os.WriteFile(victim, []byte("dokunma"), 0o644)
	if err := os.Symlink(victim, filepath.Join(dest, "A.json")); err != nil {
		t.Skip("symlink yok")
	}
	n, err := ExtractZip(zp, dest)
	if err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "dokunma" {
		t.Fatal("symlink hedefi değişti")
	}
	if _, err := os.Stat(filepath.Join(dest, "B.json")); err != nil {
		t.Error("B.json yazılmalı")
	}
	ents, _ := os.ReadDir(dest)
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".w-") {
			t.Errorf("geçici dosya kaldı: %s", e.Name())
		}
	}
	// hedef dizin symlink ise reddedilir
	link := filepath.Join(t.TempDir(), "lnk")
	os.Symlink(t.TempDir(), link)
	if _, err := ExtractZip(zp, link); err == nil {
		t.Error("symlink dizin reddedilmeli")
	}
}

// OZ-013: x-goog-hash varsa doğrulanır; yoksa atlanır.
func TestOZ013_IntegrityHeader(t *testing.T) {
	z := fakeZip(t, map[string]string{"A.json": `{"id":"A","affected":[]}`})
	md := md5.Sum(z)
	good := "md5=" + base64.StdEncoding.EncodeToString(md[:])
	crc := crc32.Checksum(z, crc32.MakeTable(crc32.Castagnoli))
	good2 := "crc32c=" + base64.StdEncoding.EncodeToString([]byte{byte(crc >> 24), byte(crc >> 16), byte(crc >> 8), byte(crc)})
	for name, tc := range map[string]struct {
		hdrs []string
		ok   bool
	}{
		"doğru md5+crc": {[]string{good2, good}, true},
		"yok":           {nil, true},
		"kötü md5":      {[]string{"md5=AAAAAAAAAAAAAAAAAAAAAA=="}, false},
		"kötü crc":      {[]string{"crc32c=AAAAAA=="}, false},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			for _, h := range tc.hdrs {
				w.Header().Add("X-Goog-Hash", h)
			}
			w.Write(z)
		}))
		dir := t.TempDir()
		var log strings.Builder
		_, err := Update(context.Background(), UpdateOptions{Dir: dir, BaseURL: srv.URL, Ecosystems: []string{"npm"}, Log: &log})
		srv.Close()
		if (err == nil) != tc.ok {
			t.Errorf("%s: err=%v", name, err)
		}
		if !tc.ok && CountFiles(dir)["npm"] != 0 {
			t.Errorf("%s: bütünlük hatasında dosya yazılmamalı", name)
		}
		if tc.hdrs == nil && !strings.Contains(log.String(), "atlandı") {
			t.Errorf("%s: atlama loglanmalı: %q", name, log.String())
		}
	}
}

// OZ-067 (madde 19): yönlendirme politikası ve bütünlük bayrağı.
func TestOZ067_RedirectPolicy(t *testing.T) {
	origin, _ := url.Parse("https://osv-vulnerabilities.storage.googleapis.com/")
	chk := redirectPolicy(origin)
	mk := func(u string) *http.Request {
		r, _ := http.NewRequest("GET", u, nil)
		return r
	}
	for u, ok := range map[string]bool{
		"https://osv-vulnerabilities.storage.googleapis.com/x": true,
		"https://storage.googleapis.com/x":                     true,
		"https://evil.example.com/x":                           false,
		"http://storage.googleapis.com/x":                      false, // https değil
		"https://googleapis.com.evil.example/x":                false,
		"https://notgoogleapis.com/x":                          false,
	} {
		if err := chk(mk(u), nil); (err == nil) != ok {
			t.Errorf("%s: err=%v, ok beklenen %v", u, err, ok)
		}
	}
	if err := chk(mk("https://storage.googleapis.com/x"), make([]*http.Request, 5)); err == nil {
		t.Error("6. yönlendirme reddedilmeli (en çok 5)")
	}
	if err := chk(mk("https://storage.googleapis.com/x"), make([]*http.Request, 4)); err != nil {
		t.Errorf("5. yönlendirme serbest: %v", err)
	}
	// loopback test sunucuları (http) kendi aralarında serbest
	lo, _ := url.Parse("http://127.0.0.1:1234/")
	if err := redirectPolicy(lo)(mk("http://127.0.0.1:5678/y"), nil); err != nil {
		t.Errorf("loopback serbest olmalı: %v", err)
	}
	if err := redirectPolicy(lo)(mk("https://evil.example.com/y"), nil); err == nil {
		t.Error("loopback'ten dış host'a yönlendirme reddedilmeli")
	}
}

func TestOZ067_RedirectToForeignHostBlocked(t *testing.T) {
	z := fakeZip(t, map[string]string{"A.json": `{"id":"A","affected":[]}`})
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(z) }))
	defer evil.Close()
	// evil 127.0.0.1; kaynak localhost: farklı host adı -> reddedilir (loopback-loopback serbest olduğundan
	// dış host'u https://example.invalid ile simüle ediyoruz)
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://evil.example.invalid/all.zip", http.StatusFound)
	}))
	defer src.Close()
	_, err := Update(context.Background(), UpdateOptions{Dir: t.TempDir(), BaseURL: src.URL, Ecosystems: []string{"npm"}})
	if err == nil {
		t.Fatal("dış host'a yönlendirme reddedilmeli")
	}
}

func TestOZ067_IntegrityUnverifiedFlag(t *testing.T) {
	z := fakeZip(t, map[string]string{"A.json": `{"id":"A","affected":[]}`})
	md := md5.Sum(z)
	for name, tc := range map[string]struct {
		hdr  string
		want bool
	}{"başlık yok": {"", true}, "doğrulandı": {"md5=" + base64.StdEncoding.EncodeToString(md[:]), false}} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if tc.hdr != "" {
				w.Header().Set("X-Goog-Hash", tc.hdr)
			}
			w.Write(z)
		}))
		dir := t.TempDir()
		if _, err := Update(context.Background(), UpdateOptions{Dir: dir, BaseURL: srv.URL, Ecosystems: []string{"npm"}}); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		srv.Close()
		if got := ReadStatus(dir).Ecosystems["npm"].IntegrityUnverified; got != tc.want {
			t.Errorf("%s: IntegrityUnverified=%v, beklenen %v", name, got, tc.want)
		}
	}
}
