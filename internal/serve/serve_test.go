package serve

import (
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/atg06/nobetci/internal/baseline"
	"github.com/atg06/nobetci/internal/protocols"
	"github.com/atg06/nobetci/internal/report"
	"github.com/atg06/nobetci/internal/template"
	"github.com/atg06/nobetci/internal/watch"
)

const testPort = 7878
const xssEvidence = `<img src=x onerror=alert(1)>`

func mkFinding(id string, sev template.Severity, loc, ev string) protocols.Result {
	return protocols.Result{
		TemplateID: id, Severity: sev, Name: "Ad " + id, Target: "local", Location: loc, Evidence: ev,
		Meta: map[string]string{
			"description": "açıklama", "remediation": "şunu düzelt", "protocol": "file",
			"tags": "ssh,config", "cwe": "CWE-798", "owasp": "A07:2021",
			"references": "https://example.com/a\njavascript:alert(1)",
		},
	}
}

type fixture struct {
	state, reports string
	srv            *Server
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	state, reps := t.TempDir(), t.TempDir()
	st := watch.Store{Dir: state}
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	a := mkFinding("ssh-root", template.SeverityHigh, "/etc/ssh/sshd_config:5", "PermitRootLogin yes")
	b := mkFinding("sec-key", template.SeverityCritical, "/app/.env:2", xssEvidence)
	c := mkFinding("tls-old", template.SeverityLow, "https://x:443", "TLS1.0")
	runs := [][]protocols.Result{{a}, {a, b}, {b, c}}
	for i, rf := range runs {
		at := t0.Add(time.Duration(i) * time.Hour)
		if _, err := st.Save(watch.Run{Time: at.Format(time.RFC3339), Round: i + 1, Findings: rf}, at); err != nil {
			t.Fatal(err)
		}
	}
	f, err := os.Create(filepath.Join(reps, "scan1.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := (report.JSON{}).Write(f, []protocols.Result{c}, report.Summary{Targets: 1}); err != nil {
		t.Fatal(err)
	}
	f.Close()
	os.WriteFile(filepath.Join(reps, "notes.txt"), []byte("x"), 0o600)
	os.WriteFile(filepath.Join(reps, "bozuk.json"), []byte("{bozuk"), 0o600)
	srv, err := NewServer(Config{StateDir: state, ReportsDir: reps, Port: testPort, Token: "0123456789abcdef0123456789abcdef"})
	if err != nil {
		t.Fatal(err)
	}
	return &fixture{state, reps, srv}
}

type req struct {
	host, path, method string
	cookie             string
}

func (fx *fixture) do(r req) *httptest.ResponseRecorder {
	if r.host == "" {
		r.host = "127.0.0.1:7878"
	}
	if r.method == "" {
		r.method = "GET"
	}
	rq := httptest.NewRequest(r.method, "http://"+r.host+r.path, nil)
	rq.Host = r.host
	if r.cookie != "" {
		rq.AddCookie(&http.Cookie{Name: CookieName, Value: r.cookie})
	}
	w := httptest.NewRecorder()
	fx.srv.ServeHTTP(w, rq)
	return w
}

func (fx *fixture) get(path string) *httptest.ResponseRecorder {
	return fx.do(req{path: path, cookie: fx.srv.Token()})
}

func decode(t *testing.T, w *httptest.ResponseRecorder, v any) {
	t.Helper()
	if w.Code != 200 {
		t.Fatalf("durum %d: %s", w.Code, w.Body.String())
	}
	if err := json.Unmarshal(w.Body.Bytes(), v); err != nil {
		t.Fatalf("json: %v\n%s", err, w.Body.String())
	}
}

func TestOZ019_APIs(t *testing.T) {
	fx := newFixture(t)
	var runs struct{ Runs []runSummary }
	decode(t, fx.get("/api/runs"), &runs)
	// 3 watch + 1 rapor; bozuk/txt atlanır.
	if len(runs.Runs) != 4 {
		t.Fatalf("beklenen 4 çalıştırma, gelen %d: %+v", len(runs.Runs), runs.Runs)
	}
	var watchRuns []runSummary
	for _, r := range runs.Runs {
		if r.Source == SrcWatch {
			watchRuns = append(watchRuns, r)
		}
	}
	if !watchRuns[0].Baseline || watchRuns[0].Total != 1 {
		t.Errorf("ilk tur baseline olmalı: %+v", watchRuns[0])
	}
	r2 := watchRuns[1]
	if r2.New != 1 || r2.Resolved != 0 || r2.Counts["critical"] != 1 || r2.Counts["high"] != 1 {
		t.Errorf("2. tur: %+v", r2)
	}
	r3 := watchRuns[2]
	if r3.New != 1 || r3.Resolved != 1 || r3.Total != 2 {
		t.Errorf("3. tur: %+v", r3)
	}

	var det struct {
		Run      runSummary
		Findings []finding
	}
	decode(t, fx.get("/api/runs/"+r3.ID), &det)
	if len(det.Findings) != 2 {
		t.Fatalf("bulgu sayısı: %d", len(det.Findings))
	}
	var sec finding
	for _, f := range det.Findings {
		if f.TemplateID == "sec-key" {
			sec = f
		}
	}
	if sec.Evidence != xssEvidence || sec.Remediation == "" || len(sec.Tags) != 2 || sec.FP == "" {
		t.Errorf("bulgu alanları: %+v", sec)
	}
	hasCWE := false
	for _, b := range sec.Badges {
		if b.Fw == "CWE" && b.Href == "https://cwe.mitre.org/data/definitions/798.html" {
			hasCWE = true
		}
	}
	if !hasCWE {
		t.Errorf("CWE rozeti/bağlantısı yok: %+v", sec.Badges)
	}
	// javascript: referansı bağlantı OLMAMALI.
	for _, r := range sec.References {
		if strings.HasPrefix(r.Text, "javascript:") && r.Href != "" {
			t.Errorf("javascript: bağlantıya dönüştü: %+v", r)
		}
	}

	var tr struct {
		Points []struct {
			ID, Source string
			Total      int
		}
	}
	decode(t, fx.get("/api/trend"), &tr)
	if len(tr.Points) != 4 {
		t.Errorf("trend noktası: %d", len(tr.Points))
	}

	var comp struct {
		Rows []struct {
			Framework, Control string
			Findings           int
		}
	}
	decode(t, fx.get("/api/compliance/"+r3.ID), &comp)
	found := false
	for _, r := range comp.Rows {
		if r.Framework == "CWE" && r.Control == "CWE-798" && r.Findings == 2 {
			found = true
		}
	}
	if !found {
		t.Errorf("uyum satırı yok: %+v", comp.Rows)
	}

	var df struct {
		New, Resolved []finding
		Unchanged     int
	}
	decode(t, fx.get("/api/diff?from="+watchRuns[0].ID+"&to="+r3.ID), &df)
	if len(df.New) != 2 || len(df.Resolved) != 1 || df.Resolved[0].TemplateID != "ssh-root" || df.Unchanged != 0 {
		t.Errorf("fark: new=%d resolved=%d unch=%d", len(df.New), len(df.Resolved), df.Unchanged)
	}
	decode(t, fx.get("/api/diff?from="+watchRuns[1].ID+"&to="+r3.ID), &df)
	if len(df.New) != 1 || df.New[0].TemplateID != "tls-old" || len(df.Resolved) != 1 || df.Unchanged != 1 {
		t.Errorf("fark2: %+v", df)
	}

	// Rapor kaynağı.
	var rep struct {
		Findings []finding
	}
	decode(t, fx.get("/api/runs/r-scan1"), &rep)
	if len(rep.Findings) != 1 {
		t.Errorf("rapor bulguları: %d", len(rep.Findings))
	}
	// Arayüz sayfası.
	w := fx.get("/")
	if w.Code != 200 || !strings.Contains(w.Header().Get("Content-Type"), "text/html") || !strings.Contains(w.Body.String(), "Nöbetçi") {
		t.Errorf("index: %d %s", w.Code, w.Header().Get("Content-Type"))
	}
	for _, p := range []string{"/app.js", "/app.css", "/chart.js"} {
		if w := fx.get(p); w.Code != 200 {
			t.Errorf("%s: %d", p, w.Code)
		}
	}
}

func TestOZ019_TokenRequired401(t *testing.T) {
	fx := newFixture(t)
	for _, p := range []string{"/", "/app.js", "/api/runs", "/api/trend", "/api/runs/r-scan1", "/api/compliance/r-scan1", "/api/diff?from=a&to=b"} {
		if w := fx.do(req{path: p}); w.Code != 401 {
			t.Errorf("%s belirteçsiz: %d", p, w.Code)
		}
		if w := fx.do(req{path: p, cookie: "yanlis-belirtec-yanlis-belirtec-xx"}); w.Code != 401 {
			t.Errorf("%s yanlış çerez: %d", p, w.Code)
		}
	}
	// URL'deki belirteç yalnız kökte geçerli; API'de ?token işe yaramaz.
	if w := fx.do(req{path: "/api/runs?token=" + fx.srv.Token()}); w.Code != 401 {
		t.Errorf("API ?token kabul edildi: %d", w.Code)
	}
	if w := fx.do(req{path: "/?token=yanlis"}); w.Code != 401 {
		t.Errorf("yanlış belirteç: %d", w.Code)
	}
}

func TestOZ019_TokenToCookieRedirect(t *testing.T) {
	fx := newFixture(t)
	w := fx.do(req{path: "/?token=" + fx.srv.Token()})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/" {
		t.Fatalf("yönlendirme: %d %q", w.Code, w.Header().Get("Location"))
	}
	var ck *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == CookieName {
			ck = c
		}
	}
	if ck == nil || !ck.HttpOnly || ck.SameSite != http.SameSiteStrictMode || ck.Value != fx.srv.Token() || ck.Path != "/" {
		t.Fatalf("çerez özellikleri: %+v", ck)
	}
	if strings.Contains(w.Body.String(), fx.srv.Token()) {
		t.Error("belirteç gövdede")
	}
}

func TestOZ019_HostHeader403(t *testing.T) {
	fx := newFixture(t)
	for _, h := range []string{"evil.example.com:7878", "127.0.0.1:9999", "127.0.0.1", "localhost", "0.0.0.0:7878", "127.0.0.1.evil.com:7878", "[::2]:7878", ""} {
		for _, p := range []string{"/", "/api/runs"} {
			// Geçerli çerez olsa bile Host reddedilir.
			rq := httptest.NewRequest("GET", "http://x"+p, nil)
			rq.Host = h
			rq.AddCookie(&http.Cookie{Name: CookieName, Value: fx.srv.Token()})
			w := httptest.NewRecorder()
			fx.srv.ServeHTTP(w, rq)
			if w.Code != 403 {
				t.Errorf("Host %q %s: %d", h, p, w.Code)
			}
		}
	}
	for _, h := range []string{"127.0.0.1:7878", "localhost:7878", "LOCALHOST:7878", "[::1]:7878"} {
		if w := fx.do(req{host: h, path: "/api/runs", cookie: fx.srv.Token()}); w.Code != 200 {
			t.Errorf("Host %q reddedildi: %d", h, w.Code)
		}
	}
}

func TestOZ019_SecurityHeadersAndReadOnly(t *testing.T) {
	fx := newFixture(t)
	check := func(name string, w *httptest.ResponseRecorder) {
		h := w.Header()
		c := h.Get("Content-Security-Policy")
		for _, want := range []string{"default-src 'self'", "script-src 'self'", "frame-ancestors 'none'", "object-src 'none'"} {
			if !strings.Contains(c, want) {
				t.Errorf("%s: CSP %q eksik: %s", name, want, c)
			}
		}
		if strings.Contains(c, "unsafe-inline") || strings.Contains(c, "unsafe-eval") || strings.Contains(c, "http") {
			t.Errorf("%s: gevşek CSP: %s", name, c)
		}
		if h.Get("X-Frame-Options") != "DENY" || h.Get("X-Content-Type-Options") != "nosniff" || h.Get("Referrer-Policy") != "no-referrer" {
			t.Errorf("%s: güvenlik başlıkları: %v", name, h)
		}
	}
	check("200", fx.get("/"))
	check("401", fx.do(req{path: "/api/runs"}))
	check("403", fx.do(req{host: "evil.com:7878", path: "/"}))

	before := snapshot(t, fx.state, fx.reports)
	for _, m := range []string{"POST", "PUT", "DELETE", "PATCH"} {
		for _, p := range []string{"/api/runs", "/api/runs/r-scan1", "/"} {
			if w := fx.do(req{path: p, method: m, cookie: fx.srv.Token()}); w.Code != 405 {
				t.Errorf("%s %s: %d", m, p, w.Code)
			}
		}
	}
	for _, p := range []string{"/api/runs", "/api/trend", "/api/runs/r-scan1", "/api/compliance/r-scan1", "/api/diff?from=r-scan1&to=r-scan1"} {
		fx.get(p)
	}
	if after := snapshot(t, fx.state, fx.reports); after != before {
		t.Errorf("dosya sistemi değişti:\n%s\n---\n%s", before, after)
	}
}

func snapshot(t *testing.T, dirs ...string) string {
	t.Helper()
	var lines []string
	for _, d := range dirs {
		filepath.WalkDir(d, func(p string, e fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			info, _ := e.Info()
			lines = append(lines, p+"|"+info.ModTime().String()+"|"+strings.TrimSpace(string(rune('0'+info.Size()%10))))
			return nil
		})
	}
	sort.Strings(lines)
	return strings.Join(lines, "\n")
}

func TestOZ019_PathTraversalRejected(t *testing.T) {
	fx := newFixture(t)
	// state-dir dışında geçerli görünen bir dosya + symlink'ler.
	outside := t.TempDir()
	secret := filepath.Join(outside, "dis.json")
	os.WriteFile(secret, []byte(`{"findings":[{"template_id":"SIZDI","severity":"high","name":"x","target":"x"}]}`), 0o600)
	os.Symlink(secret, filepath.Join(fx.reports, "link.json"))
	os.Symlink(secret, filepath.Join(fx.state, "runs", "20261202T100000000Z.json"))
	os.Symlink("/etc/passwd", filepath.Join(fx.reports, "passwd.json"))

	bad := []string{
		"/api/runs/..%2f..%2f..%2fetc%2fpasswd", "/api/runs/%2e%2e%2f%2e%2e%2fetc%2fpasswd", "/api/runs/..", "/api/runs/..%5c..%5cwindows",
		"/api/runs/r-..%2f..%2fdis", "/api/runs/" + strings.Repeat("a", 300), "/api/runs/r-link", "/api/runs/r-passwd",
		"/api/runs/20261202T100000000Z", "/api/compliance/..%2f..%2fetc%2fpasswd", "/api/runs/dis", "/api/runs/dis.json", "/api/runs/%00",
		"/api/diff?from=../../etc/passwd&to=r-scan1", "/api/diff?from=r-scan1&to=" + secret,
	}
	for _, p := range bad {
		w := fx.get(p)
		if w.Code == 200 || strings.Contains(w.Body.String(), "SIZDI") || strings.Contains(w.Body.String(), "root:") {
			t.Errorf("%s: %d %s", p, w.Code, w.Body.String())
		}
	}
	// Symlink'li kayıtlar listede de görünmez.
	var runs struct{ Runs []runSummary }
	decode(t, fx.get("/api/runs"), &runs)
	for _, r := range runs.Runs {
		if r.ID == "r-link" || r.ID == "r-passwd" || r.ID == "20261202T100000000Z" {
			t.Errorf("symlink listelendi: %s", r.ID)
		}
	}
	// Statik dosya sunucusu gömülü dışına çıkamaz.
	for _, p := range []string{"/../serve.go", "/..%2fserve.go", "/serve.go", "/store.go"} {
		if w := fx.get(p); w.Code == 200 {
			t.Errorf("%s sunuldu", p)
		}
	}
}

func TestOZ019_XSSEvidenceNotInjectedAsHTML(t *testing.T) {
	fx := newFixture(t)
	var rs struct{ Runs []runSummary }
	decode(t, fx.get("/api/runs"), &rs)
	var id string
	for _, r := range rs.Runs {
		if r.Source == SrcWatch && r.Total == 2 && r.Round == 2 {
			id = r.ID
		}
	}
	w := fx.get("/api/runs/" + id)
	if strings.Contains(w.Body.String(), "<img") {
		t.Error("ham HTML yanıtta (JSON kaçışı yok)")
	}
	if !strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") {
		t.Error("içerik türü JSON değil")
	}
	var d struct{ Findings []finding }
	decode(t, w, &d)
	ok := false
	for _, f := range d.Findings {
		if f.Evidence == xssEvidence {
			ok = true
		}
	}
	if !ok {
		t.Error("kanıt kayıpsız dönmedi")
	}

	// Arayüz kodu: kullanıcı verisini HTML olarak yorumlayacak hiçbir API yok.
	banned := regexp.MustCompile(`innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\s*\(|new Function|setTimeout\s*\(\s*['"]|srcdoc|createContextualFragment`)
	fs.WalkDir(WebFS(), ".", func(p string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return nil
		}
		b, _ := fs.ReadFile(WebFS(), p)
		if m := banned.Find(b); m != nil {
			t.Errorf("%s: yasak API %q", p, m)
		}
		if strings.HasSuffix(p, ".js") && !strings.Contains(string(b), "textContent") {
			t.Logf("%s textContent kullanmıyor (DOM yardımcıları başka dosyada olabilir)", p)
		}
		return nil
	})
	idx, _ := fs.ReadFile(WebFS(), "index.html")
	s := string(idx)
	if regexp.MustCompile(`(?i)<script[^>]*>[^<]`).MatchString(s) {
		t.Error("index.html satır içi script içeriyor")
	}
	if regexp.MustCompile(`(?i)\son[a-z]+\s*=|style\s*=|javascript:`).MatchString(s) {
		t.Error("index.html satır içi olay/stil içeriyor")
	}
	for _, name := range []string{"index.html", "app.css", "app.js", "chart.js"} {
		b, _ := fs.ReadFile(WebFS(), name)
		if regexp.MustCompile(`(?i)(src|href)\s*=\s*["']https?://|url\(\s*["']?https?://|@import|//cdn\.`).Match(b) {
			t.Errorf("%s dış kaynak (CDN/font) içeriyor", name)
		}
	}
}

func TestOZ019_ValidateAddr(t *testing.T) {
	ok := []string{"127.0.0.1:7878", "localhost:7878", "127.5.4.3:80", "[::1]:7878", "LocalHost:0", "127.0.0.1:0"}
	bad := []string{"0.0.0.0:7878", ":7878", "[::]:7878", "192.168.1.10:7878", "10.0.0.1:80", "8.8.8.8:53", "example.com:80", "127.0.0.1", "localhost", "127.0.0.1:abc", "127.0.0.1:99999", "[::ffff:8.8.8.8]:80", "localhost.evil.com:80", "1.2.3.4.5:80"}
	for _, a := range ok {
		if _, err := ValidateAddr(a); err != nil {
			t.Errorf("%q reddedildi: %v", a, err)
		}
	}
	for _, a := range bad {
		if _, err := ValidateAddr(a); err == nil {
			t.Errorf("%q kabul edildi", a)
		}
	}
}

func TestOZ019_NodeSyntaxCheck(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		if _, e := os.Stat("/opt/node22/bin/node"); e != nil {
			t.Skip("node yok")
		}
		node = "/opt/node22/bin/node"
	}
	tmp := t.TempDir()
	n := 0
	fs.WalkDir(WebFS(), ".", func(p string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() || !strings.HasSuffix(p, ".js") {
			return nil
		}
		b, _ := fs.ReadFile(WebFS(), p)
		dst := filepath.Join(tmp, filepath.Base(p))
		os.WriteFile(dst, b, 0o600)
		if out, err := exec.Command(node, "--check", dst).CombinedOutput(); err != nil {
			t.Errorf("%s: node --check: %v\n%s", p, err, out)
		}
		n++
		return nil
	})
	if n < 2 {
		t.Errorf("beklenen en az 2 JS dosyası, bulunan %d", n)
	}
}

func TestOZ019_EmptyStateDir(t *testing.T) {
	srv, err := NewServer(Config{StateDir: filepath.Join(t.TempDir(), "yok"), Port: testPort})
	if err != nil {
		t.Fatal(err)
	}
	rq := httptest.NewRequest("GET", "http://127.0.0.1:7878/api/runs", nil)
	rq.AddCookie(&http.Cookie{Name: CookieName, Value: srv.Token()})
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, rq)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"runs":[]`) {
		t.Errorf("boş durum: %d %s", w.Code, w.Body.String())
	}
}

// K-052: watch'ın kayıtlı (tuzlu) parmak izleri serve'de aynen kullanılır; yoksa tuzsuz hesap.
func TestK052_StoredFingerprintsUsed(t *testing.T) {
	state := t.TempDir()
	st := watch.Store{Dir: state}
	a := mkFinding("sec-key", template.SeverityHigh, "/app/.env:2", "AKIA**** (len=20)")
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	if _, err := st.Save(watch.Run{Time: t0.Format(time.RFC3339), Round: 1, Findings: []protocols.Result{a}, FindingFPs: []string{"feedfacefeedface"}}, t0); err != nil {
		t.Fatal(err)
	}
	t1 := t0.Add(time.Hour)
	if _, err := st.Save(watch.Run{Time: t1.Format(time.RFC3339), Round: 2, Findings: []protocols.Result{a}}, t1); err != nil {
		t.Fatal(err)
	}
	recs := newStore(state, "").all()
	if len(recs) != 2 {
		t.Fatalf("%d", len(recs))
	}
	if recs[0].fpList[0] != "feedfacefeedface" || !recs[0].fps["feedfacefeedface"] {
		t.Fatalf("kayıtlı parmak izi kullanılmadı: %v", recs[0].fpList)
	}
	if recs[1].fpList[0] != baseline.Fingerprint(a) {
		t.Fatalf("yedek tuzsuz parmak izi bekleniyordu: %v", recs[1].fpList)
	}
}
