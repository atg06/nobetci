package osv

import (
	"archive/zip"
	"context"
	"crypto/md5"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"hash"
	"hash/crc32"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// DefaultBaseURL OSV'nin herkese açık toplu döküm adresidir; <base>/<Ekosistem>/all.zip.
const DefaultBaseURL = "https://osv-vulnerabilities.storage.googleapis.com"

// AllEcosystems db update'in varsayılan ekosistemleridir.
var AllEcosystems = []string{"Go", "npm", "PyPI", "crates.io", "Packagist", "RubyGems"}

const (
	maxZipSize   int64 = 4 << 30 // indirilen zip için üst sınır
	maxEntrySize int64 = MaxRecordSize
	maxEntries         = 2_000_000
)

// EcoStatus bir ekosistemin son güncelleme özetidir.
type EcoStatus struct {
	Count   int    `json:"count"`
	Updated string `json:"updated"` // RFC 3339
	Source  string `json:"source,omitempty"`
	// IntegrityUnverified sunucu x-goog-hash vermediği için indirmenin bütünlüğü doğrulanamadıysa true
	// (`db status` "bütünlük doğrulanmadı" gösterir). Madde 19
	IntegrityUnverified bool `json:"integrity_unverified,omitempty"`
}

// Status dizindeki .nobetci-db.json içeriğidir.
type Status struct {
	Ecosystems map[string]EcoStatus `json:"ecosystems"`
}

// CanonicalEcosystem kullanıcı girdisini OSV ekosistem adına çevirir.
func CanonicalEcosystem(s string) (string, bool) {
	t := strings.ToLower(strings.TrimSpace(s))
	for _, e := range AllEcosystems {
		if strings.ToLower(e) == t {
			return e, true
		}
	}
	switch t {
	case "golang":
		return "Go", true
	case "pip":
		return "PyPI", true
	case "cargo", "crates":
		return "crates.io", true
	case "composer":
		return "Packagist", true
	case "gem", "gems":
		return "RubyGems", true
	}
	return "", false
}

// UpdateOptions Update ayarlarıdır.
type UpdateOptions struct {
	Dir        string       // hedef dizin (boşsa DefaultDir)
	BaseURL    string       // boşsa NOBETCI_OSV_URL, o da boşsa DefaultBaseURL
	Ecosystems []string     // boşsa AllEcosystems
	Client     *http.Client // nil ise 15 dk zaman aşımlı istemci
	Now        func() time.Time
	Log        io.Writer // ilerleme çıktısı (nil olabilir)
}

// UpdateResult ekosistem başına sonuçtur.
type UpdateResult struct {
	Ecosystem string
	Count     int
	Err       error
}

// Update her ekosistemin all.zip dosyasını indirir ve <Dir>/<Ekosistem>/ altına açar. Hata bir
// ekosistemde olsa da diğerleri denenir. Mevcut dosyaların üzerine yazılır, hiçbir şey silinmez.
func Update(ctx context.Context, o UpdateOptions) ([]UpdateResult, error) {
	if o.Dir == "" {
		o.Dir = DefaultDir()
	}
	if o.BaseURL == "" {
		o.BaseURL = os.Getenv("NOBETCI_OSV_URL")
	}
	if o.BaseURL == "" {
		o.BaseURL = DefaultBaseURL
	}
	if err := checkBaseURL(o.BaseURL); err != nil {
		return nil, err
	}
	base, _ := url.Parse(o.BaseURL)
	if o.Client == nil {
		o.Client = &http.Client{Timeout: 15 * time.Minute}
	}
	if o.Client.CheckRedirect == nil { // çağıranın kendi politikası varsa dokunulmaz
		c := *o.Client
		c.CheckRedirect = redirectPolicy(base)
		o.Client = &c
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	ecos := o.Ecosystems
	if len(ecos) == 0 {
		ecos = AllEcosystems
	}
	var canon []string
	for _, e := range ecos {
		c, ok := CanonicalEcosystem(e)
		if !ok {
			return nil, fmt.Errorf("bilinmeyen ekosistem %q (%s)", e, strings.Join(AllEcosystems, ", "))
		}
		canon = append(canon, c)
	}
	if err := os.MkdirAll(o.Dir, 0o755); err != nil {
		return nil, err
	}
	st := ReadStatus(o.Dir)
	var results []UpdateResult
	var failed int
	for _, eco := range canon {
		src := strings.TrimRight(o.BaseURL, "/") + "/" + url.PathEscape(eco) + "/all.zip"
		n, unverified, err := fetchEcosystem(ctx, o, eco, src)
		results = append(results, UpdateResult{Ecosystem: eco, Count: n, Err: err})
		if err != nil {
			failed++
			continue
		}
		st.Ecosystems[eco] = EcoStatus{Count: n, Updated: o.Now().UTC().Format(time.RFC3339), Source: src, IntegrityUnverified: unverified}
	}
	if err := writeStatus(o.Dir, st); err != nil {
		return results, err
	}
	if failed > 0 {
		return results, fmt.Errorf("%d ekosistem güncellenemedi", failed)
	}
	return results, nil
}

// maxRedirects en çok izlenen yönlendirme sayısıdır.
const maxRedirects = 5

func isLoopbackHost(h string) bool {
	ip := net.ParseIP(h)
	return strings.EqualFold(h, "localhost") || (ip != nil && ip.IsLoopback())
}

// redirectPolicy http.Client.CheckRedirect: en çok 5 yönlendirme; yalnız https ve (özgün host ile aynı
// ya da *.googleapis.com) host'a. Özgün adres loopback ise (testler) loopback hedeflere http dahil izin verilir.
func redirectPolicy(origin *url.URL) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if len(via) >= maxRedirects {
			return fmt.Errorf("en çok %d yönlendirme izlenir", maxRedirects)
		}
		h := strings.ToLower(req.URL.Hostname())
		if origin != nil && isLoopbackHost(origin.Hostname()) && isLoopbackHost(h) {
			return nil
		}
		if req.URL.Scheme != "https" {
			return fmt.Errorf("yönlendirme reddedildi: yalnız https (%s)", req.URL.Redacted())
		}
		if origin != nil && h == strings.ToLower(origin.Hostname()) {
			return nil
		}
		if h == "googleapis.com" || strings.HasSuffix(h, ".googleapis.com") {
			return nil
		}
		return fmt.Errorf("yönlendirme reddedildi: beklenmeyen host %q", h)
	}
}

// checkBaseURL BaseURL'in https olmasını zorunlu kılar; http yalnız loopback hedeflerde (testler) kabul edilir.
func checkBaseURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return fmt.Errorf("geçersiz OSV adresi")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		h := u.Hostname()
		if ip := net.ParseIP(h); strings.EqualFold(h, "localhost") || (ip != nil && ip.IsLoopback()) {
			return nil
		}
	}
	return fmt.Errorf("OSV adresi https olmalı (http yalnız loopback hedeflerde)")
}

// googHashes x-goog-hash başlık(lar)ından md5 ve crc32c değerlerini (base64) ayıklar.
func googHashes(h http.Header) (md5b64, crcb64 string) {
	for _, v := range h.Values("X-Goog-Hash") {
		for _, part := range strings.Split(v, ",") {
			part = strings.TrimSpace(part)
			if k, val, ok := strings.Cut(part, "="); ok {
				switch strings.ToLower(k) {
				case "md5":
					md5b64 = val
				case "crc32c":
					crcb64 = val
				}
			}
		}
	}
	return
}

// verifyIntegrity sunucu x-goog-hash verdiyse indirilen zip'i doğrular; vermediyse devam eder, loglar
// ve unverified=true döner (durum dosyasına yazılır).
func verifyIntegrity(o UpdateOptions, eco string, resp *http.Response, md, crc hash.Hash) (unverified bool, err error) {
	wantMD5, wantCRC := googHashes(resp.Header)
	if (wantMD5 == "" && wantCRC == "") || resp.Uncompressed {
		if o.Log != nil {
			fmt.Fprintf(o.Log, "%s: x-goog-hash yok, bütünlük doğrulaması atlandı\n", eco)
		}
		return true, nil
	}
	if wantMD5 != "" && base64.StdEncoding.EncodeToString(md.Sum(nil)) != wantMD5 {
		return false, fmt.Errorf("%s: bütünlük hatası (md5 uyuşmuyor)", eco)
	}
	if wantCRC != "" && base64.StdEncoding.EncodeToString(crc.Sum(nil)) != wantCRC {
		return false, fmt.Errorf("%s: bütünlük hatası (crc32c uyuşmuyor)", eco)
	}
	return false, nil
}

// writeFileSafe hedef bir symlink ise yazmaz; geçici dosya + rename ile atomik yazar.
func writeFileSafe(dst string, data []byte) error {
	if fi, err := os.Lstat(dst); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return errSymlink
		}
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("hedef düzenli dosya değil")
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".w-*") // O_EXCL ile oluşturulur
	if err != nil {
		return err
	}
	name := tmp.Name()
	_, err = tmp.Write(data)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(name, 0o644)
	}
	if err == nil {
		err = os.Rename(name, dst)
	}
	if err != nil {
		os.Remove(name) // yalnız bu geçici dosya
	}
	return err
}

var errSymlink = fmt.Errorf("hedef symlink, yazılmadı")

func fetchEcosystem(ctx context.Context, o UpdateOptions, eco, src string) (int, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src, nil)
	if err != nil {
		return 0, false, err
	}
	req.Header.Set("User-Agent", "nobetci-db-update")
	resp, err := o.Client.Do(req)
	if err != nil {
		return 0, false, fmt.Errorf("%s: indirme: %v", eco, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, false, fmt.Errorf("%s: %s -> HTTP %d", eco, src, resp.StatusCode)
	}
	tmp, err := os.CreateTemp(o.Dir, ".download-*.zip")
	if err != nil {
		return 0, false, err
	}
	defer os.Remove(tmp.Name()) // yalnız bu geçici dosya
	md, crc := md5.New(), crc32.New(crc32.MakeTable(crc32.Castagnoli))
	n, err := io.Copy(io.MultiWriter(tmp, md, crc), io.LimitReader(resp.Body, maxZipSize+1))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return 0, false, fmt.Errorf("%s: indirme: %v", eco, err)
	}
	if n > maxZipSize {
		return 0, false, fmt.Errorf("%s: zip çok büyük", eco)
	}
	unverified, err := verifyIntegrity(o, eco, resp, md, crc)
	if err != nil {
		return 0, false, err
	}
	count, err := ExtractZip(tmp.Name(), filepath.Join(o.Dir, eco))
	if err != nil {
		return 0, false, fmt.Errorf("%s: %v", eco, err)
	}
	if o.Log != nil {
		fmt.Fprintf(o.Log, "%s: %d kayıt\n", eco, count)
	}
	return count, unverified, nil
}

// ExtractZip zip içindeki *.json girdilerini destDir altına düz olarak yazar (dizin gezinmesi imkânsız:
// yalnız taban ad kullanılır). Geçerli OSV kaydı olmayan girdiler atlanır. Yazılan kayıt sayısını döndürür.
func ExtractZip(zipPath, destDir string) (int, error) {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return 0, fmt.Errorf("zip açılamadı: %v", err)
	}
	defer zr.Close()
	if len(zr.File) > maxEntries {
		return 0, fmt.Errorf("zip çok fazla girdi içeriyor")
	}
	if fi, err := os.Lstat(destDir); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return 0, fmt.Errorf("hedef dizin symlink, yazılmadı")
	}
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return 0, err
	}
	count := 0
	for _, f := range zr.File {
		if f.FileInfo().IsDir() || f.Mode()&os.ModeSymlink != 0 {
			continue
		}
		name := path.Base(strings.ReplaceAll(f.Name, "\\", "/"))
		if name == "." || name == "/" || strings.HasPrefix(name, ".") || !strings.HasSuffix(strings.ToLower(name), ".json") {
			continue
		}
		if int64(f.UncompressedSize64) > maxEntrySize {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(rc, maxEntrySize+1))
		rc.Close()
		if err != nil || int64(len(data)) > maxEntrySize {
			continue
		}
		if _, perr := ParseVulnerability(data); perr != nil {
			continue
		}
		if err := writeFileSafe(filepath.Join(destDir, name), data); err != nil {
			if err == errSymlink {
				continue // symlink hedefe yazılmaz
			}
			return count, err
		}
		count++
	}
	return count, nil
}

// ReadStatus dizindeki durum dosyasını okur; yoksa boş döner.
func ReadStatus(dir string) *Status {
	st := &Status{Ecosystems: map[string]EcoStatus{}}
	data, err := os.ReadFile(filepath.Join(dir, StatusFile))
	if err != nil {
		return st
	}
	var in Status
	if json.Unmarshal(data, &in) == nil && in.Ecosystems != nil {
		st.Ecosystems = in.Ecosystems
	}
	return st
}

func writeStatus(dir string, st *Status) error {
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return writeFileSafe(filepath.Join(dir, StatusFile), append(data, '\n'))
}

// CountFiles dizindeki ekosistem alt dizinlerinde (durum dosyası yoksa bile) *.json dosyalarını sayar.
func CountFiles(dir string) map[string]int {
	out := map[string]int{}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return out
	}
	for _, e := range entries {
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		sub, err := os.ReadDir(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		n := 0
		for _, s := range sub {
			if !s.IsDir() && strings.HasSuffix(strings.ToLower(s.Name()), ".json") && !strings.HasPrefix(s.Name(), ".") {
				n++
			}
		}
		if n > 0 {
			out[e.Name()] = n
		}
	}
	return out
}

// SortedKeys yardımcı: ekosistem adlarını sıralı döndürür.
func SortedKeys[V any](m map[string]V) []string {
	k := make([]string, 0, len(m))
	for s := range m {
		k = append(k, s)
	}
	sort.Strings(k)
	return k
}
