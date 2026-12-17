// Package baseline kararlı bulgu parmak izleriyle bilinen bulguları bastırır. OZ-010
package baseline

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/atg06/nobetci/internal/protocols"
)

// FormatVersion dosya biçimi sürümüdür. Sürüm 2 (K-041) tuz (`salt`) taşır; sürüm 1 dosyalar
// okunur ama tuzsuzdur (aşağıya bakın).
const FormatVersion = 2

// SaltSize rastgele tuz uzunluğudur (bayt).
const SaltSize = 32

// SecretDigestKey secrets protokolünün Meta anahtarıdır: sha256(gizli) (hex). Yalnız iç kullanım;
// raporlar "_" önekli Meta anahtarlarını yazmamalıdır.
const SecretDigestKey = "_secret_digest"

// Entry baseline dosyasındaki tek kayıttır.
type Entry struct {
	FP       string `json:"fp"`
	Template string `json:"template"`
	Location string `json:"location,omitempty"`
}

// Baseline kararlı parmak izlerinin kümesidir.
type Baseline struct {
	Version      int     `json:"version"`
	Created      string  `json:"created"`
	Salt         string  `json:"salt,omitempty"` // base64, 32 bayt; yalnız sürüm >= 2 (K-041)
	Fingerprints []Entry `json:"fingerprints"`

	set  map[string]struct{}
	salt []byte
}

var lineSuffix = regexp.MustCompile(`:\d+(:\d+)?$`)

// NormalizeLocation dosya konumlarından satır/sütun ekini atar (satır kaymasına
// dayanıklılık); URL'lere dokunmaz. "/etc/ssh/sshd_config:12" -> "/etc/ssh/sshd_config".
func NormalizeLocation(loc string) string {
	loc = strings.TrimSpace(loc)
	if strings.Contains(loc, "://") {
		return loc
	}
	return lineSuffix.ReplaceAllString(loc, "")
}

func normalizeEvidence(s string) string { return strings.Join(strings.Fields(s), " ") }

// Fingerprint bulgunun kararlı parmak izidir: sha256(şablon|hedef|konum|kanıt)[:16].
// Konumdaki satır numarası katılmaz. Secrets bulgularında (Meta["_secret_digest"]) maskeli
// kanıt farklı sırlarda aynı olabileceğinden kanıtın yerine HMAC-SHA256(tuz, digest) geçer (K-041).
// Bu paket düzeyi sürüm tuzsuzdur: gizli değerin sözlük saldırısına açık hiçbir türevi kullanılmaz,
// secrets bulgularında maskeli kanıt kullanılır. Tuzlu (baseline dosyasına özgü) parmak izi için
// (*Baseline).Fingerprint ya da FingerprintSalted kullanın.
func Fingerprint(r protocols.Result) string { return FingerprintSalted(r, nil) }

// FingerprintSalted Fingerprint'in tuzlu biçimidir. Tuz boşsa secrets bulguları maskeli kanıtla
// parmak izlenir (digest kullanılmaz).
func FingerprintSalted(r protocols.Result, salt []byte) string {
	ev := normalizeEvidence(r.Evidence)
	if d := r.Meta[SecretDigestKey]; d != "" && len(salt) > 0 {
		m := hmac.New(sha256.New, salt)
		m.Write([]byte(d))
		ev = "hmac:" + hex.EncodeToString(m.Sum(nil))
	}
	sum := sha256.Sum256([]byte(strings.Join([]string{r.TemplateID, r.Target, NormalizeLocation(r.Location), ev}, "|")))
	return hex.EncodeToString(sum[:])[:16]
}

// Fingerprint bulgunun bu baseline'ın tuzuyla parmak izidir.
func (b *Baseline) Fingerprint(r protocols.Result) string {
	if b == nil {
		return Fingerprint(r)
	}
	return FingerprintSalted(r, b.salt)
}

// NewSalt rastgele tuz üretir.
func NewSalt() ([]byte, error) {
	s := make([]byte, SaltSize)
	if _, err := rand.Read(s); err != nil {
		return nil, fmt.Errorf("baseline: tuz üretilemedi: %w", err)
	}
	return s, nil
}

// New bulgulardan baseline üretir (yinelenen parmak izleri teke iner, sıralıdır).
// Rastgele yeni tuz üretilir; rastgelelik kaynağı yoksa panic eder (güvenli varsayılan yok).
func New(findings []protocols.Result, now time.Time) *Baseline {
	salt, err := NewSalt()
	if err != nil {
		panic(err)
	}
	return NewWithSalt(findings, now, salt)
}

// NewWithSalt verilen tuzla baseline üretir (test ve yeniden üretim için).
func NewWithSalt(findings []protocols.Result, now time.Time, salt []byte) *Baseline {
	b := &Baseline{Version: FormatVersion, Created: now.UTC().Format(time.RFC3339), Fingerprints: []Entry{}, salt: append([]byte(nil), salt...)}
	if len(salt) > 0 {
		b.Salt = base64.StdEncoding.EncodeToString(salt)
	}
	seen := map[string]bool{}
	for _, f := range findings {
		fp := b.Fingerprint(f)
		if seen[fp] {
			continue
		}
		seen[fp] = true
		b.Fingerprints = append(b.Fingerprints, Entry{FP: fp, Template: f.TemplateID, Location: NormalizeLocation(f.Location)})
	}
	sort.Slice(b.Fingerprints, func(i, j int) bool {
		a, c := b.Fingerprints[i], b.Fingerprints[j]
		if a.Template != c.Template {
			return a.Template < c.Template
		}
		if a.Location != c.Location {
			return a.Location < c.Location
		}
		return a.FP < c.FP
	})
	b.index()
	return b
}

func (b *Baseline) index() {
	b.set = make(map[string]struct{}, len(b.Fingerprints))
	for _, e := range b.Fingerprints {
		b.set[e.FP] = struct{}{}
	}
}

// Len kayıt sayısıdır.
func (b *Baseline) Len() int { return len(b.Fingerprints) }

// Contains bulgu baseline'da varsa true.
func (b *Baseline) Contains(r protocols.Result) bool {
	if b == nil {
		return false
	}
	// OZ-060: v1 (tuzsuz) dosyada secrets kayıtları hiçbir zaman bastırmaz (aynı uzunlukta yeni sır
	// maskeli kanıtla eşleşip gizlenmesin).
	if b.Version < 2 && r.Meta[SecretDigestKey] != "" {
		return false
	}
	_, ok := b.set[b.Fingerprint(r)]
	return ok
}

// LegacySecrets v1 (tuzsuz) dosya mı: secrets kayıtları yok sayılır, yenilenmelidir.
func (b *Baseline) LegacySecrets() bool { return b != nil && b.Version < 2 }

// LegacyWarning v1 dosyası için stderr uyarısıdır.
const LegacyWarning = "uyarı: baseline v1: secrets kayıtları yok sayıldı, `baseline create` ile yenileyin"

// Save dosyayı atomik yazar (geçici dosya + rename).
func (b *Baseline) Save(path string) error {
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(filepath.Dir(path), ".nobetci-baseline-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	if err := os.Chmod(name, 0o644); err != nil {
		os.Remove(name)
		return err
	}
	if err := os.Rename(name, path); err != nil {
		os.Remove(name)
		return err
	}
	return nil
}

// Load baseline dosyasını okur ve doğrular.
func Load(path string) (*Baseline, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("baseline: %w", err)
	}
	var b Baseline
	if err := json.Unmarshal(data, &b); err != nil {
		return nil, fmt.Errorf("baseline: %s geçersiz JSON: %w", path, err)
	}
	// Sürüm 1 (tuzsuz) geriye uyum için okunur: secrets dışındaki parmak izleri aynıdır; v1'deki
	// secrets kayıtları artık üretilmeyen secret_hash'e dayandığından eşleşmez ve bulgu olarak
	// yeniden görünür (güvenli yönde hata). Temizlemek için baseline yeniden üretilmelidir.
	switch b.Version {
	case 1:
		if b.Salt != "" {
			return nil, fmt.Errorf("baseline: %s sürüm 1 dosyada salt olamaz", path)
		}
	case 2:
		salt, err := base64.StdEncoding.DecodeString(b.Salt)
		if err != nil || len(salt) != SaltSize {
			return nil, fmt.Errorf("baseline: %s geçersiz salt (base64, %d bayt beklenir)", path, SaltSize)
		}
		b.salt = salt
	default:
		return nil, fmt.Errorf("baseline: %s desteklenmeyen sürüm %d (desteklenen: 1, %d)", path, b.Version, FormatVersion)
	}
	for i, e := range b.Fingerprints {
		if e.FP == "" {
			return nil, fmt.Errorf("baseline: %s: %d. kayıtta fp boş", path, i+1)
		}
	}
	b.index()
	return &b, nil
}

// Filter baseline'da bulunan bulguları çıkarır; kalanları ve bastırılan sayıyı döner.
func Filter(findings []protocols.Result, b *Baseline) (kept []protocols.Result, suppressed int) {
	if b == nil {
		return findings, 0
	}
	for _, f := range findings {
		if b.Contains(f) {
			suppressed++
			continue
		}
		kept = append(kept, f)
	}
	return kept, suppressed
}
