// Package watch nöbet modunu uygular: periyodik tarama, önceki turla parmak izi farkı,
// yalnız YENİ ve ÇÖZÜLEN bulguların raporlanması ve geçmiş saklama. OZ-016
package watch

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/atg06/nobetci/internal/baseline"
	"github.com/atg06/nobetci/internal/notify"
	"github.com/atg06/nobetci/internal/protocols"
	"github.com/atg06/nobetci/internal/report"
)

// DefaultKeep saklanan en çok tur sayısıdır.
const DefaultKeep = 100

// RunFormatVersion tur dosyası sürümüdür.
const RunFormatVersion = 1

// Run bir turun diske yazılan kaydıdır.
type Run struct {
	Version      int                `json:"version"`
	Time         string             `json:"time"`
	Round        int                `json:"round"`
	Fingerprints []string           `json:"fingerprints"`
	Findings     []protocols.Result `json:"findings"`
	// FindingFPs Findings ile aynı sırada parmak izleridir: geçmişe yazılan bulguların Meta'sı süzüldüğü
	// (iç "_" anahtarları, secret_hash) için karşılaştırma bunlarla yapılır (K-041).
	FindingFPs []string `json:"finding_fps,omitempty"`
}

// Diff iki tur arasındaki farktır.
type Diff struct {
	New      []protocols.Result
	Resolved []protocols.Result
}

// Compare önceki ve şimdiki bulguları parmak izlerine göre karşılaştırır.
//
// Compare tuzsuzdur (baseline.Fingerprint): yalnız testlerde ve gizli değer içermeyen bulgularda
// kullanılır; Runner kalıcı state-dir tuzuyla (Store.Salt) karşılaştırır.
func Compare(prev, cur []protocols.Result) Diff { return compare(prev, nil, cur, nil) }

// compare prevFPs doluysa (prev ile aynı uzunlukta) önceki bulguların parmak izlerini oradan alır.
func compare(prev []protocols.Result, prevFPs []string, cur []protocols.Result, salt []byte) Diff {
	pm := map[string]protocols.Result{}
	for i, r := range prev {
		if len(prevFPs) == len(prev) {
			pm[prevFPs[i]] = r
		} else {
			pm[baseline.FingerprintSalted(r, salt)] = r
		}
	}
	cm := map[string]bool{}
	var d Diff
	for _, r := range cur {
		fp := baseline.FingerprintSalted(r, salt)
		if cm[fp] {
			continue
		}
		cm[fp] = true
		if _, ok := pm[fp]; !ok {
			d.New = append(d.New, r)
		}
	}
	for fp, r := range pm {
		if !cm[fp] {
			d.Resolved = append(d.Resolved, r)
		}
	}
	sortResults(d.New)
	sortResults(d.Resolved)
	return d
}

func sortResults(rs []protocols.Result) {
	sort.SliceStable(rs, func(i, j int) bool {
		a, b := rs[i], rs[j]
		if a.TemplateID != b.TemplateID {
			return a.TemplateID < b.TemplateID
		}
		if a.Target != b.Target {
			return a.Target < b.Target
		}
		return a.Location < b.Location
	})
}

// Store geçmiş dizinidir: <StateDir>/runs/<zaman>.json.
type Store struct {
	Dir  string // state-dir
	Keep int    // <=0: DefaultKeep
}

// runKey tur dosya adını (zaman damgası, çakışma sayacı) olarak ayırır.
func runKey(name string) (string, int) {
	stem := strings.TrimSuffix(name, ".json")
	if i := strings.Index(stem, "Z-"); i >= 0 {
		n, _ := strconv.Atoi(stem[i+2:])
		return stem[:i+1], n
	}
	return stem, 0
}

var runName = regexp.MustCompile(`^\d{8}T\d{9}Z(-\d+)?\.json$`)

// SaltFile state-dir içindeki kalıcı tuz dosyasının adıdır.
const SaltFile = "salt"

// Salt state-dir'deki kalıcı tuzu döndürür; yoksa ilk turda üretip 0600 ile yazar (base64, 32 bayt).
// Secrets parmak izleri bununla HMAC'lenir (baseline ile aynı mantık, K-052); tuz dosyası
// silinirse sonraki tur secrets bulgularını bir kez "yeni" sayar (güvenli yön).
func (s *Store) Salt() ([]byte, error) {
	p := filepath.Join(s.Dir, SaltFile)
	if data, err := os.ReadFile(p); err == nil {
		salt, derr := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
		if derr != nil || len(salt) != baseline.SaltSize {
			return nil, fmt.Errorf("watch: %s geçersiz tuz dosyası (base64, %d bayt beklenir)", p, baseline.SaltSize)
		}
		return salt, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	salt, err := baseline.NewSalt()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) { // yarış: başka süreç yazdı
			return s.Salt()
		}
		return nil, err
	}
	_, werr := f.WriteString(base64.StdEncoding.EncodeToString(salt) + "\n")
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		os.Remove(p)
		return nil, werr
	}
	return salt, nil
}

func (s *Store) runsDir() string { return filepath.Join(s.Dir, "runs") }

func (s *Store) keep() int {
	if s.Keep <= 0 {
		return DefaultKeep
	}
	return s.Keep
}

// list kendi desenimize uyan düzenli tur dosyalarını eskiden yeniye döndürür.
func (s *Store) list() ([]string, error) {
	ents, err := os.ReadDir(s.runsDir())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range ents {
		if e.Type().IsRegular() && runName.MatchString(e.Name()) {
			names = append(names, e.Name())
		}
	}
	// Aynı milisaniyede kaydedilen turlar "<ts>Z.json", "<ts>Z-1.json"...: düz sözlük sırasında "-1" (0x2d)
	// ".json"dan (0x2e) önce gelir; bu yüzden zaman damgası + sayı olarak sıralanır.
	sort.Slice(names, func(i, j int) bool {
		bi, ni := runKey(names[i])
		bj, nj := runKey(names[j])
		if bi != bj {
			return bi < bj
		}
		return ni < nj
	})
	return names, nil
}

// Latest en son turu döndürür; hiç yoksa (nil, nil).
func (s *Store) Latest() (*Run, error) {
	names, err := s.list()
	if err != nil || len(names) == 0 {
		return nil, err
	}
	data, err := os.ReadFile(filepath.Join(s.runsDir(), names[len(names)-1]))
	if err != nil {
		return nil, err
	}
	var r Run
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, fmt.Errorf("watch: son tur dosyası geçersiz: %w", err)
	}
	return &r, nil
}

// Count saklanan tur sayısıdır.
func (s *Store) Count() int { n, _ := s.list(); return len(n) }

// Save turu atomik yazar, ardından sayı sınırı aşıldıysa yalnız EN ESKİ tek dosyayı siler.
func (s *Store) Save(r Run, at time.Time) (string, error) {
	if err := os.MkdirAll(s.runsDir(), 0o700); err != nil {
		return "", err
	}
	r.Version = RunFormatVersion
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return "", err
	}
	base := at.UTC().Format("20060102T150405.000") // "20060102T150405.000" + "Z"
	base = base[:15] + base[16:] + "Z"             // "20060102T150405000Z"
	var final string
	for i := 0; ; i++ {
		name := base + ".json"
		if i > 0 {
			name = fmt.Sprintf("%s-%d.json", base, i)
		}
		final = filepath.Join(s.runsDir(), name)
		if _, err := os.Lstat(final); errors.Is(err, os.ErrNotExist) {
			break
		}
		if i > 1000 {
			return "", errors.New("watch: tur dosya adı üretilemedi")
		}
	}
	tmp, err := os.CreateTemp(s.runsDir(), ".tmp-run-*")
	if err != nil {
		return "", err
	}
	tn := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tn)
		return "", err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tn)
		return "", err
	}
	if err := os.Chmod(tn, 0o600); err != nil {
		os.Remove(tn)
		return "", err
	}
	if err := os.Rename(tn, final); err != nil {
		os.Remove(tn)
		return "", err
	}
	s.rotate()
	return final, nil
}

// rotate sınır aşıldıysa yalnız en eski tek tur dosyasını siler (toplu silme yok).
func (s *Store) rotate() {
	names, err := s.list()
	if err != nil || len(names) <= s.keep() {
		return
	}
	p := filepath.Join(s.runsDir(), names[0])
	if fi, err := os.Lstat(p); err == nil && fi.Mode().IsRegular() {
		os.Remove(p)
	}
}

// Runner nöbet döngüsüdür.
type Runner struct {
	Scan     func(ctx context.Context) ([]protocols.Result, error) // zorunlu
	FIM      func(ctx context.Context) ([]protocols.Result, error) // isteğe bağlı
	Store    *Store
	Notifier *notify.Notifier // nil: bildirim yok
	Host     string
	Interval time.Duration
	// NotifyFirst true ise ilk turdaki tüm bulgular YENİ sayılır; aksi halde ilk tur baseline'dır.
	NotifyFirst bool
	Once        bool
	Now         func() time.Time
	After       func(time.Duration) <-chan time.Time // testler için sahte aralık
	Out         io.Writer                            // tur özeti (nil: yok)
	Log         io.Writer                            // uyarılar (nil: yok); webhook URL'si asla yazılmaz
}

func (r *Runner) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *Runner) logf(format string, a ...any) {
	if r.Log != nil {
		fmt.Fprintf(r.Log, format+"\n", a...)
	}
}

// Loop turları çalıştırır; ctx iptalinde temiz çıkar (nil döner). Once ise tek tur.
func (r *Runner) Loop(ctx context.Context) error {
	if r.Scan == nil || r.Store == nil {
		return errors.New("watch: Scan ve Store zorunlu")
	}
	after := r.After
	if after == nil {
		after = time.After
	}
	for {
		if ctx.Err() != nil {
			return nil
		}
		if _, err := r.RunOnce(ctx); err != nil && ctx.Err() == nil {
			if r.Once {
				return err
			}
			r.logf("uyarı: tur başarısız: %v", err)
		}
		if r.Once {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-after(r.Interval):
		}
	}
}

// RunOnce tek tur çalıştırır ve farkı döndürür. İptal edilmiş taramanın sonucu saklanmaz.
func (r *Runner) RunOnce(ctx context.Context) (Diff, error) {
	prev, err := r.Store.Latest()
	if err != nil {
		return Diff{}, err
	}
	salt, err := r.Store.Salt()
	if err != nil {
		return Diff{}, err
	}
	cur, err := r.Scan(ctx)
	if err != nil {
		return Diff{}, err
	}
	if r.FIM != nil {
		f, err := r.FIM(ctx)
		if err != nil {
			r.logf("uyarı: fim: %v", err)
		}
		cur = append(cur, f...)
	}
	if ctx.Err() != nil {
		return Diff{}, ctx.Err() // yarım tarama saklanmaz (sahte "çözüldü" üretmesin)
	}
	round := 1
	var prevFindings []protocols.Result
	var prevFPs []string
	if prev != nil {
		round = prev.Round + 1
		prevFindings = prev.Findings
		prevFPs = prev.FindingFPs
	}
	first := prev == nil
	var d Diff
	if first && !r.NotifyFirst {
		d = Diff{}
	} else {
		d = compare(prevFindings, prevFPs, cur, salt)
	}

	fps := make([]string, 0, len(cur))
	seen := map[string]bool{}
	for _, f := range cur {
		fp := baseline.FingerprintSalted(f, salt)
		if !seen[fp] {
			seen[fp] = true
			fps = append(fps, fp)
		}
	}
	sort.Strings(fps)
	now := r.now()
	findingFPs := make([]string, len(cur))
	for i, f := range cur {
		findingFPs[i] = baseline.FingerprintSalted(f, salt)
	}
	// Geçmişe yalnız dışarı yazılabilir Meta gider (K-041).
	if _, err := r.Store.Save(Run{Time: now.UTC().Format(time.RFC3339), Round: round, Fingerprints: fps, Findings: report.PublicFindings(cur), FindingFPs: findingFPs}, now); err != nil {
		return d, fmt.Errorf("tur kaydedilemedi: %w", err)
	}

	if r.Out != nil {
		r.printSummary(now, round, first && !r.NotifyFirst, len(cur), d)
	}
	if (len(d.New) > 0 || len(d.Resolved) > 0) && r.Notifier != nil {
		ev := notify.Event{Host: r.Host, Time: now, Round: round, New: d.New, Resolved: d.Resolved}
		if err := r.Notifier.Send(ctx, ev); err != nil {
			r.logf("uyarı: bildirim gönderilemedi: %v", err)
		}
	}
	return d, nil
}

func (r *Runner) printSummary(now time.Time, round int, baselineRound bool, total int, d Diff) {
	ts := now.UTC().Format(time.RFC3339)
	if baselineRound {
		fmt.Fprintf(r.Out, "[%s] tur %d: ilk tur (baseline), %d bulgu kaydedildi\n", ts, round, total)
		return
	}
	fmt.Fprintf(r.Out, "[%s] tur %d: %d yeni, %d çözüldü (toplam %d)\n", ts, round, len(d.New), len(d.Resolved), total)
	for _, f := range d.New {
		fmt.Fprintf(r.Out, "  + [%s] %s %s\n", f.Severity, f.TemplateID, locOrTarget(f))
	}
	for _, f := range d.Resolved {
		fmt.Fprintf(r.Out, "  - [%s] %s %s\n", f.Severity, f.TemplateID, locOrTarget(f))
	}
}

func locOrTarget(f protocols.Result) string {
	if f.Location != "" {
		return f.Location
	}
	return f.Target
}
