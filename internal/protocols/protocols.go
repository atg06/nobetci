// Package protocols protokol arayüzünü ve kayıt defterini tanımlar (OZ-002/OZ-001 sözleşmesi).
package protocols

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/atg06/nobetci/internal/ignore"
	"github.com/atg06/nobetci/internal/template"
)

// ErrNotImplemented yer tutucu protokollerin Compile'dan döndüğü hatadır.
var ErrNotImplemented = errors.New("not implemented")

// Limiter hız sınırlayıcı arayüzüdür; protokoller istek başına Wait çağırabilir.
type Limiter interface {
	Wait(ctx context.Context) error
}

// Options protokollere iletilen çalışma seçenekleridir.
type Options struct {
	Timeout     time.Duration // protokol işlemi zaman aşımı (0 = protokol varsayılanı)
	HTTPClient  *http.Client  // nil ise protokol kendi istemcisini kurar
	Limiter     Limiter       // nil olabilir (sınırsız)
	MaxFileSize int64         // dosya protokolleri için üst sınır (0 = protokol varsayılanı)
	// Exclude --exclude desenleridir (gitignore benzeri, bkz. paket ignore); motor Root/.nobetciignore ile birleştirip
	// derler. Yalnız yerel protokolleri (file, secrets, iac, deps) etkiler. K-036
	Exclude []string
	// NoIgnoreFile true ise Root/.nobetciignore okunmaz ve satır içi `nobetci:ignore` işaretleri
	// dikkate alınmaz (güvenilmeyen depo; --no-ignore-file). --exclude etkilenmez. K-061
	NoIgnoreFile bool
	// Ignore derlenmiş dışlama kurallarıdır; nil ise motor Exclude + Root/.nobetciignore'dan kurar.
	Ignore *ignore.Matcher
	// ScanID bir taramanın (Engine.Run) kimliğidir; motor her Run'da rastgele üretir (K-044/K-052).
	// http önbelleği yalnız bu kimlikle anahtarlanır; boşsa önbellek kullanılmaz.
	ScanID string
}

// Input bir (şablon bloğu, hedef) çalıştırmasının girdisidir.
type Input struct {
	Target  string // host, URL ya da host:port
	Root    string // dosya protokolleri için kök dizin; boşsa "/"
	Options Options
}

// RootOrDefault Root boşsa "/" döndürür.
func (in Input) RootOrDefault() string {
	if in.Root == "" {
		return "/"
	}
	return in.Root
}

// Result tek bir bulgudur. TemplateID, Severity ve Name boş bırakılırsa motor doldurur.
type Result struct {
	TemplateID string              `json:"template_id"`
	Severity   template.Severity   `json:"severity"`
	Name       string              `json:"name"`
	Target     string              `json:"target"`
	Location   string              `json:"location,omitempty"` // dosya:satır ya da URL
	Evidence   string              `json:"evidence,omitempty"`
	Extracted  map[string][]string `json:"extracted,omitempty"`
	Meta       map[string]string   `json:"meta,omitempty"` // motor: description, remediation, references, tags, protocol
}

// Request derlenmiş bir protokol bloğudur.
type Request interface {
	Execute(ctx context.Context, in Input, emit func(Result)) error
}

// Protocol bir protokol uygulamasıdır.
type Protocol interface {
	Name() string
	// Compile bloğun YAML'ını (tek başına geçerli) çözer ve doğrular.
	Compile(raw []byte) (Request, error)
}

var (
	mu       sync.RWMutex
	registry = map[string]Protocol{}
)

// Register protokolü kaydeder; aynı ad iki kez kaydedilirse panic eder.
func Register(p Protocol) {
	mu.Lock()
	defer mu.Unlock()
	if _, dup := registry[p.Name()]; dup {
		panic(fmt.Sprintf("protocols: %q zaten kayıtlı", p.Name()))
	}
	registry[p.Name()] = p
	template.AllowProtocol(p.Name())
}

// Get kayıtlı protokolü döndürür.
func Get(name string) (Protocol, bool) {
	mu.RLock()
	defer mu.RUnlock()
	p, ok := registry[name]
	return p, ok
}

// Names kayıtlı protokol adlarını sıralı döndürür.
func Names() []string {
	mu.RLock()
	defer mu.RUnlock()
	n := make([]string, 0, len(registry))
	for k := range registry {
		n = append(n, k)
	}
	sort.Strings(n)
	return n
}

// Unregister testler içindir.
func Unregister(name string) {
	mu.Lock()
	delete(registry, name)
	mu.Unlock()
}

// Kind protokolün hangi hedef türüne uygulandığını belirtir. OZ-002 / K-021
type Kind int

const (
	// KindAny hedef türü bildirmeyen protokoller (geriye uyumlu): her hedefte çalışır.
	KindAny Kind = iota
	// KindLocal yerel denetim (--root ile verilen dizin / bu makine): hedef adı LocalTarget.
	KindLocal
	// KindNetwork ağ hedefi (URL, host, host:port).
	KindNetwork
)

func (k Kind) String() string {
	switch k {
	case KindLocal:
		return "local"
	case KindNetwork:
		return "network"
	}
	return "any"
}

// LocalTarget yerel denetimin hedef adıdır (`scan --root DIR`).
const LocalTarget = "local"

// TargetKinder isteğe bağlı arayüzdür: protokol hedef türünü bildirir (K-021).
type TargetKinder interface {
	TargetKind() Kind
}

// KindOf protokolün hedef türünü döndürür; bildirmeyen protokol için KindAny.
func KindOf(p Protocol) Kind {
	if k, ok := p.(TargetKinder); ok {
		return k.TargetKind()
	}
	return KindAny
}

// Applies k türündeki protokolün verilen hedefte çalışıp çalışmayacağını söyler (K-021):
// Local yalnız LocalTarget'ta, Network yalnız LocalTarget olmayan hedeflerde, Any her yerde.
func (k Kind) Applies(target string) bool {
	switch k {
	case KindLocal:
		return target == LocalTarget
	case KindNetwork:
		return target != LocalTarget
	}
	return true
}

// Stub yer tutucu protokol uygulamasıdır: Compile her zaman ErrNotImplemented döner.
type Stub struct{ ProtoName string }

func (s Stub) Name() string { return s.ProtoName }
func (s Stub) Compile([]byte) (Request, error) {
	return nil, fmt.Errorf("%s protokolü: %w", s.ProtoName, ErrNotImplemented)
}
