package http

import (
	"context"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/atg06/nobetci/internal/protocols"
)

// İstek önbelleği (OZ-006): aynı (method, URL, başlık seti, yönlendirme politikası) isteğini tek
// taramada bir kez atar; eşzamanlı istekler tek uçuşa (singleflight) katılır. Yalnız başarılı yanıtlar
// saklanır. Bellek sınırı: en çok maxCacheEntries giriş × MaxBody (2 MB).
const (
	maxCacheEntries = 64
	entryTTL        = 2 * time.Minute
	maxScans        = 8
	scanIdle        = 5 * time.Minute
)

type cacheEntry struct {
	done chan struct{}
	val  *fetched
	err  error
	at   time.Time
}

type reqCache struct {
	mu    sync.Mutex
	m     map[string]*cacheEntry
	order []string
	last  time.Time
}

func newReqCache() *reqCache { return &reqCache{m: map[string]*cacheEntry{}} }

func (c *reqCache) remove(key string) {
	delete(c.m, key)
	for i, k := range c.order {
		if k == key {
			c.order = append(c.order[:i], c.order[i+1:]...)
			break
		}
	}
}

// do anahtar için fn'i en çok bir kez çalıştırır.
func (c *reqCache) do(ctx context.Context, key string, fn func() (*fetched, error)) (*fetched, error) {
	for attempt := 0; ; attempt++ {
		c.mu.Lock()
		if e, ok := c.m[key]; ok {
			select {
			case <-e.done:
				if e.err == nil && time.Since(e.at) < entryTTL {
					c.mu.Unlock()
					return e.val, nil
				}
				c.remove(key) // süresi dolmuş ya da hatalı
			default:
				c.mu.Unlock()
				select {
				case <-e.done:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
				if e.err == nil {
					return e.val, nil
				}
				if ctx.Err() == nil && attempt < 2 { // lider iptal olduysa yeniden dene
					continue
				}
				return nil, e.err
			}
		}
		e := &cacheEntry{done: make(chan struct{})}
		c.m[key] = e
		c.order = append(c.order, key)
		for len(c.m) > maxCacheEntries { // en eski tamamlanmış girdiyi at
			evicted := false
			for _, k := range c.order {
				if o := c.m[k]; o != e {
					select {
					case <-o.done:
						c.remove(k)
						evicted = true
					default:
					}
				}
				if evicted {
					break
				}
			}
			if !evicted {
				break
			}
		}
		c.mu.Unlock()

		v, err := fn()
		c.mu.Lock()
		e.val, e.err, e.at = v, err, time.Now()
		if err != nil {
			if c.m[key] == e {
				c.remove(key)
			}
		}
		c.mu.Unlock()
		close(e.done)
		return v, err
	}
}

type scanID struct {
	id string
	cl any
}

var (
	scansMu sync.Mutex
	scans   = map[scanID]*reqCache{}
)

// cacheFor tarama kimliğine (Options.ScanID: motor her Run'da rastgele üretir; HTTPClient) bağlı önbelleği
// döndürür. Kimlik yoksa (boş ScanID) önbellek kullanılmaz: sonuçlar taramalar arası sızmaz.
func cacheFor(o protocols.Options) *reqCache {
	if o.ScanID == "" {
		return nil
	}
	id := scanID{id: o.ScanID}
	if o.HTTPClient != nil {
		id.cl = o.HTTPClient
	}
	now := time.Now()
	scansMu.Lock()
	defer scansMu.Unlock()
	for k, c := range scans {
		if now.Sub(c.last) > scanIdle {
			delete(scans, k)
		}
	}
	c, ok := scans[id]
	if !ok {
		for len(scans) >= maxScans {
			var oldK scanID
			var oldT time.Time
			first := true
			for k, v := range scans {
				if first || v.last.Before(oldT) {
					oldK, oldT, first = k, v.last, false
				}
			}
			delete(scans, oldK)
		}
		c = newReqCache()
		scans[id] = c
	}
	c.last = now
	return c
}

func (r *request) cacheKey(u *url.URL) string {
	keys := make([]string, 0, len(r.headers))
	for k := range r.headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString(r.method + " " + u.String() + "\n")
	b.WriteString(strconv.FormatBool(r.redirects) + strconv.Itoa(r.maxRedir) + "\n")
	for _, k := range keys {
		b.WriteString(strings.ToLower(k) + ":" + r.headers[k] + "\n")
	}
	return b.String()
}
