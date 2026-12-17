package serve

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/atg06/nobetci/internal/baseline"
	"github.com/atg06/nobetci/internal/protocols"
	"github.com/atg06/nobetci/internal/template"
)

const (
	maxFileBytes = 64 << 20
	maxRuns      = 500
	maxEvidence  = 16 << 10
)

var (
	watchName  = regexp.MustCompile(`^\d{8}T\d{9}Z(-\d+)?\.json$`)
	reportName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,120}\.json$`)
	idPattern  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,130}$`)
)

// Kaynak türleri.
const (
	SrcWatch  = "watch"
	SrcReport = "report"
)

type runRec struct {
	ID       string
	Source   string
	Time     time.Time
	Round    int
	Findings []protocols.Result
	fps      map[string]bool
	fpList   []string // Findings ile aynı sırada parmak izleri
}

type cacheEnt struct {
	mod  time.Time
	size int64
	rec  *runRec
}

type store struct {
	state, reports string
	mu             sync.Mutex
	cache          map[string]cacheEnt
}

func newStore(state, reports string) *store {
	return &store{state: state, reports: reports, cache: map[string]cacheEnt{}}
}

// all geçerli tüm çalıştırmaları zamana göre (eskiden yeniye) döndürür. Salt-okunurdur.
func (st *store) all() []*runRec {
	st.mu.Lock()
	defer st.mu.Unlock()
	var recs []*runRec
	seen := map[string]bool{}
	scan := func(dir string, pat *regexp.Regexp, src string) {
		if dir == "" {
			return
		}
		ents, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		var names []string
		for _, e := range ents {
			// Yalnız düzenli dosyalar (symlink izlenmez) ve kendi ad desenimiz.
			if e.Type().IsRegular() && pat.MatchString(e.Name()) {
				names = append(names, e.Name())
			}
		}
		sort.Strings(names)
		if len(names) > maxRuns {
			names = names[len(names)-maxRuns:]
		}
		for _, n := range names {
			p := filepath.Join(dir, n)
			seen[p] = true
			info, err := os.Lstat(p)
			if err != nil || !info.Mode().IsRegular() || info.Size() > maxFileBytes {
				continue
			}
			if c, ok := st.cache[p]; ok && c.mod.Equal(info.ModTime()) && c.size == info.Size() {
				if c.rec != nil {
					recs = append(recs, c.rec)
				}
				continue
			}
			rec := parseRun(p, n, src, info.ModTime())
			st.cache[p] = cacheEnt{info.ModTime(), info.Size(), rec}
			if rec != nil {
				recs = append(recs, rec)
			}
		}
	}
	if st.state != "" {
		scan(filepath.Join(st.state, "runs"), watchName, SrcWatch)
	}
	scan(st.reports, reportName, SrcReport)
	for p := range st.cache {
		if !seen[p] {
			delete(st.cache, p)
		}
	}
	sort.SliceStable(recs, func(i, j int) bool {
		if !recs[i].Time.Equal(recs[j].Time) {
			return recs[i].Time.Before(recs[j].Time)
		}
		return recs[i].ID < recs[j].ID
	})
	return recs
}

func parseRun(path, name, src string, mod time.Time) *runRec {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxFileBytes))
	if err != nil {
		return nil
	}
	var doc struct {
		Time     string              `json:"time"`
		Round    int                 `json:"round"`
		Findings *[]protocols.Result `json:"findings"`
		// FindingFPs watch'ın tuzlu parmak izleridir (Findings ile aynı sıra); depolanan bulgular gizli
		// değer/özet içermediğinden serve kendi başına tuzlu parmak izi üretemez, kayıtlıyı kullanır.
		FindingFPs []string `json:"finding_fps"`
	}
	if json.Unmarshal(data, &doc) != nil || doc.Findings == nil {
		return nil
	}
	rec := &runRec{Source: src, Findings: *doc.Findings, Round: doc.Round, fps: map[string]bool{}}
	base := strings.TrimSuffix(name, ".json")
	if src == SrcReport {
		rec.ID = "r-" + base
		rec.Time = mod.UTC()
	} else {
		rec.ID = base
		rec.Time = mod.UTC()
		if t, err := time.Parse(time.RFC3339, doc.Time); err == nil {
			rec.Time = t.UTC()
		} else if len(base) >= 19 {
			if t, err := time.Parse("20060102T150405.000Z", base[:19]); err == nil {
				rec.Time = t.UTC()
			}
		}
	}
	// Kayıtlı (tuzlu) parmak izleri varsa onlar; yoksa (rapor dosyaları, eski tur kayıtları)
	// tuzsuz Fingerprint: depolanan bulgularda _secret_digest yoktur, secrets bulgusu maskeli
	// kanıtla parmak izlenir, gizli değer içermez.
	useStored := len(doc.FindingFPs) == len(rec.Findings)
	rec.fpList = make([]string, len(rec.Findings))
	for i, r := range rec.Findings {
		if useStored && doc.FindingFPs[i] != "" {
			rec.fpList[i] = doc.FindingFPs[i]
		} else {
			rec.fpList[i] = baseline.Fingerprint(r)
		}
		rec.fps[rec.fpList[i]] = true
	}
	return rec
}

// get tanımlayıcıyla çalıştırmayı bulur; tanımlayıcı yalnız dizin listesinden gelen kayıtlarla eşleşir.
func (st *store) get(id string) *runRec {
	if !idPattern.MatchString(id) {
		return nil
	}
	for _, r := range st.all() {
		if r.ID == id {
			return r
		}
	}
	return nil
}

// prevOf aynı kaynaktaki bir önceki çalıştırmayı döndürür (yoksa nil).
func prevOf(recs []*runRec, cur *runRec) *runRec {
	var prev *runRec
	for _, r := range recs {
		if r == cur {
			return prev
		}
		if r.Source == cur.Source {
			prev = r
		}
	}
	return nil
}

func sevCounts(fs []protocols.Result) map[string]int {
	m := map[string]int{}
	for _, s := range template.AllSeverities() {
		m[s.String()] = 0
	}
	for _, f := range fs {
		m[f.Severity.String()]++
	}
	return m
}

var errNotFound = errors.New("bulunamadı")
