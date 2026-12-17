// Package fim dosya bütünlüğü izlemeyi uygular: kritik dosyaların sha256+mod+sahip anlık görüntüsü
// ve anlık görüntüyle şimdiki durumun farkı. OZ-015
//
// Yollar Root'a göre çözülür ve "/" ile başlayan sanal yollar olarak saklanır. Symlink'ler takip
// edilmez (hedefleri kaydedilir); Root dışına çıkan hiçbir yol okunmaz.
package fim

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/atg06/nobetci/internal/ignore"
)

// FormatVersion anlık görüntü biçim sürümüdür.
const FormatVersion = 1

// Dosya türleri.
const (
	TypeFile    = "file"
	TypeSymlink = "symlink"
)

// DefaultPaths Linux için mantıklı kritik dosya listesidir.
var DefaultPaths = []string{
	"/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow",
	"/etc/sudoers", "/etc/sudoers.d/**",
	"/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/**", "/etc/ssh/ssh_config",
	"/etc/crontab", "/etc/cron.d/**", "/etc/cron.daily/**", "/etc/cron.hourly/**",
	"/etc/cron.weekly/**", "/etc/cron.monthly/**", "/var/spool/cron/**",
	"/etc/ld.so.preload", "/etc/ld.so.conf", "/etc/pam.d/**", "/etc/security/**",
	"/etc/profile", "/etc/profile.d/**", "/etc/rc.local", "/etc/hosts",
	"/etc/systemd/system/**",
	"/root/.ssh/authorized_keys", "/home/*/.ssh/authorized_keys",
	"/usr/local/bin/*", "/usr/local/sbin/*",
}

// Entry tek bir dosyanın kaydıdır.
type Entry struct {
	Path       string `json:"path"` // Root'a göre sanal yol, "/etc/passwd"
	Type       string `json:"type"`
	SHA256     string `json:"sha256,omitempty"`
	Size       int64  `json:"size"`
	Mode       string `json:"mode"` // "0644" (setuid/setgid/sticky dahil)
	UID        *int   `json:"uid,omitempty"`
	GID        *int   `json:"gid,omitempty"`
	MTime      string `json:"mtime"`
	Link       string `json:"link,omitempty"`       // symlink hedefi (takip edilmez)
	Unreadable bool   `json:"unreadable,omitempty"` // okunamadı: sha256 yok
}

// Snapshot anlık görüntü dosyasıdır.
type Snapshot struct {
	Version int      `json:"version"`
	Created string   `json:"created"`
	Root    string   `json:"root"`
	Paths   []string `json:"paths"`
	Exclude []string `json:"exclude,omitempty"` // init'te verilen --exclude desenleri; check aynısını uygular
	Files   []Entry  `json:"files"`
}

// Build kökteki glob desenlerine uyan dosyaların anlık görüntüsünü alır.
// warnings okunamayan/atlanan yollardır; hata yalnız geçersiz girdi içindir.
func Build(root string, patterns []string, now time.Time) (*Snapshot, []string, error) {
	return BuildExclude(root, patterns, nil, now)
}

// BuildExclude Build gibidir; root/.nobetciignore ve exclude desenleriyle (gitignore benzeri) eşleşen yollar
// anlık görüntüye girmez. exclude anlık görüntüde saklanır, `fim check` aynı kuralları uygular. K-036
func BuildExclude(root string, patterns, exclude []string, now time.Time) (*Snapshot, []string, error) {
	if root == "" {
		root = "/"
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, nil, err
	}
	if len(patterns) == 0 {
		patterns = DefaultPaths
	}
	ig, err := ignore.Load(absRoot, exclude)
	if err != nil {
		return nil, nil, err
	}
	snap := &Snapshot{Version: FormatVersion, Created: now.UTC().Format(time.RFC3339), Root: absRoot, Paths: append([]string{}, patterns...), Exclude: append([]string(nil), exclude...), Files: []Entry{}}
	entries, warns, err := scan(absRoot, patterns, ig)
	if err != nil {
		return nil, warns, err
	}
	snap.Files = entries
	return snap, warns, nil
}

// Rescan anlık görüntünün desenleriyle (root boşsa kaydedilen kökle) şimdiki durumu çıkarır.
func Rescan(old *Snapshot, root string, now time.Time) (*Snapshot, []string, error) {
	return RescanExclude(old, root, nil, now)
}

// RescanExclude Rescan gibidir; anlık görüntüdeki exclude desenlerine extra eklenir.
func RescanExclude(old *Snapshot, root string, extra []string, now time.Time) (*Snapshot, []string, error) {
	if root == "" {
		root = old.Root
	}
	return BuildExclude(root, old.Paths, append(append([]string(nil), old.Exclude...), extra...), now)
}

type pattern struct {
	raw     string
	segs    []string
	literal bool
	prefix  []string // joker içermeyen baş segmentler
}

func compilePattern(p string) (pattern, error) {
	p = strings.TrimSpace(p)
	if p == "" {
		return pattern{}, fmt.Errorf("boş yol deseni")
	}
	p = filepath.ToSlash(p)
	for _, s := range strings.Split(p, "/") {
		if s == ".." {
			return pattern{}, fmt.Errorf("desen %q: '..' yasak", p)
		}
	}
	p = path.Clean("/" + p)
	segs := strings.Split(strings.TrimPrefix(p, "/"), "/")
	if p == "/" {
		segs = nil
	}
	pt := pattern{raw: p, segs: segs, literal: true}
	for _, s := range segs {
		if s != "**" {
			if _, err := path.Match(s, ""); err != nil {
				return pattern{}, fmt.Errorf("desen %q: %w", p, err)
			}
		}
	}
	for _, s := range segs {
		if strings.ContainsAny(s, "*?[\\") {
			pt.literal = false
			break
		}
		pt.prefix = append(pt.prefix, s)
	}
	return pt, nil
}

func matchSegs(pat, parts []string) bool {
	for len(pat) > 0 {
		if pat[0] == "**" {
			rest := pat[1:]
			for i := 0; i <= len(parts); i++ {
				if matchSegs(rest, parts[i:]) {
					return true
				}
			}
			return false
		}
		if len(parts) == 0 {
			return false
		}
		if ok, _ := path.Match(pat[0], parts[0]); !ok {
			return false
		}
		pat, parts = pat[1:], parts[1:]
	}
	return len(parts) == 0
}

// matches sanal yolun desene uyup uymadığıdır. Joker içermeyen desen dizinse altını da kapsar.
func (p pattern) matches(virt string) bool {
	parts := strings.Split(strings.TrimPrefix(virt, "/"), "/")
	if matchSegs(p.segs, parts) {
		return true
	}
	if p.literal && len(parts) > len(p.segs) {
		return matchSegs(p.segs, parts[:len(p.segs)])
	}
	return false
}

func within(base, target string) bool {
	rel, err := filepath.Rel(base, target)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func scan(absRoot string, patterns []string, ig *ignore.Matcher) ([]Entry, []string, error) {
	var pats []pattern
	for _, raw := range patterns {
		p, err := compilePattern(raw)
		if err != nil {
			return nil, nil, err
		}
		pats = append(pats, p)
	}
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return nil, nil, fmt.Errorf("kök okunamadı: %w", err)
	}
	var warns []string
	seen := map[string]Entry{}

	visit := func(pt pattern, osPath string, d fs.DirEntry) {
		rel, err := filepath.Rel(absRoot, osPath)
		if err != nil {
			return
		}
		virt := "/" + filepath.ToSlash(rel)
		if ig.Match(filepath.ToSlash(rel), d.IsDir()) {
			return
		}
		if _, dup := seen[virt]; dup || !pt.matches(virt) {
			return
		}
		fi, err := d.Info()
		if err != nil {
			warns = append(warns, fmt.Sprintf("%s: %v", virt, err))
			return
		}
		e, ok := makeEntry(virt, osPath, fi, &warns)
		if ok {
			seen[virt] = e
		}
	}

	for _, pt := range pats {
		start := filepath.Join(append([]string{absRoot}, pt.prefix...)...)
		li, err := os.Lstat(start)
		if err != nil {
			continue // yok: desen eşleşme üretmez
		}
		// üst dizin bileşenleri symlink ile kök dışına çıkamaz
		if len(pt.prefix) > 0 && !within(realRoot, mustReal(filepath.Dir(start))) {
			warns = append(warns, fmt.Sprintf("%s: kök dışına çıkıyor, atlandı", pt.raw))
			continue
		}
		if li.Mode()&fs.ModeSymlink != 0 || !li.IsDir() {
			visit(pt, start, fs.FileInfoToDirEntry(li))
			continue
		}
		_ = filepath.WalkDir(start, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				warns = append(warns, fmt.Sprintf("%s: %v", p, err))
				if d != nil && d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			if d.IsDir() {
				if rel, rerr := filepath.Rel(absRoot, p); rerr == nil && ig.Match(filepath.ToSlash(rel), true) {
					return fs.SkipDir
				}
				return nil
			}
			visit(pt, p, d)
			return nil
		})
	}
	out := make([]Entry, 0, len(seen))
	for _, e := range seen {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, warns, nil
}

// mustReal EvalSymlinks sonucunu döner; hata olursa kök dışı sayılacak bir yol verir.
func mustReal(p string) string {
	r, err := filepath.EvalSymlinks(p)
	if err != nil {
		return string(filepath.Separator) + "\x00outside"
	}
	return r
}

func modeString(m fs.FileMode) string {
	v := uint32(m.Perm())
	if m&fs.ModeSetuid != 0 {
		v |= 0o4000
	}
	if m&fs.ModeSetgid != 0 {
		v |= 0o2000
	}
	if m&fs.ModeSticky != 0 {
		v |= 0o1000
	}
	return fmt.Sprintf("%04o", v)
}

func makeEntry(virt, osPath string, fi fs.FileInfo, warns *[]string) (Entry, bool) {
	e := Entry{Path: virt, Size: fi.Size(), Mode: modeString(fi.Mode()), MTime: fi.ModTime().UTC().Format(time.RFC3339Nano)}
	e.UID, e.GID = owner(fi)
	switch {
	case fi.Mode()&fs.ModeSymlink != 0:
		e.Type = TypeSymlink
		e.Mode = "0777"
		target, err := os.Readlink(osPath)
		if err != nil {
			*warns = append(*warns, fmt.Sprintf("%s: %v", virt, err))
			e.Unreadable = true
		}
		e.Link = filepath.ToSlash(target)
	case fi.Mode().IsRegular():
		e.Type = TypeFile
		h, err := hashFile(osPath)
		if err != nil {
			*warns = append(*warns, fmt.Sprintf("%s: %v", virt, err))
			e.Unreadable = true
		}
		e.SHA256 = h
	default:
		return e, false // cihaz, soket, boru: atlanır
	}
	return e, true
}

func hashFile(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Save anlık görüntüyü atomik yazar (geçici dosya + rename).
func (s *Snapshot) Save(p string) error {
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(filepath.Dir(p), ".nobetci-fim-*")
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
	if err := os.Rename(name, p); err != nil {
		os.Remove(name)
		return err
	}
	return nil
}

// Load anlık görüntüyü okur ve doğrular.
func Load(p string) (*Snapshot, error) {
	data, err := os.ReadFile(p)
	if err != nil {
		return nil, fmt.Errorf("fim: %w", err)
	}
	var s Snapshot
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("fim: %s geçersiz JSON: %w", p, err)
	}
	if s.Version != FormatVersion {
		return nil, fmt.Errorf("fim: %s desteklenmeyen sürüm %d (beklenen %d)", p, s.Version, FormatVersion)
	}
	if s.Root == "" || len(s.Paths) == 0 {
		return nil, fmt.Errorf("fim: %s: root/paths eksik", p)
	}
	return &s, nil
}

var nowFunc = time.Now
