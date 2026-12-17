package fim

import (
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/atg06/nobetci/internal/ignore"
	"github.com/atg06/nobetci/internal/protocols"
	"github.com/atg06/nobetci/internal/template"
)

// Şablon kimlikleri (bulgu TemplateID değerleri).
const (
	IDAdded           = "fim-added"
	IDRemoved         = "fim-removed"
	IDModifiedContent = "fim-modified-content"
	IDModifiedMode    = "fim-modified-mode"
	IDModifiedOwner   = "fim-modified-owner"
)

var criticalExact = map[string]bool{
	"/etc/passwd": true, "/etc/shadow": true, "/etc/group": true, "/etc/gshadow": true,
	"/etc/sudoers": true, "/etc/ssh/sshd_config": true, "/etc/crontab": true, "/etc/ld.so.preload": true,
}

var criticalPrefix = []string{
	"/etc/sudoers.d/", "/etc/ssh/sshd_config.d/", "/etc/cron.d/", "/etc/cron.daily/", "/etc/cron.hourly/",
	"/etc/cron.weekly/", "/etc/cron.monthly/", "/var/spool/cron/", "/etc/pam.d/",
}

// IsCritical yolun kritik listede (passwd, shadow, sudoers, sshd_config, authorized_keys, cron...) olup olmadığıdır.
func IsCritical(p string) bool {
	if criticalExact[p] {
		return true
	}
	for _, pre := range criticalPrefix {
		if strings.HasPrefix(p, pre) {
			return true
		}
	}
	b := path.Base(p)
	return b == "authorized_keys" || b == "authorized_keys2"
}

func severityFor(id, p string) template.Severity {
	if id == IDAdded {
		return template.SeverityLow
	}
	if IsCritical(p) {
		return template.SeverityHigh
	}
	return template.SeverityMedium
}

func short(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

func idStr(p *int) string {
	if p == nil {
		return "?"
	}
	return fmt.Sprint(*p)
}

func sameInt(a, b *int) bool {
	if a == nil || b == nil {
		return true // sahip bilgisi yoksa karşılaştırma yapılmaz
	}
	return *a == *b
}

// Compare eski ve şimdiki anlık görüntü arasındaki farkları bulgu olarak döndürür (yola göre sıralı).
func Compare(old, cur *Snapshot) []protocols.Result {
	oldM := map[string]Entry{}
	for _, e := range old.Files {
		oldM[e.Path] = e
	}
	curM := map[string]Entry{}
	for _, e := range cur.Files {
		curM[e.Path] = e
	}
	var out []protocols.Result
	mk := func(id, name string, e Entry, ev string) protocols.Result {
		return protocols.Result{
			TemplateID: id,
			Severity:   severityFor(id, e.Path),
			Name:       name,
			Target:     old.Root,
			Location:   e.Path,
			Evidence:   ev,
			Meta: map[string]string{
				"protocol":    "fim",
				"tags":        "fim,integrity",
				"description": "Dosya bütünlüğü anlık görüntüsüyle şimdiki durum arasında fark bulundu.",
				"remediation": "Değişikliğin beklenen olduğunu doğrulayın; değilse sistemi olası ihlal olarak inceleyin. Beklenen değişiklikten sonra 'nobetci fim init' ile anlık görüntüyü yenileyin.",
			},
		}
	}
	for p, o := range oldM {
		c, ok := curM[p]
		if !ok {
			out = append(out, mk(IDRemoved, "İzlenen dosya silindi", o, fmt.Sprintf("%s (sha256 %s, boyut %d)", o.Type, short(o.SHA256), o.Size)))
			continue
		}
		contentChanged := o.Type != c.Type || (o.Type == TypeSymlink && o.Link != c.Link) ||
			(o.Type == TypeFile && o.SHA256 != "" && c.SHA256 != "" && o.SHA256 != c.SHA256)
		if contentChanged {
			ev := fmt.Sprintf("sha256 %s -> %s, boyut %d -> %d", short(o.SHA256), short(c.SHA256), o.Size, c.Size)
			if o.Type != c.Type || o.Type == TypeSymlink {
				ev = fmt.Sprintf("%s(%s) -> %s(%s)", o.Type, o.Link, c.Type, c.Link)
			}
			out = append(out, mk(IDModifiedContent, "İzlenen dosyanın içeriği değişti", c, ev))
		}
		if o.Mode != c.Mode && o.Type == TypeFile && c.Type == TypeFile {
			out = append(out, mk(IDModifiedMode, "İzlenen dosyanın izinleri değişti", c, fmt.Sprintf("mod %s -> %s", o.Mode, c.Mode)))
		}
		if !sameInt(o.UID, c.UID) || !sameInt(o.GID, c.GID) {
			out = append(out, mk(IDModifiedOwner, "İzlenen dosyanın sahibi değişti", c,
				fmt.Sprintf("uid:gid %s:%s -> %s:%s", idStr(o.UID), idStr(o.GID), idStr(c.UID), idStr(c.GID))))
		}
	}
	for p, c := range curM {
		if _, ok := oldM[p]; !ok {
			out = append(out, mk(IDAdded, "İzlenen yola yeni dosya eklendi", c, fmt.Sprintf("%s (sha256 %s, boyut %d, mod %s)", c.Type, short(c.SHA256), c.Size, c.Mode)))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Location != out[j].Location {
			return out[i].Location < out[j].Location
		}
		return out[i].TemplateID < out[j].TemplateID
	})
	return out
}

// Check anlık görüntüyü şimdiki durumla karşılaştırır. root boşsa kaydedilen kök kullanılır.
func Check(snap *Snapshot, root string) (findings []protocols.Result, warnings []string, err error) {
	return CheckExclude(snap, root, nil)
}

// CheckExclude Check gibidir; anlık görüntüdeki exclude desenlerine ve root/.nobetciignore'a extra eklenir.
// Dışlanan yollar eski kayıtlardan da süzülür; böylece "silindi" sahte bulgusu çıkmaz. K-036
func CheckExclude(snap *Snapshot, root string, extra []string) (findings []protocols.Result, warnings []string, err error) {
	cur, warns, err := RescanExclude(snap, root, extra, nowFunc())
	if err != nil {
		return nil, warns, err
	}
	ig, err := ignore.Load(cur.Root, cur.Exclude)
	if err != nil {
		return nil, warns, err
	}
	old := *snap
	old.Files = nil
	for _, f := range snap.Files {
		if !ig.Match(strings.TrimPrefix(f.Path, "/"), false) {
			old.Files = append(old.Files, f)
		}
	}
	return Compare(&old, cur), warns, nil
}
