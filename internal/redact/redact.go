// Package redact gizli değerleri çıktıdan önce maskeler (K-014, K-020, OZ-005/OZ-008/OZ-010/OZ-020).
//
// Mask biçimi: 16 karakterden kısa değerlerde hiç karakter gösterilmez ("**** (len=N)"),
// 16+ karakterde ilk 4 karakter + "**** (len=N)". Line bilinen sızıntı kalıplarını maskeler:
// URL userinfo, Authorization/Bearer, curl -u, mysql -p<pw>, --password=..., anahtar=değer.
package redact

import (
	"fmt"
	"regexp"
	"strings"
)

// MinReveal bu uzunluğun altındaki değerlerde hiçbir karakter gösterilmez.
const MinReveal = 16

// Mask gizli değeri maskeler (bkz. paket açıklaması).
func Mask(secret string) string {
	r := []rune(secret)
	if len(r) < MinReveal {
		return fmt.Sprintf("**** (len=%d)", len(r))
	}
	return fmt.Sprintf("%s**** (len=%d)", string(r[:4]), len(r))
}

// IsMasked değer zaten Mask çıktısıysa true (idempotans).
func IsMasked(v string) bool { return strings.Contains(v, "**** (len=") }

var (
	urlUserRe = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.\-]*://)([^/\s:@"'<>]*)(:)([^/\s@"'<>]+)(@)`)
	urlTokRe  = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.\-]*://)([^/\s:@"'<>]{20,})(@)`)
	authHdrRe = regexp.MustCompile(`(?i)(authorization["']?\s*[:=]\s*["']?\s*(?:bearer|basic|token|digest|negotiate)\s+)([^\s"',;]+)`)
	bearerRe  = regexp.MustCompile(`(?i)(\bbearer\s+)([A-Za-z0-9._~+/\-]{8,}=*)`)
	userFlag  = regexp.MustCompile(`(\s(?:-u|--user|--proxy-user)(?:\s+|=)["']?)([^\s:"']+)(:)([^\s"']+)`)
	sshpassRe = regexp.MustCompile(`(\bsshpass\s+-p\s*["']?)([^\s"']+)`)
	mysqlPRe  = regexp.MustCompile(`(?i)(\b(?:mysql\w*|mariadb\w*|mongo\w*|redis-cli|pg_\w+|psql)\b[^\n|;&]*?\s-p)([^\s"'=-][^\s"']*)`)
	longFlag  = regexp.MustCompile(`(?i)(--[\w-]*(?:password|passwd|passphrase|pwd|token|secret|api-?key|apikey|access-?key|credential)[\w-]*)(=|\s+)("[^"\n]*"|'[^'\n]*'|[^\s"']+)`)
	pairRe    = regexp.MustCompile(`(["']?)([\w.\-]+)(["']?)([ \t]*[:=][ \t]*)("[^"\n]*"|'[^'\n]*'|[^\s,;#}\]"']+)`)
	legacyRe  = regexp.MustCompile(`(?i)^(\s*(?:ENV|ARG)\s+)([\w.\-]+)([ \t]+)([^\s=][^\n]*)$`)
	segSplit  = regexp.MustCompile(`[_.\-]+`)

	// OZ-065: boşlukla ayrılmış yapılandırma ("requirepass X", "password X") ve chpasswd.
	spaceRe    = regexp.MustCompile(`^(\s*)([A-Za-z][\w.\-]*)([ \t]+)("[^"\n]*"|'[^'\n]*'|[^\s"'=:;]+)(\s*)$`)
	chpasswdRe = regexp.MustCompile(`(?i)(\b(?:echo|printf)\s+(?:-\w+\s+)*["']?[^\s:"'|]+:)([^"'|\n]+?)(["']?\s*\|\s*(?:sudo\s+)?chpasswd\b)`)
	chpassHere = regexp.MustCompile(`(?i)(\bchpasswd\s*<<<\s*["']?[^\s:"']+:)([^"'\n]+)`)
	simpleVal  = regexp.MustCompile(`^(?:[0-9]+|[a-z_]{1,12})$`)
)

var secretSubstr = []string{"requirepass", "masterauth", "password", "passwd", "passphrase", "secret", "token", "apikey", "api_key", "api-key", "accesskey", "access_key", "access-key", "privatekey", "private_key", "private-key", "credential", "authorization"}

// nonSecretName anahtar adı boyut/tür/uzunluk/kimlik ya da veritabanı anahtarı bildiriyorsa true
// ("key_size", "ssh_key_type", "api_key_id", "primary_key"): bunlar gizli değer değildir. OZ-065
func nonSecretName(l string) bool {
	segs := segSplit.Split(l, -1)
	switch segs[len(segs)-1] {
	case "size", "type", "length", "len", "id":
		return true
	}
	n := strings.Join(segs, "_")
	return strings.Contains(n, "primary_key") || strings.Contains(n, "foreign_key")
}

// weakName ad yalnızca zayıf bir sözcükten ("key", "auth", "bearer", "private") gizli sayılıyorsa true.
func weakName(l string) bool {
	for _, w := range secretSubstr {
		if strings.Contains(l, w) {
			return false
		}
	}
	for _, s := range segSplit.Split(l, -1) {
		switch s {
		case "pass", "pwd", "pw":
			return false
		}
	}
	return true
}

// IsSecretName anahtar adı gizli değer çağrıştırıyorsa true.
func IsSecretName(name string) bool {
	l := strings.ToLower(name)
	if l == "pwd" || l == "oldpwd" { // çalışma dizini ortam değişkeni
		return false
	}
	if nonSecretName(l) {
		return false
	}
	for _, w := range secretSubstr {
		if strings.Contains(l, w) {
			return true
		}
	}
	for _, s := range segSplit.Split(l, -1) {
		switch s {
		case "pass", "pwd", "pw", "key", "auth", "bearer", "private":
			return true
		}
	}
	return false
}

func benign(v string) bool {
	u := strings.ToLower(strings.Trim(v, `"'`))
	switch u {
	case "", "****", "bearer", "basic", "digest", "true", "false", "yes", "no", "on", "off", "null", "none", "nil", "~", "required", "disabled", "enabled":
		return true
	}
	// değişken/şablon başvurusu ve /run/secrets yolu gizli değer değildir
	return strings.ContainsRune(v, phMark) || strings.HasPrefix(u, "$") || strings.HasPrefix(u, "{{") || strings.HasPrefix(u, "/run/secrets") || IsMasked(v)
}

func maskValue(v string) string {
	if benign(v) {
		return v
	}
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
		return v[:1] + Mask(v[1:len(v)-1]) + v[len(v)-1:]
	}
	return Mask(v)
}

func sub(re *regexp.Regexp, s string, f func(m []string) string) string {
	return re.ReplaceAllStringFunc(s, func(x string) string { return f(re.FindStringSubmatch(x)) })
}

// Line metindeki bilinen gizli kalıpları maskeler; çok satırlı metin satır satır işlenir.
// Çıktı idempotenttir: maskelenmiş metin yeniden maskelenmez.
func Line(s string) string {
	if s == "" {
		return s
	}
	lines := strings.Split(s, "\n")
	for i, ln := range lines {
		lines[i] = one(ln)
	}
	return strings.Join(lines, "\n")
}

const phMark = '\x01'

var maskedRe = regexp.MustCompile(`[^\s"'=:@]*\*{4} \(len=\d+\)`)

// one: önceden maskelenmiş parçalar yer tutucuyla korunur (idempotans), sonda geri konur.
func one(ln string) string {
	if ln == "" {
		return ln
	}
	var saved []string
	ln = maskedRe.ReplaceAllStringFunc(ln, func(x string) string {
		saved = append(saved, x)
		return fmt.Sprintf("%c%d%c", phMark, len(saved)-1, phMark)
	})
	ln = redactOne(ln)
	if saved != nil {
		for i, x := range saved {
			ln = strings.Replace(ln, fmt.Sprintf("%c%d%c", phMark, i, phMark), x, 1)
		}
	}
	return ln
}

func redactOne(ln string) string {
	ln = sub(urlUserRe, ln, func(m []string) string {
		if benign(m[4]) {
			return m[0]
		}
		return m[1] + m[2] + m[3] + Mask(m[4]) + m[5]
	})
	ln = sub(urlTokRe, ln, func(m []string) string { return m[1] + Mask(m[2]) + m[3] })
	ln = sub(authHdrRe, ln, func(m []string) string {
		if benign(m[2]) {
			return m[0]
		}
		return m[1] + Mask(m[2])
	})
	ln = sub(bearerRe, ln, func(m []string) string { return m[1] + Mask(m[2]) })
	ln = sub(userFlag, ln, func(m []string) string {
		if benign(m[4]) {
			return m[0]
		}
		return m[1] + m[2] + m[3] + Mask(m[4])
	})
	ln = sub(sshpassRe, ln, func(m []string) string { return m[1] + maskValue(m[2]) })
	ln = sub(mysqlPRe, ln, func(m []string) string {
		if benign(m[2]) {
			return m[0]
		}
		return m[1] + Mask(m[2])
	})
	ln = sub(longFlag, ln, func(m []string) string {
		n := strings.ToLower(m[1])
		if strings.HasSuffix(n, "-file") || strings.HasSuffix(n, "-stdin") || strings.HasSuffix(n, "-env") || strings.HasPrefix(m[3], "-") {
			return m[0]
		}
		return m[1] + m[2] + maskValue(m[3])
	})
	if m := legacyRe.FindStringSubmatch(ln); m != nil && IsSecretName(m[2]) && !strings.Contains(m[4], "=") {
		v := strings.TrimSpace(m[4])
		if benign(v) {
			return ln
		}
		return m[1] + m[2] + m[3] + Mask(v)
	}
	ln = sub(chpasswdRe, ln, func(m []string) string { return m[1] + maskValue(m[2]) + m[3] })
	ln = sub(chpassHere, ln, func(m []string) string { return m[1] + maskValue(m[2]) })
	if m := spaceRe.FindStringSubmatch(ln); m != nil && IsSecretName(m[2]) && !weakName(strings.ToLower(m[2])) {
		v := m[4]
		if !benign(v) && !strings.HasPrefix(v, "/") && !strings.HasPrefix(v, ".") && !strings.HasPrefix(v, "~") {
			return m[1] + m[2] + m[3] + maskValue(v) + m[5]
		}
		return ln
	}
	return sub(pairRe, ln, func(m []string) string {
		if !IsSecretName(m[2]) {
			return m[0]
		}
		// zayıf adlarda ("key: id", "key: 2048") sayısal/kısa tanımlayıcı değer gizli değildir
		if weakName(strings.ToLower(m[2])) && simpleVal.MatchString(strings.Trim(m[5], `"'`)) {
			return m[0]
		}
		return m[1] + m[2] + m[3] + m[4] + maskValue(m[5])
	})
}

var (
	userinfoPassRe = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.\-]*://)([^/\s:@"'<>]*):([^/\s"'<>]*)@`)
	userinfoTokRe  = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.\-]*://)([^/\s:@"'<>]{20,})@`)
)

// URLUserinfo metindeki URL userinfo parolasını sabit "****" ile maskeler:
// "http://admin:PAROLA@host" -> "http://admin:****@host". Parolasız uzun belirteç biçimi
// ("https://TOKEN@host") "https://****@host" olur. Idempotenttir; hedef/konum/hata gibi alanlar için (K-063).
func URLUserinfo(s string) string {
	if !strings.Contains(s, "@") {
		return s
	}
	s = userinfoPassRe.ReplaceAllString(s, "${1}${2}:****@")
	return userinfoTokRe.ReplaceAllString(s, "${1}****@")
}

// Map her değeri Line'dan geçirir (Extracted gibi alanlar için), yerinde değiştirir.
func Map(m map[string][]string) {
	for _, vs := range m {
		for i := range vs {
			vs[i] = Line(vs[i])
		}
	}
}

var (
	nameLineRe  = regexp.MustCompile(`^\s*(?:-\s+)?name\s*:\s*["']?([\w.\-]+)["']?\s*$`)
	valueLineRe = regexp.MustCompile(`^(\s*(?:-\s+)?value\s*:\s*)(\S.*?)\s*$`)
)

// SecretNameLine satır, gizli değer çağrıştıran bir ad bildiriyorsa ("- name: DB_PASSWORD") true döner.
// Kubernetes env gibi ad ve değerin ayrı satırlarda durduğu biçimler için ValueLine ile birlikte kullanılır.
func SecretNameLine(ln string) bool {
	m := nameLineRe.FindStringSubmatch(ln)
	return m != nil && IsSecretName(m[1])
}

// ValueLine "value: X" satırının değerini maskeler; satır değer satırı değilse (satır, false) döner.
func ValueLine(ln string) (string, bool) {
	m := valueLineRe.FindStringSubmatch(ln)
	if m == nil {
		return ln, false
	}
	return m[1] + maskValue(m[2]), true
}
