// Package tls pasif TLS denetim protokolünü uygular. OZ-007
//
// Yalnız el sıkışma yapılır (veri gönderilmez). Sertifika doğrulaması başarısız olsa da
// bilgi toplanır; doğrulama protokol içinde yapılır ve cert.verified alanına yazılır.
package tls

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	ctls "crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/goccy/go-yaml"

	"github.com/atg06/nobetci/internal/match"
	"github.com/atg06/nobetci/internal/protocols"
)

const defaultTimeout = 10 * time.Second

func init() { protocols.Register(proto{}) }

type proto struct{}

func (proto) Name() string { return "tls" }

// TargetKind K-021: ağ hedeflere uygulanır.
func (proto) TargetKind() protocols.Kind { return protocols.KindNetwork }

// block tls blok şemasıdır.
type block struct {
	Port              int               `yaml:"port"` // 0: hedefteki port, yoksa 443
	Matchers          []match.Matcher   `yaml:"matchers"`
	MatchersCondition string            `yaml:"matchers-condition"`
	Extractors        []match.Extractor `yaml:"extractors"`
}

type request struct {
	port       int
	matchers   []match.Matcher
	cond       match.Condition
	extractors []match.Extractor
	roots      *x509.CertPool // nil: sistem kökleri (testler için enjekte edilebilir)
	now        func() time.Time
}

// Compile tls bloğunu çözer ve doğrular.
func (proto) Compile(raw []byte) (protocols.Request, error) {
	var b block
	if err := yaml.UnmarshalWithOptions(raw, &b, yaml.Strict()); err != nil {
		return nil, fmt.Errorf("tls bloğu: %v", err)
	}
	if b.Port < 0 || b.Port > 65535 {
		return nil, fmt.Errorf("tls bloğu: geçersiz port %d", b.Port)
	}
	r := &request{port: b.Port, now: time.Now}
	switch c := match.Condition(strings.ToLower(b.MatchersCondition)); c {
	case "", match.And, match.Or:
		r.cond = c
	default:
		return nil, fmt.Errorf("tls bloğu: geçersiz matchers-condition %q", b.MatchersCondition)
	}
	if len(b.Matchers) == 0 {
		return nil, fmt.Errorf("tls bloğu: en az bir matcher gerekli")
	}
	if err := match.CompileAll(b.Matchers); err != nil {
		return nil, fmt.Errorf("tls bloğu: %w", err)
	}
	r.matchers = b.Matchers
	for i := range b.Extractors {
		if err := b.Extractors[i].Compile(); err != nil {
			return nil, fmt.Errorf("tls bloğu: extractors[%d]: %v", i, err)
		}
	}
	r.extractors = b.Extractors
	return r, nil
}

// splitTarget hedeften (host, port) çıkarır; port yoksa def.
func splitTarget(t string, def int) (string, int, error) {
	t = strings.TrimSpace(t)
	if t == "" {
		return "", 0, fmt.Errorf("boş hedef")
	}
	if strings.Contains(t, "://") {
		u, err := url.Parse(t)
		if err != nil {
			return "", 0, err
		}
		t = u.Host
	} else if i := strings.IndexAny(t, "/?#"); i >= 0 {
		t = t[:i]
	}
	host, ps, err := net.SplitHostPort(t)
	if err != nil {
		host, ps = strings.Trim(t, "[]"), ""
	}
	if host == "" {
		return "", 0, fmt.Errorf("hedefte host yok")
	}
	port := def
	if ps != "" {
		n, err := strconv.Atoi(ps)
		if err != nil || n <= 0 || n > 65535 {
			return "", 0, fmt.Errorf("geçersiz port %q", ps)
		}
		port = n
	}
	return host, port, nil
}

func versionName(v uint16) string {
	switch v {
	case ctls.VersionTLS10:
		return "TLS1.0"
	case ctls.VersionTLS11:
		return "TLS1.1"
	case ctls.VersionTLS12:
		return "TLS1.2"
	case ctls.VersionTLS13:
		return "TLS1.3"
	}
	return fmt.Sprintf("0x%04x", v)
}

func (r *request) handshake(ctx context.Context, in protocols.Input, addr, host string, min, max uint16) (ctls.ConnectionState, error) {
	if lim := in.Options.Limiter; lim != nil {
		if err := lim.Wait(ctx); err != nil {
			return ctls.ConnectionState{}, err
		}
	}
	timeout := in.Options.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cfg := &ctls.Config{
		MinVersion: min,
		MaxVersion: max,
		// Doğrulama aşağıda kendimiz yapılır; amaç bilgi toplamak.
		InsecureSkipVerify: true, //nolint:gosec
	}
	if net.ParseIP(host) == nil {
		cfg.ServerName = host
	}
	d := ctls.Dialer{NetDialer: &net.Dialer{Timeout: timeout}, Config: cfg}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return ctls.ConnectionState{}, err
	}
	defer conn.Close()
	return conn.(*ctls.Conn).ConnectionState(), nil
}

// Execute el sıkışma yapar, sürüm desteğini yoklar ve matcher'ları çalıştırır.
func (r *request) Execute(ctx context.Context, in protocols.Input, emit func(protocols.Result)) error {
	def := 443
	if r.port != 0 {
		def = r.port
	}
	host, port, err := splitTarget(in.Target, def)
	if err != nil {
		return fmt.Errorf("tls: %w", err)
	}
	if r.port != 0 {
		port = r.port
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	st, err := r.handshake(ctx, in, addr, host, ctls.VersionTLS10, ctls.VersionTLS13)
	if err != nil {
		return fmt.Errorf("tls %s: %w", addr, err)
	}
	supports := map[string]any{"tls10": false, "tls11": false}
	for name, v := range map[string]uint16{"tls10": ctls.VersionTLS10, "tls11": ctls.VersionTLS11} {
		if s2, err := r.handshake(ctx, in, addr, host, v, v); err == nil && s2.Version == v {
			supports[name] = true
		} else if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	structured := r.structured(st, host, supports)
	data := match.MatchData{Body: summary(structured), Structured: structured}

	cond := r.cond
	if cond == "" {
		cond = match.And
	}
	ok, ev := match.MatchAll(r.matchers, cond, data)
	if !ok {
		return nil
	}
	emit(protocols.Result{
		Target:    in.Target,
		Location:  addr,
		Evidence:  strings.Join(ev, "; "),
		Extracted: match.ExtractAll(r.extractors, data),
	})
	return nil
}

func keyBits(pub any) int {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return k.N.BitLen()
	case *ecdsa.PublicKey:
		return k.Curve.Params().BitSize
	case ed25519.PublicKey:
		return 256
	}
	return 0
}

func weakCipher(id uint16) bool {
	for _, c := range ctls.InsecureCipherSuites() {
		if c.ID == id {
			return true
		}
	}
	return false
}

// structured Structured şeması:
//
//	version "TLS1.2", cipher, weak_cipher,
//	supports{tls10,tls11},
//	cert{subject, issuer, not_after, days_left, expired, expires_30d, self_signed, hostname_match,
//	     key_bits, sig_alg, verified, verify_error, san[]}
func (r *request) structured(st ctls.ConnectionState, host string, supports map[string]any) map[string]any {
	m := map[string]any{
		"version":     versionName(st.Version),
		"cipher":      ctls.CipherSuiteName(st.CipherSuite),
		"weak_cipher": weakCipher(st.CipherSuite),
		"supports":    supports,
	}
	if len(st.PeerCertificates) == 0 {
		return m
	}
	leaf := st.PeerCertificates[0]
	now := r.now()
	hours := leaf.NotAfter.Sub(now).Hours()
	days := int(hours / 24)
	if hours < 0 {
		days = -int(-hours/24) - 1
	}
	expired := now.After(leaf.NotAfter)

	selfSigned := false
	if string(leaf.RawIssuer) == string(leaf.RawSubject) {
		selfSigned = leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature) == nil
	}
	hostMatch := leaf.VerifyHostname(host) == nil

	inter := x509.NewCertPool()
	for _, c := range st.PeerCertificates[1:] {
		inter.AddCert(c)
	}
	_, verr := leaf.Verify(x509.VerifyOptions{
		Roots: r.roots, Intermediates: inter, CurrentTime: now, DNSName: host,
	})
	verifyErr := ""
	if verr != nil {
		verifyErr = verr.Error()
	}
	san := make([]any, 0, len(leaf.DNSNames)+len(leaf.IPAddresses))
	for _, n := range leaf.DNSNames {
		san = append(san, n)
	}
	for _, ip := range leaf.IPAddresses {
		san = append(san, ip.String())
	}
	m["cert"] = map[string]any{
		"subject":        leaf.Subject.String(),
		"issuer":         leaf.Issuer.String(),
		"not_after":      leaf.NotAfter.UTC().Format(time.RFC3339),
		"days_left":      days,
		"expired":        expired,
		"expires_30d":    !expired && days <= 30, // süresi dolmadı ama 30 gün içinde dolacak
		"self_signed":    selfSigned,
		"hostname_match": hostMatch,
		"key_bits":       keyBits(leaf.PublicKey),
		"sig_alg":        leaf.SignatureAlgorithm.String(),
		"verified":       verr == nil,
		"verify_error":   verifyErr,
		"san":            san,
	}
	return m
}

// summary word/regex/kv eşleştiricileri için "anahtar: değer" satırları üretir.
func summary(m map[string]any) string {
	var b strings.Builder
	flat := map[string]string{}
	var walk func(prefix string, v any)
	walk = func(prefix string, v any) {
		switch t := v.(type) {
		case map[string]any:
			for k, x := range t {
				p := k
				if prefix != "" {
					p = prefix + "." + k
				}
				walk(p, x)
			}
		case []any:
			parts := make([]string, len(t))
			for i, x := range t {
				parts[i] = fmt.Sprint(x)
			}
			flat[prefix] = strings.Join(parts, ",")
		default:
			flat[prefix] = fmt.Sprint(t)
		}
	}
	walk("", m)
	keys := make([]string, 0, len(flat))
	for k := range flat {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		b.WriteString(k + ": " + flat[k] + "\n")
	}
	return b.String()
}
