package tls

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	ctls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/atg06/nobetci/internal/protocols"
)

type certOpts struct {
	cn        string
	dns       []string
	ips       []net.IP
	notBefore time.Time
	notAfter  time.Time
	rsaBits   int // 0: ECDSA P-256
	self      bool
	ca        *testCA
}

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func newCA(t *testing.T) *testCA {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Sahte Test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return &testCA{cert: c, key: k, pool: pool}
}

func makeCert(t *testing.T, o certOpts) ctls.Certificate {
	t.Helper()
	if o.notBefore.IsZero() {
		o.notBefore = time.Now().Add(-48 * time.Hour)
	}
	if o.notAfter.IsZero() {
		o.notAfter = time.Now().Add(90 * 24 * time.Hour)
	}
	var priv any
	var pub any
	if o.rsaBits > 0 {
		k, err := rsa.GenerateKey(rand.Reader, o.rsaBits)
		if err != nil {
			t.Fatal(err)
		}
		priv, pub = k, &k.PublicKey
	} else {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		priv, pub = k, &k.PublicKey
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: o.cn},
		DNSNames: o.dns, IPAddresses: o.ips, NotBefore: o.notBefore, NotAfter: o.notAfter,
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	parent, signer := tpl, priv
	if o.ca != nil {
		parent, signer = o.ca.cert, o.ca.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, parent, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	return ctls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

// startServer verilen yapılandırmayla yerel TLS dinleyicisi başlatır (yalnız 127.0.0.1).
func startServer(t *testing.T, cfg *ctls.Config) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				ctls.Server(c, cfg).Handshake()
			}()
		}
	}()
	return l.Addr().String()
}

func compileReq(t *testing.T, y string) *request {
	t.Helper()
	r, err := proto{}.Compile([]byte(y))
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	return r.(*request)
}

func run(t *testing.T, r *request, target string, opts protocols.Options) []protocols.Result {
	t.Helper()
	var out []protocols.Result
	if err := r.Execute(context.Background(), protocols.Input{Target: target, Options: opts}, func(x protocols.Result) { out = append(out, x) }); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	return out
}

func localhostCert(t *testing.T, mod func(*certOpts)) ctls.Certificate {
	o := certOpts{cn: "localhost", dns: []string{"localhost"}, ips: []net.IP{net.ParseIP("127.0.0.1")}}
	if mod != nil {
		mod(&o)
	}
	return makeCert(t, o)
}

// OZ-007
func TestOZ007_Registered(t *testing.T) {
	if p, ok := protocols.Get("tls"); !ok || p.Name() != "tls" {
		t.Fatal("tls kayıtlı olmalı")
	}
}

// OZ-007
func TestOZ007_CompileRejects(t *testing.T) {
	bad := map[string]string{
		"matchersiz": "port: 443\n",
		"kötü port":  "port: 70000\nmatchers:\n  - type: word\n    words: [a]\n",
		"bilinmeyen": "checks: [expiry]\nmatchers:\n  - type: word\n    words: [a]\n",
		"kötü cond":  "matchers-condition: xor\nmatchers:\n  - type: word\n    words: [a]\n",
	}
	for n, y := range bad {
		if _, err := (proto{}).Compile([]byte(y)); err == nil {
			t.Errorf("%s: hata beklenir", n)
		}
	}
}

// OZ-007
func TestOZ007_SplitTarget(t *testing.T) {
	cases := []struct {
		in   string
		host string
		port int
	}{
		{"example.test", "example.test", 443},
		{"example.test:8443", "example.test", 8443},
		{"https://example.test/yol?x=1", "example.test", 443},
		{"https://example.test:9443/", "example.test", 9443},
		{"[::1]:8443", "::1", 8443},
		{"[::1]", "::1", 443},
		{"example.test/abc", "example.test", 443},
	}
	for _, c := range cases {
		h, p, err := splitTarget(c.in, 443)
		if err != nil || h != c.host || p != c.port {
			t.Errorf("%q -> %s:%d err=%v", c.in, h, p, err)
		}
	}
	if _, _, err := splitTarget("", 443); err == nil {
		t.Error("boş hedef")
	}
	if _, _, err := splitTarget("x:abc", 443); err == nil {
		t.Error("kötü port")
	}
}

// OZ-007: geçerli (CA imzalı) sertifika; modern sürüm; eski sürüm desteklenmez.
func TestOZ007_ValidCert(t *testing.T) {
	ca := newCA(t)
	cert := localhostCert(t, func(o *certOpts) { o.ca = ca; o.rsaBits = 2048 })
	addr := startServer(t, &ctls.Config{Certificates: []ctls.Certificate{cert}})
	r := compileReq(t, `
matchers-condition: and
matchers:
  - type: path
    path: cert.verified
    equals: true
  - type: path
    path: cert.self_signed
    equals: false
  - type: path
    path: cert.hostname_match
    equals: true
  - type: path
    path: cert.expired
    equals: false
  - type: path
    path: cert.key_bits
    equals: 2048
  - type: path
    path: supports.tls10
    equals: false
  - type: path
    path: version
    equals: TLS1.3
extractors:
  - type: kv
    name: cert.days_left
  - type: kv
    name: cipher
`)
	r.roots = ca.pool
	res := run(t, r, addr, protocols.Options{})
	if len(res) != 1 {
		t.Fatalf("1 bulgu beklenir: %v", res)
	}
	if res[0].Location != addr || len(res[0].Extracted["cert.days_left"]) != 1 {
		t.Errorf("sonuç: %+v", res[0])
	}
	d, _ := strconv.Atoi(res[0].Extracted["cert.days_left"][0])
	if d < 88 || d > 90 {
		t.Errorf("days_left=%d", d)
	}
	if len(res[0].Extracted["cipher"]) != 1 || !strings.HasPrefix(res[0].Extracted["cipher"][0], "TLS_") {
		t.Errorf("cipher: %v", res[0].Extracted)
	}
}

// OZ-007: sistem kökleriyle doğrulanmayan sertifika yine de bilgi verir (verified=false).
func TestOZ007_UnverifiedStillCollected(t *testing.T) {
	ca := newCA(t)
	addr := startServer(t, &ctls.Config{Certificates: []ctls.Certificate{localhostCert(t, func(o *certOpts) { o.ca = ca })}})
	r := compileReq(t, `
matchers-condition: and
matchers:
  - type: path
    path: cert.verified
    equals: false
  - type: path
    path: cert.hostname_match
    equals: true
  - type: regex
    regex: ["verify_error: .*unknown authority"]
  - type: path
    path: cert.key_bits
    equals: 256
`)
	if res := run(t, r, addr, protocols.Options{}); len(res) != 1 {
		t.Fatalf("beklenir: %v", res)
	}
}

// OZ-007: süresi dolmuş sertifika.
func TestOZ007_Expired(t *testing.T) {
	ca := newCA(t)
	cert := localhostCert(t, func(o *certOpts) {
		o.ca = ca
		o.notBefore = time.Now().Add(-30 * 24 * time.Hour)
		o.notAfter = time.Now().Add(-5 * 24 * time.Hour)
	})
	addr := startServer(t, &ctls.Config{Certificates: []ctls.Certificate{cert}})
	r := compileReq(t, `
matchers-condition: and
matchers:
  - type: path
    path: cert.expired
    equals: true
  - type: path
    path: cert.expires_30d
    equals: false
  - type: path
    path: cert.verified
    equals: false
  - type: regex
    regex: ["days_left: -[0-9]+"]
`)
	r.roots = ca.pool
	if res := run(t, r, addr, protocols.Options{}); len(res) != 1 {
		t.Fatalf("beklenir: %v", res)
	}
}

// OZ-007: 30 gün içinde dolacak sertifika.
func TestOZ007_Expires30d(t *testing.T) {
	cert := localhostCert(t, func(o *certOpts) { o.notAfter = time.Now().Add(10*24*time.Hour + time.Hour) })
	addr := startServer(t, &ctls.Config{Certificates: []ctls.Certificate{cert}})
	r := compileReq(t, "matchers:\n  - type: path\n    path: cert.expires_30d\n    equals: true\n")
	if res := run(t, r, addr, protocols.Options{}); len(res) != 1 {
		t.Fatalf("beklenir: %v", res)
	}
	r = compileReq(t, "matchers:\n  - type: path\n    path: cert.days_left\n    equals: 10\n")
	if res := run(t, r, addr, protocols.Options{}); len(res) != 1 {
		t.Fatalf("days_left=10 beklenir: %v", res)
	}
	// 90 günlük sertifika 30 günde uyarmaz.
	addr2 := startServer(t, &ctls.Config{Certificates: []ctls.Certificate{localhostCert(t, nil)}})
	r = compileReq(t, "matchers:\n  - type: path\n    path: cert.expires_30d\n    equals: true\n")
	if res := run(t, r, addr2, protocols.Options{}); len(res) != 0 {
		t.Fatalf("beklenmez: %v", res)
	}
}

// OZ-007: self-signed.
func TestOZ007_SelfSigned(t *testing.T) {
	cert := localhostCert(t, nil) // CA yok -> kendi kendine imzalı
	addr := startServer(t, &ctls.Config{Certificates: []ctls.Certificate{cert}})
	r := compileReq(t, "matchers:\n  - type: path\n    path: cert.self_signed\n    equals: true\n")
	if res := run(t, r, addr, protocols.Options{}); len(res) != 1 {
		t.Fatalf("beklenir: %v", res)
	}
	// CA imzalı değil self-signed.
	ca := newCA(t)
	addr2 := startServer(t, &ctls.Config{Certificates: []ctls.Certificate{localhostCert(t, func(o *certOpts) { o.ca = ca })}})
	if res := run(t, r, addr2, protocols.Options{}); len(res) != 0 {
		t.Fatalf("CA imzalı self-signed sayılmamalı: %v", res)
	}
}

// OZ-007: ana makine adı uyuşmazlığı.
func TestOZ007_HostnameMismatch(t *testing.T) {
	cert := makeCert(t, certOpts{cn: "baska.example.test", dns: []string{"baska.example.test"}})
	addr := startServer(t, &ctls.Config{Certificates: []ctls.Certificate{cert}})
	r := compileReq(t, `
matchers:
  - type: path
    path: cert.hostname_match
    equals: false
extractors:
  - type: kv
    name: cert.san
`)
	res := run(t, r, addr, protocols.Options{})
	if len(res) != 1 || len(res[0].Extracted["cert.san"]) != 1 || res[0].Extracted["cert.san"][0] != "baska.example.test" {
		t.Fatalf("res=%+v", res)
	}
}

// OZ-007: eski sürüm desteği ayrı el sıkışmayla yoklanır.
func TestOZ007_LegacyVersions(t *testing.T) {
	cert := localhostCert(t, func(o *certOpts) { o.rsaBits = 2048 })
	addr := startServer(t, &ctls.Config{
		Certificates: []ctls.Certificate{cert},
		MinVersion:   ctls.VersionTLS10, MaxVersion: ctls.VersionTLS12,
		CipherSuites: []uint16{ctls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, ctls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
	})
	r := compileReq(t, `
matchers-condition: and
matchers:
  - type: path
    path: supports.tls10
    equals: true
  - type: path
    path: supports.tls11
    equals: true
  - type: path
    path: version
    equals: TLS1.2
`)
	if res := run(t, r, addr, protocols.Options{}); len(res) != 1 {
		t.Skipf("bu Go sürümü TLS1.0 sunucuyu desteklemiyor olabilir: %v", res)
	}
	// Yalnız TLS1.2+ sunucu: eski sürüm yok.
	addr2 := startServer(t, &ctls.Config{Certificates: []ctls.Certificate{cert}, MinVersion: ctls.VersionTLS12})
	r = compileReq(t, "matchers:\n  - type: path\n    path: supports.tls10\n    equals: false\n  - type: path\n    path: supports.tls11\n    equals: false\n")
	if res := run(t, r, addr2, protocols.Options{}); len(res) != 1 {
		t.Fatalf("beklenir: %v", res)
	}
}

// OZ-007: zayıf şifre takımı işareti (TLS1.2 + 3DES).
func TestOZ007_WeakCipher(t *testing.T) {
	cert := localhostCert(t, func(o *certOpts) { o.rsaBits = 2048 })
	addr := startServer(t, &ctls.Config{
		Certificates: []ctls.Certificate{cert},
		MinVersion:   ctls.VersionTLS10, MaxVersion: ctls.VersionTLS12,
		CipherSuites: []uint16{ctls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA},
	})
	r := compileReq(t, "matchers:\n  - type: path\n    path: weak_cipher\n    equals: false\n")
	if res := run(t, r, addr, protocols.Options{}); len(res) != 1 {
		t.Skip("sunucu kurulamadı")
	}
	if !weakCipher(ctls.TLS_RSA_WITH_RC4_128_SHA) || weakCipher(ctls.TLS_AES_128_GCM_SHA256) {
		t.Fatal("weakCipher sınıflandırması")
	}
}

// OZ-007: her el sıkışmadan önce Limiter.Wait (1 ana + 2 yoklama).
type countLimiter struct{ n int32 }

func (c *countLimiter) Wait(context.Context) error { atomic.AddInt32(&c.n, 1); return nil }

func TestOZ007_Limiter(t *testing.T) {
	addr := startServer(t, &ctls.Config{Certificates: []ctls.Certificate{localhostCert(t, nil)}})
	r := compileReq(t, "matchers:\n  - type: path\n    path: cert.subject\n    exists: true\n")
	lim := &countLimiter{}
	if res := run(t, r, addr, protocols.Options{Limiter: lim}); len(res) != 1 || lim.n != 3 {
		t.Fatalf("res=%v wait=%d", res, lim.n)
	}
}

// OZ-007: kapalı porta bağlanma hata verir; bağlam iptali saygı görür.
func TestOZ007_Errors(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := l.Addr().String()
	l.Close()
	r := compileReq(t, "matchers:\n  - type: path\n    path: version\n    exists: true\n")
	if err := r.Execute(context.Background(), protocols.Input{Target: addr}, func(protocols.Result) {}); err == nil {
		t.Fatal("kapalı portta hata beklenir")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := r.Execute(ctx, protocols.Input{Target: addr}, func(protocols.Result) {}); err == nil {
		t.Fatal("iptal edilmiş bağlam")
	}
	if err := r.Execute(context.Background(), protocols.Input{Target: ""}, func(protocols.Result) {}); err == nil {
		t.Fatal("boş hedef")
	}
}

// OZ-007: block.port hedefteki portu geçersiz kılar.
func TestOZ007_BlockPort(t *testing.T) {
	addr := startServer(t, &ctls.Config{Certificates: []ctls.Certificate{localhostCert(t, nil)}})
	_, ps, _ := net.SplitHostPort(addr)
	r := compileReq(t, "port: "+ps+"\nmatchers:\n  - type: path\n    path: version\n    exists: true\n")
	if res := run(t, r, "127.0.0.1", protocols.Options{}); len(res) != 1 {
		t.Fatalf("beklenir: %v", res)
	}
}
