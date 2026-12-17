package integration

import (
	"github.com/atg06/nobetci/internal/testfix"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	ctls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/atg06/nobetci/internal/protocols"
)

var testCA *caInfo

type caInfo struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

// TestMain sahte bir CA üretir ve SSL_CERT_FILE ile sistem kök deposuna ekler (yalnız bu test işlemi için);
// böylece "iyi" TLS sunucusunun zinciri doğrulanabilir. Kök deposu ilk kullanımda yüklendiğinden bu burada yapılır.
func TestMain(m *testing.M) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Nobetci Fake Test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		panic(err)
	}
	c, _ := x509.ParseCertificate(der)
	testCA = &caInfo{cert: c, key: k}
	dir, _ := os.MkdirTemp("", "nobetci-ca")
	f := filepath.Join(dir, "ca.pem")
	_ = os.WriteFile(f, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	os.Setenv("SSL_CERT_FILE", f)
	os.Setenv("SSL_CERT_DIR", dir)
	bad := filepath.Join(dir, "bad")
	if err := testfix.Materialize(badDir, bad); err != nil {
		panic(err)
	}
	badDir = bad
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

type certSpec struct {
	dns       []string
	ips       []net.IP
	notBefore time.Time
	notAfter  time.Time
	rsaBits   int // 0: RSA 2048
	selfSign  bool
	sigAlg    x509.SignatureAlgorithm
}

func mkCert(t *testing.T, s certSpec) ctls.Certificate {
	t.Helper()
	if s.rsaBits == 0 {
		s.rsaBits = 2048
	}
	if s.notBefore.IsZero() {
		s.notBefore = time.Now().Add(-48 * time.Hour)
	}
	if s.notAfter.IsZero() {
		s.notAfter = time.Now().Add(90 * 24 * time.Hour)
	}
	key, err := rsa.GenerateKey(rand.Reader, s.rsaBits)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "nobetci-fake-server"},
		DNSNames: s.dns, IPAddresses: s.ips, NotBefore: s.notBefore, NotAfter: s.notAfter,
		KeyUsage:           x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		SignatureAlgorithm: s.sigAlg,
	}
	parent, signer := tpl, crypto.Signer(key)
	if !s.selfSign {
		parent, signer = testCA.cert, testCA.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatalf("sertifika: %v", err)
	}
	return ctls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func localSpec(mod func(*certSpec)) certSpec {
	s := certSpec{dns: []string{"localhost"}, ips: []net.IP{net.ParseIP("127.0.0.1")}}
	if mod != nil {
		mod(&s)
	}
	return s
}

// tlsServer yalnız 127.0.0.1'de dinleyen sahte TLS sunucusu başlatır.
func tlsServer(t *testing.T, cfg *ctls.Config) string {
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
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				_ = ctls.Server(c, cfg).Handshake()
			}()
		}
	}()
	return l.Addr().String()
}

// OZ-011: tls şablonları kötü sunucularda (birleşim) eşleşir, iyi sunucuda eşleşmez.
func TestOZ011_TLSBadAndGood(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("özel CA'nın sistem kök deposuna SSL_CERT_FILE ile eklenmesi yalnız Linux'ta güvenilir")
	}
	// Go 3DES'i varsayılan istemci listesinden çıkarmıştır; zayıf şifre yoklaması için geri açılır (yalnız test işlemi).
	t.Setenv("GODEBUG", "tls3des=1")

	tpls := withProtocols(loadTemplates(t), "tls")
	if len(tpls) < 8 {
		t.Fatalf("beklenenden az tls şablonu: %d", len(tpls))
	}
	legacy := func(c ctls.Certificate, suites ...uint16) *ctls.Config {
		return &ctls.Config{Certificates: []ctls.Certificate{c}, MinVersion: ctls.VersionTLS10, MaxVersion: ctls.VersionTLS12, CipherSuites: suites}
	}
	good := mkCert(t, localSpec(nil))

	bad := map[string]*ctls.Config{
		"expired": {Certificates: []ctls.Certificate{mkCert(t, localSpec(func(s *certSpec) {
			s.notBefore, s.notAfter = time.Now().Add(-96*time.Hour), time.Now().Add(-24*time.Hour)
		}))}},
		"expires-in-10-days": {Certificates: []ctls.Certificate{mkCert(t, localSpec(func(s *certSpec) { s.notAfter = time.Now().Add(10 * 24 * time.Hour) }))}},
		"self-signed":        {Certificates: []ctls.Certificate{mkCert(t, localSpec(func(s *certSpec) { s.selfSign = true }))}},
		"hostname-mismatch":  {Certificates: []ctls.Certificate{mkCert(t, certSpec{dns: []string{"other.example.invalid"}})}},
		"weak-rsa-1024":      {Certificates: []ctls.Certificate{mkCert(t, localSpec(func(s *certSpec) { s.rsaBits = 1024 }))}},
		"sha1-signature":     {Certificates: []ctls.Certificate{mkCert(t, localSpec(func(s *certSpec) { s.sigAlg, s.selfSign = x509.SHA1WithRSA, true }))}},
		"legacy-tls10-tls11": legacy(good, ctls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, ctls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256),
		"weak-cipher-3des":   legacy(good, ctls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA),
	}

	run := func(addr string) map[string][]protocols.Result {
		return collect(t, tpls, "", protocols.Options{Timeout: 10 * time.Second}, addr)
	}
	matched := map[string]bool{}
	for name, cfg := range bad {
		cfg := cfg
		if cfg.MinVersion == 0 {
			cfg.MinVersion = ctls.VersionTLS12
		}
		addr := tlsServer(t, cfg)
		got := run(addr)
		n := 0
		for id, fs := range got {
			if len(fs) > 0 {
				matched[id] = true
				n++
			}
		}
		t.Logf("kötü sunucu %-20s -> %d şablon eşleşti", name, n)
	}
	reportUnmatched(t, "bad(tls)", tpls, matched)

	addr := tlsServer(t, &ctls.Config{Certificates: []ctls.Certificate{good}, MinVersion: ctls.VersionTLS12})
	for id, fs := range run(addr) {
		for _, f := range fs {
			t.Errorf("iyi TLS sunucusunda yanlış pozitif: %s @ %s | %s", id, f.Location, f.Evidence)
		}
	}
	t.Logf("kötü sunucularda %d/%d tls şablonu eşleşti", len(matched), len(tpls))
}
