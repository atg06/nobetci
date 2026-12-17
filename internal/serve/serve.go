// Package serve yerel, salt-okunur Nöbetçi panelini sunar. OZ-019 / K-019
//
// Güvenlik modeli: yalnız loopback adresine bağlanır; başlangıçta üretilen rastgele belirteç
// HttpOnly+SameSite=Strict çereze çevrilir; Host başlığı denetlenir (DNS rebinding); sıkı CSP.
// Hiçbir uç nokta tarama başlatmaz, dosya yazmaz ya da silmez. Dosyalara yalnız dizin
// listesinden çıkan tanımlayıcıyla erişilir (istemci yolu hiçbir zaman dosya yoluna katılmaz).
package serve

import (
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"strconv"
	"strings"
)

//go:embed web
var webFS embed.FS

// WebFS gömülü arayüz varlıklarının kökünü (web/) döndürür.
func WebFS() fs.FS {
	sub, err := fs.Sub(webFS, "web")
	if err != nil {
		panic(err)
	}
	return sub
}

// CookieName oturum çerezinin adıdır.
const CookieName = "nobetci_session"

// Config panel yapılandırmasıdır.
type Config struct {
	StateDir   string // <state-dir>/runs/*.json (watch)
	ReportsDir string // ek *.json tarama raporları (ops.)
	Port       int    // Host başlığı denetimi için dinlenen port
	Token      string // boşsa NewServer üretir
}

// Server HTTP işleyicisidir.
type Server struct {
	cfg   Config
	token string
	store *store
	mux   *http.ServeMux
}

// NewToken 256 bit rastgele belirteç üretir.
func NewToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// NewServer sunucuyu kurar.
func NewServer(cfg Config) (*Server, error) {
	if cfg.Token == "" {
		t, err := NewToken()
		if err != nil {
			return nil, err
		}
		cfg.Token = t
	}
	if len(cfg.Token) < 16 {
		return nil, errors.New("serve: belirteç çok kısa")
	}
	s := &Server{cfg: cfg, token: cfg.Token, store: newStore(cfg.StateDir, cfg.ReportsDir), mux: http.NewServeMux()}
	s.routes()
	return s, nil
}

// Token oturum belirtecini döndürür.
func (s *Server) Token() string { return s.token }

// ValidateAddr adresin loopback olduğunu doğrular (K-019): 127.0.0.0/8, ::1, localhost.
// Joker (0.0.0.0, ::), boş host ve diğer her şey reddedilir. Port'u döndürür.
func ValidateAddr(addr string) (int, error) {
	host, ps, err := net.SplitHostPort(addr)
	if err != nil {
		return 0, fmt.Errorf("geçersiz adres %q (host:port bekleniyor): %w", addr, err)
	}
	port, err := strconv.Atoi(ps)
	if err != nil || port < 0 || port > 65535 {
		return 0, fmt.Errorf("geçersiz port %q", ps)
	}
	if strings.EqualFold(host, "localhost") {
		return port, nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return 0, fmt.Errorf("adres %q loopback değil: panel yalnız 127.0.0.1/::1/localhost'a bağlanır (K-019)", addr)
	}
	return port, nil
}

// hostAllowed Host başlığı yalnız loopback adı + beklenen port ise true (DNS rebinding koruması).
func (s *Server) hostAllowed(h string) bool {
	host, ps, err := net.SplitHostPort(h)
	if err != nil {
		return false
	}
	if p, err := strconv.Atoi(ps); err != nil || p != s.cfg.Port {
		return false
	}
	switch strings.ToLower(host) {
	case "127.0.0.1", "localhost", "::1":
		return true
	}
	return false
}

func (s *Server) tokenOK(v string) bool {
	return len(v) == len(s.token) && subtle.ConstantTimeCompare([]byte(v), []byte(s.token)) == 1
}

const csp = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
	"connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

func secHeaders(h http.Header) {
	h.Set("Content-Security-Policy", csp)
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cache-Control", "no-store")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
}

// ServeHTTP: başlıklar -> Host denetimi -> yalnız GET/HEAD -> kimlik doğrulama -> yönlendirme.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	secHeaders(w.Header())
	if !s.hostAllowed(r.Host) {
		http.Error(w, "403 yasak: geçersiz Host", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "405 yalnız okuma", http.StatusMethodNotAllowed)
		return
	}
	// Belirteç yalnız kök adreste URL ile kabul edilir; çereze çevrilip URL temizlenir.
	if r.URL.Path == "/" && r.URL.Query().Has("token") {
		if !s.tokenOK(r.URL.Query().Get("token")) {
			http.Error(w, "401 yetkisiz", http.StatusUnauthorized)
			return
		}
		http.SetCookie(w, &http.Cookie{
			Name: CookieName, Value: s.token, Path: "/",
			HttpOnly: true, SameSite: http.SameSiteStrictMode,
		})
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	c, err := r.Cookie(CookieName)
	if err != nil || !s.tokenOK(c.Value) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		http.Error(w, "401 yetkisiz: terminalde yazılan belirteçli adresi açın", http.StatusUnauthorized)
		return
	}
	s.mux.ServeHTTP(w, r)
}

func (s *Server) routes() {
	s.mux.Handle("/", http.FileServerFS(WebFS()))
	s.mux.HandleFunc("/api/runs", s.apiRuns)
	s.mux.HandleFunc("/api/runs/{id}", s.apiRun)
	s.mux.HandleFunc("/api/trend", s.apiTrend)
	s.mux.HandleFunc("/api/compliance/{id}", s.apiCompliance)
	s.mux.HandleFunc("/api/diff", s.apiDiff)
}
