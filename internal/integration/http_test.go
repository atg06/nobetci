package integration

import (
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/atg06/nobetci/internal/protocols"
)

// badWebA: başlıkları eksik, sürüm sızdıran, çerezleri korumasız, dizin listeleyen ve
// hassas yolları açan sahte sunucu.
func badWebA() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		h := w.Header()
		h.Set("Server", "Apache/2.4.41 (Ubuntu)")
		h.Set("X-Powered-By", "PHP/7.4.3")
		h.Set("X-AspNet-Version", "4.0.30319")
		h.Set("Access-Control-Allow-Origin", "*")
		h.Add("Set-Cookie", "sid=fakesession123")
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><head><title>Index of /</title></head><body><h1>Index of /</h1></body></html>"))
	})
	mux.HandleFunc("/.git/HEAD", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ref: refs/heads/main\n"))
	})
	mux.HandleFunc("/.env", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("APP_ENV=production\nDB_PASSWORD=fake-not-a-real-password\n"))
	})
	mux.HandleFunc("/server-status", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html><head><title>Apache Status</title></head><body><h1>Apache Server Status for localhost</h1></body></html>"))
	})
	mux.HandleFunc("/phpinfo.php", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html><head><title>phpinfo()</title></head><body>PHP Version 7.4.3</body></html>"))
	})
	return mux
}

// badWebB: başlıklar var ama zayıf değerlerle.
func badWebB() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		h := w.Header()
		h.Set("Strict-Transport-Security", "max-age=300")
		h.Set("Content-Security-Policy", "default-src 'self' 'unsafe-inline'")
		h.Set("X-Frame-Options", "ALLOWALL")
		h.Set("Referrer-Policy", "unsafe-url")
		_, _ = w.Write([]byte("<html>weak</html>"))
	})
}

// goodWeb: tüm başlıkları doğru, çerezleri korumalı, hassas yolları kapalı sunucu.
func goodWeb() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			h := w.Header()
			h.Set("Server", "nginx")
			h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
			h.Set("Content-Security-Policy", "default-src 'self'; object-src 'none'; frame-ancestors 'none'")
			h.Set("X-Content-Type-Options", "nosniff")
			h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
			h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
			h.Add("Set-Cookie", "sid=fakesession123; Path=/; Secure; HttpOnly; SameSite=Lax")
			_, _ = w.Write([]byte("<html><body>welcome</body></html>"))
		case "/.well-known/security.txt":
			_, _ = w.Write([]byte("Contact: mailto:security@example.invalid\nExpires: 2030-01-01T00:00:00Z\n"))
		default:
			http.NotFound(w, r)
		}
	})
}

// OZ-011: http şablonları kötü sunucularda (birleşim) eşleşir, iyi sunucuda eşleşmez.
func TestOZ011_HTTPBadAndGood(t *testing.T) {
	tpls := withProtocols(loadTemplates(t), "http")
	if len(tpls) < 10 {
		t.Fatalf("beklenenden az http şablonu: %d", len(tpls))
	}
	run := func(h http.Handler) map[string][]protocols.Result {
		srv := httptest.NewUnstartedServer(h)
		srv.Config.ErrorLog = log.New(io.Discard, "", 0)
		srv.StartTLS()
		defer srv.Close()
		opts := protocols.Options{Timeout: 10 * time.Second, HTTPClient: srv.Client()}
		return collect(t, tpls, "", opts, srv.URL)
	}
	matched := map[string]bool{}
	for _, h := range []http.Handler{badWebA(), badWebB()} {
		for id, fs := range run(h) {
			if len(fs) > 0 {
				matched[id] = true
			}
		}
	}
	reportUnmatched(t, "bad(http)", tpls, matched)
	for id, fs := range run(goodWeb()) {
		for _, f := range fs {
			t.Errorf("iyi sunucuda yanlış pozitif: %s @ %s | %s", id, f.Location, f.Evidence)
		}
	}
	t.Logf("kötü sunucularda %d/%d http şablonu eşleşti", len(matched), len(tpls))
}
