package notify

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/atg06/nobetci/internal/protocols"
	"github.com/atg06/nobetci/internal/template"
)

func sampleEvent() Event {
	return Event{
		Host: "srv1", Time: time.Unix(1700000000, 0), Round: 3,
		New:      []protocols.Result{{TemplateID: "ssh-root", Severity: template.SeverityHigh, Name: "SSH root", Target: "localhost", Location: "/etc/ssh/sshd_config:3", Evidence: strings.Repeat("A", 500)}},
		Resolved: []protocols.Result{{TemplateID: "old", Severity: template.SeverityLow, Name: "Eski", Target: "localhost"}},
	}
}

func fastSleep(context.Context, time.Duration) error { return nil }

func TestOZ016_WebhookFormats(t *testing.T) {
	var got []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("yöntem/başlık hatalı: %s %s", r.Method, r.Header.Get("Content-Type"))
		}
		got, _ = io.ReadAll(r.Body)
	}))
	defer srv.Close()

	for _, format := range []string{"json", "slack", "discord"} {
		n, err := New(srv.URL, format)
		if err != nil {
			t.Fatal(err)
		}
		if err := n.Send(context.Background(), sampleEvent()); err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		var m map[string]any
		if err := json.Unmarshal(got, &m); err != nil {
			t.Fatalf("%s: geçersiz JSON: %v", format, err)
		}
		switch format {
		case "json":
			if m["event"] != "nobetci.watch" || len(m["new"].([]any)) != 1 {
				t.Errorf("json biçimi: %v", m)
			}
			ev := m["new"].([]any)[0].(map[string]any)["evidence"].(string)
			if len([]rune(ev)) > MaxEvidence {
				t.Errorf("kanıt kırpılmadı: %d", len([]rune(ev)))
			}
		case "slack":
			if m["text"] == nil || m["blocks"] == nil {
				t.Errorf("slack text+blocks gerekir: %v", m)
			}
		case "discord":
			if m["content"] == nil || len(m["embeds"].([]any)) != 2 {
				t.Errorf("discord content+embeds gerekir: %v", m)
			}
		}
	}
}

func TestOZ016_RetryBackoffAndNoURLLeak(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&calls, 1) < 3 {
			w.WriteHeader(500)
			return
		}
		w.WriteHeader(204)
	}))
	var sleeps []time.Duration
	n, _ := New(srv.URL+"/hooks/SECRETTOKEN", "json")
	n.Sleep = func(_ context.Context, d time.Duration) error { sleeps = append(sleeps, d); return nil }
	n.Backoff = time.Second
	if err := n.Send(context.Background(), sampleEvent()); err != nil {
		t.Fatal(err)
	}
	if calls != 3 || len(sleeps) != 2 || sleeps[0] != time.Second || sleeps[1] != 2*time.Second {
		t.Errorf("deneme=%d bekleme=%v", calls, sleeps)
	}

	// 4xx yeniden denenmez; 5xx hep başarısızsa 3 deneme; hata URL/token içermez
	atomic.StoreInt32(&calls, 0)
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { atomic.AddInt32(&calls, 1); w.WriteHeader(404) }))
	n2, _ := New(srv2.URL+"/SECRETTOKEN", "json")
	n2.Sleep = fastSleep
	err := n2.Send(context.Background(), sampleEvent())
	if err == nil || calls != 1 {
		t.Errorf("404: err=%v calls=%d", err, calls)
	}
	srv2.Close()
	srv.Close()
	// kapalı sunucu: ağ hatası, 3 deneme, URL sızmaz
	n3, _ := New(srv2.URL+"/SECRETTOKEN", "json")
	n3.Sleep = fastSleep
	err = n3.Send(context.Background(), sampleEvent())
	if err == nil {
		t.Fatal("ağ hatası beklenir")
	}
	if strings.Contains(err.Error(), "SECRETTOKEN") || strings.Contains(err.Error(), "127.0.0.1") {
		t.Errorf("hata URL sızdırıyor: %v", err)
	}
}

func TestOZ016_NewValidatesAndTimeout(t *testing.T) {
	for _, bad := range []string{"", "ftp://x/y", "not a url", "http://"} {
		if _, err := New(bad, "json"); err == nil {
			t.Errorf("%q reddedilmeli", bad)
		} else if bad != "" && strings.Contains(err.Error(), bad) {
			t.Errorf("hata URL'yi yankılıyor: %v", err)
		}
	}
	if _, err := New("http://x", "teams"); err == nil {
		t.Error("bilinmeyen biçim reddedilmeli")
	}
	if (&Notifier{}).Client != nil || DefaultTimeout != 10*time.Second || DefaultAttempts != 3 {
		t.Error("varsayılanlar: 10 sn / 3 deneme")
	}
}

func hostileEvent() Event {
	return Event{
		Host: "h@everyone", Time: time.Unix(1700000000, 0), Round: 1,
		New: []protocols.Result{{TemplateID: "t1", Severity: template.SeverityHigh, Name: "<!channel> & @here", Target: "x",
			Location: "<http://evil|tıkla>", Evidence: "@everyone <@12345> @here <b>&"}},
	}
}

// OZ-016: webhook URL'si https olmalı; http yalnız loopback.
func TestOZ016_RequiresHTTPSExceptLoopback(t *testing.T) {
	for _, bad := range []string{"http://example.com/hook", "http://10.0.0.5/h", "http://localhost.evil.com/h"} {
		if _, err := New(bad, "json"); err == nil {
			t.Errorf("%q reddedilmeli", bad)
		}
	}
	for _, ok := range []string{"https://hooks.example.com/x", "http://127.0.0.1:9/x", "http://localhost:9/x", "http://[::1]:9/x"} {
		if _, err := New(ok, "json"); err != nil {
			t.Errorf("%q kabul edilmeli: %v", ok, err)
		}
	}
}

// OZ-016: POST yönlendirmesi takip edilmez.
func TestOZ016_NoRedirectFollow(t *testing.T) {
	var hits int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { atomic.AddInt32(&hits, 1) }))
	defer target.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	n, _ := New(srv.URL, "json")
	n.Sleep = fastSleep
	n.Client = srv.Client()
	if err := n.Send(context.Background(), sampleEvent()); err == nil {
		t.Error("307 hata sayılmalı")
	}
	if atomic.LoadInt32(&hits) != 0 {
		t.Fatal("yönlendirme takip edildi")
	}
}

// OZ-016: Slack/Discord kaçışları.
func TestOZ016_Escaping(t *testing.T) {
	sn, _ := New("https://hooks.slack.com/x", "slack")
	b, _ := sn.Payload(hostileEvent())
	var sp map[string]any
	json.Unmarshal(b, &sp)
	txt := fmt.Sprint(sp["blocks"])
	for _, bad := range []string{"<!channel>", "<http://evil", "<b>"} {
		if strings.Contains(txt, bad) {
			t.Errorf("slack kaçışsız: %q", bad)
		}
	}
	if !strings.Contains(txt, "&lt;!channel&gt; &amp; @here") && !strings.Contains(txt, "&lt;!channel&gt;") {
		t.Errorf("slack kaçışı yok: %s", txt)
	}

	dn, _ := New("https://discord.com/api/webhooks/x", "discord")
	b, _ = dn.Payload(hostileEvent())
	s := string(b)
	var dp map[string]any
	json.Unmarshal(b, &dp)
	flat := fmt.Sprint(dp["embeds"], dp["content"])
	for _, bad := range []string{"@everyone", "@here", "<@"} {
		if strings.Contains(flat, bad) {
			t.Errorf("discord etkisizleşmedi: %q", bad)
		}
	}
	if !strings.Contains(s, `"allowed_mentions":{"parse":[]}`) {
		t.Errorf("allowed_mentions yok: %s", s)
	}
}
