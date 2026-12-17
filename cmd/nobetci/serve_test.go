package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuf) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

func TestOZ019_CLIRejectsNonLoopback(t *testing.T) {
	for _, a := range []string{"0.0.0.0:7878", ":7878", "[::]:7878", "192.168.1.5:7878", "example.com:80", "7878"} {
		var o, e bytes.Buffer
		code := serveRun(context.Background(), []string{"--state-dir", t.TempDir(), "--addr", a}, &o, &e)
		if code != exitError {
			t.Errorf("--addr %s: çıkış %d", a, code)
		}
		if strings.Contains(o.String(), "token=") {
			t.Errorf("--addr %s: reddedilen adreste belirteç yazıldı", a)
		}
		if a != "7878" && !strings.Contains(e.String(), "loopback") {
			t.Errorf("--addr %s: hata metni: %q", a, e.String())
		}
	}
}

func TestOZ019_CLIServeEndToEnd(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	out, errb := &lockedBuf{}, &lockedBuf{}
	done := make(chan int, 1)
	go func() {
		done <- serveRun(ctx, []string{"--state-dir", t.TempDir(), "--addr", "127.0.0.1:0"}, out, errb)
	}()

	re := regexp.MustCompile(`http://127\.0\.0\.1:(\d+)/\?token=([0-9a-f]{64})`)
	var m []string
	for i := 0; i < 100 && m == nil; i++ {
		m = re.FindStringSubmatch(out.String())
		time.Sleep(20 * time.Millisecond)
	}
	if m == nil {
		cancel()
		t.Fatalf("URL yazılmadı: %q %q", out.String(), errb.String())
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Timeout: 5 * time.Second}
	base := "http://127.0.0.1:" + m[1]

	resp, err := client.Get(base + "/api/runs")
	if err != nil || resp.StatusCode != 401 {
		t.Fatalf("belirteçsiz: %v %v", err, resp)
	}
	resp.Body.Close()

	resp, err = client.Get(base + "/?token=" + m[2])
	if err != nil || resp.StatusCode != http.StatusSeeOther || len(resp.Cookies()) != 1 {
		t.Fatalf("çerez yönlendirmesi: %v %v", err, resp)
	}
	ck := resp.Cookies()[0]
	resp.Body.Close()

	rq, _ := http.NewRequest("GET", base+"/api/runs", nil)
	rq.AddCookie(ck)
	resp, err = client.Do(rq)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("API: %v %v", err, resp)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(b), `"runs":[]`) {
		t.Errorf("gövde: %s", b)
	}

	rq, _ = http.NewRequest("GET", base+"/api/runs", nil)
	rq.AddCookie(ck)
	rq.Host = "evil.example:" + m[1]
	resp, err = client.Do(rq)
	if err != nil || resp.StatusCode != 403 {
		t.Fatalf("yanlış Host: %v %v", err, resp)
	}
	resp.Body.Close()

	cancel()
	select {
	case code := <-done:
		if code != exitOK {
			t.Errorf("çıkış %d: %s", code, errb.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("kapanmadı")
	}
}
