// Package notify nöbet modu bildirimlerini webhook'a (Slack, Discord, genel JSON) gönderir. OZ-016
//
// Webhook URL'si token içerebilir: hata iletilerine ve loglara asla yazılmaz.
package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/atg06/nobetci/internal/protocols"
)

// Biçimler.
const (
	FormatJSON    = "json"
	FormatSlack   = "slack"
	FormatDiscord = "discord"
)

// Varsayılanlar.
const (
	DefaultTimeout  = 10 * time.Second
	DefaultAttempts = 3
	DefaultBackoff  = time.Second
	MaxEvidence     = 200
	maxListed       = 10
)

// Event tek bir nöbet turunun bildirimidir.
type Event struct {
	Host     string
	Time     time.Time
	Round    int
	New      []protocols.Result
	Resolved []protocols.Result
}

// Notifier webhook göndericisidir.
type Notifier struct {
	URL      string
	Format   string
	Client   *http.Client                               // nil: 10 sn zaman aşımlı varsayılan
	Attempts int                                        // <=0: 3
	Backoff  time.Duration                              // ilk bekleme; her denemede ikiye katlanır (<=0: 1 sn)
	Sleep    func(context.Context, time.Duration) error // testler için; nil: gerçek bekleme
}

// New doğrular ve Notifier üretir.
func New(rawURL, format string) (*Notifier, error) {
	if format == "" {
		format = FormatJSON
	}
	switch format {
	case FormatJSON, FormatSlack, FormatDiscord:
	default:
		return nil, fmt.Errorf("bilinmeyen webhook biçimi %q (slack|discord|json)", format)
	}
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return nil, errors.New("geçersiz webhook URL'si (https olmalı)") // URL'yi yankılama
	}
	if u.Scheme == "http" && !isLoopback(u.Hostname()) {
		return nil, errors.New("webhook URL'si https olmalı (http yalnız loopback hedeflerde)")
	}
	return &Notifier{URL: rawURL, Format: format}, nil
}

func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// TruncateEvidence kanıtı 200 karaktere (rune) kırpar.
func TruncateEvidence(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	r := []rune(s)
	if len(r) <= MaxEvidence {
		return s
	}
	return string(r[:MaxEvidence-1]) + "…"
}

// Payload biçime göre gövdeyi üretir.
func (n *Notifier) Payload(ev Event) ([]byte, error) {
	switch n.Format {
	case FormatSlack:
		return json.Marshal(slackPayload(ev))
	case FormatDiscord:
		return json.Marshal(discordPayload(ev))
	default:
		return json.Marshal(jsonPayload(ev))
	}
}

// Send olayı gönderir: 10 sn zaman aşımı, 3 deneme, üstel geri çekilme.
// 5xx, 429 ve ağ hataları yeniden denenir; diğer 4xx denenmez.
func (n *Notifier) Send(ctx context.Context, ev Event) error {
	body, err := n.Payload(ev)
	if err != nil {
		return err
	}
	client := n.Client
	if client == nil {
		client = &http.Client{Timeout: DefaultTimeout}
	}
	// POST yönlendirmeleri takip edilmez (token/gövde başka adrese gitmesin).
	cc := *client
	cc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	client = &cc
	attempts := n.Attempts
	if attempts <= 0 {
		attempts = DefaultAttempts
	}
	backoff := n.Backoff
	if backoff <= 0 {
		backoff = DefaultBackoff
	}
	sleep := n.Sleep
	if sleep == nil {
		sleep = func(ctx context.Context, d time.Duration) error {
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-t.C:
				return nil
			}
		}
	}
	var last error
	for i := 0; i < attempts; i++ {
		if i > 0 {
			if err := sleep(ctx, backoff<<(i-1)); err != nil {
				return err
			}
		}
		retry, err := n.post(ctx, client, body)
		if err == nil {
			return nil
		}
		last = err
		if !retry {
			break
		}
	}
	return fmt.Errorf("webhook gönderilemedi: %w", last)
}

func (n *Notifier) post(ctx context.Context, c *http.Client, body []byte) (retry bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.URL, bytes.NewReader(body))
	if err != nil {
		return false, errors.New("istek kurulamadı")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "nobetci-watch")
	resp, err := c.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		// hata metni URL/adres içerebilir: yalnız genel bir sınıf döndür
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return true, errors.New("ağ hatası: zaman aşımı")
		}
		return true, errors.New("ağ hatası: bağlantı kurulamadı")
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return false, nil
	}
	retry = resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests
	return retry, fmt.Errorf("HTTP %d", resp.StatusCode)
}

// ---- biçimler ----

type jsonFinding struct {
	TemplateID string `json:"template_id"`
	Severity   string `json:"severity"`
	Name       string `json:"name"`
	Target     string `json:"target"`
	Location   string `json:"location,omitempty"`
	Evidence   string `json:"evidence,omitempty"`
}

func toJSONFindings(rs []protocols.Result) []jsonFinding {
	out := make([]jsonFinding, 0, len(rs))
	for _, r := range rs {
		out = append(out, jsonFinding{r.TemplateID, r.Severity.String(), r.Name, r.Target, r.Location, TruncateEvidence(r.Evidence)})
	}
	return out
}

func jsonPayload(ev Event) map[string]any {
	return map[string]any{
		"event":    "nobetci.watch",
		"time":     ev.Time.UTC().Format(time.RFC3339),
		"host":     ev.Host,
		"round":    ev.Round,
		"counts":   map[string]int{"new": len(ev.New), "resolved": len(ev.Resolved)},
		"new":      toJSONFindings(ev.New),
		"resolved": toJSONFindings(ev.Resolved),
	}
}

func title(ev Event, esc func(string) string) string {
	return fmt.Sprintf("Nöbetçi: %s — %d yeni, %d çözüldü", esc(ev.Host), len(ev.New), len(ev.Resolved))
}

// escSlack Slack mrkdwn için taranan içeriği etkisizleştirir.
func escSlack(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

// escDiscord @everyone/@here/<@ etkisini sıfır genişlikli boşlukla kırar.
func escDiscord(s string) string {
	return strings.NewReplacer("<@", "<\u200b@", "@", "@\u200b").Replace(s)
}

func noEsc(s string) string { return s }

func line(r protocols.Result, esc func(string) string) string {
	s := fmt.Sprintf("[%s] %s", strings.ToUpper(r.Severity.String()), esc(r.TemplateID))
	if r.Name != "" {
		s += " " + esc(r.Name)
	}
	if r.Location != "" {
		s += " — " + esc(r.Location)
	} else if r.Target != "" {
		s += " — " + esc(r.Target)
	}
	if e := TruncateEvidence(r.Evidence); e != "" {
		s += " (" + esc(e) + ")"
	}
	return s
}

func lines(rs []protocols.Result, esc func(string) string) string {
	var b strings.Builder
	for i, r := range rs {
		if i == maxListed {
			fmt.Fprintf(&b, "… ve %d bulgu daha", len(rs)-maxListed)
			break
		}
		b.WriteString("• " + line(r, esc) + "\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

func slackPayload(ev Event) map[string]any {
	blocks := []map[string]any{
		{"type": "header", "text": map[string]any{"type": "plain_text", "text": title(ev, noEsc)}},
	}
	section := func(head string, rs []protocols.Result) {
		if len(rs) == 0 {
			return
		}
		blocks = append(blocks, map[string]any{"type": "section", "text": map[string]any{"type": "mrkdwn", "text": "*" + head + "*\n" + clip(lines(rs, escSlack), 2900)}})
	}
	section("Yeni bulgular", ev.New)
	section("Çözülen bulgular", ev.Resolved)
	return map[string]any{"text": title(ev, escSlack), "blocks": blocks}
}

func discordPayload(ev Event) map[string]any {
	var embeds []map[string]any
	add := func(head string, color int, rs []protocols.Result) {
		if len(rs) == 0 {
			return
		}
		embeds = append(embeds, map[string]any{"title": head, "description": clip(lines(rs, escDiscord), 4000), "color": color})
	}
	add("Yeni bulgular", 0xE74C3C, ev.New)
	add("Çözülen bulgular", 0x2ECC71, ev.Resolved)
	return map[string]any{"content": title(ev, escDiscord), "embeds": embeds, "allowed_mentions": map[string]any{"parse": []string{}}}
}

func clip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}
