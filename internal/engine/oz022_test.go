package engine

import (
	"context"
	"sync"
	"runtime"
	"testing"

	"github.com/atg06/nobetci/internal/protocols"
	"github.com/atg06/nobetci/internal/template"
)

// OZ-022 / K-040: yerel bulgu konumu köke göreli olur.
func TestOZ022_RelativeLocation(t *testing.T) {
	cases := []struct{ root, loc, want string }{
		{"/srv/app", "/srv/app/sub/a.txt:3", "sub/a.txt:3"},
		{"/srv/app/", "/srv/app/Dockerfile", "Dockerfile"},
		{"/", "/etc/ssh/sshd_config:12", "etc/ssh/sshd_config:12"},
		{"/srv/app", "/srv/application/x", "/srv/application/x"}, // önek ama dizin sınırı değil
		{"/srv/app", "./x.txt:2", "x.txt:2"},
		{"/srv/app", "rel/y.yaml#1", "rel/y.yaml#1"},
		{"/srv/app", `HKLM\Software\X\Y`, `HKLM\Software\X\Y`},
		{"/srv/app", "", ""},
	}
	for _, c := range cases {
		if got := RelativeLocation(c.root, c.loc); got != c.want {
			t.Errorf("RelativeLocation(%q,%q)=%q, beklenen %q", c.root, c.loc, got, c.want)
		}
	}
}

type absProto struct{ name string }

func (p absProto) Name() string               { return p.name }
func (p absProto) TargetKind() protocols.Kind { return protocols.KindLocal }
func (p absProto) Compile([]byte) (protocols.Request, error) {
	return absReq{}, nil
}

type absReq struct{}

func (absReq) Execute(_ context.Context, in protocols.Input, emit func(protocols.Result)) error {
	emit(protocols.Result{Location: in.Root + "/sub/a.txt:3", Evidence: "e"})
	return nil
}

func TestOZ022_EngineNormalizesLocalLocationAndSetsRoot(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows: Meta root yolu / ile normalize edilir, test yerel ayiracla karsilastirir")
	}
	protocols.Register(absProto{"abspr"})
	defer protocols.Unregister("abspr")
	tp, errs := template.Parse([]byte("id: abs-one\ninfo:\n  name: a\n  severity: low\nabspr:\n  - x: 1\n"), "abs.yaml")
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	root := t.TempDir()
	out, err := (&Engine{Root: root}).Collect(context.Background(), []*template.Template{tp}, []string{protocols.LocalTarget})
	if err != nil || len(out.Findings) != 1 {
		t.Fatal(err, out)
	}
	f := out.Findings[0]
	if f.Location != "sub/a.txt:3" {
		t.Fatalf("konum göreli olmalı: %q", f.Location)
	}
	if f.Meta["root"] == "" || !(f.Meta["root"] == root || f.Meta["root"][1:] == root[1:]) {
		t.Fatalf("Meta[root]=%q, beklenen %q", f.Meta["root"], root)
	}
}

// tls protokolünü sayan sahte protokol (ağ türü).
var (
	tlsMu    sync.Mutex
	tlsCalls []string
)

type fakeTLS struct{}

func (fakeTLS) Name() string               { return "tls" }
func (fakeTLS) TargetKind() protocols.Kind { return protocols.KindNetwork }
func (fakeTLS) Compile([]byte) (protocols.Request, error) {
	return tlsReq{}, nil
}

type tlsReq struct{}

func (tlsReq) Execute(_ context.Context, in protocols.Input, emit func(protocols.Result)) error {
	tlsMu.Lock()
	tlsCalls = append(tlsCalls, in.Target)
	tlsMu.Unlock()
	return nil
}

// OZ-022: hedef şeması http:// ise tls şablonu için iş oluşturulmaz.
func TestOZ022_TLSSkippedForPlainHTTPTarget(t *testing.T) {
	protocols.Register(fakeTLS{})
	defer protocols.Unregister("tls")
	tp, errs := template.Parse([]byte("id: tls-one\ninfo:\n  name: t\n  severity: low\ntls:\n  - x: 1\n"), "tls.yaml")
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	tlsCalls = nil
	out, err := (&Engine{}).Collect(context.Background(), []*template.Template{tp},
		[]string{"http://a.test", "HTTP://b.test", "https://c.test", "d.test:443"})
	if err != nil {
		t.Fatal(err, out.Errors)
	}
	tlsMu.Lock()
	defer tlsMu.Unlock()
	if len(tlsCalls) != 2 {
		t.Fatalf("yalnız https:// ve çıplak host çalışmalı: %v", tlsCalls)
	}
	for _, c := range tlsCalls {
		if c == "http://a.test" || c == "HTTP://b.test" {
			t.Fatalf("http:// hedefi atlanmalıydı: %v", tlsCalls)
		}
	}
}
