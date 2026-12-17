package protocols

import (
	"errors"
	"testing"
)

// OZ-002
func TestOZ002_RegistryAndStub(t *testing.T) {
	Register(Stub{ProtoName: "zz-test"})
	defer Unregister("zz-test")
	p, ok := Get("zz-test")
	if !ok || p.Name() != "zz-test" {
		t.Fatal("kayıt bulunamadı")
	}
	if _, err := p.Compile(nil); !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("stub ErrNotImplemented dönmeli: %v", err)
	}
	if _, ok := Get("yok"); ok {
		t.Fatal("olmayan protokol")
	}
	found := false
	for _, n := range Names() {
		found = found || n == "zz-test"
	}
	if !found {
		t.Fatal("Names")
	}
	if (Input{}).RootOrDefault() != "/" || (Input{Root: "/x"}).RootOrDefault() != "/x" {
		t.Fatal("RootOrDefault")
	}
	defer func() {
		if recover() == nil {
			t.Fatal("yinelenen kayıt panic etmeli")
		}
	}()
	Register(Stub{ProtoName: "zz-test"})
}
