package osv

import "testing"

type vcase struct {
	a, b string
	want int
}

func runCases(t *testing.T, name string, f func(a, b string) (int, error), cases []vcase) {
	t.Helper()
	for _, c := range cases {
		got, err := f(c.a, c.b)
		if err != nil {
			t.Errorf("%s(%q,%q): hata %v", name, c.a, c.b, err)
			continue
		}
		if got != c.want {
			t.Errorf("%s(%q,%q) = %d, want %d", name, c.a, c.b, got, c.want)
		}
		// simetri
		rev, _ := f(c.b, c.a)
		if rev != -c.want {
			t.Errorf("%s(%q,%q) simetrik değil: %d", name, c.b, c.a, rev)
		}
	}
}

func TestOZ013_CompareSemver(t *testing.T) {
	runCases(t, "semver", CompareSemver, []vcase{
		{"1.0.0", "1.0.0", 0},
		{"v1.0.0", "1.0.0", 0},
		{"1.2.3", "1.2.4", -1},
		{"1.10.0", "1.9.0", 1},
		{"2.0.0", "1.99.99", 1},
		{"1.0.0-alpha", "1.0.0", -1},
		{"1.0.0-alpha", "1.0.0-alpha.1", -1},
		{"1.0.0-alpha.1", "1.0.0-alpha.beta", -1},
		{"1.0.0-alpha.beta", "1.0.0-beta", -1},
		{"1.0.0-beta.2", "1.0.0-beta.11", -1},
		{"1.0.0-beta.11", "1.0.0-rc.1", -1},
		{"1.0.0-rc.1", "1.0.0", -1},
		{"1.0.0+build1", "1.0.0+build2", 0},
		{"1.2", "1.2.0", 0},
		{"1", "1.0.0", 0},
		{"1.2.3.4", "1.2.3", 1},
		{"v0.0.0-20210101000000-abcdef123456", "v0.0.0-20220101000000-abcdef123456", -1},
		{"v2.0.0+incompatible", "v2.0.0", 0},
		{"0.1.0", "0.0.9", 1},
		{"99999999999999999999.0.0", "99999999999999999998.0.0", 1},
	})
	for _, bad := range []string{"", "abc", "1.x.0", "1..0", "1.0.0-"} {
		if _, err := CompareSemver(bad, "1.0.0"); err == nil {
			t.Errorf("%q için hata bekleniyordu", bad)
		}
	}
}

func TestOZ013_ComparePEP440(t *testing.T) {
	runCases(t, "pep440", ComparePEP440, []vcase{
		{"1.0", "1.0", 0},
		{"1.0", "1.0.0", 0},
		{"1.0.0", "1.0.1", -1},
		{"1.9", "1.10", -1},
		{"1!0.5", "2.0", 1},
		{"1.0a1", "1.0a2", -1},
		{"1.0a1", "1.0b1", -1},
		{"1.0b1", "1.0rc1", -1},
		{"1.0rc1", "1.0", -1},
		{"1.0", "1.0.post1", -1},
		{"1.0.post1", "1.1", -1},
		{"1.0.dev1", "1.0a1", -1},
		{"1.0a1.dev1", "1.0a1", -1},
		{"1.0.post1.dev1", "1.0.post1", -1},
		{"1.0.dev1", "1.0.dev2", -1},
		{"1.0c1", "1.0rc1", 0},
		{"1.0-alpha1", "1.0a1", 0},
		{"1.0-1", "1.0.post1", 0},
		{"1.0.preview2", "1.0rc2", 0},
		{"v1.0", "1.0", 0},
		{"1.0+local", "1.0", 1},
		{"1.0+abc", "1.0+1", -1},
		{"1.0+1.2", "1.0+1.10", -1},
		{"1.0+ubuntu1", "1.0+ubuntu2", -1},
		{"2.0.0rc1", "2.0.0.dev9", 1},
		{"0.9.9", "0.10", -1},
		{"1.0.0.0.0", "1", 0},
	})
	for _, bad := range []string{"", "abc", "1.0xyz", "1.0.q1"} {
		if _, err := ComparePEP440(bad, "1.0"); err == nil {
			t.Errorf("%q için hata bekleniyordu", bad)
		}
	}
}

func TestOZ013_CompareGem(t *testing.T) {
	runCases(t, "gem", CompareGem, []vcase{
		{"1.0.0", "1.0.0", 0},
		{"1.0", "1.0.0", 0},
		{"1.0.1", "1.0.2", -1},
		{"1.9", "1.10", -1},
		{"1.0.a", "1.0", -1},
		{"1.0.0.pre", "1.0.0", -1},
		{"1.0.0.pre1", "1.0.0.pre2", -1},
		{"1.0.0.a", "1.0.0.b", -1},
		{"1.0.0.rc1", "1.0.0.beta1", 1},
		{"1.0.0-beta", "1.0.0.pre.beta", 0},
		{"6.0.3.1", "6.0.3", 1},
		{"2.0.0.rc1", "2.0.0", -1},
		{"1.0.0.a", "0.9.9", 1},
	})
	if _, err := CompareGem("", "1"); err == nil {
		t.Error("boş sürüm için hata bekleniyordu")
	}
	if _, err := CompareGem("1.0_x", "1"); err == nil {
		t.Error("geçersiz karakter için hata bekleniyordu")
	}
}

func TestOZ013_CompareComposer(t *testing.T) {
	runCases(t, "composer", CompareComposer, []vcase{
		{"1.0.0", "1.0.0", 0},
		{"v1.0.0", "1.0.0", 0},
		{"1.0", "1.0.0.0", 0},
		{"1.2.3", "1.2.10", -1},
		{"1.0.0-dev", "1.0.0-alpha1", -1},
		{"1.0.0-alpha1", "1.0.0-beta1", -1},
		{"1.0.0-beta1", "1.0.0-beta2", -1},
		{"1.0.0-beta2", "1.0.0-RC1", -1},
		{"1.0.0-RC1", "1.0.0", -1},
		{"1.0.0", "1.0.0-patch1", -1},
		{"1.0.0-patch1", "1.0.1", -1},
		{"1.0.0-a1", "1.0.0-alpha1", 0},
		{"1.0.0-p1", "1.0.0-pl1", 0},
		{"2.0.0.0", "2.0.0", 0},
	})
	if _, err := CompareComposer("dev-master", "1.0.0"); err == nil {
		t.Error("dev-master için hata bekleniyordu")
	}
}

func TestOZ013_CompareDispatch(t *testing.T) {
	cases := []struct {
		eco, rt, a, b string
		want          int
	}{
		{"PyPI", "ECOSYSTEM", "1.0a1", "1.0", -1},
		{"PyPI", "", "1.0.post1", "1.0", 1},
		{"RubyGems", "ECOSYSTEM", "1.0.a", "1.0", -1},
		{"Packagist", "ECOSYSTEM", "1.0.0-patch1", "1.0.0", 1},
		{"npm", "SEMVER", "1.0.0-rc.1", "1.0.0", -1},
		{"Go", "ECOSYSTEM", "v1.2.3", "1.2.3", 0},
		{"crates.io", "SEMVER", "0.1.43", "0.1.5", 1},
		{"PyPI", "SEMVER", "1.10.0", "1.9.0", 1},
	}
	for _, c := range cases {
		got, err := Compare(c.eco, c.rt, c.a, c.b)
		if err != nil || got != c.want {
			t.Errorf("%s/%s %q vs %q = %d,%v want %d", c.eco, c.rt, c.a, c.b, got, err, c.want)
		}
	}
}

// OZ-013: Go toolchain sürüm adları semver'e çevrilir.
func TestOZ013_GoToolchainVersions(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want int
	}{
		{"go1.21rc2", "go1.21", -1},
		{"go1.21rc2", "go1.21rc3", -1},
		{"go1.21", "go1.21.0", 0},
		{"go1.22.0", "1.21.9", 1},
		{"go1.21rc2", "1.21.0-0", 1},
		{"go1.21beta1", "go1.21rc1", -1},
	} {
		got, err := CompareSemver(tc.a, tc.b)
		if err != nil || got != tc.want {
			t.Errorf("%s vs %s: got %d err %v want %d", tc.a, tc.b, got, err, tc.want)
		}
	}
	if _, err := CompareSemver("gonope", "1.0.0"); err == nil {
		t.Error("geçersiz sürüm hata vermeli")
	}
}
