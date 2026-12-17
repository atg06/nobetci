package match

import (
	"reflect"
	"testing"

	"github.com/goccy/go-yaml"
)

func bp(b bool) *bool { return &b }

var k8s = map[string]any{
	"apiVersion": "v1",
	"kind":       "Pod",
	"spec": map[string]any{
		"hostNetwork": true,
		"replicas":    uint64(3),
		"containers": []any{
			map[string]any{"name": "a", "image": "nginx:latest", "securityContext": map[string]any{"privileged": true}},
			map[string]any{"name": "b", "image": "redis:7"},
		},
	},
	"a.b": "dotted",
}

func data() MatchData {
	return MatchData{
		Body:       "Hello World\nServer: Nginx\nversion=1.2.3\nkey: secret-val",
		Headers:    map[string][]string{"Content-Type": {"text/html"}, "X-Frame-Options": {"DENY"}, "Server": {"nginx/1.18"}},
		Status:     200,
		Structured: k8s,
	}
}

// OZ-003
func TestOZ003_WordMatcher(t *testing.T) {
	tests := []struct {
		name string
		m    Matcher
		want bool
	}{
		{"or default hit", Matcher{Type: "word", Words: []string{"nope", "Hello"}}, true},
		{"or miss", Matcher{Type: "word", Words: []string{"nope", "zzz"}}, false},
		{"and hit", Matcher{Type: "word", Words: []string{"Hello", "World"}, Condition: And}, true},
		{"and miss", Matcher{Type: "word", Words: []string{"Hello", "zzz"}, Condition: And}, false},
		{"case sensitive miss", Matcher{Type: "word", Words: []string{"hello"}}, false},
		{"case insensitive hit", Matcher{Type: "word", Words: []string{"hello"}, CaseInsensitive: true}, true},
		{"negative of hit", Matcher{Type: "word", Words: []string{"Hello"}, Negative: true}, false},
		{"negative of miss", Matcher{Type: "word", Words: []string{"zzz"}, Negative: true}, true},
		{"part header", Matcher{Type: "word", Part: "header", Words: []string{"X-Frame-Options: DENY"}}, true},
		{"part header not in body", Matcher{Type: "word", Part: "header", Words: []string{"Hello"}}, false},
		{"part all", Matcher{Type: "word", Part: "all", Words: []string{"text/html", "Hello"}, Condition: And}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.m.Compile(); err != nil {
				t.Fatal(err)
			}
			if got, _ := tc.m.Match(data()); got != tc.want {
				t.Fatalf("got %v want %v", got, tc.want)
			}
		})
	}
}

// OZ-003
func TestOZ003_RegexMatcher(t *testing.T) {
	m := Matcher{Type: "regex", Regex: []string{`version=(\d+\.\d+\.\d+)`}}
	if err := m.Compile(); err != nil {
		t.Fatal(err)
	}
	ok, ev := m.Match(data())
	if !ok || len(ev) != 1 || ev[0] != "version=1.2.3" {
		t.Fatalf("ok=%v ev=%v", ok, ev)
	}
	ci := Matcher{Type: "regex", Regex: []string{`^server: nginx`}, CaseInsensitive: true}
	_ = ci.Compile()
	if ok, _ := ci.Match(MatchData{Body: "Server: Nginx"}); !ok {
		t.Fatal("case-insensitive regex expected")
	}
	and := Matcher{Type: "regex", Regex: []string{`Hello`, `zzz`}, Condition: And}
	_ = and.Compile()
	if ok, _ := and.Match(data()); ok {
		t.Fatal("and with a miss must fail")
	}
	if err := (&Matcher{Type: "regex", Regex: []string{`(`}}).Compile(); err == nil {
		t.Fatal("invalid regex must error")
	}
}

// OZ-003
func TestOZ003_StatusSizeMatcher(t *testing.T) {
	tests := []struct {
		name string
		m    Matcher
		want bool
	}{
		{"status hit", Matcher{Type: "status", Status: []int{404, 200}}, true},
		{"status miss", Matcher{Type: "status", Status: []int{500}}, false},
		{"status negative", Matcher{Type: "status", Status: []int{500}, Negative: true}, true},
		{"size eq", Matcher{Type: "size", Size: []int{len(data().Body)}}, true},
		{"size eq miss", Matcher{Type: "size", Size: []int{1}}, false},
		{"size gt", Matcher{Type: "size", Size: []int{10}, SizeOp: "gt"}, true},
		{"size lt", Matcher{Type: "size", Size: []int{10}, SizeOp: "lt"}, false},
		{"size gte", Matcher{Type: "size", Size: []int{len(data().Body)}, SizeOp: "gte"}, true},
		{"size lte", Matcher{Type: "size", Size: []int{len(data().Body)}, SizeOp: "lte"}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.m.Compile(); err != nil {
				t.Fatal(err)
			}
			if got, _ := tc.m.Match(data()); got != tc.want {
				t.Fatalf("got %v want %v", got, tc.want)
			}
		})
	}
}

// OZ-003
func TestOZ003_HeaderMatcher(t *testing.T) {
	tests := []struct {
		name string
		m    Matcher
		want bool
	}{
		{"exists default", Matcher{Type: "header", Header: "x-frame-options"}, true},
		{"missing", Matcher{Type: "header", Header: "Strict-Transport-Security"}, false},
		{"not-exists", Matcher{Type: "header", Header: "Strict-Transport-Security", Exists: bp(false)}, true},
		{"not-exists but present", Matcher{Type: "header", Header: "Server", Exists: bp(false)}, false},
		{"equals", Matcher{Type: "header", Header: "X-Frame-Options", Equals: "DENY"}, true},
		{"equals miss", Matcher{Type: "header", Header: "X-Frame-Options", Equals: "SAMEORIGIN"}, false},
		{"equals list", Matcher{Type: "header", Header: "X-Frame-Options", Equals: []any{"SAMEORIGIN", "DENY"}}, true},
		{"words", Matcher{Type: "header", Header: "Server", Words: []string{"nginx"}}, true},
		{"regex version", Matcher{Type: "header", Header: "Server", Regex: []string{`nginx/1\.1[0-9]`}}, true},
		{"words negative", Matcher{Type: "header", Header: "Server", Words: []string{"nginx"}, Negative: true}, false},
		{"missing header with words negative", Matcher{Type: "header", Header: "X-None", Words: []string{"a"}, Negative: true}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.m.Compile(); err != nil {
				t.Fatal(err)
			}
			if got, _ := tc.m.Match(data()); got != tc.want {
				t.Fatalf("got %v want %v", got, tc.want)
			}
		})
	}
}

// OZ-003
func TestOZ003_PathMatcher(t *testing.T) {
	tests := []struct {
		name string
		m    Matcher
		want bool
	}{
		{"wildcard equals bool", Matcher{Type: "path", Path: "spec.containers[*].securityContext.privileged", Equals: true}, true},
		{"wildcard equals false", Matcher{Type: "path", Path: "spec.containers[*].securityContext.privileged", Equals: false}, false},
		{"exists", Matcher{Type: "path", Path: "spec.hostNetwork", Exists: bp(true)}, true},
		{"not exists", Matcher{Type: "path", Path: "spec.hostPID", Exists: bp(false)}, true},
		{"not exists but present", Matcher{Type: "path", Path: "spec.hostNetwork", Exists: bp(false)}, false},
		{"index", Matcher{Type: "path", Path: "spec.containers[1].name", Equals: "b"}, true},
		{"index out of range", Matcher{Type: "path", Path: "spec.containers[5].name", Exists: bp(true)}, false},
		{"regex latest", Matcher{Type: "path", Path: "spec.containers[*].image", Regex: []string{`:latest$`}}, true},
		{"regex no match", Matcher{Type: "path", Path: "spec.containers[*].image", Regex: []string{`^alpine`}}, false},
		{"number equals", Matcher{Type: "path", Path: "spec.replicas", Equals: 3}, true},
		{"equals ci", Matcher{Type: "path", Path: "kind", Equals: "pod", CaseInsensitive: true}, true},
		{"equals list", Matcher{Type: "path", Path: "kind", Equals: []any{"Deployment", "Pod"}}, true},
		{"quoted key", Matcher{Type: "path", Path: "['a.b']", Equals: "dotted"}, true},
		{"negative privileged", Matcher{Type: "path", Path: "spec.containers[*].securityContext.privileged", Equals: true, Negative: true}, false},
		{"missing intermediate", Matcher{Type: "path", Path: "spec.nope.deeper", Exists: bp(true)}, false},
		{"map wildcard", Matcher{Type: "path", Path: "spec[*]", Equals: true}, true},
		{"equals and regex both", Matcher{Type: "path", Path: "kind", Equals: "Pod", Regex: []string{`^P`}}, true},
		{"equals ok regex fail", Matcher{Type: "path", Path: "kind", Equals: "Pod", Regex: []string{`^X`}}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.m.Compile(); err != nil {
				t.Fatal(err)
			}
			if got, _ := tc.m.Match(data()); got != tc.want {
				t.Fatalf("got %v want %v", got, tc.want)
			}
		})
	}
}

// OZ-003
func TestOZ003_PathFromYAMLDocument(t *testing.T) {
	var doc any
	if err := yaml.Unmarshal([]byte("spec:\n  containers:\n    - name: x\n      securityContext:\n        privileged: true\n"), &doc); err != nil {
		t.Fatal(err)
	}
	m := Matcher{Type: "path", Path: "spec.containers[*].securityContext.privileged", Equals: true}
	_ = m.Compile()
	if ok, ev := m.Match(MatchData{Structured: doc}); !ok || len(ev) == 0 {
		t.Fatalf("ok=%v ev=%v", ok, ev)
	}
}

// OZ-003
func TestOZ003_ParsePath(t *testing.T) {
	segs, err := parsePath(`a.b[0].c[*]["d.e"]`)
	if err != nil {
		t.Fatal(err)
	}
	want := []pathSeg{{kind: segKey, key: "a"}, {kind: segKey, key: "b"}, {kind: segIndex, index: 0}, {kind: segKey, key: "c"}, {kind: segWild}, {kind: segKey, key: "d.e"}}
	if !reflect.DeepEqual(segs, want) {
		t.Fatalf("got %+v", segs)
	}
	for _, bad := range []string{"", "a[", "a[x]", "a[-1]"} {
		if _, err := parsePath(bad); err == nil {
			t.Errorf("%q: error expected", bad)
		}
	}
}

// OZ-003
func TestOZ003_CompileErrors(t *testing.T) {
	bad := []Matcher{
		{},
		{Type: "bogus"},
		{Type: "word"},
		{Type: "regex"},
		{Type: "status"},
		{Type: "size"},
		{Type: "size", Size: []int{1}, SizeOp: "zz"},
		{Type: "header"},
		{Type: "path"},
		{Type: "path", Path: "a"},
		{Type: "word", Words: []string{"a"}, Condition: "xor"},
		{Type: "word", Words: []string{"a"}, Part: "weird"},
	}
	for i, m := range bad {
		if err := m.Compile(); err == nil {
			t.Errorf("case %d: error expected for %+v", i, m)
		}
	}
	// derlenmemiş geçersiz eşleştirici panik etmez ve eşleşmez
	m := Matcher{Type: "bogus"}
	if ok, _ := m.Match(data()); ok {
		t.Fatal("invalid matcher must not match")
	}
}

// OZ-003
func TestOZ003_MatchAll(t *testing.T) {
	hit := Matcher{Type: "status", Status: []int{200}}
	miss := Matcher{Type: "word", Words: []string{"zzz"}}
	tests := []struct {
		name string
		ms   []Matcher
		cond Condition
		want bool
	}{
		{"empty", nil, And, false},
		{"and all hit", []Matcher{hit, hit}, And, true},
		{"and one miss", []Matcher{hit, miss}, And, false},
		{"or one hit", []Matcher{miss, hit}, Or, true},
		{"or none", []Matcher{miss, miss}, Or, false},
		{"default and", []Matcher{hit, miss}, "", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := CompileAll(tc.ms); err != nil {
				t.Fatal(err)
			}
			if got, _ := MatchAll(tc.ms, tc.cond, data()); got != tc.want {
				t.Fatalf("got %v want %v", got, tc.want)
			}
		})
	}
	if err := CompileAll([]Matcher{{Type: "x"}}); err == nil {
		t.Fatal("CompileAll must surface errors")
	}
}

// OZ-003
func TestOZ003_YAMLDecode(t *testing.T) {
	src := `
- type: word
  words: [Hello]
  case-insensitive: true
- type: path
  path: spec.containers[*].image
  regex: [':latest$']
  negative: true
- type: header
  header: Server
  exists: false
`
	var ms []Matcher
	if err := yaml.Unmarshal([]byte(src), &ms); err != nil {
		t.Fatal(err)
	}
	if len(ms) != 3 || !ms[0].CaseInsensitive || !ms[1].Negative || ms[2].Exists == nil || *ms[2].Exists {
		t.Fatalf("decoded: %+v", ms)
	}
	if err := CompileAll(ms); err != nil {
		t.Fatal(err)
	}
}

// OZ-003
func TestOZ003_Extractors(t *testing.T) {
	d := data()
	tests := []struct {
		name string
		e    Extractor
		want []string
	}{
		{"regex group", Extractor{Type: "regex", Regex: []string{`version=(\d+)\.(\d+)`}, Group: 2}, []string{"2"}},
		{"regex group 0", Extractor{Type: "regex", Regex: []string{`v\w+=\S+`}}, []string{"version=1.2.3"}},
		{"regex dedupe", Extractor{Type: "regex", Regex: []string{`l+`}}, []string{"ll", "l"}},
		{"kv body eq", Extractor{Type: "kv", Name: "version"}, []string{"1.2.3"}},
		{"kv body colon", Extractor{Type: "kv", Name: "KEY"}, []string{"secret-val"}},
		{"kv header", Extractor{Type: "kv", Part: "header", Name: "server"}, []string{"nginx/1.18"}},
		{"kv none", Extractor{Type: "kv", Name: "absent"}, nil},
		{"regex header part", Extractor{Type: "regex", Part: "header", Regex: []string{`nginx/([\d.]+)`}, Group: 1}, []string{"1.18"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.e.Compile(); err != nil {
				t.Fatal(err)
			}
			if got := tc.e.Extract(d); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %v want %v", got, tc.want)
			}
		})
	}
	exs := []Extractor{
		{Type: "regex", Name: "ver", Regex: []string{`version=(\S+)`}, Group: 1},
		{Type: "kv", Name: "absent"},
	}
	for i := range exs {
		_ = exs[i].Compile()
	}
	got := ExtractAll(exs, d)
	if !reflect.DeepEqual(got, map[string][]string{"ver": {"1.2.3"}}) {
		t.Fatalf("ExtractAll: %v", got)
	}
	for _, bad := range []Extractor{{}, {Type: "x"}, {Type: "regex"}, {Type: "kv"}, {Type: "regex", Regex: []string{"("}}, {Type: "regex", Regex: []string{"a"}, Group: 3}} {
		if bad.Compile() == nil {
			t.Errorf("error expected for %+v", bad)
		}
	}
}

// OZ-003
func TestOZ003_HeaderLookupCaseInsensitive(t *testing.T) {
	d := MatchData{Headers: map[string][]string{"content-type": {"a"}}}
	if v, ok := d.Header("Content-Type"); !ok || v[0] != "a" {
		t.Fatal("case-insensitive lookup failed")
	}
}
