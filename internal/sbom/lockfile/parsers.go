package lockfile

import (
	"bufio"
	"bytes"
	"fmt"
	"regexp"
	"strings"
)

// ---------------------------------------------------------------- go.mod

func stripGoComment(s string) (string, bool) {
	indirect := false
	if i := strings.Index(s, "//"); i >= 0 {
		indirect = strings.Contains(s[i:], "indirect")
		s = s[:i]
	}
	return strings.TrimSpace(s), indirect
}

func unquoteGo(s string) string {
	if len(s) >= 2 && (s[0] == '"' || s[0] == '`') && s[len(s)-1] == s[0] {
		return s[1 : len(s)-1]
	}
	return s
}

type goReq struct {
	path, ver string
	line      int
	indirect  bool
}

type goRepl struct {
	oldPath, oldVer string
	newPath, newVer string
}

func isLocalPath(p string) bool {
	return strings.HasPrefix(p, "./") || strings.HasPrefix(p, "../") || strings.HasPrefix(p, "/") ||
		strings.HasPrefix(p, ".\\") || strings.HasPrefix(p, "..\\") || (len(p) > 1 && p[1] == ':')
}

// parseGoMod require ve replace yönergelerini işler. Yerel yola (./x) yönlendirilen modüller atlanır,
// modül yoluna yönlendirilenler yeni yol/sürümle raporlanır. exclude/retract yok sayılır.
func parseGoMod(rel string, data []byte) ([]Package, error) {
	var reqs []goReq
	var repls []goRepl
	block := ""
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), 8<<20)
	ln := 0
	for sc.Scan() {
		ln++
		raw, indirect := stripGoComment(sc.Text())
		if raw == "" {
			continue
		}
		if block != "" {
			if raw == ")" {
				block = ""
				continue
			}
			handleGoDirective(block, raw, ln, indirect, &reqs, &repls)
			continue
		}
		f := strings.Fields(raw)
		verb := f[0]
		switch verb {
		case "require", "replace":
			rest := strings.TrimSpace(strings.TrimPrefix(raw, verb))
			if rest == "(" {
				block = verb
				continue
			}
			handleGoDirective(verb, rest, ln, indirect, &reqs, &repls)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	var out []Package
	for _, r := range reqs {
		path, ver := r.path, r.ver
		skip := false
		for _, rp := range repls {
			if rp.oldPath != r.path || (rp.oldVer != "" && rp.oldVer != r.ver) {
				continue
			}
			if isLocalPath(rp.newPath) {
				skip = true
			} else {
				path, ver = rp.newPath, rp.newVer
			}
			if rp.oldVer != "" {
				break // sürüme özel kural önceliklidir
			}
		}
		if skip || ver == "" {
			continue
		}
		out = append(out, newPkg(Go, path, ver, rel, r.line, false))
	}
	return out, nil
}

func handleGoDirective(verb, body string, ln int, indirect bool, reqs *[]goReq, repls *[]goRepl) {
	f := strings.Fields(body)
	switch verb {
	case "require":
		if len(f) >= 2 {
			*reqs = append(*reqs, goReq{path: unquoteGo(f[0]), ver: f[1], line: ln, indirect: indirect})
		}
	case "replace":
		arrow := -1
		for i, t := range f {
			if t == "=>" {
				arrow = i
			}
		}
		if arrow < 1 || arrow+1 >= len(f) {
			return
		}
		r := goRepl{oldPath: unquoteGo(f[0]), newPath: unquoteGo(f[arrow+1])}
		if arrow >= 2 {
			r.oldVer = f[1]
		}
		if len(f) > arrow+2 {
			r.newVer = f[arrow+2]
		}
		*repls = append(*repls, r)
	}
}

// ---------------------------------------------------------------- package-lock.json

func parsePackageLock(rel string, data []byte) ([]Package, error) {
	root, err := parseJSONTree(data)
	if err != nil {
		return nil, err
	}
	if !root.isObj {
		return nil, fmt.Errorf("package-lock: kök nesne değil")
	}
	var out []Package
	if pk := root.get("packages"); pk != nil && pk.isObj {
		for _, kv := range pk.obj {
			if kv.key == "" || kv.val == nil || kv.val.get("link").boolean() {
				continue
			}
			i := strings.LastIndex(kv.key, "node_modules/")
			if i < 0 {
				continue // çalışma alanı paketi
			}
			name := kv.key[i+len("node_modules/"):]
			if n := kv.val.get("name").text(); n != "" { // takma ad (alias) kurulumunda gerçek paket adı
				name = n
			}
			ver := kv.val.get("version").text()
			if name == "" || ver == "" {
				continue
			}
			dev := kv.val.get("dev").boolean() || kv.val.get("devOptional").boolean()
			pk := newPkg(NPM, name, ver, rel, kv.line, dev)
			pk.License = kv.val.get("license").text()
			out = append(out, pk)
		}
		return out, nil
	}
	if deps := root.get("dependencies"); deps != nil && deps.isObj {
		walkLockV1(rel, deps, &out, 0)
	}
	return out, nil
}

func walkLockV1(rel string, deps *jnode, out *[]Package, depth int) {
	if depth > 64 {
		return
	}
	for _, kv := range deps.obj {
		if kv.val == nil || !kv.val.isObj {
			continue
		}
		ver := kv.val.get("version").text()
		// "npm:pkg@1.0.0" takma adı ve git/dosya sürümleri atlanır
		if ver != "" && !strings.ContainsAny(ver, ":/") {
			*out = append(*out, newPkg(NPM, kv.key, ver, rel, kv.line, kv.val.get("dev").boolean()))
		}
		if nested := kv.val.get("dependencies"); nested != nil && nested.isObj {
			walkLockV1(rel, nested, out, depth+1)
		}
	}
}

// ---------------------------------------------------------------- yarn.lock

var yarnVersionRe = regexp.MustCompile(`^\s+version:?\s+"?([^"\s]+)"?\s*$`)

func yarnSpecName(spec string) string {
	spec = strings.Trim(strings.TrimSpace(spec), `"'`)
	if spec == "" {
		return ""
	}
	i := strings.Index(spec[1:], "@")
	if i < 0 {
		return ""
	}
	return spec[:i+1]
}

func parseYarnLock(rel string, data []byte) ([]Package, error) {
	var out []Package
	var name string
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), 8<<20)
	ln := 0
	for sc.Scan() {
		ln++
		line := sc.Text()
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if line[0] != ' ' && line[0] != '\t' {
			name = ""
			if strings.HasSuffix(line, ":") && !strings.HasPrefix(line, "__metadata") {
				first := strings.Split(strings.TrimSuffix(line, ":"), ",")[0]
				if strings.Contains(first, "@workspace:") || strings.Contains(first, "@file:") || strings.Contains(first, "@link:") {
					continue
				}
				name = yarnSpecName(first)
			}
			continue
		}
		if name != "" {
			if m := yarnVersionRe.FindStringSubmatch(line); m != nil {
				out = append(out, newPkg(NPM, name, m[1], rel, ln, false))
				name = ""
			}
		}
	}
	return out, sc.Err()
}

// ---------------------------------------------------------------- requirements.txt

var reqLineRe = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*===?\s*([A-Za-z0-9][A-Za-z0-9._!+-]*)`)

func parseRequirements(rel string, data []byte) ([]Package, error) {
	var out []Package
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), 8<<20)
	ln := 0
	for sc.Scan() {
		ln++
		line := strings.TrimSpace(sc.Text())
		if i := strings.Index(line, " #"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line == "" || line[0] == '#' || line[0] == '-' {
			continue
		}
		m := reqLineRe.FindStringSubmatch(line)
		if m == nil || strings.Contains(m[2], "*") || strings.HasPrefix(line[len(m[0]):], "*") {
			continue
		}
		out = append(out, newPkg(PyPI, NormalizePyPI(m[1]), m[2], rel, ln, false))
	}
	return out, sc.Err()
}

// ---------------------------------------------------------------- TOML [[package]] (poetry.lock, Cargo.lock)

var tomlStrRe = regexp.MustCompile(`^(name|version|source)\s*=\s*(?:"([^"]*)"|'([^']*)')\s*(?:#.*)?$`)

type tomlPkg struct {
	name, version, source string
	line                  int
}

// parseTomlPackages yalnız [[package]] tablolarının üst düzey name/version/source dizelerini okur.
func parseTomlPackages(data []byte) ([]tomlPkg, error) {
	var pkgs []tomlPkg
	cur := -1
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), 8<<20)
	ln := 0
	for sc.Scan() {
		ln++
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		if line[0] == '[' {
			if line == "[[package]]" {
				pkgs = append(pkgs, tomlPkg{line: ln})
				cur = len(pkgs) - 1
			} else {
				cur = -1
			}
			continue
		}
		if cur < 0 {
			continue
		}
		m := tomlStrRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		v := m[2]
		if v == "" {
			v = m[3]
		}
		switch m[1] {
		case "name":
			pkgs[cur].name = v
			pkgs[cur].line = ln
		case "version":
			pkgs[cur].version = v
		case "source":
			pkgs[cur].source = v
		}
	}
	return pkgs, sc.Err()
}

func parsePoetryLock(rel string, data []byte) ([]Package, error) {
	tp, err := parseTomlPackages(data)
	if err != nil {
		return nil, err
	}
	var out []Package
	for _, p := range tp {
		if p.name == "" || p.version == "" {
			continue
		}
		out = append(out, newPkg(PyPI, NormalizePyPI(p.name), p.version, rel, p.line, false))
	}
	return out, nil
}

func parseCargoLock(rel string, data []byte) ([]Package, error) {
	tp, err := parseTomlPackages(data)
	if err != nil {
		return nil, err
	}
	var out []Package
	for _, p := range tp {
		if p.name == "" || p.version == "" || p.source == "" {
			continue // kaynaksız = çalışma alanı/yerel paket
		}
		if !strings.HasPrefix(p.source, "registry+") && !strings.HasPrefix(p.source, "sparse+") {
			continue // git kaynakları crates.io kaydı değildir
		}
		out = append(out, newPkg(Crates, p.name, p.version, rel, p.line, false))
	}
	return out, nil
}

// ---------------------------------------------------------------- Pipfile.lock

func parsePipfileLock(rel string, data []byte) ([]Package, error) {
	root, err := parseJSONTree(data)
	if err != nil {
		return nil, err
	}
	var out []Package
	for _, sec := range []struct {
		key string
		dev bool
	}{{"default", false}, {"develop", true}} {
		n := root.get(sec.key)
		if n == nil || !n.isObj {
			continue
		}
		for _, kv := range n.obj {
			ver := strings.TrimSpace(kv.val.get("version").text())
			if !strings.HasPrefix(ver, "==") {
				continue
			}
			ver = strings.TrimLeft(ver, "= ")
			if ver == "" || strings.Contains(ver, "*") {
				continue
			}
			out = append(out, newPkg(PyPI, NormalizePyPI(kv.key), ver, rel, kv.line, sec.dev))
		}
	}
	return out, nil
}

// ---------------------------------------------------------------- composer.lock

func parseComposerLock(rel string, data []byte) ([]Package, error) {
	root, err := parseJSONTree(data)
	if err != nil {
		return nil, err
	}
	var out []Package
	for _, sec := range []struct {
		key string
		dev bool
	}{{"packages", false}, {"packages-dev", true}} {
		n := root.get(sec.key)
		if n == nil || !n.isArr {
			continue
		}
		for _, el := range n.arr {
			name := strings.ToLower(el.get("name").text())
			ver := strings.TrimPrefix(strings.TrimPrefix(el.get("version").text(), "v"), "V")
			if name == "" || ver == "" || strings.HasPrefix(ver, "dev-") || strings.HasSuffix(ver, "-dev") {
				continue
			}
			line := el.line
			for _, kv := range el.obj {
				if kv.key == "name" {
					line = kv.line
				}
			}
			pk := newPkg(Packagist, name, ver, rel, line, sec.dev)
			if lic := el.get("license"); lic != nil && lic.isArr {
				var ls []string
				for _, l := range lic.arr {
					if l.isStr && l.str != "" {
						ls = append(ls, l.str)
					}
				}
				pk.License = strings.Join(ls, " OR ")
			}
			out = append(out, pk)
		}
	}
	return out, nil
}

// ---------------------------------------------------------------- Gemfile.lock

var gemSpecRe = regexp.MustCompile(`^    ([A-Za-z0-9_.-]+) \(([^)]+)\)\s*$`)

func parseGemfileLock(rel string, data []byte) ([]Package, error) {
	var out []Package
	section := ""
	inSpecs := false
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), 8<<20)
	ln := 0
	for sc.Scan() {
		ln++
		line := strings.TrimRight(sc.Text(), " \t\r")
		if line == "" {
			section, inSpecs = "", false
			continue
		}
		if line[0] != ' ' {
			section, inSpecs = line, false
			continue
		}
		if strings.TrimSpace(line) == "specs:" {
			inSpecs = true
			continue
		}
		if !inSpecs || section != "GEM" {
			continue
		}
		if m := gemSpecRe.FindStringSubmatch(line); m != nil {
			ver := m[2]
			if i := strings.Index(ver, "-"); i > 0 {
				ver = ver[:i] // platform soneki (x86_64-linux)
			}
			out = append(out, newPkg(RubyGems, m[1], ver, rel, ln, false))
		}
	}
	return out, sc.Err()
}
