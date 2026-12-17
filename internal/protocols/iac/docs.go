package iac

import (
	"regexp"
	"strings"
)

type doc struct {
	text      string
	startLine int // metnin ilk satırının dosyadaki 1 tabanlı numarası
	index     int // boş olmayan dokümanlar arasında 0 tabanlı sıra
}

var docSep = regexp.MustCompile(`^---(\s.*)?$`)

// splitDocs çok dokümanlı YAML'ı "---" ayraçlarına göre böler; yalnız yorum/boş dokümanlar atılır.
func splitDocs(text string) []doc {
	lines := strings.Split(text, "\n")
	var out []doc
	start := 0
	flush := func(end int) {
		chunk := strings.Join(lines[start:end], "\n")
		if hasContent(chunk) {
			out = append(out, doc{text: chunk, startLine: start + 1, index: len(out)})
		}
	}
	for i, l := range lines {
		if docSep.MatchString(strings.TrimRight(l, "\r")) {
			flush(i)
			start = i + 1
		}
	}
	flush(len(lines))
	return out
}

func hasContent(s string) bool {
	for _, l := range strings.Split(s, "\n") {
		t := strings.TrimSpace(l)
		if t != "" && !strings.HasPrefix(t, "#") {
			return true
		}
	}
	return false
}

func sub(m map[string]any, keys ...string) map[string]any {
	cur := m
	for _, k := range keys {
		next, ok := cur[k].(map[string]any)
		if !ok {
			return nil
		}
		cur = next
	}
	return cur
}

// normalizeK8s dokümanın sığ kopyasını döndürür; podSpec ve allContainers eklenir.
func normalizeK8s(m map[string]any, kind string) map[string]any {
	out := make(map[string]any, len(m)+2)
	for k, v := range m {
		out[k] = v
	}
	var ps map[string]any
	switch kind {
	case "Pod":
		ps = sub(m, "spec")
	case "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "ReplicationController", "Job":
		ps = sub(m, "spec", "template", "spec")
	case "CronJob":
		ps = sub(m, "spec", "jobTemplate", "spec", "template", "spec")
	}
	if ps != nil {
		cp := make(map[string]any, len(ps)+1)
		for k, v := range ps {
			cp[k] = v
		}
		var all []any
		for _, k := range []string{"containers", "initContainers", "ephemeralContainers"} {
			if l, ok := ps[k].([]any); ok {
				all = append(all, l...)
			}
		}
		cp["allContainers"] = all
		out["podSpec"] = cp
		out["allContainers"] = all
	}
	return out
}

func k8sMeta(m map[string]any, kind string) map[string]string {
	meta := map[string]string{"kind": kind}
	if md := sub(m, "metadata"); md != nil {
		if n, ok := md["name"].(string); ok {
			meta["name"] = n
		}
		if n, ok := md["namespace"].(string); ok {
			meta["namespace"] = n
		}
	}
	return meta
}
