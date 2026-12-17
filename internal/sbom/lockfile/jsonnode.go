package lockfile

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
)

// jnode satır bilgili, sıra koruyan minimal JSON ağacıdır.
type jnode struct {
	obj   []jkv
	arr   []*jnode
	str   string // string ya da skaler değerin metni
	isObj bool
	isArr bool
	isStr bool
	line  int
}

type jkv struct {
	key  string
	val  *jnode
	line int // anahtarın satırı
}

func (n *jnode) get(key string) *jnode {
	if n == nil {
		return nil
	}
	for _, kv := range n.obj {
		if kv.key == key {
			return kv.val
		}
	}
	return nil
}

func (n *jnode) text() string {
	if n == nil || !n.isStr {
		return ""
	}
	return n.str
}

func (n *jnode) boolean() bool { return n != nil && !n.isStr && n.str == "true" }

type lineIndex []int

func newLineIndex(data []byte) lineIndex {
	idx := lineIndex{0}
	for i, c := range data {
		if c == '\n' {
			idx = append(idx, i+1)
		}
	}
	return idx
}

// at bayt ofsetinin (1 tabanlı) satırını döndürür.
func (l lineIndex) at(off int64) int {
	return sort.Search(len(l), func(i int) bool { return l[i] > int(off) })
}

const maxJSONDepth = 512

func parseJSONTree(data []byte) (*jnode, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	li := newLineIndex(data)
	n, err := readValue(dec, li, 0)
	if err != nil {
		return nil, fmt.Errorf("JSON: %v", err)
	}
	return n, nil
}

func readValue(dec *json.Decoder, li lineIndex, depth int) (*jnode, error) {
	if depth > maxJSONDepth {
		return nil, fmt.Errorf("çok derin iç içe geçme")
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	line := li.at(dec.InputOffset())
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			n := &jnode{isObj: true, line: line}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return nil, err
				}
				key, _ := kt.(string)
				kline := li.at(dec.InputOffset())
				v, err := readValue(dec, li, depth+1)
				if err != nil {
					return nil, err
				}
				n.obj = append(n.obj, jkv{key: key, val: v, line: kline})
			}
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
			return n, nil
		case '[':
			n := &jnode{isArr: true, line: line}
			for dec.More() {
				v, err := readValue(dec, li, depth+1)
				if err != nil {
					return nil, err
				}
				n.arr = append(n.arr, v)
			}
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
			return n, nil
		}
		return nil, fmt.Errorf("beklenmeyen ayraç %v", t)
	case string:
		return &jnode{isStr: true, str: t, line: line}, nil
	default:
		return &jnode{str: fmt.Sprint(t), line: line}, nil
	}
}
