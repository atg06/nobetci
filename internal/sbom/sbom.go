// Package sbom kilit dosyalarından CycloneDX 1.5 JSON yazılım malzeme listesi (SBOM) üretir. OZ-014
package sbom

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/atg06/nobetci/internal/ignore"
	"github.com/atg06/nobetci/internal/sbom/lockfile"
)

// Sabitler.
const (
	BOMFormat   = "CycloneDX"
	SpecVersion = "1.5"
)

// BOM CycloneDX 1.5 belgesinin kullanılan alt kümesidir.
type BOM struct {
	BOMFormat    string       `json:"bomFormat"`
	SpecVersion  string       `json:"specVersion"`
	SerialNumber string       `json:"serialNumber"`
	Version      int          `json:"version"`
	Metadata     Metadata     `json:"metadata"`
	Components   []Component  `json:"components"`
	Dependencies []Dependency `json:"dependencies"`
}

// Metadata belge üst bilgisi.
type Metadata struct {
	Timestamp string     `json:"timestamp"`
	Tools     Tools      `json:"tools"`
	Component *Component `json:"component,omitempty"`
}

// Tools CycloneDX 1.5 araç bileşenleri.
type Tools struct {
	Components []Component `json:"components"`
}

// Component tek bileşendir.
type Component struct {
	Type       string     `json:"type"`
	BOMRef     string     `json:"bom-ref,omitempty"`
	Author     string     `json:"author,omitempty"`
	Group      string     `json:"group,omitempty"`
	Name       string     `json:"name"`
	Version    string     `json:"version,omitempty"`
	Purl       string     `json:"purl,omitempty"`
	Licenses   []License  `json:"licenses,omitempty"`
	Properties []Property `json:"properties,omitempty"`
}

// License CycloneDX lisans öğesi: ya ifade ya da lisans nesnesi.
type License struct {
	Expression string       `json:"expression,omitempty"`
	License    *LicenseName `json:"license,omitempty"`
}

// LicenseName lisans adı.
type LicenseName struct {
	Name string `json:"name"`
}

// Property ad/değer çifti.
type Property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Dependency bağımlılık grafiği öğesi (kilit dosyaları grafik taşımadığından dependsOn boş kalır).
type Dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn,omitempty"`
}

// Options Build ayarlarıdır.
type Options struct {
	Root        string
	Globs       []string        // boşsa bilinen tüm kilit dosyaları
	Ignore      *ignore.Matcher // .nobetciignore / --exclude; nil = dışlama yok
	ToolVersion string
	Now         func() time.Time // testler için
	Serial      func() string    // testler için; boşsa rastgele UUID v4
}

var spdxExprRe = regexp.MustCompile(`^[A-Za-z0-9.+\-() ]+$`)

// NewSerial rastgele bir urn:uuid üretir (UUID v4).
func NewSerial() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "urn:uuid:00000000-0000-4000-8000-000000000000"
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func splitGroup(p lockfile.Package) (group, name string) {
	switch p.Ecosystem {
	case lockfile.NPM:
		if strings.HasPrefix(p.Name, "@") {
			if i := strings.IndexByte(p.Name, '/'); i > 0 {
				return p.Name[:i], p.Name[i+1:]
			}
		}
	case lockfile.Packagist:
		if i := strings.IndexByte(p.Name, '/'); i > 0 {
			return p.Name[:i], p.Name[i+1:]
		}
	}
	return "", p.Name
}

// FromPackages paketlerden BOM kurar; aynı purl tek bileşendir (ilk kaynak korunur). Sıra deterministiktir.
func FromPackages(pkgs []lockfile.Package, o Options) *BOM {
	now := o.Now
	if now == nil {
		now = time.Now
	}
	serial := o.Serial
	if serial == nil {
		serial = NewSerial
	}
	ps := append([]lockfile.Package(nil), pkgs...)
	lockfile.SortPackages(ps)
	bom := &BOM{
		BOMFormat: BOMFormat, SpecVersion: SpecVersion, SerialNumber: serial(), Version: 1,
		Metadata: Metadata{
			Timestamp: now().UTC().Format(time.RFC3339),
			Tools: Tools{Components: []Component{{
				Type: "application", Author: "nobetci", Name: "nobetci", Version: o.ToolVersion,
			}}},
		},
		Components:   []Component{},
		Dependencies: []Dependency{},
	}
	if o.Root != "" {
		abs, err := filepath.Abs(o.Root)
		if err == nil {
			bom.Metadata.Component = &Component{Type: "application", BOMRef: "root-application", Name: filepath.Base(abs)}
		}
	}
	seen := map[string]bool{}
	for _, p := range ps {
		if seen[p.PURL] {
			continue
		}
		seen[p.PURL] = true
		g, n := splitGroup(p)
		c := Component{Type: "library", BOMRef: p.PURL, Group: g, Name: n, Version: p.Version, Purl: p.PURL}
		if p.License != "" {
			if spdxExprRe.MatchString(p.License) {
				c.Licenses = []License{{Expression: p.License}}
			} else {
				c.Licenses = []License{{License: &LicenseName{Name: p.License}}}
			}
		}
		c.Properties = []Property{
			{Name: "nobetci:ecosystem", Value: p.Ecosystem},
			{Name: "nobetci:source", Value: p.Location()},
		}
		if p.Dev {
			c.Properties = append(c.Properties, Property{Name: "nobetci:dev", Value: "true"})
		}
		bom.Components = append(bom.Components, c)
		bom.Dependencies = append(bom.Dependencies, Dependency{Ref: p.PURL})
	}
	sort.SliceStable(bom.Dependencies, func(i, j int) bool { return bom.Dependencies[i].Ref < bom.Dependencies[j].Ref })
	return bom
}

// Build root altındaki kilit dosyalarını bulur ve BOM üretir; warnings ayrıştırılamayan dosyalardır.
func Build(ctx context.Context, o Options) (*BOM, []error, error) {
	if o.Root == "" {
		o.Root = "."
	}
	pkgs, warns, err := lockfile.CollectIgnore(ctx, o.Root, o.Globs, o.Ignore)
	if err != nil {
		return nil, warns, err
	}
	return FromPackages(pkgs, o), warns, nil
}

// Marshal BOM'u girintili JSON olarak serileştirir (sonda satır sonu).
func Marshal(b *BOM) ([]byte, error) {
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}
