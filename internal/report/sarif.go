package report

import (
	"encoding/json"
	"io"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/atg06/nobetci/internal/baseline"
	"github.com/atg06/nobetci/internal/protocols"
	"github.com/atg06/nobetci/internal/template"
)

func init() { Register("sarif", SARIF{}) }

// SARIF 2.1.0 çıktısıdır (GitHub code scanning uyumlu). OZ-009
type SARIF struct{}

const (
	sarifSchema = "https://json.schemastore.org/sarif-2.1.0.json"
	sarifURI    = "https://github.com/atg06/nobetci"
	// SARIFFingerprintKey partialFingerprints anahtarı (baseline parmak izi).
	SARIFFingerprintKey = "nobetciFingerprint/v1"
)

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool sarifTool `json:"tool"`
	// OriginalURIBaseIDs göreli artifact URI'lerinin kökü (%SRCROOT%); yalnız yerel bulgu varsa yazılır.
	OriginalURIBaseIDs map[string]sarifBase `json:"originalUriBaseIds,omitempty"`
	Invocations        []sarifInvocation    `json:"invocations"`
	Results            []sarifResult        `json:"results"`
	Properties         map[string]any       `json:"properties,omitempty"` // K-061: nobetci_excluded
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version,omitempty"`
	SemanticVer    string      `json:"semanticVersion,omitempty"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifText struct {
	Text     string `json:"text"`
	Markdown string `json:"markdown,omitempty"`
}

type sarifRule struct {
	ID               string         `json:"id"`
	Name             string         `json:"name,omitempty"`
	ShortDescription sarifText      `json:"shortDescription"`
	FullDescription  sarifText      `json:"fullDescription"`
	Help             sarifText      `json:"help"`
	HelpURI          string         `json:"helpUri,omitempty"`
	DefaultConfig    sarifConfig    `json:"defaultConfiguration"`
	Properties       sarifRuleProps `json:"properties"`
}

type sarifConfig struct {
	Level string `json:"level"`
}

type sarifRuleProps struct {
	Tags             []string `json:"tags"`
	SecuritySeverity string   `json:"security-severity"`
	Precision        string   `json:"precision"`
	// Classification OZ-018: çerçeve -> kontroller (yalnız şablon sınıflandırmışsa).
	Classification map[string][]string `json:"nobetci/classification,omitempty"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	RuleIndex           int               `json:"ruleIndex"`
	Level               string            `json:"level"`
	Message             sarifText         `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
	Properties          map[string]any    `json:"properties,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           *sarifRegion  `json:"region,omitempty"`
}

type sarifArtifact struct {
	URI       string `json:"uri"`
	URIBaseID string `json:"uriBaseId,omitempty"`
}

type sarifBase struct {
	URI string `json:"uri"`
}

// srcRootID yerel bulguların göreli URI kökü (K-040).
const srcRootID = "%SRCROOT%"

type sarifRegion struct {
	StartLine   int `json:"startLine"`
	StartColumn int `json:"startColumn,omitempty"`
}

type sarifInvocation struct {
	ExecutionSuccessful bool            `json:"executionSuccessful"`
	Notifications       []sarifNotifier `json:"toolExecutionNotifications,omitempty"`
}

type sarifNotifier struct {
	Level   string    `json:"level"`
	Message sarifText `json:"message"`
}

// sarifSeverity security-severity (CVSS benzeri 0-10) değerleri.
var sarifSeverity = map[template.Severity]string{
	template.SeverityCritical: "9.5",
	template.SeverityHigh:     "8.0",
	template.SeverityMedium:   "5.5",
	template.SeverityLow:      "3.0",
	template.SeverityInfo:     "0.0",
}

func sarifLevel(s template.Severity) string {
	switch {
	case s >= template.SeverityHigh:
		return "error"
	case s == template.SeverityMedium:
		return "warning"
	}
	return "note"
}

var fileLoc = regexp.MustCompile(`^(.+?):(\d+)(?::(\d+))?$`)

// isNetworkResult bulgunun ağ (http/tls) bulgusu olup olmadığını söyler; ağ konumları dosya sayılmaz.
func isNetworkResult(r protocols.Result) bool {
	switch r.Meta["protocol"] {
	case "http", "tls":
		return true
	}
	return strings.Contains(r.Target, "://") || strings.Contains(r.Location, "://")
}

// networkURI ağ bulgusunun konumunu tam URL'ye çevirir: URL ise olduğu gibi, host:port ise şema eklenir
// (hedef http:// ise http, aksi halde https).
func networkURI(r protocols.Result) string {
	loc := locationOrTarget(r)
	if strings.Contains(loc, "://") {
		return loc
	}
	scheme := "https"
	if strings.HasPrefix(strings.ToLower(r.Target), "http://") {
		scheme = "http"
	}
	return scheme + "://" + loc
}

// relToRoot mutlak konumu (ileri eğik çizgili) kökün altındaysa köke göreli yapar.
func relToRoot(loc, root string) (string, bool) {
	if root == "" || !strings.HasPrefix(loc, "/") && !(len(loc) > 1 && loc[1] == ':') {
		return loc, false
	}
	root = strings.TrimRight(strings.ReplaceAll(root, `\`, "/"), "/")
	if len(loc) > len(root) && strings.EqualFold(loc[:len(root)], root) && loc[len(root)] == '/' {
		return loc[len(root)+1:], true
	}
	return loc, false
}

// sarifLocationOf konumu SARIF'e çevirir. Yerel bulgu: köke göreli dosya yolu + %SRCROOT% (+ region);
// ağ bulgusu: tam URL, region yok, dosya sayılmaz.
func sarifLocationOf(r protocols.Result) sarifLocation {
	if isNetworkResult(r) {
		return sarifLocation{sarifPhysical{ArtifactLocation: sarifArtifact{URI: networkURI(r)}}}
	}
	loc := strings.ReplaceAll(locationOrTarget(r), `\`, "/")
	var region *sarifRegion
	if m := fileLoc.FindStringSubmatch(loc); m != nil {
		line, _ := strconv.Atoi(m[2])
		if line < 1 {
			line = 1
		}
		region = &sarifRegion{StartLine: line}
		if m[3] != "" {
			region.StartColumn, _ = strconv.Atoi(m[3])
		}
		loc = m[1]
	}
	loc = strings.TrimPrefix(loc, "./")
	art := sarifArtifact{}
	if rel, ok := relToRoot(loc, r.Meta["root"]); ok {
		loc = rel
	}
	if strings.HasPrefix(loc, "/") || (len(loc) > 1 && loc[1] == ':') {
		art.URI = fileURI(loc) // kök bilinmiyor: mutlak file:// URI
	} else {
		art.URI = (&url.URL{Path: loc}).EscapedPath()
		if r.Meta["root"] != "" {
			art.URIBaseID = srcRootID
		}
	}
	return sarifLocation{sarifPhysical{ArtifactLocation: art, Region: region}}
}

// fileURI yolu URI'ye çevirir; mutlak yollar file:// alır, göreliler olduğu gibi kalır.
func fileURI(p string) string {
	p = strings.ReplaceAll(p, `\`, "/")
	if len(p) > 1 && p[1] == ':' {
		p = "/" + p // C:/x -> /C:/x
	}
	esc := (&url.URL{Path: p}).EscapedPath()
	if strings.HasPrefix(p, "/") {
		return "file://" + esc
	}
	return esc
}

// srcRootBase ilk yerel bulgunun Meta["root"] değerinden file:// kök URI'sini (sonda "/") üretir.
func srcRootBase(fs []protocols.Result) (string, bool) {
	for _, f := range fs {
		if root := f.Meta["root"]; root != "" && !isNetworkResult(f) {
			u := fileURI(root)
			if !strings.HasSuffix(u, "/") {
				u += "/"
			}
			return u, true
		}
	}
	return "", false
}

func (SARIF) Write(w io.Writer, findings []protocols.Result, sum Summary) error {
	sorted := sortedFindings(findings)

	// şablon başına bir kural; ilk görülen bulgudan beslenir, kimliğe göre sıralanır
	first := map[string]protocols.Result{}
	for _, f := range sorted {
		if _, ok := first[f.TemplateID]; !ok {
			first[f.TemplateID] = f
		}
	}
	ids := make([]string, 0, len(first))
	for id := range first {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	index := map[string]int{}
	rules := make([]sarifRule, 0, len(ids))
	for i, id := range ids {
		index[id] = i
		rules = append(rules, buildRule(first[id]))
	}

	results := make([]sarifResult, 0, len(sorted))
	for _, f := range sorted {
		msg := f.Name
		if ev := oneLine(f.Evidence); ev != "" {
			if len(ev) > 300 {
				ev = ev[:300] + "…"
			}
			msg += ": " + ev
		}
		props := map[string]any{"severity": f.Severity.String()}
		if f.Target != "" {
			props["target"] = f.Target
		}
		results = append(results, sarifResult{
			RuleID:              f.TemplateID,
			RuleIndex:           index[f.TemplateID],
			Level:               sarifLevel(f.Severity),
			Message:             sarifText{Text: msg},
			Locations:           []sarifLocation{sarifLocationOf(f)},
			PartialFingerprints: map[string]string{SARIFFingerprintKey: baseline.Fingerprint(f)},
			Properties:          props,
		})
	}

	inv := sarifInvocation{ExecutionSuccessful: true}
	for _, e := range sum.Errors {
		inv.Notifications = append(inv.Notifications, sarifNotifier{Level: "warning", Message: sarifText{Text: e}})
	}

	var bases map[string]sarifBase
	if u, ok := srcRootBase(sorted); ok {
		bases = map[string]sarifBase{srcRootID: {URI: u}}
	}
	var runProps map[string]any
	if e := sum.Excluded; e != nil {
		runProps = map[string]any{"nobetci_excluded": e}
	}
	doc := sarifLog{
		Schema:  sarifSchema,
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name: "Nöbetçi", Version: sum.Version, SemanticVer: semver(sum.Version),
				InformationURI: sarifURI, Rules: rules,
			}},
			Invocations:        []sarifInvocation{inv},
			OriginalURIBaseIDs: bases,
			Results:            results,
			Properties:         runProps,
		}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(doc)
}

// semver "0.1.0-dev" gibi sürümleri olduğu gibi, boşu boş döner.
func semver(v string) string { return strings.TrimPrefix(v, "v") }

func buildRule(f protocols.Result) sarifRule {
	desc := f.Meta["description"]
	if desc == "" {
		desc = f.Name
	}
	rem := f.Meta["remediation"]
	if rem == "" {
		rem = "Şablon bir çözüm önerisi belirtmemiş."
	}
	md := "**Çözüm:** " + rem
	if refs := referencesOf(f); len(refs) > 0 {
		md += "\n\n**Referanslar:**\n"
		for _, r := range refs {
			md += "- " + r + "\n"
		}
	}
	tags := append([]string{"security"}, tagsOf(f)...)
	// OZ-018: GitHub code scanning "external/cwe/cwe-NNN" etiketini CWE bağlantısı olarak tanır.
	for _, c := range classList(f, "cwe") {
		tags = append(tags, "external/cwe/"+cweTag(c))
	}
	rule := sarifRule{
		ID:               f.TemplateID,
		Name:             f.TemplateID,
		ShortDescription: sarifText{Text: f.Name},
		FullDescription:  sarifText{Text: desc},
		Help:             sarifText{Text: rem, Markdown: md},
		DefaultConfig:    sarifConfig{Level: sarifLevel(f.Severity)},
		Properties: sarifRuleProps{
			Tags: tags, SecuritySeverity: sarifSeverity[f.Severity], Precision: "high",
		},
	}
	for _, fw := range complianceFrameworks {
		if l := classList(f, fw.Key); len(l) > 0 {
			if rule.Properties.Classification == nil {
				rule.Properties.Classification = map[string][]string{}
			}
			rule.Properties.Classification[fw.Key] = l
		}
	}
	for _, r := range referencesOf(f) {
		if strings.HasPrefix(r, "https://") || strings.HasPrefix(r, "http://") {
			rule.HelpURI = r
			break
		}
	}
	return rule
}
