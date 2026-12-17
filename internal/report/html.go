package report

import (
	"html/template"
	"io"
	"net/url"
	"sort"
	"strings"

	"github.com/atg06/nobetci/internal/protocols"
)

func init() { Register("html", HTML{}) }

// HTML tek dosyalık, gömülü CSS/JS'li, dış kaynaksız, filtrelenebilir rapordur.
// Tüm dinamik içerik html/template ile bağlama göre kaçışlanır. OZ-009
type HTML struct{}

type htmlCard struct {
	Key, Label string
	Count, Pct int
}

type htmlFinding struct {
	protocols.Result
	Sev         string
	Upper       string
	Loc         string
	Tags        []string
	TagsAttr    string
	Description string
	Remediation string
	EvidenceTxt string
	ExtractedKV []htmlKV
	Refs        []htmlRef
	Badges      []htmlBadge // tümü
	TopBadges   []htmlBadge // başlıkta görünen CWE + OWASP
}

type htmlKV struct{ K, V string }

// htmlBadge OZ-018 sınıflandırma rozeti; CWE için MITRE bağlantısı taşır.
type htmlBadge struct {
	Fw   string // CWE, OWASP, NIST, CIS, MITRE
	Cls  string // css sınıfı (küçük harf anahtar)
	Text string
	Href string
}

type htmlCompRow struct {
	Framework, Control string
	Findings           int
	Templates          string
}

type htmlRef struct {
	Text string
	Href string // yalnız http(s); aksi halde boş (bağlantı yapılmaz)
}

type htmlView struct {
	Summary    Summary
	Total      int
	Cards      []htmlCard
	Findings   []htmlFinding
	AllTags    []string
	Errors     []string
	Duration   string
	Compliance []htmlCompRow
}

func buildHTMLView(findings []protocols.Result, sum Summary) htmlView {
	counts := CountBySeverity(findings)
	v := htmlView{Summary: sum, Total: len(findings), Errors: sum.Errors}
	if sum.Duration > 0 {
		v.Duration = sum.Duration.Round(1e6).String()
	}
	for _, s := range descendingSeverities() {
		pct := 0
		if len(findings) > 0 {
			pct = counts[s] * 100 / len(findings)
		}
		v.Cards = append(v.Cards, htmlCard{Key: s.String(), Label: strings.ToUpper(s.String()), Count: counts[s], Pct: pct})
	}
	tagSet := map[string]bool{}
	for _, f := range sortedFindings(findings) {
		hf := htmlFinding{
			Result: f, Sev: f.Severity.String(), Upper: strings.ToUpper(f.Severity.String()),
			Loc: locationOrTarget(f), Tags: tagsOf(f),
			Description: f.Meta["description"], Remediation: f.Meta["remediation"], EvidenceTxt: f.Evidence,
		}
		for _, fw := range complianceFrameworks {
			short := strings.Fields(fw.Name)[0]
			for _, c := range classList(f, fw.Key) {
				bd := htmlBadge{Fw: short, Cls: fw.Key, Text: c}
				if fw.Key == "cwe" {
					bd.Href = cweURL(c)
				}
				hf.Badges = append(hf.Badges, bd)
				if fw.Key == "cwe" || fw.Key == "owasp" {
					hf.TopBadges = append(hf.TopBadges, bd)
				}
			}
		}
		hf.TagsAttr = strings.Join(hf.Tags, ",")
		for _, t := range hf.Tags {
			tagSet[t] = true
		}
		for _, k := range sortedKeys(f.Extracted) {
			hf.ExtractedKV = append(hf.ExtractedKV, htmlKV{k, strings.Join(f.Extracted[k], ", ")})
		}
		for _, r := range referencesOf(f) {
			ref := htmlRef{Text: r}
			if u, err := url.Parse(r); err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" {
				ref.Href = r
			}
			hf.Refs = append(hf.Refs, ref)
		}
		v.Findings = append(v.Findings, hf)
	}
	for _, r := range BuildCompliance(findings) {
		v.Compliance = append(v.Compliance, htmlCompRow{r.Framework, r.Control, r.Findings, strings.Join(r.Templates, ", ")})
	}
	for t := range tagSet {
		v.AllTags = append(v.AllTags, t)
	}
	sort.Strings(v.AllTags)
	return v
}

var htmlTmpl = template.Must(template.New("report").Parse(htmlSource))

func (HTML) Write(w io.Writer, findings []protocols.Result, sum Summary) error {
	return htmlTmpl.Execute(w, buildHTMLView(findings, sum))
}

const htmlSource = `<!DOCTYPE html>
<html lang="tr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:">
<meta name="referrer" content="no-referrer">
<title>Nöbetçi — Güvenlik Raporu</title>
<style>
:root{--bg:#0b0f17;--bg2:#111826;--panel:#141c2c;--line:#222e45;--fg:#d7e0f0;--dim:#8493ad;--accent:#5eead4;
--critical:#ff3b6b;--high:#ff8a3d;--medium:#f5c542;--low:#4ade80;--info:#60a5fa;
--mono:ui-monospace,SFMono-Regular,"JetBrains Mono",Menlo,Consolas,"Liberation Mono",monospace;
--sans:system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif}
*{box-sizing:border-box}
html{background:var(--bg)}
body{margin:0;color:var(--fg);font:15px/1.55 var(--sans);
background:radial-gradient(900px 400px at 85% -10%,rgba(94,234,212,.10),transparent),radial-gradient(700px 400px at -10% 0%,rgba(96,165,250,.08),transparent),var(--bg);min-height:100vh}
.wrap{max-width:1080px;margin:0 auto;padding:32px 20px 64px}
header.top{display:flex;align-items:center;gap:16px;flex-wrap:wrap;margin-bottom:28px}
.logo{font:700 26px/1 var(--mono);letter-spacing:.14em;color:var(--accent);text-shadow:0 0 22px rgba(94,234,212,.45)}
.logo i{font-style:normal;color:var(--fg)}
.meta{font:12px var(--mono);color:var(--dim);margin-left:auto;text-align:right}
.meta b{color:var(--fg);font-weight:600}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:12px}
.card{background:linear-gradient(180deg,var(--panel),var(--bg2));border:1px solid var(--line);border-radius:12px;padding:14px 16px;
cursor:pointer;transition:transform .15s,border-color .15s;text-align:left;color:inherit;font:inherit}
.card:hover{transform:translateY(-2px);border-color:#34466b}
.card .n{font:700 34px/1.1 var(--mono)}
.card .l{font:600 11px var(--mono);letter-spacing:.14em;color:var(--dim)}
.card.total .n{color:var(--accent)}
.card.critical .n{color:var(--critical)}.card.high .n{color:var(--high)}.card.medium .n{color:var(--medium)}.card.low .n{color:var(--low)}.card.info .n{color:var(--info)}
.card.zero .n{color:#3b4862}
.card[aria-pressed=true]{border-color:var(--accent);box-shadow:0 0 0 1px var(--accent) inset}
.bar{display:flex;height:10px;border-radius:99px;overflow:hidden;background:var(--bg2);border:1px solid var(--line);margin:18px 0 26px}
.bar span{display:block;height:100%}
.bar .critical{background:var(--critical)}.bar .high{background:var(--high)}.bar .medium{background:var(--medium)}.bar .low{background:var(--low)}.bar .info{background:var(--info)}
.tools{position:sticky;top:0;z-index:5;background:rgba(11,15,23,.92);backdrop-filter:blur(8px);padding:12px 0;border-bottom:1px solid var(--line);margin-bottom:16px}
.tools input[type=search]{width:100%;padding:11px 14px;border-radius:10px;border:1px solid var(--line);background:var(--panel);color:var(--fg);font:14px var(--mono);outline:none}
.tools input[type=search]:focus{border-color:var(--accent);box-shadow:0 0 0 3px rgba(94,234,212,.15)}
.chips{display:flex;flex-wrap:wrap;gap:6px;margin-top:10px;align-items:center}
.chip{font:12px var(--mono);padding:4px 10px;border-radius:99px;border:1px solid var(--line);background:var(--panel);color:var(--dim);cursor:pointer}
.chip:hover{color:var(--fg)}
.chip[aria-pressed=true]{background:rgba(94,234,212,.12);border-color:var(--accent);color:var(--accent)}
.chip.sev[aria-pressed=true]{color:var(--fg)}
.count{margin-left:auto;font:12px var(--mono);color:var(--dim)}
.sep{width:1px;height:18px;background:var(--line);margin:0 4px}
details.f{background:var(--panel);border:1px solid var(--line);border-left:4px solid var(--c,#555);border-radius:10px;margin:10px 0;overflow:hidden}
details.f.critical{--c:var(--critical)}details.f.high{--c:var(--high)}details.f.medium{--c:var(--medium)}details.f.low{--c:var(--low)}details.f.info{--c:var(--info)}
details.f[open]{border-color:#34466b;border-left-color:var(--c)}
details.f>summary{list-style:none;cursor:pointer;display:flex;gap:12px;align-items:center;padding:12px 14px;flex-wrap:wrap}
details.f>summary::-webkit-details-marker{display:none}
details.f>summary::before{content:"\25B8";color:var(--dim);transition:transform .15s}
details.f[open]>summary::before{transform:rotate(90deg)}
.badge{font:700 10.5px var(--mono);letter-spacing:.12em;padding:3px 8px;border-radius:6px;color:#0b0f17;background:var(--c)}
.fid{font:600 13px var(--mono);color:var(--accent)}
.fname{flex:1 1 240px;font-weight:600}
.floc{font:12px var(--mono);color:var(--dim);overflow-wrap:anywhere}
.body{padding:2px 16px 16px;border-top:1px dashed var(--line)}
.body h4{font:600 11px var(--mono);letter-spacing:.14em;text-transform:uppercase;color:var(--dim);margin:16px 0 6px}
.body p{margin:0}
pre.ev{margin:0;padding:12px 14px;background:#0a0e15;border:1px solid var(--line);border-radius:8px;font:12.5px/1.5 var(--mono);color:#b6f5e8;white-space:pre-wrap;overflow-wrap:anywhere}
.fix{border-left:3px solid var(--low);background:rgba(74,222,128,.06);padding:10px 14px;border-radius:0 8px 8px 0}
.body ul{margin:0;padding-left:18px}
.body a{color:var(--info);overflow-wrap:anywhere}
.kv{font:12.5px var(--mono)}.kv b{color:var(--dim);font-weight:500}
.tag{font:11px var(--mono);color:var(--dim);border:1px solid var(--line);border-radius:6px;padding:1px 7px;margin-right:4px;display:inline-block}
.cls{font:600 10.5px var(--mono);letter-spacing:.04em;padding:2px 7px;border-radius:6px;border:1px solid #2c6f66;color:var(--accent);background:rgba(94,234,212,.08);text-decoration:none;display:inline-block;margin:0 4px 4px 0}
.cls.owasp{border-color:#6b5a1f;color:var(--medium);background:rgba(245,197,66,.08)}
.cls.nist,.cls.cis,.cls.mitre{border-color:#35507f;color:var(--info);background:rgba(96,165,250,.08)}
.comp{margin:0 0 22px;background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:6px 16px 14px}
.comp summary{cursor:pointer;font:600 12px var(--mono);letter-spacing:.14em;color:var(--dim);padding:10px 0;text-transform:uppercase}
.comp p.note{margin:0 0 10px;font:12px var(--mono);color:var(--dim)}
.comp table{width:100%;border-collapse:collapse;font:12.5px var(--mono)}
.comp th{text-align:left;color:var(--dim);font-weight:600;border-bottom:1px solid var(--line);padding:6px 8px}
.comp td{padding:6px 8px;border-bottom:1px dashed var(--line);vertical-align:top;overflow-wrap:anywhere}
.comp td.n{text-align:right;color:var(--fg)}
.empty{padding:48px;text-align:center;color:var(--dim);border:1px dashed var(--line);border-radius:12px;font:14px var(--mono)}
.errs{margin-top:28px;border:1px solid #5a4a1a;background:rgba(245,197,66,.06);border-radius:10px;padding:12px 16px}
.errs h3{margin:0 0 6px;font:600 12px var(--mono);letter-spacing:.12em;color:var(--medium)}
.errs li{font:12.5px var(--mono);color:var(--dim)}
footer{margin-top:40px;text-align:center;font:11.5px var(--mono);color:#53617c}
.hidden{display:none!important}
@media print{
html,body{background:#fff!important;color:#000!important}
.tools,.cards .card:hover{display:none!important}
.card,details.f,.errs,pre.ev,.fix{background:#fff!important;border-color:#bbb!important;color:#000!important;box-shadow:none!important}
.logo,.fid,.card .n,.floc,.meta,.body h4,.tag,.errs li,footer{color:#000!important;text-shadow:none!important}
.badge{color:#000!important;border:1px solid #000;background:#fff!important}
details.f{break-inside:avoid}
pre.ev{color:#000!important}
}
</style>
</head>
<body>
<div class="wrap">
<header class="top">
<div class="logo">N<i>Ö</i>BETÇİ</div>
<div class="meta">{{if .Summary.Version}}sürüm <b>{{.Summary.Version}}</b><br>{{end}}<b>{{.Summary.Targets}}</b> hedef · <b>{{.Summary.Templates}}</b> şablon{{if .Duration}} · {{.Duration}}{{end}}{{if .Summary.Suppressed}}<br><b>{{.Summary.Suppressed}}</b> bulgu baseline ile bastırıldı{{end}}{{with .Summary.Excluded}}<br>Dışlanan: <b>{{len .Patterns}}</b> desen ({{range $i, $p := .Patterns}}{{if $i}}, {{end}}<code>{{$p}}</code>{{end}}), <b>{{.Files}}</b> dosya atlandı · {{.Source}}{{end}}</div>
</header>

<section class="cards" aria-label="Özet">
<div class="card total"><div class="n">{{.Total}}</div><div class="l">TOPLAM</div></div>
{{range .Cards}}<button type="button" class="card {{.Key}}{{if eq .Count 0}} zero{{end}}" data-sev="{{.Key}}" aria-pressed="false" title="{{.Label}} bulgularını filtrele"><div class="n">{{.Count}}</div><div class="l">{{.Label}}</div></button>
{{end}}</section>

<div class="bar" role="img" aria-label="Derece dağılımı">{{range .Cards}}{{if .Count}}<span class="{{.Key}}" style="width:{{.Pct}}%" title="{{.Label}}: {{.Count}}"></span>{{end}}{{end}}</div>

{{if .Compliance}}<details class="comp" id="compliance" open><summary>Uyum kapsamı</summary>
<p class="note">Bulguların eşlendiği çerçeve kontrolleri. Puan ya da yüzde değildir; yalnız ihlal edilen kontroller listelenir.</p>
<table><thead><tr><th>Çerçeve</th><th>Kontrol</th><th>Bulgu</th><th>Şablonlar</th></tr></thead><tbody>
{{range .Compliance}}<tr><td>{{.Framework}}</td><td>{{.Control}}</td><td class="n">{{.Findings}}</td><td>{{.Templates}}</td></tr>
{{end}}</tbody></table></details>
{{end}}
<div class="tools">
<input type="search" id="q" placeholder="ara: kimlik, ad, konum, kanıt…" aria-label="Bulgularda ara" autocomplete="off">
<div class="chips" id="chips">
{{range .Cards}}<button type="button" class="chip sev" data-sev="{{.Key}}" aria-pressed="false">{{.Label}}</button>{{end}}
{{if .AllTags}}<span class="sep"></span>{{range .AllTags}}<button type="button" class="chip tg" data-tag="{{.}}" aria-pressed="false">#{{.}}</button>{{end}}{{end}}
<span class="count" id="count" aria-live="polite"></span>
</div>
</div>

<main id="list">
{{range .Findings}}<details class="f {{.Sev}}" data-sev="{{.Sev}}" data-tags="{{.TagsAttr}}">
<summary><span class="badge">{{.Upper}}</span><span class="fid">{{.TemplateID}}</span><span class="fname">{{.Name}}</span><span class="floc">{{.Loc}}</span>{{range .TopBadges}}<span class="cls {{.Cls}}" title="{{.Fw}}">{{.Text}}</span>{{end}}</summary>
<div class="body">
{{if .Description}}<h4>Açıklama</h4><p>{{.Description}}</p>{{end}}
{{if .Target}}<h4>Hedef</h4><p class="kv">{{.Target}}</p>{{end}}
{{if .EvidenceTxt}}<h4>Kanıt</h4><pre class="ev">{{.EvidenceTxt}}</pre>{{end}}
{{if .ExtractedKV}}<h4>Çıkarılan değerler</h4><p class="kv">{{range .ExtractedKV}}<b>{{.K}}:</b> {{.V}}<br>{{end}}</p>{{end}}
{{if .Remediation}}<h4>Çözüm önerisi</h4><div class="fix">{{.Remediation}}</div>{{end}}
{{if .Refs}}<h4>Referanslar</h4><ul>{{range .Refs}}<li>{{if .Href}}<a href="{{.Href}}" rel="noopener noreferrer nofollow" target="_blank">{{.Text}}</a>{{else}}{{.Text}}{{end}}</li>{{end}}</ul>{{end}}
{{if .Badges}}<h4>Uyum sınıflandırması</h4><p>{{range .Badges}}{{if .Href}}<a class="cls" href="{{.Href}}" rel="noopener noreferrer nofollow" target="_blank" title="{{.Fw}}">{{.Text}}</a>{{else}}<span class="cls {{.Cls}}" title="{{.Fw}}">{{.Text}}</span>{{end}}{{end}}</p>{{end}}
{{if .Tags}}<h4>Etiketler</h4><p>{{range .Tags}}<span class="tag">{{.}}</span>{{end}}</p>{{end}}
</div>
</details>
{{end}}</main>
<div class="empty{{if .Findings}} hidden{{end}}" id="empty">{{if .Findings}}filtreyle eşleşen bulgu yok{{else}}bulgu yok — nöbet temiz{{end}}</div>

{{if .Errors}}<section class="errs"><h3>UYARILAR VE HATALAR ({{len .Errors}})</h3><ul>{{range .Errors}}<li>{{.}}</li>{{end}}</ul></section>{{end}}

<footer>Nöbetçi · savunma odaklı güvenlik duruş denetimi · bu rapor tek dosyadır, dış kaynak yüklemez</footer>
</div>
<script>
(function(){
var q=document.getElementById('q'),list=[].slice.call(document.querySelectorAll('details.f')),
empty=document.getElementById('empty'),count=document.getElementById('count'),
sevOn={},tagOn={};
function toggle(map,key,btns){
  if(map[key]){delete map[key];}else{map[key]=true;}
  btns.forEach(function(b){var k=b.getAttribute('data-sev')||b.getAttribute('data-tag');if(k===key){b.setAttribute('aria-pressed',map[key]?'true':'false');}});
  apply();
}
function apply(){
  var term=q.value.trim().toLowerCase(),sevs=Object.keys(sevOn),tags=Object.keys(tagOn),shown=0;
  list.forEach(function(el){
    var ok=true;
    if(sevs.length&&!sevOn[el.getAttribute('data-sev')]){ok=false;}
    if(ok&&tags.length){
      var have=(el.getAttribute('data-tags')||'').split(',');
      ok=tags.every(function(t){return have.indexOf(t)>=0;});
    }
    if(ok&&term){ok=el.textContent.toLowerCase().indexOf(term)>=0;}
    el.classList.toggle('hidden',!ok);
    if(ok){shown++;}
  });
  count.textContent=shown+' / '+list.length+' bulgu';
  if(list.length){empty.classList.toggle('hidden',shown>0);}
}
var sevBtns=[].slice.call(document.querySelectorAll('[data-sev][aria-pressed]')),
tagBtns=[].slice.call(document.querySelectorAll('.chip.tg'));
sevBtns.forEach(function(b){b.addEventListener('click',function(){toggle(sevOn,b.getAttribute('data-sev'),sevBtns);});});
tagBtns.forEach(function(b){b.addEventListener('click',function(){toggle(tagOn,b.getAttribute('data-tag'),tagBtns);});});
q.addEventListener('input',apply);
document.addEventListener('keydown',function(e){if(e.key==='/'&&document.activeElement!==q){e.preventDefault();q.focus();}});
var wasOpen=[];
window.addEventListener('beforeprint',function(){wasOpen=list.map(function(d){return d.open;});list.forEach(function(d){d.open=true;});});
window.addEventListener('afterprint',function(){list.forEach(function(d,i){d.open=!!wasOpen[i];});});
apply();
})();
</script>
</body>
</html>
`
