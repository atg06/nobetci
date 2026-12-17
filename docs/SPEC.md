# Nöbetçi — Spec v1.0

**Tek cümle:** Nuclei'nin şablon felsefesini *savunma tarafına* taşıyan, tek ikili (single binary), YAML şablonlu **güvenlik duruş denetim motoru**. Kendi sunucunu, repo'nu, konteyner/IaC dosyalarını ve kendi web servislerini denetler; saldırı/exploit içermez.

## Felsefe
1. **Her kontrol bir şablondur.** Kod değil veri. Topluluk şablon yazar, motor değişmez.
2. **Kanıt yoksa bulgu yok.** Her bulgu: şablon kimliği, hedef, konum (dosya:satır / URL), eşleşen kanıt (gizli bilgiler maskeli), çözüm önerisi.
3. **Zararsız varsayılan.** Ağ modülleri sadece GET/HEAD ve TLS el sıkışması yapar; kapsam dışı host'a istek atılmaz; hız sınırı varsayılan açık.
4. **CI dostu.** SARIF, JSON/JSONL, `--fail-on` çıkış kodu, baseline ile yalnızca yeni bulgular.
5. **Güzel çıktı.** Terminalde okunur özet, tek dosyalık şık HTML rapor.

## Kapsam dışı
Exploit/payload üretimi, brute-force, port tarama, aktif saldırı, kimlik bilgisi deneme, puanlama platformu (Siber Karne ile çakışmaz), GUI uygulaması.

## Özellikler
| Kimlik | Özellik | Kabul kriteri |
|---|---|---|
| OZ-001 | Şablon DSL + yükleyici + `validate` | YAML şablon şeması (id, info{name, author, severity, tags, description, remediation, references}, protokol blokları); hatalı şablon satır bilgisiyle reddedilir; dizinden özyinelemeli yükleme |
| OZ-002 | Motor | İşçi havuzu (-c), hız sınırı (-rl), hedef listesi (-t/-l), filtre (--tags, --exclude-tags, --severity, --id), bağlam iptali, deterministik sıralı çıktı |
| OZ-003 | Eşleştiriciler & çıkarıcılar | matcher: word, regex, status, size, header, yamlpath/jsonpath (`path` + `equals/exists/not-exists/regex`); `negative`, `condition: and/or`, `matchers-condition`; extractor: regex(group), kv |
| OZ-004 | `file` protokolü | glob yolları, `--root` ile alternatif kök (test için), satır numarası kanıtı, boyut sınırı, ikili dosya atlama |
| OZ-005 | `secrets` protokolü | regex kuralları + Shannon entropi eşiği, `.gitignore` benzeri hariç tutma, kanıt maskeleme (ilk 4 karakter + ***), satır/sütun |
| OZ-006 | `http` protokolü (pasif) | sadece GET/HEAD; başlık, çerez bayrakları, gövde eşleştirme; yönlendirme limiti; kapsam koruması (hedefin host'u dışına çıkmaz); zaman aşımı |
| OZ-007 | `tls` protokolü | sertifika bitiş (gün eşiği), self-signed, ana makine adı uyuşmazlığı, TLS sürümü (<1.2), zayıf şifre takımları |
| OZ-008 | `iac` protokolü | Dockerfile (talimat düzeyinde), docker-compose, Kubernetes manifestleri (çok dokümanlı YAML) yol tabanlı kontroller |
| OZ-009 | Raporlayıcılar | console (renkli, özet tablosu), JSON, JSONL, SARIF 2.1.0, Markdown, HTML (tek dosya, gömülü CSS/JS, filtrelenebilir) |
| OZ-010 | Baseline | kararlı bulgu parmak izi (sha256: şablon+hedef+konum+kanıt), `baseline create`, `scan --baseline` ile bastırma |
| OZ-011 | Şablon kütüphanesi | ≥60 şablon: linux sertleştirme, ssh, sudo, web başlıkları, çerez, tls, docker, compose, k8s, gizli bilgiler, CI (GitHub Actions) |
| OZ-012 | CLI | `scan`, `validate`, `list`, `init`, `baseline`, `version`; `--fail-on <severity>` çıkış kodu 1; hata = 2 |

## Mimari
```
cmd/nobetci          CLI
internal/template    şema, yükleme, doğrulama           (OZ-001)
internal/engine      planlayıcı, havuz, hız sınırı       (OZ-002)
internal/match       matcher/extractor                   (OZ-003)
internal/protocols/{file,secrets,http,tls,iac}           (OZ-004..008)
internal/report      console,json,jsonl,sarif,md,html    (OZ-009)
internal/baseline                                         (OZ-010)
templates/           şablon kütüphanesi                   (OZ-011)
testdata/            sahte fixture'lar
```
Protokoller `protocols.Register()` ile kayıt olur; motor protokolleri arayüz üzerinden çağırır. Bağımlılık: yalnız Go stdlib + `github.com/goccy/go-yaml`, vendor dizininde.

## Faz 5 — "En gelişmiş" genişleme (v2.0)
| Kimlik | Özellik | Kabul kriteri |
|---|---|---|
| OZ-013 | `deps` protokolü (SCA) | go.mod, package-lock.json, requirements.txt, poetry.lock, Cargo.lock, composer.lock, Gemfile.lock ayrıştırma; çevrimdışı OSV JSON veritabanına karşı semver/PEP440 aralık eşleşmesi; bulguda CVE/GHSA, düzeltilmiş sürüm |
| OZ-014 | SBOM | `nobetci sbom` → CycloneDX 1.5 JSON (bileşen, purl, lisans varsa) |
| OZ-015 | FIM (dosya bütünlüğü) | `nobetci fim init/check`: kritik dosyaların sha256+mod+sahip anlık görüntüsü; eklenen/silinen/değişen dosyalar bulgu olarak |
| OZ-016 | Nöbet modu (`watch`) | periyodik tarama, önceki çalıştırmayla fark, yalnız YENİ/ÇÖZÜLEN bulgular; isteğe bağlı webhook (Slack/Discord/genel JSON), geçmiş dizini |
| OZ-017 | `winreg` protokolü | Windows kayıt defteri salt-okunur kontrolleri (`reg query`), Windows dışında atlanır; SMBv1, UAC, RDP NLA, LLMNR, Defender, firewall şablonları |
| OZ-018 | Uyum eşlemesi | şablonlarda `classification: {cwe, cis, owasp, nist}`; rapora çerçeve bazlı kapsama tablosu (puan değil) |
| OZ-019 | Yerel panel (`serve`) | yalnız 127.0.0.1, geçmiş taramalar, trend grafiği, bulgu detayı; gömülü tek ikili, dış CDN yok |
| OZ-020 | Düzeltme önizleme | `--fix-preview`: sshd_config / Dockerfile / k8s için şablonun `fix` bloğundan unified diff üretir; dosyaya YAZMAZ |
