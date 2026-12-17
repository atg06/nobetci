# Nöbetçi Şablon Rehberi

Bu rehber, Nöbetçi şablonlarının (YAML) alanlarını, her protokolün blok şemasını ve eşleştirici/çıkarıcı referansını anlatır. Her alan adı ve varsayılan değer kaynak koddan (`internal/template`, `internal/match`, `internal/protocols/*`) alınmıştır.

## 1. Şablon yapısı

```yaml
id: ornek-kontrol            # zorunlu
info:                        # zorunlu
  name: Örnek kontrol        # zorunlu, boş olamaz
  severity: medium           # zorunlu: info | low | medium | high | critical
  author: ekibiniz           # metin ya da metin listesi
  tags: [web, headers]       # virgüllü metin ya da liste
  description: Ne bulunduğu.
  remediation: Nasıl düzeltileceği.
  references: [https://...]  # metin ya da liste
  metadata: {}               # serbest biçim, yok sayılır
http:                        # protokol bloğu: map ya da liste
  - ...
```

Kurallar:

- `id` küçük harf, rakam, `.`, `_` ve `-` içerir; ilk karakter harf ya da rakamdır (`^[a-z0-9][a-z0-9._-]*$`). Bir dosyada yalnız bir şablon olabilir.
- `info` içinde yukarıdaki dışında bir alan varsa hata verilir. `severity` büyük/küçük harf duyarsızdır.
- En az bir protokol anahtarı zorunludur: `file`, `secrets`, `http`, `tls`, `iac`, `deps`, `winreg`. Her protokol anahtarı tek bir blok (map) ya da blok listesi alır.
- Protokoller hedef türüne göre çalışır (K-021): `file`, `secrets`, `iac`, `deps`, `winreg` yerel hedefte (`--root`); `http` ve `tls` ağ hedefinde (`-t`, `-l`) çalışır.
- Protokol blokları `yaml.Strict` ile çözülür: bilinmeyen bir alan (ör. `matcher` yerine `matchers` yazmak gibi yazım hataları) doğrudan hata olur.
- Motor her bulguya `protocol`, `description`, `remediation`, `references` ve `tags` bilgilerini ekler.
- `info.classification` ve üst düzeydeki `fix` bloğu isteğe bağlıdır (bkz. aşağıdaki "Uyum sınıflandırması" ve "Düzeltme önizleme" bölümleri).

## 2. Ortak eşleştiriciler (`matchers`)

Her eşleştirici `type` alanıyla başlar. Protokol bloklarında `matchers` listesi kullanılır.

| Alan | Değerler | Açıklama |
|---|---|---|
| `type` | `word`, `regex`, `status`, `size`, `header`, `path` | Zorunlu. |
| `part` | `body` (varsayılan), `header`/`headers`, `all`/`response` | Eşleşilecek bölüm. `http` bloğunda ek olarak `cookie`/`cookies` ve `status`. |
| `words` | metin listesi | `word` için zorunlu. Metnin içinde geçtiğini arar. |
| `regex` | metin listesi | `regex` için zorunlu. `path` ile de kullanılabilir. |
| `status` | tam sayı listesi | `status` için zorunlu. |
| `size` | tam sayı listesi | `size` için zorunlu. Gövdenin bayt sayısı ile karşılaştırılır. |
| `size-op` | `eq` (varsayılan), `gt`, `gte`, `lt`, `lte` | `size` ile birlikte. |
| `header` | başlık adı | `header` için zorunlu. Büyük/küçük harf duyarsız. |
| `path` | yol ifadesi | `path` için zorunlu. `equals`, `regex` ya da `exists` ile birlikte. |
| `equals` | değer ya da liste | `path` ve `header` için. Sayı, metin ve bool değerleri gevşek karşılaştırılır. |
| `exists` | `true` / `false` | `header` ve `path` için. `false` ise yokluk eşleşir. |
| `negative` | `true` / `false` | Sonucu tersine çevirir. |
| `quantifier` | `any` (varsayılan) / `all` | Yalnız `path`. `any`: `[*]` genişlemesinin herhangi bir öğesi koşulu sağlarsa eşleşir. `all`: ilk (en dıştaki) `[*]` genişlemesinin HER öğesi sağlamalıdır (iç jokerler öğe içinde `any` kalır). Aşağıdaki "quantifier" bölümüne bakın. |
| `condition` | `and` / `or` | `words` ve `regex` öğeleri arasındaki birleşim. Varsayılan `or`. |
| `case-insensitive` | `true` / `false` | `word`, `regex` ve `equals` için. |

Notlar:

- `header` eşleştiricisinde `words`, `regex` ya da `equals` yoksa başlığın varlığı yeterlidir. `exists: false` ise başlığın yokluğu eşleşir.
- `path` eşleştiricisinde yol sözdizimi `a.b[0].c[*].d` ve `a['x.y']` biçimindedir. `[*]` bir listenin ya da haritanın tüm öğelerini dolaşır. Kanıt `yol=değer` biçiminde yazılır (ör. `cookies[*].secure=false`).

**quantifier (`any` | `all`)**

`path` eşleştiricisi varsayılan olarak "herhangi biri" (`any`) anlamındadır: `containers[*].securityContext.privileged: true` iki konteynerden biri ayrıcalıklıysa eşleşir. "Her konteyner şunu yapmalı" kontrolleri `any` ile yanlış negatif verir (sertleştirilmiş konteyner çıplak olanı maskeler); bunun için `quantifier: all` kullanın. `all` ilk `[*]` genişlemesinin her öğesini ayrı ayrı sınar; kalan yol o öğeye göre değerlendirilir.

| Yazım | Anlamı |
|---|---|
| `quantifier: all` | HER öğe koşulu sağlar (`equals`/`regex` ya da `exists: true` ise değer vardır; `exists: false` ise yoktur). |
| `quantifier: all` + `negative: true` | "Hepsi sağlamıyor" değil, **"en az bir öğe sağlamıyor"** (= `all`'ın tersi). Örn. "en az bir konteyner `allowPrivilegeEscalation: false` ayarlamamış". |
| `quantifier: any` + `negative: true` | Hiçbir öğe sağlamıyor (eski davranış). |

Boş genişleme (dizi yok ya da boş): `all` eşleşmez (false); `negative` ile birleşince eşleşir. Bu yüzden "konteyner yokken bulgu çıkmasın" için yanına `allContainers[*].image` + `exists: true` korumasını ekleyin. Jokersiz yolda `all`, `any` ile aynıdır. `quantifier` yalnız `path` eşleştiricisinde geçerlidir.

Kanıt (`all` + `negative`): ilk ihlal eden öğenin somut yolu ve varsa `name`/`image` alanları, örn. `allContainers[1].securityContext.allowPrivilegeEscalation (yok) [name=sidecar image=redis:7]`.

```yaml
matchers:
  - type: path
    path: 'allContainers[*].securityContext.allowPrivilegeEscalation'
    equals: false
    quantifier: all
    negative: true
  - type: path        # boş Pod koruması
    path: 'allContainers[*].image'
    exists: true
```
- Protokole göre `part` değerleri: `file` ve `secrets` yalnız gövdeyi kullanır. `tls` bloğunda gövde, yapılandırılmış verinin "anahtar: değer" satırlarından oluşur.

### Çıkarıcılar (`extractors`)

| Alan | Açıklama |
|---|---|
| `type` | `regex` veya `kv`. Zorunlu. |
| `part` | Aynı değerler; varsayılan `body`. |
| `name` | Çıktı anahtarı. `kv` için aranan anahtardır ve zorunludur. Verilmezse `extracted` kullanılır. |
| `regex` | `regex` için zorunlu. |
| `group` | Yakalama grubu. Varsayılan `0`. Her regex'te bu grup bulunmalıdır. |

`kv` çıkarıcısı gövdede `anahtar: değer` ya da `anahtar=değer` satırlarını arar. `part: header` ise başlık değerlerini okur. Çıkan değerler bulgunun `extracted` alanına yazılır.

### RE2 notu

Regex ifadeleri Go `regexp` (RE2) ile derlenir. Geri referans (`\1`) ve bakış (lookahead/lookbehind) desteklenmez. `(?i)`, `(?m)` ve `(?s)` bayrakları desteklenir. Regex eşleşmesi çapa (`^`, `$`) kullanılmadıkça metnin herhangi bir yerinde aranır.

## 3. Protokol blokları

### 3.1 `file`

Yerel dosyaları glob ile seçer; içeriğini eşleştirir ya da Unix izinlerini denetler.

| Alan | Varsayılan | Açıklama |
|---|---|---|
| `path` / `paths` | — | Glob listesi (`paths` takma addır). Zorunlu. |
| `max-size` | `1MB` | Bu boyuttan büyük dosyalar atlanır. `512KB`, `2MiB`, `100` (bayt) biçimleri kabul edilir. |
| `matchers` | — | Eşleştiriciler. `matchers` ya da `permissions` gerekir. |
| `matchers-condition` | `and` | `and` veya `or`. |
| `extractors` | — | Çıkarıcılar. |
| `permissions` | — | İzin koşulları (aşağıda). |

`permissions` alanları (bool): `world-writable`, `world-readable`, `group-writable`, `setuid`, `setgid`. `max-mode` sekizlik metindir (ör. `"0640"`); dosyada bu maskenin dışında bir izin biti varsa eşleşir. Belirtilen tüm koşullar birlikte sağlanmalıdır.

Yol kuralları:

- Desen Kök (`-root`) dizinine göre çözülür. `*`, `?`, `[...]` ve `**` (sıfır ya da daha fazla dizin) desteklenir.
- `..` içeren desen reddedilir. Sembolik bağlantılar izlenmez. `.git` ve `node_modules` dizinleri taranmaz.
- Tek bölümlü desen (ör. `*.env`) yalnızca kök dizinindeki dosyaları seçer. Dizinlerde aramak için `**/*.env` yazın. (Bu davranış `secrets` protokolünden farklıdır; bkz. 3.2.)
- İkili dosyalar (ilk 8000 baytta NUL bulunan) ve geçersiz UTF-8 içerikli dosyalar atlanır.
- Windows'ta `permissions` koşulu olan girdiler atlanır, çünkü Unix izin bitleri anlamsızdır.

Konum ve kanıt: içerik eşleşmesinde kanıt metnin bulunduğu satır olur ve konum `dosya:satır` biçimindedir. İzin eşleşmesinde kanıt `mode 0666 (-rw-rw-rw-)` biçimindedir.

Örnek:

```yaml
id: ssh-root-giris
info:
  name: SSH root girişine izin veriliyor
  severity: high
  tags: [ssh, linux, hardening]
  remediation: "PermitRootLogin no ayarlayın ve sshd'yi yeniden yükleyin."
file:
  - paths: ["etc/ssh/sshd_config"]
    max-size: 256KB
    matchers:
      - type: regex
        regex: ['(?mi)^\s*PermitRootLogin\s+yes\b']
    extractors:
      - type: regex
        regex: ['(?mi)^\s*PermitRootLogin\s+(\w+)']
        group: 1
        name: root_girisi
  - paths: ["etc/ssh/sshd_config"]
    permissions:
      world-writable: true
```

### 3.2 `secrets`

Dosyalarda regex kurallarıyla gizli bilgi arar. Gizli değer hiçbir çıktıya düz metin olarak yazılmaz.

| Alan | Varsayılan | Açıklama |
|---|---|---|
| `path` | `["**/*"]` | Taranacak glob listesi. |
| `exclude` | `.git/**`, `node_modules/**`, `vendor/**`, `*.min.js` | Varsayılanlara eklenir. |
| `max-size` | `1MB` | Dosya başına üst sınır. `B`, `KB`, `MB`, `GB` (büyük/küçük harf duyarsız) ya da bayt. |
| `rules` | — | Zorunlu, en az bir kural. |
| `allowlist.regex` | — | Gizli değer ya da eşleşmenin tamamı bu ifadelerden biriyle uyuşursa bastırılır. |
| `allowlist.paths` | — | Bu glob'lara uyan dosyalar atlanır. |

Kural alanları:

| Alan | Açıklama |
|---|---|
| `id` | Zorunlu. Blok içinde benzersiz. Bulgunun `rule` meta alanına yazılır. |
| `regex` | Zorunlu. |
| `group` | Gizli değerin yakalama grubu. Varsayılan `0`. |
| `entropy` | Gizli değerin Shannon entropisi (bit/karakter) bu eşiğin altındaysa atlanır. Negatif olamaz. |
| `keywords` | Ön filtre. Satırda bunlardan en az biri geçmelidir (büyük/küçük harf duyarsız). |

Ek kurallar:

- Bir satır `nobetci:ignore` metnini içeriyorsa tamamen atlanır.
- Dosya `path` ve `exclude` desenleriyle eşleşirken tek bölümlü desen (ör. `*.env`) yolun herhangi bir bölümüyle eşleşebilir. Bu, `file` protokolünden farklıdır.
- Kanıt maskelidir: ilk 4 karakter, ardından `****` ve uzunluk (`AKIA**** (len=20)`). 16 karakterden kısa değerlerde hiçbir karakter gösterilmez, yalnızca `**** (len=N)` yazılır (K-049).
- `Meta["_secret_digest"]` gizli değerin SHA-256 özetidir; yalnızca iç kullanımdır (baseline/watch parmak izi, K-041/K-050). "_" önekli Meta anahtarları hiçbir raporda, geçmiş dosyasında ya da bildirimde yazılmaz; eski `secret_hash` alanı kaldırılmıştır. Tuzlu HMAC için bkz. baseline v2.
- Konum `dosya:satır:sütun` biçimindedir.

Örnek:

```yaml
id: aws-erisim-anahtari
info:
  name: AWS erişim anahtarı kimliği
  severity: critical
  tags: [secrets, aws]
  remediation: "Anahtarı iptal edin, yenisini üretin ve kaynak koddan kaldırın."
secrets:
  - path: ["**/*"]
    exclude: ["docs/**"]
    max-size: 1MB
    rules:
      - id: aws-access-key
        regex: '\b(AKIA[A-Z0-9]{16})\b'
        group: 1
        entropy: 3.0
        keywords: ["AKIA"]
    allowlist:
      regex: ["EXAMPLE"]
      paths: ["testdata/**"]
```

### 3.3 `http` (pasif)

Hedefe her `path` için bir GET ya da HEAD isteği gönderir ve yanıtı eşleştirir.

| Alan | Varsayılan | Açıklama |
|---|---|---|
| `method` | `GET` | `GET` ya da `HEAD`. Başka yöntemler reddedilir. |
| `path` | `["{{BaseURL}}/"]` | Her yol ayrı istektir. `{{BaseURL}}` ya da tek `/` ile başlamalıdır (kapsam koruması). `{{BaseURL}}` sonrası boş, `/`, `?` ya da `#` olmak zorundadır; `{{BaseURL}}@evil`, `{{BaseURL}}.evil.com`, `//host` ve başka `{{...}}` değişkenleri reddedilir. |
| `headers` | — | Ek istek başlıkları. `User-Agent` burada verilirse varsayılanın yerine geçer. |
| `redirects` | `false` | `true` ise yönlendirme takip edilir; yalnızca aynı ana makine adına (port karşılaştırılmaz). |
| `max-redirects` | `3` | `0`–`10` arası. |
| `matchers` | — | Zorunlu, en az bir eşleştirici. |
| `matchers-condition` | `and` | `and` veya `or`. |
| `extractors` | — | Çıkarıcılar. |

Davranış notları:

- Hedef `host`, `host:port` ya da URL olabilir. Şema yoksa `https://` kullanılır.
- Sertifika Go'nun varsayılan TLS doğrulamasıyla denetlenir. Doğrulanamayan bir sertifikada istek hata verir ve o yol için bulgu üretilmez.
- Gövde en çok 2 MB okunur. Zaman aşımı `-timeout` bayrağıyla belirlenir.
- Varsayılan `User-Agent`: `Nobetci/1.0 (+defensive-audit)`.
- Kanıt, eşleşen eşleştiricilerin çıktılarından oluşur. Konum istenen URL'dir.

Yapılandırılmış veri (`path` eşleştiricisi için):

| Alan | Açıklama |
|---|---|
| `status` | HTTP durum kodu (tam sayı). |
| `url` | Yanıtın son istek adresi. |
| `redirect_blocked` | Kapsam dışı bir yönlendirme engellendiyse `true`. |
| `headers` | Başlıkların küçük harfli adları; değerler `, ` ile birleştirilmiş. |
| `cookies` | Her çerez için `name`, `secure`, `httponly`, `samesite` (`lax`, `strict`, `none`, `default` ya da boş), `path`, `domain`, `persistent`. |

Çerez değerleri hiçbir yerde yazılmaz. `cookie` bölümü yalnızca adları ve bayrakları verir.

Örnek:

```yaml
id: http-guvensiz-cerez
info:
  name: Güvenli olmayan çerez ayarlanıyor
  severity: medium
  tags: [web, cookie]
  remediation: "Set-Cookie başlıklarına Secure ve HttpOnly ekleyin."
http:
  - method: GET
    path: ["{{BaseURL}}/", "/giris"]
    redirects: true
    max-redirects: 2
    matchers:
      - type: path
        path: "cookies[*].secure"
        equals: false
  - method: GET
    path: ["{{BaseURL}}/"]
    matchers-condition: and
    matchers:
      - type: status
        status: [200]
      - type: header
        header: Strict-Transport-Security
        exists: false
```

### 3.4 `tls` (pasif)

Hedefe TLS el sıkışması yapar. Veri gönderilmez.

| Alan | Varsayılan | Açıklama |
|---|---|---|
| `port` | hedefteki port, yoksa `443` | Doluysa hedefteki portu geçersiz kılar. `0`–`65535`. |
| `matchers` | — | Zorunlu, en az bir eşleştirici. |
| `matchers-condition` | `and` | `and` veya `or`. |
| `extractors` | — | Çıkarıcılar. |

Davranış notları:

- Bağlantı TLS 1.0 ile 1.3 aralığında kurulur. TLS 1.0 ve 1.1 desteği ayrıca yoklanır.
- Sertifika sistem kök sertifikalarıyla doğrulanır. Doğrulama başarısız olsa da bilgi toplanır; sonuç `cert.verified` ve `cert.verify_error` alanlarına yazılır.
- Eşleştirici gövdesi "anahtar: değer" satırlarından oluşur (ör. `cert.days_left: 12`). Yapılandırılmış alanlara `path` ile erişilir.
- Konum `host:port` biçimindedir.

Yapılandırılmış veri:

| Alan | Açıklama |
|---|---|
| `version` | `TLS1.0`, `TLS1.1`, `TLS1.2`, `TLS1.3`. |
| `cipher` | Pazarlığa girilen şifre takımı adı. |
| `weak_cipher` | Şifre takımı Go'nun güvensiz listesindeyse `true`. |
| `supports` | `tls10` ve `tls11` alanları: sunucu bu sürümü kabul ediyorsa `true`. |
| `cert.subject`, `cert.issuer` | Sertifika ad bilgileri. |
| `cert.not_after` | Bitiş tarihi (RFC 3339, UTC). |
| `cert.days_left` | Kalan gün. Süre dolmuşsa negatiftir. |
| `cert.expired` | Süre dolmuşsa `true`. |
| `cert.expires_30d` | Süresi dolmamış ama 30 gün içinde dolacaksa `true`. |
| `cert.self_signed` | Kendinden imzalıysa `true`. |
| `cert.hostname_match` | Sertifika hedef ana makine adıyla uyuşuyorsa `true`. |
| `cert.key_bits` | Anahtar uzunluğu (bit). |
| `cert.sig_alg` | İmza algoritması. |
| `cert.verified`, `cert.verify_error` | Sistem köklerine göre doğrulama sonucu ve hata metni. |
| `cert.san` | Alternatif ad listesi (DNS ve IP). |

Örnek:

```yaml
id: tls-sertifika-suresi
info:
  name: TLS sertifikasının süresi 30 gün içinde doluyor
  severity: medium
  tags: [tls, certificate]
  remediation: "Sertifikayı yenileyin ve otomatik yenileme kurun."
tls:
  - port: 443
    matchers-condition: or
    matchers:
      - type: path
        path: "cert.expires_30d"
        equals: true
      - type: path
        path: "supports.tls10"
        equals: true
```

### 3.5 `iac`

Dockerfile, Compose, Kubernetes ve genel YAML/JSON dosyalarını denetler.

| Alan | Varsayılan | Açıklama |
|---|---|---|
| `kind` | — | Zorunlu: `dockerfile`, `compose`, `kubernetes`, `yaml`, `json`. |
| `path` / `paths` | `kind`'a göre (aşağıda) | `yaml` ve `json` için zorunlu. |
| `max-size` | `1MB` | `file` ile aynı biçimler. |
| `matchers` | — | Zorunlu. |
| `matchers-condition` | `and` | `and` veya `or`. |
| `extractors` | — | Çıkarıcılar. |

Varsayılan yollar:

- `dockerfile`: `**/Dockerfile`, `**/Dockerfile.*`, `**/*.dockerfile`, `**/Containerfile`
- `compose`: `**/docker-compose*.yml`, `**/docker-compose*.yaml`, `**/compose.yml`, `**/compose.yaml`, `**/compose.*.yml`, `**/compose.*.yaml`
- `kubernetes`: `**/*.yaml`, `**/*.yml` (yalnızca `apiVersion` ve `kind` alanı olan dokümanlar değerlendirilir)

Veri biçimleri:

- **dockerfile**: Gövde normalleştirilmiş talimatlardır (`CMD args` biçiminde; devam satırları birleştirilmiş, yorumlar atılmış). Konum `dosya:satır` (talimatın özgün satırı).
- **compose**: Gövde ham metindir, yapılandırılmış veri belgenin kendisidir (`services` vb.).
- **kubernetes**: Çok dokümanlı YAML'da her doküman ayrı değerlendirilir. Konum `dosya#indeks` (0 tabanlı). Meta: `kind`, `name`, `namespace` ve bulunursa `line`.
- **yaml / json**: Yapılandırılmış veri belgedir. Çok dokümanlı YAML'da konum `dosya#indeks` olur.

Dockerfile yapılandırılmış alanları:

| Alan | Açıklama |
|---|---|
| `instructions` | `[{cmd, args, line}]` listesi. |
| `from` | Her `FROM` satırındaki imaj listesi. |
| `final-from` | Son aşamanın imajı. |
| `user` | Son aşamadaki son `USER` değeri. `USER` yoksa anahtar bulunmaz. |
| `healthcheck` | `HEALTHCHECK` var ve `NONE` değilse `true`. |
| `expose` | `EXPOSE` ile açılan portlar. |
| `stages` | Aşama sayısı (`FROM` sayısı). |
| `stage-names` | `FROM ... AS ad` ile tanımlanan aşama adları (küçük harf listesi). |
| `external-from` | Önceki bir aşama adına, `scratch`'e ya da `$` değişkenine atıfta bulunmayan `FROM` imajları: `[{image, line}]`. "Etiketsiz/latest" gibi kontroller bunun üzerinden yazılır (`external-from[*].image`); satır bilgisi bulgu konumuna yansır (K-052). |

Kubernetes yapılandırılmış alanları:

| Alan | Açıklama |
|---|---|
| (doküman) | Dokümanın kendisi (`apiVersion`, `kind`, `metadata`, `spec`...). |
| `podSpec` | `Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `ReplicaSet`, `ReplicationController`, `Job` ve `CronJob` için normalleştirilmiş pod belirtimi. `CronJob` için `spec.jobTemplate.spec.template.spec` kullanılır. `podSpec.allContainers` içerir. |
| `allContainers` | `containers`, `initContainers` ve `ephemeralContainers` listelerinin birleşimi. Üst düzeyde de bulunur. |

Örnek:

```yaml
id: k8s-host-network
info:
  name: Pod ana makinenin ağını kullanıyor
  severity: high
  tags: [k8s, hardening]
  remediation: "hostNetwork alanını false yapın ya da kaldırın."
iac:
  - kind: kubernetes
    path: ["manifests/**/*.yaml"]
    matchers:
      - type: path
        path: "podSpec.hostNetwork"
        equals: true
  - kind: dockerfile
    matchers:
      - type: path
        path: "user"
        exists: false
      - type: path
        path: "final-from"
        regex: ['latest$']
    matchers-condition: and
```

Dış imaj denetimi için `external-from` kullanın; aşama adı (`FROM golang AS node` + `FROM node`), `scratch` ve `$DEĞİŞKEN` otomatik dışarıda kalır:

```yaml
iac:
  - kind: dockerfile
    matchers:
      - type: path
        path: "external-from[*].image"
        regex: ['(?i):latest$']
```

`docker-secret-in-env` şablonundaki regex elle düzenlenmez; `tools/gen-docker-secret-env.py` ile üretilir ve `make gen-check` birebir eşleşmeyi doğrular.

### 3.6 `deps` (SCA)

Kilit dosyalarındaki paketleri çevrimdışı OSV veritabanına karşı denetler. Her (zafiyet, paket@sürüm, kilit dosyası) üçlüsü için ayrı bulgu üretilir. Bulgunun ciddiyeti paket başına OSV/CVSS derecesinden gelir; şablonun `info.severity` alanı bulguyu ezmez (K-026).

| Alan | Varsayılan | Açıklama |
|---|---|---|
| `ecosystems` | tümü: Go, npm, PyPI, crates.io, Packagist, RubyGems | Ekosistem listesi. |
| `path` / `paths` | bilinen tüm kilit dosyası adları | Glob listesi. |
| `min-severity` | — | Bu dereceden düşük bulgular atlanır. |
| `ignore-ids` | — | OSV kimliği ya da takma ad (CVE) ile bastırma. |
| `db` | — | OSV dizini. Sırası: blok `db` > `--db` > `$NOBETCI_OSV_DIR` > `~/.nobetci/osv`. |

Kilit dosyaları: `go.mod`, `package-lock.json`, `yarn.lock`, `requirements.txt`, `poetry.lock`, `Pipfile.lock`, `Cargo.lock`, `composer.lock`, `Gemfile.lock`.

Veritabanı yoksa tarama bulgu üretmez; özetin `errors` bölümüne `nobetci db update` önerisi yazılır. Çıkış kodu bu durumda değişmez.

```yaml
id: deps-known-vulnerable-dependency
info:
  name: Known vulnerable dependency
  severity: medium
  tags: [deps, sca]
deps:
  - ecosystems: [npm, PyPI]
    min-severity: medium
    ignore-ids: [GHSA-xxxx-xxxx-xxxx]
```

### 3.7 `winreg` (yalnız Windows)

Kayıt defterini salt okunur denetler. Uygulama yalnızca `reg.exe query "<ANAHTAR>" /v <DEĞER>` çalıştırır; başka alt komut ya da bayrak çalıştırılamaz. Windows dışında protokol atlanır.

| Alan | Varsayılan | Açıklama |
|---|---|---|
| `key` | — | Zorunlu. `HKLM`, `HKCU`, `HKCR`, `HKU`, `HKCC` ya da `HKEY_*` ile başlar. |
| `value` | — | Zorunlu. Değer adı. |
| `missing-is` | `evaluate` | `evaluate`: değer yoksa da eşleştiriciler çalışır (`exists: false` eşleşir). `skip`: değer yoksa bulgu üretilmez. |
| `matchers` | — | Zorunlu. Yapılandırılmış veri: `exists`, `type` (ör. `REG_DWORD`), `data`, `dword`. Gövde: `REG_DWORD 0x1` biçimi. |
| `matchers-condition` | `and` | `and` veya `or`. |

```yaml
winreg:
  - key: 'HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
    value: SMB1
    matchers:
      - type: path
        path: dword
        equals: [1]
    matchers-condition: and
```

## 4. Eşleşme ve birleşim

- Bir blokta `matchers-condition` ile eşleştiriciler `and` (hepsi) ya da `or` (en az biri) olarak birleştirilir.
- Eşleştiricinin kendi `condition` alanı yalnızca `words` ve `regex` öğelerini birleştirir.
- Bir bloğun eşleşen bütün kanıtları tek bir bulguda toplanır. Her dosya, her doküman ve her yanıt için ayrı bulgu üretilir.

## 5. Şablonu doğrulama ve test etme

```sh
nobetci validate -T ./templates                 # dizin
nobetci validate templates/_examples/ssh-root-login.yaml  # tek dosya (konumsal argüman)
nobetci list -T ./templates                     # yüklenen şablonlar
```

Doğrulama hataları `dosya:satır: mesaj` biçimindedir. Hata olduğunda çıkış kodu `2` olur. `validate` yalnızca şemayı ve blok derlemesini kontrol eder; hedefe bağlanmaz.

Şablonu gerçek bir hedefe çalıştırmadan önce sahte verilerle sınayın:

```sh
mkdir -p /tmp/ornek/etc/ssh
printf 'PermitRootLogin yes\n' > /tmp/ornek/etc/ssh/sshd_config
nobetci scan -T templates/_examples/ssh-root-login.yaml -root /tmp/ornek -f json
```

`http` ve `tls` şablonlarını yerel bir test sunucusuna (ör. `127.0.0.1`) karşı çalıştırın ya da Go testlerinde `httptest` kullanın. Test verilerinde yalnızca sahte değerler kullanın.

## 6. Hızlı başvuru

| Protokol | Hedef | Ağ | Veri kaynağı |
|---|---|---|---|
| `file` | Kök altındaki dosyalar | Yok | Dosya içeriği ve izinler |
| `secrets` | Kök altındaki dosyalar | Yok | Regex kuralları, entropi |
| `http` | URL / host | GET, HEAD | Durum, başlıklar, çerezler, gövde |
| `tls` | host:port | TLS el sıkışması | Sertifika, sürüm, şifre takımı |
| `iac` | Kök altındaki IaC dosyaları | Yok | Dockerfile, Compose, Kubernetes, YAML/JSON |
| `deps` | Kök altındaki kilit dosyaları | Yok (çevrimdışı OSV veritabanı) | Paket ve sürüm, OSV zafiyet kayıtları |
| `winreg` | Windows kayıt defteri (yalnız Windows) | `reg query` (salt okunur) | Değer türü ve veri |

## Uyum sınıflandırması (OZ-018)

`info.classification` isteğe bağlıdır; rapora çerçeve bazlı "Uyum kapsamı" tablosu (puan/yüzde yok) ve SARIF `external/cwe/cwe-NNN` etiketleri olarak yansır. Anahtarlar ve biçimler: `cwe-id` (`CWE-<sayı>`), `cis` (serbest metin), `owasp` (`A01:2021` biçiminde), `nist-800-53` (`AC-6`, `AC-6(1)`), `mitre-attack` (`T1078` ya da `T1078.003`). Biçimi hatalı değerler doğrulamada reddedilir.

```yaml
info:
  classification:
    cwe-id: [CWE-798]          # CWE-<sayı>
    owasp: ['A07:2021']        # OWASP Top 10 2021
    nist-800-53: ['IA-5(7)']   # AC-6, SC-8, AC-6(1) ...
    mitre-attack: [T1552.001]  # T1078 ya da T1078.003 (yalnız açıkça ilgiliyse)
    cis: ['Docker 4.1']        # serbest biçim; kontrol numarasından emin değilseniz boş bırakın
```

## Düzeltme önizleme (OZ-020)

Yalnız `file` ve `iac` şablonlarında, şablonun en üst düzeyinde isteğe bağlı `fix` bloğu. Düzeltme ASLA dosyaya yazılmaz; bellekte uygulanıp unified diff olarak gösterilir (K-018). Bayrak: `nobetci scan --fix-preview` (stderr) ya da `--fix-preview-out DOSYA`.

| `type` | Gereken alanlar | Davranış |
|---|---|---|
| `replace-line` | `match`, `replace` | `match` ile eşleşen HER satır `replace` ile değiştirilir. `${1}` yakalama gruplarıdır. |
| `remove-line` | `match` | `match` ile eşleşen her satır silinir. Yalnız `match` alır. |
| `append-line` | `line` | Dosya sonuna (ya da `before` ile eşleşen ilk satırdan önce) `line` eklenir. `match` verilirse, o desen dosyada zaten varsa satır eklenmez. `before` yalnız bu tür için geçerlidir. |

`match` ve `before` RE2 ifadeleridir. Bilinmeyen alan (`type`, `match`, `replace`, `line`, `before` dışında) doğrulamada reddedilir.

```yaml
fix:
  type: replace-line
  match: '(?i)^(\s*)PermitRootLogin\s+yes\b.*$'
  replace: '${1}PermitRootLogin no'
```

```yaml
fix:
  type: append-line
  line: 'Defaults use_pty'
  match: '^Defaults\s+use_pty'
  before: '^#includedir'
```
