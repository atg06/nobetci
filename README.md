# Nöbetçi

**Nöbetçi, sunucularınızı, depolarınızı, konteyner ve Kubernetes dosyalarınızı, kendi web servislerinizi, bağımlılıklarınızı ve (Windows'ta) kayıt defterinizi denetleyen; tek ikili olarak dağıtılan, YAML şablonlu bir savunma odaklı güvenlik duruş denetim aracıdır. Sonuçta ne düzeltileceğini de söyler.**

Nöbetçi, Nuclei'nin şablon modelini savunma tarafına taşır. Her kontrol bir YAML şablonudur, motor değişmez; çıktı hem terminal hem CI hattı için tasarlanmıştır. Sürüm 2.0 ile bağımlılık (SCA), SBOM, dosya bütünlüğü (FIM), nöbet modu, Windows sertleştirme, uyum eşlemesi ve düzeltme önizlemesi eklendi.

## Felsefe

1. **Her kontrol bir şablondur.** Kontroller veridir. Şablon yazılır, motor çalıştırır.
2. **Kanıt yoksa bulgu yoktur.** Her bulgu şablon kimliğini, hedefi, konumu (dosya:satır ya da URL), eşleşen kanıtı (gizli değerler maskeli) ve bir çözüm önerisini taşır.
3. **Zararsız varsayılan.** Ağ modülleri yalnızca GET/HEAD istekleri ve TLS el sıkışması yapar. Yönlendirmeler hedef ana makineden çıkmaz. Varsayılan hız sınırı saniyede 50 istektir.
4. **Dosyalara dokunmaz.** Düzeltmeler yalnızca önizlenir (`--fix-preview`); Nöbetçi hiçbir dosyayı yazmaz ya da silmez.
5. **CI dostu.** SARIF 2.1.0, JSON, JSONL, `--fail-on` çıkış kodu ve yalnızca yeni bulguları raporlayan baseline.
6. **Okunabilir çıktı.** Terminalde renkli özet ve tek dosyalık, aranabilir HTML rapor.

## Özellikler

- **Yedi protokol:**
  - `file`: yerel dosyalar ve Unix izinleri
  - `secrets`: regex kuralları, Shannon entropisi ve maskeleme
  - `http`: pasif GET/HEAD denetimi (başlıklar, çerezler, gövde)
  - `tls`: sertifika süresi, kendinden imzalı sertifika, ana makine adı, TLS 1.0/1.1, zayıf şifre takımları
  - `iac`: Dockerfile, Compose, Kubernetes ve genel YAML/JSON
  - `deps`: kilit dosyalarındaki bağımlılıkların çevrimdışı OSV veritabanına karşı denetimi (SCA)
  - `winreg`: Windows kayıt defteri, yalnızca salt okunur `reg query` (Windows dışında atlanır)
- **Eşleştiriciler ve çıkarıcılar:** word, regex, status, size, header, path; `negative`, `and`/`or` koşulları; regex ve kv çıkarıcıları.
- **Sıkı şema doğrulaması:** `nobetci validate` hataları dosya ve satır numarasıyla verir, bilinmeyen alanları reddeder.
- **Süzgeçler:** `--tags`, `--exclude-tags`, `--severity`, `--id` (glob).
- **Motor:** işçi havuzu (`-c`), hız sınırı (`-rl`), protokol başına zaman aşımı (`-timeout`), deterministik çıktı sırası.
- **Baseline:** SHA-256 parmak izleriyle bilinen bulguları bastırır; CI yalnızca yeni bulgularda başarısız olur.
- **Çıktı biçimleri:** console, json, jsonl, sarif, markdown (`md`), html.
- **Şablon kütüphanesi:** 154 şablon (aşağıda dizin bazında).

## Kurulum

Go 1.24 veya üstü gerekir. Bağımlılıklar `vendor/` altında olduğu için derleme çevrimdışı çalışır.

```sh
go build -mod=vendor -o nobetci ./cmd/nobetci
```

Makefile ile aynı işlemler:

```sh
make build      # ikili üretir
make test       # go test -race ./...
make lint       # gofmt denetimi ve go vet
make cross      # linux/amd64, windows/amd64, darwin/arm64 çıktıları dist/ altına
make demo       # sahte zayıf fixture'lar üzerinde yerel tarama
```

Windows ikilisi, herhangi bir platformdan çapraz derlenebilir:

```sh
GOOS=windows go build -mod=vendor -o nobetci.exe ./cmd/nobetci
```

Kaynak kodundaki sürüm `2.0.0`dır (`main.version`). Derleme sırasında `-ldflags "-X main.version=2.0.1"` ile ezilebilir; Makefile bunu `VERSION` değişkeniyle yapar (`make build VERSION=2.0.1`). Sürüm `nobetci version` çıktısında ve JSON/SARIF/HTML raporlarındaki araç sürümünde görünür.

Örnek şablon dizinini oluşturup doğrulayın:

```sh
./nobetci init templates
./nobetci validate -T templates
```

`init` komutu dizin adını konumsal argümanla alır (varsayılan `templates`). Dizinde var olan dosyalara dokunmaz, atlar. `init --all DİZİN` yalnız örnekleri değil, ikiliye gömülü şablon kütüphanesinin tamamını kategori dizinleriyle çıkarır.

Şablon kütüphanesi ikiliye gömülüdür (K-042): `-T` verilmezse `scan`, `watch`, `list` ve argümansız `validate` gömülü kütüphaneyi kullanır; `./templates` sessizce okunmaz. `-T` açıkça verilirse disk kullanılır. Depo dışında `nobetci scan --root DİZİN` doğrudan çalışır.

`--root` mevcut bir dizin olmalıdır (yoksa ya da dosyaysa çıkış `2`); symlink çözülür. Yerel bulguların konumu köke göreli ve ileri eğik çizgilidir, mutlak kök `meta.root` alanındadır; böylece baseline farklı klasörlerde taşınabilir. `-c` en az 1, `-rl` negatif olamaz, `--timeout` sıfırdan büyük olmalıdır (çıkış `2`). `_` ile başlayan iç Meta anahtarları ve `secret_hash` hiçbir rapora, watch geçmişine ya da bildirime yazılmaz.

## Hızlı başlangıç

Denetim kapsamı iki türde hedeflenir (bkz. K-030):

| Ne denetlenecek | Bayrak | Hangi şablonlar çalışır |
|---|---|---|
| Yerel dosyalar ve kayıt defteri | `--root DİZİN` | `file`, `secrets`, `iac`, `deps`, `winreg` |
| Ağ hedefleri (URL, host, host:port) | `-t HEDEF` veya `-l DOSYA` | `http`, `tls` |

Kurallar:

- `--root` verilirse yerel denetim açılır. Hedef adı otomatik `local` olur.
- `-t` ve `-l` yalnızca ağ hedefleridir. Yol gibi görünen bir değer (`/`, `./`, `~` ile başlayan) reddedilir; yerel dizin için `--root` kullanın.
- Hiçbiri verilmezse yerel denetim (`--root /`) yapılır. `-l` ile verilen dosya boşsa ya da yalnızca yorum (`#`) ve boş satır içeriyorsa hata verilir (çıkış kodu `2`); tüm dosya sistemi taramasına düşülmez (K-035).
- `-t local` eski kullanımdır. Uyarı verir ve `--root /` olarak eşlenir.
- Göreli `--root` yolu, çalışma sırasında mutlak yola çevrilir. Bulgu konumları ve düzeltme önizleme yolları tutarlı kalır.

**Bu makinenin dosyalarını denetleyin.** `--root` verilmezse `/` taranır ve tüm dosya sistemi okunur. Yalnızca hedef dizini verin.

```sh
nobetci scan -T ./templates -root /srv/app
```

**Kendi web sitenizi kontrol edin.** Şemasız hedefler `https://` olarak alınır. `-t` her hedef için tekrarlanabilir ya da virgülle ayrılabilir.

```sh
nobetci scan -T ./templates -t https://www.example.com -t https://api.example.com
```

**Bir depoda gizli bilgi arayın.** Etiket adları şablonlarınıza bağlıdır.

```sh
nobetci scan -T ./templates -root . --tags secrets -f json -o nobetci-report.json
```

**Kubernetes manifest klasörünü denetleyin.**

```sh
nobetci scan -T ./templates -root ./manifests --tags k8s
```

**Baseline kullanın.** Bugünkü bulguları kaydedin; ardından yalnızca `high` ve üzeri yeni bulgularda derlemeyi başarısız kılın.

```sh
nobetci baseline create -o .nobetci-baseline.json -T ./templates -root .
nobetci scan -T ./templates -root . -baseline .nobetci-baseline.json --fail-on high
# baseline v2: dosya 32 baytlık rastgele `salt` taşır; secrets kayıtları tuzlu HMAC ile saklanır, ham değer yazılmaz.
# v1 dosyalar okunur; içindeki secrets kayıtları eşleşmez, `baseline create` ile yeniden üretin.
```

Baseline dosyasında kanıt metni ya da gizli değer bulunmaz; yalnızca parmak izleri ve normalize konumlar yazılır. Bu dosya depoya eklenebilir; `.gitignore` onu dışlamaz.

### GitHub Actions ve SARIF

Sonuçlar deponun code scanning sekmesinde görünür. Yükleme adımı tarama başarısız olsa bile çalışır.

```yaml
name: nobetci
on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with:
          go-version: "1.24"
      - name: Build nobetci
        run: go build -mod=vendor -o nobetci ./cmd/nobetci
      - name: Scan
        run: ./nobetci scan -T ./templates -root . -f sarif -o nobetci.sarif --fail-on high -silent
      - name: Upload SARIF
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: nobetci.sarif
```

### Örnek şablon

```yaml
id: ssh-root-login
info:
  name: SSH root login is allowed
  severity: high
  tags: [ssh, linux]
  remediation: "Set PermitRootLogin no in sshd_config and reload sshd."

file:
  - paths: ["etc/ssh/sshd_config"]
    matchers:
      - type: regex
        regex: ['(?mi)^\s*PermitRootLogin\s+yes\b']
```

Bütün protokol blokları, eşleştirici ve çıkarıcı alanları [TEMPLATE-GUIDE.md](docs/TEMPLATE-GUIDE.md) dosyasında anlatılır.

## Komutlar

| Komut | Amaç |
|---|---|
| `scan` | Şablonları hedeflere karşı çalıştırır ve raporu yazar |
| `validate` | Şablonları şemaya göre doğrular (dosya ve satır bilgili hatalar) |
| `list` | Yüklenen şablonları tablo olarak listeler |
| `init` | Örnek şablonları bir dizine yazar |
| `baseline create` | Mevcut bulguların parmak izlerini kaydeder |
| `sbom` | CycloneDX 1.5 JSON yazılım malzeme listesi (SBOM) üretir |
| `db update`, `db status` | Çevrimdışı OSV zafiyet veritabanını indirir ve durumunu gösterir |
| `fim init`, `fim check` | Kritik dosyaların bütünlük anlık görüntüsünü alır ve karşılaştırır |
| `watch` | Periyodik tarama yapar; yalnızca yeni ve çözülen bulguları bildirir |
| `serve` | Geçmiş taramaları gösteren salt okunur yerel panel (yalnız loopback) |
| `version` | Sürümü yazar |

Her komutun bayrakları aşağıdaki bölümlerde, `nobetci <komut> -h` çıktısıyla birebir verilmiştir (`serve` için bkz. Yerel panel bölümü).

## Dışlama (`.nobetciignore` ve `--exclude`)

Yerel protokoller (`file`, `secrets`, `iac`, `deps`) ile `sbom` ve `fim` ortak bir dışlama listesi kullanır (K-036). Kurallar iki yerden gelir ve birleştirilir:

- `--root` dizininin kökündeki `.nobetciignore` dosyası (varsa),
- `scan`, `watch`, `sbom` ve `fim init|check` komutlarındaki `--exclude` bayrağı (tekrarlanabilir ya da virgülle ayrılmış).

Söz dizimi `.gitignore`'a benzer (olumsuzlama `!` desteklenmez, geçersiz desen çıkış kodu `2` verir): `#` ile başlayan satırlar yorumdur; `/` içeren desen kök dizine göre sabitlenir, içermeyen desen her derinlikte eşlenir; `**` sıfır ya da daha çok dizindir; sondaki `/` yalnızca dizinleri eşler ve altındaki her şeyi dışlar.

```text
# .nobetciignore
testdata/**
**/testdata/**
vendor/**
*.log
build/
```

```sh
nobetci scan -T ./templates --root . --exclude "third_party/**,docs/ornekler/"
```

**Sessiz körleşme yok (K-061).** Dışlama uygulandığında stderr'e `bilgi: .nobetciignore: N desen, M dosya atlandı` yazılır ve rapor özetine `excluded: {patterns, files, source}` eklenir (`source`: `.nobetciignore`, `--exclude` ya da ikisi birden). `json` ve `jsonl` dışındaki biçimlerde de görünür: console, markdown ve html özet satırı; SARIF'te `run.properties.nobetci_excluded`. `files` sayısı dışlanan benzersiz yoldur (dışlanan bir dizin bir sayılır).

> **Güvenilmeyen depoda (fork PR) `.nobetciignore` ve satır içi `nobetci:ignore` işaretleri bulguları gizleyebilir.** Bir saldırgan kendi PR'ında bu dosyaya ya da işarete yer vererek gizli değerini veya zayıf yapılandırmasını taramadan çıkarabilir. CI'da güvenilmeyen kod taranırken `--no-ignore-file` kullanın: bayrak kökteki `.nobetciignore` dosyasını ve `nobetci:ignore` işaretlerini yok sayar, `--exclude` etkilenmez (`scan`, `watch`, `sbom`). Fixture dizinlerini gerekirse `--exclude 'testdata/**'` ile siz dışlayın.

```sh
nobetci scan -T ./templates --root . --no-ignore-file --exclude 'testdata/**,**/testdata/**,vendor/**'
```

`fim init` verilen `--exclude` desenlerini anlık görüntüye kaydeder; `fim check` aynı kuralları uygular ve ek `--exclude` kabul eder. Bu depodaki `.nobetciignore`, öz-taramada `testdata/**`, `**/testdata/**` ve `vendor/**` yollarını dışlar.

## Bağımlılık zafiyetleri (OZ-013, `deps` ve `db`)

Nöbetçi, proje kilit dosyalarındaki paketleri çevrimdışı bir OSV veritabanına karşı denetler. Desteklenen kilit dosyaları: `go.mod`, `package-lock.json`, `yarn.lock`, `requirements.txt`, `poetry.lock`, `Pipfile.lock`, `Cargo.lock`, `composer.lock` ve `Gemfile.lock`.

1. Veritabanını indirin. Bu tek seferlik işlem internet erişimi gerektirir; tarama sırasında ağ kullanılmaz.

   ```sh
   nobetci db update --ecosystems Go,npm,PyPI --dir ~/.nobetci/osv
   nobetci db status --dir ~/.nobetci/osv
   ```

2. Taramayı çalıştırın. Veritabanı dizini sırasıyla şu kaynaklardan seçilir: şablonun `deps` bloğundaki `db:` alanı, `--db` bayrağı, `$NOBETCI_OSV_DIR`, `~/.nobetci/osv`.

   ```sh
   nobetci scan -T ./templates -root ./proje --tags deps --db ~/.nobetci/osv
   ```

Kilit dosyası bulunduğu halde OSV veritabanı yoksa ya da boşsa tarama sessizce geçmez: `scan` çıkış kodu `2` ile biter ve stderr'e `nobetci db update` önerisi yazar (K-034). Bilerek atlamak için `--allow-missing-db` verin; hata uyarıya düşer, çıkış kodu etkilenmez, ancak bağımlılıklar denetlenmez. Aynı davranış ve bayrak `watch` için de geçerlidir. Aynı sınıf için (K-062): bozuk kilit dosyası ya da ayrıştırılamayan sürüm de `scan` ve `watch`'ta çıkış kodu `2` verir; `--allow-deps-errors` hatayı uyarıya düşürür (ilgili bağımlılıklar denetlenmez). Bozuk kilit dosyası ve eksik veritabanı birlikte varsa iki hata da ayrı ayrı yazılır. `db update` yönlendirmeleri en çok 5 kez, yalnız https ve aynı ya da `*.googleapis.com` host'una izler; sunucu `x-goog-hash` vermezse indirme sürer, ancak bu durum durum dosyasına yazılır ve `db status` "bütünlük doğrulanmadı" gösterir. Eksik veritabanı kuralı yalnızca eksik veritabanına uygulanır; diğer protokollerin geçici hataları eskisi gibi özette raporlanır ve çıkış kodunu değiştirmez. Kilit dosyası yoksa veritabanı gerekmez. `db update` hiçbir dosyayı silmez; zip girdilerini taban adlarına indirger ve dizin dışına çıkmaya izin vermez.

Bulgunun ciddiyeti şablondan değil, zafiyetin OSV/CVSS derecesinden gelir. Bulgu, CVE ya da GHSA kimliğini ve düzeltilmiş sürümü içerir.

### SBOM (OZ-014)

```sh
nobetci sbom --root ./proje -o bom.json
```

Çıktı CycloneDX 1.5 JSON biçimindedir. Her bileşen için `purl` ve (varsa) lisans bilgisi yazılır.

## Dosya bütünlüğü (OZ-015, `fim`)

FIM, seçtiğiniz dosyaların SHA-256 özetini, kipini ve sahibini bir anlık görüntüye kaydeder. Sonra `check` yeni, silinen ve değişen dosyaları bulgu olarak raporlar.

```sh
nobetci fim init --root /etc --paths "etc/**" -o snapshot.json
nobetci fim check --snapshot snapshot.json --root /etc
```

Değişiklik bulunursa `check` çıkış kodu `1` döner (`--fail-on` ile değişir; varsayılan `low`). Bulgu kimlikleri değişiklik türüne göre ayrılır (K-024).

## Nöbet modu (OZ-016, `watch`)

`watch`, taramayı belirli aralıklarla yineler. İlk tur bir taban çizgisidir ve bildirim göndermez (K-023); `--notify-first` ile bu davranış değişir. Sonraki turlarda yalnızca yeni ve çözülen bulgular bildirilir. Geçmiş turlar `--state-dir` altında saklanır.

```sh
nobetci watch -T ./templates -root ./proje -interval 1h -state-dir ~/.nobetci/watch
nobetci watch -T ./templates -root ./proje -interval 30m -fim snapshot.json -webhook https://hooks.example.com/abc -webhook-format slack
```

Webhook URL'sini `NOBETCI_WEBHOOK_URL` ortam değişkeniyle de verebilirsiniz. Böylece URL süreç listesinde görünmez. Biçimler: `slack`, `discord`, `json`. Tek tur çalıştırıp çıkmak için `-once` kullanın.

## Windows sertleştirme (OZ-017, `winreg`)

`winreg` protokolü kayıt defterini yalnızca okur. Nöbetçi bunun için `reg.exe query "<ANAHTAR>" /v <DEĞER>` komutunu çalıştırır; başka bir alt komut ya da bayrak çalıştırılamaz. Protokol Windows dışında atlanır.

Şablon blok şeması:

```yaml
winreg:
  - key: 'HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
    value: SMB1
    missing-is: evaluate        # evaluate (varsayılan) | skip
    matchers:
      - type: path
        path: dword
        equals: [1]
    matchers-condition: and
```

`templates/windows` dizininde 29 şablon vardır: SMBv1, UAC, RDP NLA, LLMNR, Defender, güvenlik duvarı ve benzeri. Windows üzerinde çalıştırmak için:

```sh
nobetci scan -T ./templates --tags windows -root C:\ -f html -o windows-rapor.html
```

## Uyum eşlemesi (OZ-018)

Şablonlar `info.classification` altında CWE, CIS, OWASP, NIST 800-53 ve MITRE ATT&CK eşlemesini taşıyabilir. Rapor, çerçeve bazında bir "Uyum kapsamı" tablosu içerir. Bu tabloda puan ya da yüzde yoktur; yalnızca ihlal edilen kontroller listelenir (K-029). CWE değerleri SARIF'te `external/cwe/cwe-NNN` etiketi olarak yer alır.

```yaml
info:
  classification:
    cwe-id: [CWE-798]
    owasp: ['A07:2021']
    nist-800-53: ['IA-5(7)']
    mitre-attack: [T1552.001]
    cis: ['Docker 4.1']
```

Kontrol numarasından emin değilseniz `cis` alanını boş bırakın; uydurma referans yazılmaz.

## Düzeltme önizleme (OZ-020, `--fix-preview`)

`file` ve `iac` şablonları isteğe bağlı bir `fix` bloğu taşıyabilir. Nöbetçi bu bloğu bellekte uygular ve sonucu unified diff olarak yazar. **Dosyalara yazılmaz** (K-018). Bayrak, `scan` komutunda çalışır:

```sh
nobetci scan -T ./templates -root testdata/integration/bad --id 'linux-ssh-*' --fix-preview
nobetci scan -T ./templates -root ./proje --tags k8s --fix-preview-out duzeltmeler.diff
```

`--fix-preview` çıktısı stderr'e yazılır; `--fix-preview-out` ise dosyaya yazar ve `--fix-preview`'i örtük olarak açar. Bir `replace-line` düzeltmesi, eşleşen her satırı değiştirir. `append-line` düzeltmesi `before:` ile bir konum belirtebilir.

## Yerel panel (OZ-019, `serve`)

`serve`, geçmiş taramaları ve `watch` turlarını tarayıcıda gösteren salt okunur bir paneldir. Panel yalnızca loopback adresine bağlanır (K-019); başlangıçta rastgele bir belirteç üretilir ve tarayıcı oturumu `HttpOnly` ve `SameSite=Strict` çerezine çevrilir. Host başlığı denetlenir (DNS yeniden bağlama saldırısına karşı) ve sıkı bir CSP kullanılır. Dış CDN yoktur; arayüz tek ikiliye gömülüdür.

Panel hiçbir uç noktada tarama başlatmaz ve dosya yazmaz ya da silmez.

```sh
nobetci serve --state-dir ~/.nobetci/watch
nobetci serve --state-dir ~/.nobetci/watch --reports ./raporlar --addr 127.0.0.1:8080
```

`--addr` değeri yalnızca loopback olmalıdır (`127.0.0.0/8`, `::1` ya da `localhost`); dış arayüze bağlanma isteği reddedilir. Komut başladığında yazdırdığı bağlantı belirteç içerir; bu bağlantıyı kimseyle paylaşmayın.

```text
Usage of serve:
  -addr string
    	dinleme adresi (yalnız loopback: 127.0.0.0/8, ::1, localhost) (default "127.0.0.1:7878")
  -reports string
    	ek olarak *.json tarama raporlarının bulunduğu dizin
  -state-dir string
    	watch geçmiş dizini (<dir>/runs/*.json) (default "/root/.nobetci/watch")
```

## Şablon kütüphanesi

Kütüphanede 154 şablon vardır. `templates/_examples` dizinindeki iki örnek şablon (`ssh-root-login`, `missing-security-headers`) tarama kapsamına girmez; yalnızca `validate` ve `list --all` tarafından okunur (K-008).

| Dizin | Şablon sayısı | Kapsam |
|---|---:|---|
| `linux` | 36 | Sistem sertleştirme, SSH, sudo, sysctl, cron |
| `windows` | 29 | Kayıt defteri (`winreg`): SMB, UAC, RDP, Defender |
| `k8s` | 15 | Kubernetes manifestleri |
| `web` | 23 | HTTP başlıkları ve çerezler |
| `secrets` | 16 | Gizli bilgi kuralları |
| `docker` | 9 | Dockerfile |
| `compose` | 8 | docker-compose |
| `tls` | 10 | Sertifika ve TLS sürümleri |
| `ci` | 7 | GitHub Actions |
| `deps` | 1 | Bilinen zafiyetli bağımlılık (OSV) |
| **Toplam** | **154** | |

Sayım `find templates -name '*.yaml' -not -path '*/_examples/*' | wc -l` ile doğrulanmıştır.

## Komut referansı

Aşağıdaki bayraklar `nobetci <komut> -h` çıktısıdır.

### scan

```text
Usage of scan:
  -T string
    	şablon dizini ya da dosyası (verilmezse İKİLİYE GÖMÜLÜ kütüphane; ./templates sessizce okunmaz)
  -allow-deps-errors
    	bozuk kilit dosyası / ayrıştırılamayan sürüm hatası çıkış 2 yerine uyarı verir; ilgili bağımlılıklar DENETLENMEZ
  -allow-missing-db
    	OSV veritabanı yokken deps taraması hata (çıkış 2) yerine uyarı verir; bağımlılıklar DENETLENMEZ
  -baseline string
    	baseline dosyası; içindeki bulgular bastırılır (bkz. baseline create)
  -c int
    	eşzamanlı iş sayısı (default 10)
  -db string
    	OSV veritabanı dizini (deps şablonları; vars. $NOBETCI_OSV_DIR ya da ~/.nobetci/osv)
  -exclude value
    	yerel protokollerde (file/secrets/iac/deps) dışlanacak gitignore benzeri desen (tekrarlanabilir, virgülle ayrılabilir; **, dizin için sonda /); ayrıca Root/.nobetciignore okunur
  -exclude-tags value
    	bu etiketlerden birini taşıyan şablonları hariç tut
  -f string
    	çıktı biçimi: console|html|json|jsonl|markdown|md|sarif (default "console")
  -fail-on string
    	bu derece ve üstünde bulgu varsa çıkış kodu 1 (info|low|medium|high|critical)
  -fix-preview
    	OZ-020: raporun ardından düzeltme önerilerini diff olarak stderr'e yaz (dosyaya YAZMAZ)
  -fix-preview-out string
    	düzeltme diff'ini bu dosyaya yaz (--fix-preview'i örtük açar)
  -id value
    	yalnız bu şablon kimlikleri (glob desteklenir, örn. ssh-*)
  -l string
    	hedeflerin satır satır yazıldığı dosya
  -no-color
    	renkli çıktıyı kapat
  -no-ignore-file
    	Root/.nobetciignore dosyasını ve satır içi nobetci:ignore işaretlerini YOK SAY (güvenilmeyen depo/fork PR için); --exclude etkilenmez
  -o string
    	çıktıyı dosyaya yaz (varsayılan: stdout)
  -rl float
    	saniyedeki en çok iş/istek; ağ taramasında aşırı yükü önler (0 = SINIRSIZ, bilerek kapatmak için) (default 50)
  -root local
    	YEREL denetim kökü (file/secrets/iac/deps/winreg şablonları; hedef adı otomatik local)
  -severity value
    	yalnız bu dereceler: info,low,medium,high,critical
  -silent
    	banner basma
  -t value
    	AĞ hedefi: URL, host ya da host:port (tekrarlanabilir, virgülle ayrılabilir); yerel dizin için --root
  -tags value
    	yalnız bu etiketlerden birini taşıyan şablonlar (virgülle)
  -timeout duration
    	protokol işlem zaman aşımı (default 10s)
```

### validate

```text
Usage of validate:
  -T string
    	şablon dizini ya da dosyası (verilmezse İKİLİYE GÖMÜLÜ kütüphane; ./templates sessizce okunmaz)
```

### list

```text
Usage of list:
  -T string
    	şablon dizini ya da dosyası (verilmezse İKİLİYE GÖMÜLÜ kütüphane; ./templates sessizce okunmaz)
  -all
    	_ ile başlayan dizinleri (örnekler) de dahil et
  -exclude-tags value
    	bu etiketlerden birini taşıyan şablonları hariç tut
  -id value
    	yalnız bu şablon kimlikleri (glob desteklenir, örn. ssh-*)
  -severity value
    	yalnız bu dereceler: info,low,medium,high,critical
  -tags value
    	yalnız bu etiketlerden birini taşıyan şablonlar (virgülle)
```

### init

`init` bayrak almaz; hedef dizini konumsal argümanla verilir.

```text
Usage of init:
```

### baseline create

`baseline create`, bayraklarını `scan` ile paylaşır ve `-o` ile baseline dosyasının yolunu alır (varsayılan `.nobetci-baseline.json`). Aşağıdaki çıktı `nobetci scan -h` çıktısıdır.

```text
Usage of scan:
  -T string
    	şablon dizini ya da dosyası (verilmezse İKİLİYE GÖMÜLÜ kütüphane; ./templates sessizce okunmaz)
  -baseline string
    	baseline dosyası; içindeki bulgular bastırılır (bkz. baseline create)
  -c int
    	eşzamanlı iş sayısı (default 10)
  -db string
    	OSV veritabanı dizini (deps şablonları; vars. $NOBETCI_OSV_DIR ya da ~/.nobetci/osv)
  -exclude-tags value
    	bu etiketlerden birini taşıyan şablonları hariç tut
  -f string
    	çıktı biçimi: console|html|json|jsonl|markdown|md|sarif (default "console")
  -fail-on string
    	bu derece ve üstünde bulgu varsa çıkış kodu 1 (info|low|medium|high|critical)
  -fix-preview
    	OZ-020: raporun ardından düzeltme önerilerini diff olarak stderr'e yaz (dosyaya YAZMAZ)
  -fix-preview-out string
    	düzeltme diff'ini bu dosyaya yaz (--fix-preview'i örtük açar)
  -id value
    	yalnız bu şablon kimlikleri (glob desteklenir, örn. ssh-*)
  -l string
    	hedeflerin satır satır yazıldığı dosya
  -no-color
    	renkli çıktıyı kapat
  -no-ignore-file
    	Root/.nobetciignore dosyasını ve satır içi nobetci:ignore işaretlerini YOK SAY (güvenilmeyen depo/fork PR için); --exclude etkilenmez
  -o string
    	çıktıyı dosyaya yaz (varsayılan: stdout)
  -rl float
    	saniyedeki en çok iş/istek; ağ taramasında aşırı yükü önler (0 = SINIRSIZ, bilerek kapatmak için) (default 50)
  -root local
    	YEREL denetim kökü (file/secrets/iac/deps/winreg şablonları; hedef adı otomatik local)
  -severity value
    	yalnız bu dereceler: info,low,medium,high,critical
  -silent
    	banner basma
  -t value
    	AĞ hedefi: URL, host ya da host:port (tekrarlanabilir, virgülle ayrılabilir); yerel dizin için --root
  -tags value
    	yalnız bu etiketlerden birini taşıyan şablonlar (virgülle)
  -timeout duration
    	protokol işlem zaman aşımı (default 10s)
```

### sbom

```text
Kullanım: nobetci sbom [--root DİZİN] [-o bom.json] [--path glob]...

Kilit dosyalarından (go.mod, package-lock.json, yarn.lock, requirements.txt, poetry.lock,
Pipfile.lock, Cargo.lock, composer.lock, Gemfile.lock) CycloneDX 1.5 JSON SBOM üretir.

  --root    taranacak kök dizin (vars. .)
  -o        çıktı dosyası (vars. - = stdout)
  --path    yalnız bu glob'lara uyan kilit dosyaları (tekrarlanabilir, virgülle)
  --exclude dışlanacak gitignore benzeri desen (tekrarlanabilir, virgülle); ayrıca Root/.nobetciignore okunur
  --no-ignore-file  Root/.nobetciignore dosyasını yok say (--exclude etkilenmez)
```

### db update

```text
Usage of db update:
  -base-url string
    	döküm taban adresi
  -dir string
    	OSV dizini
  -ecosystems value
    	ekosistemler (virgülle)
```

### db status

```text
Usage of db status:
  -dir string
    	OSV dizini
```

### fim init

```text
Usage of fim init:
  -exclude value
    	yerel protokollerde (file/secrets/iac/deps) dışlanacak gitignore benzeri desen (tekrarlanabilir, virgülle ayrılabilir; **, dizin için sonda /); ayrıca Root/.nobetciignore okunur
  -o string
    	anlık görüntü dosyası (default ".nobetci-fim.json")
  -paths value
    	izlenecek glob yolları (virgülle; ** desteklenir; varsayılan: kritik Linux dosyaları)
  -root string
    	kök dizin; yollar buna göre çözülür (default "/")
```

### fim check

```text
Usage of fim check:
  -exclude value
    	yerel protokollerde (file/secrets/iac/deps) dışlanacak gitignore benzeri desen (tekrarlanabilir, virgülle ayrılabilir; **, dizin için sonda /); ayrıca Root/.nobetciignore okunur (anlık görüntüdeki desenlere eklenir)
  -f string
    	çıktı biçimi: console|html|json|jsonl|markdown|md|sarif (default "console")
  -fail-on string
    	bu derece ve üstünde bulgu varsa çıkış kodu 1 (info|low|medium|high|critical) (default "low")
  -no-color
    	renkli çıktıyı kapat
  -o string
    	çıktıyı dosyaya yaz (varsayılan: stdout)
  -root string
    	kök dizin (varsayılan: anlık görüntüdeki root)
  -snapshot string
    	anlık görüntü dosyası (default ".nobetci-fim.json")
```

### watch

```text
Usage of watch:
  -T string
    	şablon dizini ya da dosyası (verilmezse İKİLİYE GÖMÜLÜ kütüphane; ./templates sessizce okunmaz)
  -allow-deps-errors
    	bozuk kilit dosyası / ayrıştırılamayan sürüm hatası çıkış 2 yerine uyarı verir; ilgili bağımlılıklar DENETLENMEZ
  -allow-missing-db
    	OSV veritabanı yokken deps taraması hata (çıkış 2) yerine uyarı verir; bağımlılıklar DENETLENMEZ
  -c int
    	eşzamanlı iş sayısı (default 10)
  -db string
    	OSV veritabanı dizini (deps şablonları)
  -exclude value
    	yerel protokollerde (file/secrets/iac/deps) dışlanacak gitignore benzeri desen (tekrarlanabilir, virgülle ayrılabilir; **, dizin için sonda /); ayrıca Root/.nobetciignore okunur
  -exclude-tags value
    	bu etiketlerden birini taşıyan şablonları hariç tut
  -fim string
    	fim anlık görüntüsü; her turda dosya bütünlüğü de denetlenir
  -id value
    	yalnız bu şablon kimlikleri (glob desteklenir, örn. ssh-*)
  -interval duration
    	tur aralığı (örn. 30m, 1h) (default 1h0m0s)
  -keep int
    	saklanacak en çok tur sayısı (default 100)
  -l string
    	hedeflerin satır satır yazıldığı dosya
  -no-ignore-file
    	Root/.nobetciignore dosyasını ve satır içi nobetci:ignore işaretlerini YOK SAY (güvenilmeyen depo/fork PR için); --exclude etkilenmez
  -notify-first
    	ilk turdaki tüm bulguları da YENİ say ve bildir
  -once
    	tek tur çalış ve çık
  -rl float
    	saniyedeki en çok iş/istek; ağ taramasında aşırı yükü önler (0 = SINIRSIZ, bilerek kapatmak için) (default 50)
  -root local
    	YEREL denetim kökü (hedef adı otomatik local)
  -severity value
    	yalnız bu dereceler: info,low,medium,high,critical
  -state-dir string
    	geçmiş dizini (varsayılan: ~/.nobetci/watch)
  -t value
    	hedef (tekrarlanabilir, virgülle ayrılabilir)
  -tags value
    	yalnız bu etiketlerden birini taşıyan şablonlar (virgülle)
  -timeout duration
    	protokol işlem zaman aşımı (default 10s)
  -webhook string
    	bildirim webhook URL'si (ya da NOBETCI_WEBHOOK_URL ortam değişkeni)
  -webhook-format string
    	webhook biçimi: slack|discord|json (default "json")
```

## Çıktı biçimleri

| `-f` değeri | Biçim | Tipik kullanım |
|---|---|---|
| `console` (varsayılan) | Renkli özet tablosu | Terminal |
| `json` | `summary` ve `findings` içeren tek nesne | Betikler |
| `jsonl` | Her satırda bir bulgu | Günlük hatları |
| `sarif` | SARIF 2.1.0 | GitHub code scanning, diğer SARIF araçları |
| `markdown` (`md`) | Markdown raporu | Pull request yorumları, belgeler |
| `html` | Gömülü CSS ve JS içeren tek dosya, aranabilir | Terminal kullanmayan kişilerle paylaşım |

## Çıkış kodları

| Kod | Anlamı |
|---|---|
| `0` | Tamamlandı. `--fail-on` eşiğine ulaşan bulgu yok ya da `--fail-on` verilmedi. |
| `1` | En az bir bulgu `--fail-on` derecesinde ya da üstünde. (`fim check` için de geçerli.) |
| `2` | Hata: geçersiz bayrak ya da derece, bilinmeyen biçim, okunamayan ya da boş şablon dizini, doğrulama hatası ya da iptal edilmiş tarama. |

Erişilemeyen bir hedef çıkış kodunu değiştirmez; hatası özette listelenir ve tarama devam eder.

## Sorumlu kullanım

Nöbetçi, sahibi olduğunuz sistemler için ya da sahibinin yazılı izniyle denetim yapmak için tasarlanmıştır. Araç saldırı yapmaz; exploit ya da yük üretmez, kaba kuvvet denemez, port taraması yapmaz ve istek gövdesi göndermez. Ağ modülleri yalnızca GET ve HEAD istekleri ile TLS el sıkışması yapar; HTTP yönlendirmeleri hedef ana makineden çıkmaz. Gizli değerler çıktıda yalnızca maskeli biçimde yer alır.

Güvenlik açığı bildirimi için [SECURITY.md](docs/SECURITY.md) dosyasına bakın. Sürüm geçmişi [CHANGELOG.md](docs/CHANGELOG.md) dosyasındadır. Mimari için [ARCHITECTURE.md](docs/ARCHITECTURE.md) dosyasına bakın.

## Lisans

Apache License 2.0. Ayrıntı için kök dizindeki `LICENSE` dosyasına bakın.
