# Nöbetçi Mimari

Bu belge Nöbetçi'nin paket yapısını, tarama akışını, yeni bir protokolün nasıl ekleneceğini ve güvenlik tasarım kararlarını anlatır. Ürün kapsamı için `docs/SPEC.md`, karar kayıtları için `ofis/kararlar/KARAR-GUNLUGU.md` dosyalarına bakın.

## 1. Temel ilkeler

- Tek ikili (single binary), Go 1.24. Tek harici bağımlılık `github.com/goccy/go-yaml`; `vendor/` dizininde tutulur, çevrimdışı derlenir (K-001, K-002).
- Kontroller veridir. Motor değişmeden yalnızca şablonlar eklenir.
- Protokol blokları şablonda ham YAML olarak saklanır; çözümleme protokol paketinin işidir (K-006). Bu sayede `internal/template` hiçbir protokol paketine bağlı değildir.

## 2. Paket haritası

```
cmd/nobetci                 CLI: main.go (komut yönlendirme, çıkış kodları), scan.go, validate.go,
                            list.go, initcmd.go, baselinecmd.go, sbom.go (sbom), db.go (db update|status),
                            fim.go (fim init|check), watch.go (watch), serve.go (serve),
                            fixpreview.go (--fix-preview), common.go (ortak bayraklar, K-030 kapsam çözümü),
                            banner.go, protocols_all.go (protokollerin blank import listesi)
internal/template           şablon modeli (Template, Info, Block), YAML ayrıştırma ve şema
                            doğrulama (template.go), dizinden özyinelemeli yükleme (load.go),
                            severity (severity.go), uyum sınıflandırması ve fix şeması (classification.go)
internal/protocols          Protocol/Request arayüzleri, Register/Get/Names, Input, Options, Kind (hedef türü),
                            Result, Stub (yalnız testler)
internal/protocols/file     file protokolü (file.go), glob yürüyüşü ve dosya okuma (walk.go)
internal/protocols/secrets  secrets protokolü (secrets.go), glob eşleştirme (glob.go), entropi (entropy.go)
internal/protocols/http     pasif http protokolü
internal/protocols/tls      pasif tls protokolü
internal/protocols/iac      iac protokolü (iac.go), çok dokümanlı ayırma ve K8s normalizasyonu (docs.go),
                            Dockerfile ayrıştırma (dockerfile.go), ENV/secret maskeleme (internal/redact üzerinden)
internal/protocols/deps     deps protokolü (SCA): kilit dosyası okuma, OSV eşleştirme (OZ-013)
internal/protocols/winreg   winreg protokolü: yalnız salt-okunur reg.exe query, Windows dışı atlanır (OZ-017)
internal/match              eşleştiriciler (match.go), çıkarıcılar (extract.go), path ifadeleri (path.go)
internal/engine             planlayıcı ve işçi havuzu (engine.go), süzgeç (filter.go),
                            hız sınırlayıcı (limiter.go)
internal/report             Reporter arayüzü ve biçimler: console, json, jsonl, sarif, markdown (md), html;
                            uyum kapsamı tablosu (compliance.go) (OZ-018)
internal/baseline           parmak izi, kayıt, yükleme ve bastırma (baseline.go) (OZ-010); v2 tuzlu biçim (K-050)
internal/redact             ortak maskeleme (Mask, Line, Map): kanıt, Extracted ve fix diff sızıntı koruması (K-014, K-049)
internal/ignore             .nobetciignore + --exclude gitignore benzeri eşleştirici; yerel protokoller ortak kullanır (K-036, K-037)
internal/osv               OSV veritabanı: indirme, dizin okuma, sürüm aralığı (semver/PEP440), derece (OZ-013)
internal/sbom               CycloneDX 1.5 SBOM üretimi (OZ-014); internal/sbom/lockfile kilit dosyası ayrıştırıcıları
internal/fim                dosya bütünlüğü anlık görüntüsü ve karşılaştırma (compare.go) (OZ-015)
internal/watch              nöbet modu turları ve önceki turla fark (OZ-016)
internal/notify             webhook bildirimleri: slack, discord, json (OZ-016)
internal/fix                düzeltme önizleme: bellekte uygulama ve unified diff; dosya yazmaz (OZ-020)
internal/serve              yerel salt-okunur panel: loopback, belirteç, Host denetimi, gömülü web/ (OZ-019)
internal/integration        paketler arası entegrasyon testleri (yerel fixture ve httptest)
templates                   gömülü örnek şablonlar (embed.go, _examples/) ve şablon kütüphanesi (154)
```

Bağımlılık yönü:

- `cmd/nobetci` → `engine`, `protocols`, `report`, `template`, `baseline`, `templates`, `fim`, `watch`, `notify`, `fix`, `sbom`, `osv`, `serve`
- `engine` → `protocols`, `template`
- `protocols/*` → `protocols`, `match` (iac ayrıca `file` paketinin yürüyüş ve okuma yardımcılarını kullanır; deps `osv` ve `sbom/lockfile` kullanır)
- `report` → `protocols`, `template`
- `baseline` → `protocols`
- `fim`, `watch` → `protocols` (watch ayrıca `baseline` ve `notify` ile çalışır)
- `fix` → `protocols`, `template`
- `serve` → yalnız standart kütüphane ve `embed`
- `template` → yalnız `go-yaml`
- `match` → yalnız standart kütüphane

Protokollerin kaydı `cmd/nobetci/protocols_all.go` içindeki blank import'larla yapılır. Her protokol paketinin `init()` fonksiyonu `protocols.Register` çağırır; bu da `template.AllowProtocol` ile protokol anahtarını şemaya ekler.

## 3. Tarama akışı

```
yükle → süz → derle → işçi havuzu → protokol Execute → zenginleştir → sırala → baseline → raporla → çıkış kodu
```

1. **Yükle** (`template.Load`): `scan` için `_` ile başlayan alt dizinler (örn. `_examples`) atlanır (K-008). Her dosya `Parse` edilir; hatalı şablon diğerlerini engellemez. Yinelenen `id` ikinci dosyada hata olur.
2. **Süz** (`engine.Filters.Apply`): `--tags`, `--exclude-tags`, `--severity`, `--id` (glob) uygulanır.
3. **Derle** (`engine.Compile`): Her şablonun her protokol bloğu ilgili `Protocol.Compile` ile derlenir. Panik yakalanır (`safeCompile`). Hatalar kaynak dosya ve satırla döner.
4. **İşçi havuzu** (`engine.Run`): Derlenmiş her blok × hedef bir iştir. `-c` kadar goroutine çalışır. Her iş öncesi `Limiter.Wait` çağrılır (token bucket; `-rl 0` ise sınırsız). Her iş bir `recover` ile sarılıdır; paniğe düşen iş `RunError{Panic: true}` olarak kaydedilir ve diğer işler sürer.
5. **Protokol Execute**: Protokol girdiyi (`Input`: hedef, kök, seçenekler) alır ve her bulgu için `emit` çağırır. `Limiter` ve `ctx` protokolün sorumluluğundadır.
6. **Zenginleştirme** (`enrich`): Eksik `TemplateID`, `Severity`, `Name`, `Target` şablondan doldurulur. `Meta`'ya `protocol`, `description`, `remediation`, `references`, `tags` eklenir. Protokolün koyduğu değerler ezilmez.
7. **Sıralama** (`engine.SortResults`): Şablon kimliği, hedef, konum ve kanıta göre deterministik sıra.
8. **Baseline** (`baseline.Filter`): `scan --baseline` ile bilinen parmak izleri bastırılır; bastırılan sayısı özete yazılır (K-010).
9. **Raporla** (`report.Reporter.Write`): Biçime göre yazılır. Console, HTML ve SARIF bulguları önem derecesine göre (en ciddi önce) sıralar.
10. **Çıkış**: Hata (ör. bağlam iptali, bilinmeyen biçim) `2`; `--fail-on` eşiği aşıldıysa `1`; aksi halde `0`. Hedef bazlı bağlantı hataları özette listelenir ve çıkış kodunu değiştirmez.

`validate` aynı yükleme ve derleme adımlarını çalıştırır, ancak `_` dizinlerini de dahil eder ve hedefe bağlanmaz. `list` yalnız yükler ve tablo basar.

## 4. Protokol arayüzü

```go
type Protocol interface {
    Name() string
    Compile(raw []byte) (Request, error)   // tek bir bloğun ham YAML'ı
}

type Request interface {
    Execute(ctx context.Context, in Input, emit func(Result)) error
}
```

- `Compile` bloğu `yaml.UnmarshalWithOptions(raw, &b, yaml.Strict())` ile çözer ve tüm alanları derleme aşamasında doğrular. Hatalar protokol adını içeren bir metinle döner.
- `Execute` her hedef için çağrılır. Bulgu yoksa hiçbir şey emit edilmez.
- `Result` alanlarının kullanımı: `Target` (boşsa motor doldurur), `Location` (dosya:satır, dosya#indeks ya da URL), `Evidence` (maskeli ya da kısa metin), `Extracted`, `Meta` (protokole özgü, örn. `rule`, `_secret_digest` (yalnız iç), `kind`).
- `Stub` yalnızca yer tutucu olarak tanımlıdır ve Compile her zaman `ErrNotImplemented` döner; motor bunu hata değil "atlandı" sayar (K-007). Üretim kodunda kullanılmaz; yalnız testlerde kullanılır.

## 5. Yeni bir protokol eklemek

1. `internal/protocols/<ad>/<ad>.go` dosyasını oluşturun. Paket belgesine blok şemasını (alan adları, varsayılanlar) yazın; bu belge `docs/TEMPLATE-GUIDE.md` ile tutarlı olmalıdır.
2. `Name()` ve `Compile()` yazın. `yaml.Strict()` kullanın. Her alan için sınırları (negatif değer, geçersiz regex, izinsiz yöntem vb.) derleme aşamasında reddedin.
3. `Execute` içinde:
   - `ctx`'i her döngüde ve her ağ çağrısında kontrol edin.
   - Ağ çağrılarından önce `if lim := in.Options.Limiter; lim != nil { lim.Wait(ctx) }` deseniyle hız sınırını uygulayın. `-rl 0` iken `Limiter` nil kalır; nil kontrolü yapılmazsa panic oluşur (`http` ve `tls` bu deseni kullanır).
   - Yolları `in.RootOrDefault()` altında çözün; `..` ve sembolik bağlantıları reddedin (bkz. `file.Walk`).
   - Gizli değerleri yalnızca maskeli biçimde yazın; baseline için stabil bir `Evidence` üretin.
4. `func init() { protocols.Register(proto{}) }` ekleyin. Aynı adla ikinci kayıt panic verir.
5. `cmd/nobetci/protocols_all.go` içine blank import ekleyin.
6. Testler: paket içinde birim testleri. Ağ gerektiren testler için `httptest` ya da yerel fixture kullanın; dış ağa çıkmayın (K-005).
7. `validate` ile örnek bir şablonu doğrulayın; `docs/TEMPLATE-GUIDE.md` ve `docs/README.md` içindeki protokol listesini güncelleyin.
8. `iac` gibi başka bir protokolün dosya yürüyüşünü kullanmak için `file.Walk` ve `file.ReadText` yeniden kullanılabilir.

## 6. Güvenlik tasarım kararları

### Hedef türü (K-021)
Protokol isteğe bağlı `TargetKinder{TargetKind() Kind}` ile türünü bildirir: file, secrets, iac, deps, winreg = `Local`; http, tls = `Network`; bildirmeyen = `Any`. `scan --root DİZİN` yerel denetimdir (hedef adı otomatik `local`); `-t/-l` yalnız ağ hedefleridir (URL, host, host:port). Motor, Local şablonları yalnız `local` hedefinde, Network şablonları yalnız `local` olmayan hedeflerde çalıştırır; uyumsuz çift işe alınmaz ve hız sınırını tüketmez. `-t local` eski kullanımı uyarıyla `--root /`'a eşlenir. Hiçbiri verilmezse yerel denetim (`--root /`) yapılır. Hız sınırı varsayılanı `-rl 50` (K-016); `-rl 0` sınırsızdır.

### Kapsam koruması ve pasiflik

- **Yalnız GET/HEAD (K-004).** `http` bloğunda başka bir yöntem derleme aşamasında reddedilir. Ağa yalnızca bu yöntemler ve TLS el sıkışması gider; istek gövdesi gönderilmez.
- **Yol kısıtı.** `http` yolları `{{BaseURL}}` ya da `/` ile başlamalıdır. Tam bir URL yazılırsa derleme reddeder; istekler yalnızca hedefin `scheme://host:port` kökü altına gider.
- **Yönlendirme kapsamı.** Yönlendirme yalnızca `redirects: true` ile açılır; hedefin host adından farklı bir ana makineye geçişte yönlendirme durdurulur ve `redirect_blocked` işaretlenir. `max-redirects` en fazla 10'dur.
- **Hedef sayısı.** Hedef listesi `-t` ve `-l` ile verilir; `dedupe` yinelenenleri atar. Tarama hedefleri keşfetmez (port taraması, alt alan adı çıkarma yok).
- **Zaman aşımı.** Her ağ işlemi `-timeout` (varsayılan 10s) ile sınırlanır.
- **Hız.** `-rl` token bucket hız sınırıdır; varsayılan `50` istek/sn (K-016). `-rl 0` bilerek sınırsız yapar. `-c` eşzamanlılığı varsayılan 10'dur.

### Sertifika ve TLS

- `http` istemcisi sertifikayı doğrular; güvensiz bağlantı kullanılmaz (K-013).
- `tls` protokolü bilgi toplamak için doğrulamayı kendisi yapar; `InsecureSkipVerify` yalnızca bu amaçla açılır ve sonuç `cert.verified` / `cert.verify_error` alanlarında raporlanır.

### Dosya sistemi

- **Kök sınırı.** Desenlerde `..` yasaktır (`file.ValidatePattern`). Yollar `-root` altında çözülür.
- **Sembolik bağlantılar.** `file.Walk` her yol bileşenini `Lstat` ile çözer; bir bileşen sembolik bağlantıysa o yol atlanır. Dizin yürüyüşü de sembolik bağlantıları izlemez. `secrets` sembolik bağlantı girdilerini `filepath.WalkDir` üzerinde atlar; `iac` `file.Walk`'u kullanır.
- **Yalnız normal dosyalar.** Dizinler, cihaz dosyaları ve soketler bulgu üretmez.
- **Boyut ve ikili içerik.** `max-size` (varsayılan 1 MB) aşılırsa dosya okunmaz. İlk 8000 baytta NUL bulunan dosyalar ikili sayılır ve atlanır. `secrets` tek satırı 1 MB ile sınırlar.
- **Dizin atlama.** `.git` ve `node_modules` dizinleri `file` ve `secrets` taramalarında atlanır.
- **Okuma sınırı (fix).** `fix` önizleme için en çok 4 MiB okur (`fix.MaxFileSize`).
- **Yazma yalnız açıkça istenen çıktılara.** Yazma `-o`, `--fix-preview-out`, `watch --state-dir`, `db update --dir` ve `fim init -o` gibi açık çıktılarla sınırlıdır. `fix` hiçbir dosyayı değiştirmez (K-018); `serve` salt okunurdur.

### Gizli bilgi ve çıktı

- **Maskeleme (K-014).** `secrets` kanıtı en fazla ilk 4 karakter ve uzunluk bilgisini içerir; 16 karakterden kısa değerlerde hiçbir karakter gösterilmez (K-049). Maskeleme ve satır içi sızıntı kalıpları `internal/redact` paketindedir; tüm protokoller ve raporlar aynı kuralı kullanır.
- **Parmak izi (K-010, K-041, K-050, K-052).** Secrets bulgularında kanıtın yerine `HMAC-SHA256(tuz, sha256(gizli))` kullanılır; özet `Meta["_secret_digest"]` ile yalnız bellekte taşınır ve hiçbir çıktıya girmez. Baseline v2 dosyası 32 baytlık rastgele `salt` taşır; `watch` aynı mantığı `state-dir/salt` (0600, ilk turda üretilir) ile uygular, `serve` ise watch'ın kaydettiği parmak izlerini okur. Paket düzeyi tuzsuz `baseline.Fingerprint` gizli değer türevi içermez (maskeli kanıt kullanır); yalnız SARIF `partialFingerprints` ve testlerde kullanılır.
- **Çerez değerleri.** `http` çerez verisi yalnızca ad ve bayraklardan oluşur; değerler hiçbir çıktıya girmez.
- **Baseline dosyası.** Yalnızca `fp`, şablon kimliği ve normalize konum saklar. Kanıt metni ve gizli değer yazılmaz. Dosya geçici dosyaya yazılıp yeniden adlandırılarak atomik kaydedilir.
- **Renk ve banner.** Renk ve banner yalnızca terminale yazılırken açılır; `NO_COLOR` ortam değişkeni ve `--no-color` bayrağı renkleri kapatır.

### Dayanıklılık

- Her iş kendi `recover` bloğuna sahiptir; bir protokol paniği tüm taramayı durdurmaz.
- Bağlam iptali (`Ctrl+C`) kuyruğu boşaltır ve kısmi sonuçla birlikte çıkış kodu `2` döner.
- Konum ve kanıt sıralaması deterministiktir; aynı girdi aynı çıktıyı üretir.

## 7. Test stratejisi

- Her paket kendi `*_test.go` dosyalarına sahiptir.
- Ağ testleri `httptest` ve yerel fixture kullanır; dış hosta istek atılmaz (K-005).
- Test verileri sahte değerlerle yazılır.
- Yeni bir protokol için en az şu testler beklenir: derleme hataları (geçersiz alan, izinsiz değer), başarılı eşleşme, eşleşmeme, ctx iptali ve maskeleme/gizlilik kontrolü.

## Tarama kimliği (ScanID)

`protocols.Options.ScanID` bir taramanın (`Engine.Run`) kimliğidir. Motor her `Run` çağrısında 128 bit rastgele bir kimlik üretir (K-044, K-052); aynı Run içindeki tüm işler aynı kimliği taşır, iki Run asla paylaşmaz. `http` protokolü yanıt önbelleğini (64 giriş, 2 MB, 2 dk) yalnız bu kimlikle (ve `HTTPClient` ile) anahtarlar; boş `ScanID` önbelleği kapatır. Böylece sonuçlar taramalar arasında sızmaz.
