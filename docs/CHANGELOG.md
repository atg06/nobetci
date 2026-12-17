# Değişiklik Günlüğü

Bu dosya Nöbetçi'deki önemli değişiklikleri sürüm sırasına göre listeler. Biçim [Keep a Changelog](https://keepachangelog.com/tr/1.1.0/) ilkelerine dayanır. Karar gerekçeleri için `ofis/kararlar/KARAR-GUNLUGU.md` dosyasına bakın.

## 2.0.0 — İkinci denetim düzeltmeleri

İkinci bağımsız denetim bulguları (G-18) yayın öncesi kapatıldı (K-060..K-069).

### Düzeltmeler

- **Y1 (yüksek) `baseline create`:** bulgular JSON'a yazılıp geri okunmak yerine bellekten, `scan` ile aynı kod yolundan parmak izlenir; `_secret_digest` kaybolmuyordu. Aynı kökte `create` → `scan --baseline` secrets dahil 0 bulgu verir, farklı kökte aynı içerik de 0; yeni gizli değer yalnız kendisini gösterir. v1 (tuzsuz) baseline'da secrets kayıtları hiçbir zaman bastırmaz ve stderr'e "baseline v1: secrets kayıtları yok sayıldı, `baseline create` ile yenileyin" uyarısı yazılır (OZ-060).
- **Y2 `.nobetciignore` (K-061):** uygulanınca stderr özeti (`bilgi: .nobetciignore: N desen, M dosya atlandı`) ve rapor özetinde `excluded` (json/console/md/html; SARIF `run.properties.nobetci_excluded`). Yeni `--no-ignore-file` (`scan`, `watch`, `sbom`): `.nobetciignore` ve satır içi `nobetci:ignore` yok sayılır, `--exclude` etkilenmez. Fork PR uyarısı README ve SECURITY'de; CI `pull_request` olaylarında `--no-ignore-file` kullanır (OZ-061).
- **Madde 8 (K-062):** bozuk kilit dosyası / ayrıştırılamayan sürüm `scan` ve `watch`'ta çıkış `2`; `--allow-deps-errors` ile uyarı. Bozuk kilit dosyası + eksik veritabanında iki hata da görünür (OZ-062).
- **Y3 (K-063):** hedef URL userinfo'su (`http://admin:PAROLA@host`) tüm çıktılarda `admin:****` olur (motor + `report.PublicFindings` + hata iletileri).
- **Madde 16 (K-063):** fazladan konumsal argüman (`scan --root x foo`) ve boş `-t ''` hata (çıkış `2`); `scan`, `watch`, `baseline create`, `sbom`, `fim` (OZ-064).
- **Y4:** `protocols.Register` kullanan testler `-count=2`'de panik vermiyor (kayıt `defer Unregister` ile geri alınır).
- **Y5 redact (OZ-065):** `key_size = 2048`, `primary_key: id`, `ssh_key_type: rsa` artık maskelenmez; `requirepass X`, `masterauth X`, satır başı `password X` ve `echo 'u:p' | chpasswd` maskelenir. `PermitRootLogin yes` okunur kalır. ≥30 vakalı tablo testi.
- **Y6 (K-064):** `file` ve `iac` protokollerinde word/regex eşleştirici dosyada eşleşen HER satırı ayrı bulgu yapar (dosya başına en çok 50; aşılırsa son bulgunun Meta'sında `truncated=true`). `path` eşleştiriciler yapısal kalır (OZ-066).
- **Madde 19 (K-065):** `db update` yönlendirmeleri en çok 5, yalnız https ve aynı/`*.googleapis.com` host'a; `x-goog-hash` yoksa durum dosyasına `integrity_unverified` yazılır ve `db status` "bütünlük doğrulanmadı" gösterir (OZ-067).

## [2.0.0] - 2026-12-17

Faz 5, "en gelişmiş" sürüm (K-015). SPEC'teki OZ-013 ile OZ-020 arasındaki özellikler bu sürümde eklendi.

### Eklenenler

- **OZ-013 `deps` protokolü (SCA):** go.mod, package-lock.json, yarn.lock, requirements.txt, poetry.lock, Pipfile.lock, Cargo.lock, composer.lock ve Gemfile.lock dosyalarını çevrimdışı OSV veritabanına karşı denetler. Bulgularda CVE/GHSA kimliği ve düzeltilmiş sürüm yer alır.
- **`nobetci db update` ve `nobetci db status`:** OSV dökümünü indirip açar; yüklü kayıt sayısını ve son güncelleme tarihini gösterir. Hiçbir dosya silinmez; zip girdileri taban adlarına indirgenir.
- **OZ-014 `nobetci sbom`:** CycloneDX 1.5 JSON SBOM üretir (bileşen, purl, lisans bilgisi varsa).
- **OZ-015 `nobetci fim init|check`:** kritik dosyaların SHA-256, kip ve sahip anlık görüntüsünü alır; eklenen, silinen ve değişen dosyaları bulgu olarak raporlar. Değişiklik türü başına ayrı şablon kimliği kullanılır (K-024).
- **OZ-016 `nobetci watch`:** periyodik tarama yapar; yalnızca yeni ve çözülen bulguları bildirir. İlk tur taban çizgisidir (K-023). Webhook desteği: Slack, Discord ve genel JSON. Geçmiş `--state-dir` altında tutulur.
- **OZ-017 `winreg` protokolü:** Windows kayıt defterini yalnızca `reg query` ile salt okunur denetler. Windows dışında atlanır. 29 şablon (SMBv1, UAC, RDP NLA, LLMNR, Defender, güvenlik duvarı ve diğerleri).
- **OZ-018 uyum eşlemesi:** şablonlarda `info.classification` (cwe-id, cis, owasp, nist-800-53, mitre-attack). Rapora puansız "Uyum kapsamı" tablosu ve SARIF CWE etiketleri eklendi (K-029).
- **OZ-019 `nobetci serve`:** yalnız loopback adresine bağlanan, belirteçli ve salt okunur yerel panel. Dış CDN yoktur.
- **OZ-020 `--fix-preview` ve `--fix-preview-out`:** şablonların `fix` bloğundan unified diff üretir. Dosyaya yazmaz (K-018).
- **Şablon kütüphanesi:** 154 şablon; kapsamı `docs/README.md` içinde dizin bazında verilmiştir. `templates/_examples` içindeki iki örnek taramaya girmez (K-008).
- **Proje dosyaları:** Apache-2.0 `LICENSE` (K-017), `Makefile` (`build`, `test`, `lint`, `cross`, `demo`), `.gitignore`, GitHub Actions iş akışı `.github/workflows/ci.yml` (vet, `go test -race`, linux/windows/darwin çapraz derleme, SARIF yükleme), `docs/SECURITY.md`.

### Değişenler

- **Kapsam bayrakları (K-030, K-021):** `--root DİZİN` yerel denetimdir. `-t` ve `-l` yalnızca ağ hedefleridir; yol gibi görünen değerler reddedilir. Hiçbiri verilmezse yerel denetim (`--root /`) yapılır.
- **Hız sınırı varsayılanı (K-016):** `-rl` varsayılanı 50 istek/sn. `-rl 0` sınırsızdır.
- **Protokol hedef türleri (K-021):** `file`, `secrets`, `iac`, `deps`, `winreg` yerel hedefte; `http` ve `tls` ağ hedefinde çalışır. Uyumsuz çift atlanır ve hız sınırını tüketmez.
- **Şablon adı (K-031):** `templates/deps` dosyası `deps-known-vulnerable-dependency.yaml` olarak yeniden adlandırıldı; dosya adı şablon kimliğiyle eşleşir.

### Kullanımdan kaldırılanlar

- `-t local`: uyarıyla `--root /` olarak eşlenir. Yerel denetim için `--root DİZİN` kullanın.

### Düzeltmeler (2.0.0 son hazırlık, G-15)

- `baseline create -h` ve `--help` artık yardım yazıp çıkış kodu `0` verir; tarama çalıştırmaz. Tüm alt komutlarda `-h`/`--help` tablo testiyle doğrulanır (OZ-012).
- **K-034:** kilit dosyası bulunduğu halde OSV veritabanı yok ya da boşsa `scan` ve `watch` çıkış kodu `2` ile biter ve `nobetci db update` önerir. `--allow-missing-db` hatayı uyarıya düşürür. Diğer protokollerin geçici hataları değişmedi.
- **K-035:** boş ya da yalnızca yorum/boş satır içeren `-l` dosyası hata verir (çıkış kodu `2`); tüm dosya sistemi taramasına dönülmez.
- **K-036:** kaynak sürümü `2.0.0`dır (`main.version`); Makefile `-ldflags` ile hâlâ ezilebilir.
- **K-036:** kök dizindeki `.nobetciignore` ve `scan`, `watch`, `sbom`, `fim` için `--exclude` ile `file`, `secrets`, `iac`, `deps` protokollerinde ortak dışlama. CI öz-taraması `.nobetciignore` kullanır ve veritabanı olmadığı için `--allow-missing-db` ile çalışır.
- `watch` geçmişinde aynı milisaniyede kaydedilen turların sırası artık doğru (`Latest` yanlış turu döndürebiliyordu).

## [1.0.0] - 2026-12-17

İlk sürüm. SPEC'teki OZ-001 ile OZ-012 arasındaki çekirdek özellikleri içerir.

### Eklenenler

- **OZ-001 Şablon DSL'i:** YAML şablon şeması (`id`, `info`, protokol blokları), özyinelemeli dizin yükleme ve satır bilgili `nobetci validate` (K-006).
- **OZ-002 Motor:** işçi havuzu (`-c`), hız sınırı (`-rl`), hedef listesi (`-t`, `-l`), süzgeçler (`--tags`, `--exclude-tags`, `--severity`, `--id`), bağlam iptali, deterministik sıralı çıktı.
- **OZ-003 Eşleştiriciler ve çıkarıcılar:** word, regex, status, size, header, path; `negative`, `and`/`or` koşulları; regex ve kv çıkarıcıları.
- **OZ-004 `file` protokolü:** glob yolları, `--root`, satır numarası kanıtı, boyut sınırı, ikili dosya atlama, Unix izin denetimi.
- **OZ-005 `secrets` protokolü:** regex kuralları, Shannon entropisi, `.gitignore` benzeri dışlama, kanıt maskeleme (K-014).
- **OZ-006 `http` protokolü (pasif):** yalnızca GET ve HEAD; başlık, çerez ve gövde denetimi; kapsam koruması; yönlendirmeler hedef ana makineden çıkmaz (K-004).
- **OZ-007 `tls` protokolü:** sertifika süresi, kendinden imzalı sertifika, ana makine adı, TLS 1.0/1.1 desteği, zayıf şifre takımları.
- **OZ-008 `iac` protokolü:** Dockerfile, Compose, Kubernetes (çok dokümanlı YAML) ve genel YAML/JSON.
- **OZ-009 Raporlayıcılar:** console, json, jsonl, sarif (2.1.0), markdown ve html.
- **OZ-010 Baseline:** SHA-256 parmak izleri ile bilinen bulguları bastırma (K-010, K-011).
- **OZ-011 Şablon kütüphanesi:** linux sertleştirme, ssh, sudo, web başlıkları, çerez, tls, docker, compose, k8s, gizli bilgi ve CI şablonları.
- **OZ-012 CLI:** `scan`, `validate`, `list`, `init`, `baseline`, `version`; `--fail-on` ile çıkış kodu 1; hata durumunda çıkış kodu 2.
</content>

### 2.0.0 — Güvenlik denetimi düzeltmeleri

Yayın öncesi güvenlik denetimi (G-16) 19 bulgu verdi; hepsi bu sürümde kapatıldı (K-039..K-052).

**Bulguların özeti**

- **Gizli değer sızıntısı (6):** `secret_hash` çıktılardan kaldırıldı; "_" önekli iç Meta anahtarları hiçbir raporda, watch geçmişinde ya da bildirimde yer almaz (K-041). Maskeleme tek pakette (`internal/redact`) toplandı, 16 karakterden kısa değerde hiçbir karakter gösterilmez (K-049). iac/Dockerfile ENV değerleri ve `Extracted` alanları maskelenir (K-020). Maskeli `fix` diff'i yalnız önizlemedir (K-051).
- **Baseline ve parmak izi (3):** baseline v2 tuzlu HMAC kullanır (K-050); `watch` aynı mantığı kalıcı `state-dir/salt` ile uygular, `serve` kayıtlı parmak izlerini okur (K-052).
- **Taşınabilirlik ve CI (4):** konumlar köke göreli (K-040); SARIF göreli URI + `originalUriBaseIds`; CI öz-taraması önce `db update` yapar (K-038); `-l` boş dosya hata verir (K-035).
- **Ağ ve kapsam (3):** HTTP path kapsam koruması sıkılaştırıldı; yanıt önbelleği tarama kapsamlı ve açık `ScanID` ile anahtarlı (K-044, K-052).
- **Doğruluk (3):** `quantifier: all` ile çok konteynerli Pod maskelemesi kapandı (K-043, K-045); bozuk kilit dosyası sessiz geçmez (K-046); winreg fail-safe (K-047).

**Kullanıcıya etkisi**

- **Baseline v2:** `baseline create` artık `version: 2` ve 32 baytlık base64 `salt` yazar. v1 dosyalar okunur, ancak içlerindeki secrets kayıtları eşleşmez ve bulgu yeniden görünür; temizlemek için baseline'ı yeniden üretin. `.nobetci/key` kullanılmaz.
- **Göreli konumlar:** yerel bulguların konumu `--root` köküne göredir (`etc/ssh/sshd_config:12`); mutlak kök `meta.root` içindedir. Eski mutlak yollara dayalı baseline'lar yeniden üretilmelidir. SARIF GitHub code scanning ile doğrudan uyumludur.
- **Gömülü kütüphane:** şablon kütüphanesinin tamamı ikiliye gömülüdür; `-T` yalnızca üzerine yazar. `./templates` sessizce okunmaz (K-042).
- **HTTP path kuralı:** `http` şablonlarında `path`, `{{BaseURL}}` ya da tek `/` ile başlar; `{{BaseURL}}` sonrası boş, `/`, `?` ya da `#` olmalıdır. `{{BaseURL}}@evil`, `//host` ve bilinmeyen değişkenler reddedilir.
- **Maske eşiği:** kanıt 16 karakterden kısa gizli değerlerde hiç karakter göstermez (`**** (len=N)`).
- **watch:** `state-dir/salt` ilk turda üretilir (0600). Tuz dosyası silinirse secrets bulguları bir kez "yeni" sayılır.
- **iac Dockerfile:** yapılandırılmış alanlara `stage-names` ve `external-from` eklendi; `docker-latest-tag` bunun üzerinden çalışır (resmi imaj listesi kalktı, `FROM golang AS node` + `FROM node` yanlış pozitifi kapandı, bulgu satır bilgisi korunur).
- **Üretici betik:** `docker-secret-in-env` regex'i `tools/gen-docker-secret-env.py` ile üretilir; `make gen-check` şablonla birebir uyumu doğrular.
