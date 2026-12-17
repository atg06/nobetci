# Güvenlik Politikası

Nöbetçi bir güvenlik denetim aracıdır. Hatalı bir sürüm, yanlış negatif üretebilir ya da kendisi bir saldırı yüzeyi oluşturabilir. Bu nedenle güvenlik açıklarını açık bir biçimde ve sorumlu şekilde bildirmenizi rica ederiz.

## Desteklenen sürümler

| Sürüm | Güvenlik düzeltmesi |
|---|---|
| 2.0.x | Evet |
| 1.0.x | Hayır. 2.0.0 sürümüne geçin. |

## Açık bildirimi

Açığı herkese açık bir issue ile bildirmeyin. Bunun yerine GitHub'ın özel zafiyet bildirimini kullanın: deponun **Security** sekmesinde **Report a vulnerability** düğmesi ya da doğrudan özel danışma sayfası.

Bildirimde şunları verin:

- Etkilenen sürüm (`nobetci version` çıktısı) ve işletim sistemi
- Sorunu yeniden üretme adımları; mümkünse sahte verilerle hazırlanmış küçük bir şablon ya da fixture
- Etkisi: gizli bilgi sızıntısı, dosya yazma, kapsam dışına çıkma, yanlış negatif, panel erişimi vb.
- Varsa önerilen düzeltme

Bildirirken gerçek üretim verisi, gerçek kimlik bilgisi ya da başkalarına ait sistemlere ait bilgi eklemeyin. Kanıt için yalnızca maskeli ya da sahte değerler kullanın.

Bildiriminizi aldıktan sonra makul bir süre içinde yanıt vermeye çalışırız. Yanıt süresi için kesin bir taahhüt vermiyoruz. Düzeltme yayımlandığında, bildirenin isteği üzerine katkısı CHANGELOG'da anılabilir.

## Kapsam

Kapsam içinde:

- Nöbetçi ikilisi ve kaynak kodu
- Şablon motoru, protokoller (`file`, `secrets`, `http`, `tls`, `iac`, `deps`, `winreg`), raporlayıcılar, baseline, FIM, nöbet modu, webhook bildirimleri ve yerel panel (`serve`)
- Şablon kütüphanesindeki hatalı eşleşmeler ve kaçırılan bulgular

Kapsam dışında:

- Nöbetçi'nin denetlediği sistemlerdeki zafiyetler (bunları sistemin sahibine bildirin)
- Yalnızca yerel bir kullanıcının zaten sahip olduğu izinleri gerektiren sorunlar, izin verilen kullanım dışında yapılan değişiklikler
- Sahibinin yazılı izni olmadan yapılan denetimler

## Tasarım güvenlik garantileri

Aşağıdaki özellikler tasarım gereğidir; bunlardan sapan bir davranış güvenlik hatası olarak değerlendirilir:

- **Salt okunur tarama.** `scan` hiçbir dosyayı değiştirmez. Düzeltme önizlemesi (`--fix-preview`) yalnızca diff üretir (K-018).
- **Zararsız ağ trafiği.** Ağ modülleri yalnızca GET ve HEAD istekleri ile TLS el sıkışması yapar; istek gövdesi göndermez. Yönlendirmeler hedef ana makineden çıkmaz (K-004).
- **Sertifika doğrulaması.** `http` istemcisi sertifikayı doğrular (K-013). `tls` protokolü yalnızca bilgi toplamak için doğrulamayı kendisi yapar ve sonucu raporlar.
- **Gizli değerlerin maskelenmesi.** Gizli değerler çıktıda ve baseline dosyasında düz metin olarak yer almaz; yalnızca maskeli kanıt ve özet kullanılır (K-010, K-014, K-020).
- **Panel yalnızca loopback.** `serve` yalnızca `127.0.0.0/8`, `::1` ya da `localhost` adresine bağlanır; belirteç ve Host denetimi kullanır (K-019).
- **Windows kayıt defteri.** `winreg` yalnızca `reg.exe query` komutunu çalıştırır; başka alt komut ya da bayrak çalıştırılamaz.
- **Güvenilmeyen depoda dışlama dosyası.** Taranan deponun `.nobetciignore` dosyası ve satır içi `nobetci:ignore` işaretleri bulguları gizleyebilir; fork PR gibi güvenilmeyen kodu tararken CI'da `--no-ignore-file` kullanın (`scan`, `watch`, `sbom`). Dışlama uygulandığında stderr'e ve rapor özetine (`excluded`) yazılır; sessiz körleşme yoktur (K-061).
- **Hedef URL kimlik bilgisi.** `http://kullanıcı:parola@host` biçimindeki userinfo hiçbir çıktıda (console, json, jsonl, sarif, md, html, watch geçmişi, bildirim) görünmez; `kullanıcı:****` olarak maskelenir (K-063).
- **Güncelleme yönlendirmeleri.** `db update` en çok 5 yönlendirme izler ve yalnız https ile aynı ya da `*.googleapis.com` host'una gider; bütünlük başlığı (`x-goog-hash`) yoksa durum dosyasına "doğrulanmadı" yazılır.
- **Dosya sistemi sınırı.** Desenlerde `..` yasaktır; sembolik bağlantılar izlenmez (`file.Walk`).

## Sorumlu kullanım

Nöbetçi'yi yalnızca sahibi olduğunuz sistemlerde ya da sahibinin yazılı izniyle kullanın. Araç saldırı yapmak için tasarlanmamıştır; exploit, yük üretmez, kaba kuvvet denemez ve port taraması yapmaz. Bu sınırları aşan bir şablon ya da değişiklik, projenin kabul ettiği bir kullanım değildir.

Güvenlik araştırması için test verilerini yalnızca sahte değerlerle hazırlayın ve testleri yalnızca kendi sistemlerinizde çalıştırın. Üçüncü kişilerin sistemlerine karşı kullanmayın.
