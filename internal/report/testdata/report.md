# Nöbetçi Güvenlik Raporu

Nöbetçi 1.0.0 — 2 hedef, 4 şablon, 3 bulgu baseline ile bastırıldı

## Özet

| Derece | Adet |
|---|---:|
| CRITICAL | 1 |
| HIGH | 2 |
| MEDIUM | 1 |
| LOW | 0 |
| INFO | 1 |
| **TOPLAM** | **5** |

## CRITICAL (1)

### `aws-access-key` — AWS erişim anahtarı sızmış

- **Konum:** /srv/app/.env:3:9
- **Hedef:** localhost
- **Etiketler:** secrets, aws
- **Açıklama:** Depoda AWS anahtarı var.

**Kanıt:**

```
AKIA*** (maskeli)
```

**Çözüm önerisi:** Anahtarı iptal edin, döndürün; gizli bilgi yöneticisi kullanın.

**Referanslar:**

- <https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html>

## HIGH (2)

### `ssh-root-login` — SSH root girişi açık

- **Konum:** /etc/ssh/sshd\_config:12
- **Hedef:** localhost
- **Etiketler:** ssh, linux, hardening
- **Açıklama:** Root ile doğrudan SSH girişine izin veriliyor.

**Kanıt:**

```
PermitRootLogin yes
```

**Çözüm önerisi:** PermitRootLogin no yapın ve sshd'yi yeniden yükleyin.

**Referanslar:**

- <https://man.openbsd.org/sshd_config>
- <https://www.cisecurity.org/benchmark/distribution_independent_linux>

### `ssh-root-login` — SSH root girişi açık

- **Konum:** /etc/ssh/sshd\_config.d/50.conf:2
- **Hedef:** host2
- **Etiketler:** ssh, linux, hardening

**Kanıt:**

```
PermitRootLogin yes
```

**Çözüm önerisi:** PermitRootLogin no yapın.

## MEDIUM (1)

### `http-missing-hsts` — HSTS başlığı yok

- **Konum:** https://example.test/
- **Hedef:** https://example.test
- **Etiketler:** http, headers
- **server:** nginx/1.25

**Kanıt:**

```
strict-transport-security: (yok)
```

**Çözüm önerisi:** Strict-Transport-Security başlığını ekleyin.

## INFO (1)

### `banner-info` — Sürüm bilgisi görünüyor

- **Konum:** https://example.test/
- **Hedef:** https://example.test
- **Etiketler:** http

**Kanıt:**

```
Server: nginx
```

## Uyarılar ve hatalar (1)

- şablon atlandı: x.yaml:4 hata

