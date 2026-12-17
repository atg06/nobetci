// Package templates gömülü şablon kütüphanesini sağlar (K-042): tek ikili, harici dosya gerekmez.
package templates

import "embed"

// Library tüm kategori dizinlerini (ci, compose, deps, docker, k8s, linux, secrets, tls, web, windows,
// _examples ve ileride eklenecekler) kapsar; `all:*` yeni dizinleri otomatik içerir.
//
//go:embed all:*
var Library embed.FS
