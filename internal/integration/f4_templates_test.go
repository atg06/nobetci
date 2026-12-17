package integration

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/atg06/nobetci/internal/protocols"
	"github.com/atg06/nobetci/internal/template"
)

func tplByID(t *testing.T, id string) *template.Template {
	t.Helper()
	for _, tp := range loadTemplates(t) {
		if tp.ID == id {
			return tp
		}
	}
	t.Fatalf("şablon yok: %s", id)
	return nil
}

func scanOne(t *testing.T, tp *template.Template, rel, content string) []protocols.Result {
	t.Helper()
	root := t.TempDir()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return collect(t, []*template.Template{tp}, root, protocols.Options{Timeout: 10 * time.Second}, "local")[tp.ID]
}

// OZ-011: CIS 027 — grup basamağı 2 bitini, others basamağı 7'yi kapatmayan UMASK bulgudur.
func TestOZ011_UmaskCIS027(t *testing.T) {
	tp := tplByID(t, "linux-logindefs-permissive-umask")
	cases := []struct {
		line string
		bad  bool
	}{
		{"UMASK 022", true},
		{"UMASK 026", true}, // others'ta r (4) açık kalır
		{"UMASK 002", true},
		{"UMASK 007", true}, // others kapalı ama grup yazabilir
		{"UMASK 017", true},
		{"UMASK 047", true},
		{"UMASK 0", true},
		{"UMASK 000", true},
		{"UMASK 7", true},
		{"UMASK 0027 # CIS", false},
		{"UMASK 027", false},
		{"UMASK 0027", false},
		{"UMASK 037", false},
		{"UMASK 077", false},
		{"UMASK\t027", false},
		{"UMASK 027\r", false},
		{"#UMASK 022", false},
		{"# UMASK 022", false},
		{"UMASK 022 # eski", true},
	}
	for _, c := range cases {
		got := len(scanOne(t, tp, "etc/login.defs", "PASS_MAX_DAYS 90\n"+c.line+"\nENCRYPT_METHOD SHA512\n")) > 0
		if got != c.bad {
			t.Errorf("%q: bulgu=%v beklenen=%v", c.line, got, c.bad)
		}
	}
	// UMASK satırı yoksa bulgu yok
	if len(scanOne(t, tp, "etc/login.defs", "PASS_MAX_DAYS 90\n")) != 0 {
		t.Error("UMASK yokken bulgu üretilmemeli")
	}
}

// OZ-011: /etc/crontab izin şablonu düşük derecelidir (Debian varsayılanı 0644).
func TestOZ011_CrontabPermissionsSeverityLow(t *testing.T) {
	if s := tplByID(t, "linux-cron-crontab-permissions").Info.Severity.String(); s != "low" {
		t.Fatalf("severity=%s, low bekleniyordu", s)
	}
}

// OZ-011: docker-latest-tag etiketsiz imajı da yakalar; scratch, aşama adı, digest ve değişken hariçtir.
func TestOZ011_DockerLatestTagUntagged(t *testing.T) {
	tp := tplByID(t, "docker-latest-tag")
	digest := "sha256:" + strings.Repeat("a", 64)
	cases := []struct {
		name, df string
		bad      bool
	}{
		{"latest", "FROM ubuntu:latest\n", true},
		{"latest AS", "FROM ubuntu:latest AS b\n", true},
		{"etiketsiz resmi", "FROM ubuntu\nRUN true\n", true},
		{"etiketsiz AS", "FROM Alpine AS base\n", true},
		{"etiketsiz platform", "FROM --platform=linux/amd64 node\n", true},
		{"etiketsiz yol", "FROM docker.io/library/ubuntu\n", true},
		{"etiketsiz kullanıcı imajı", "FROM myorg/app\n", true},
		{"etiketsiz port", "FROM registry.local:5000/team/app\n", true},
		{"ikinci aşama etiketsiz", "FROM golang:1.22 AS b\nFROM ubuntu\n", true},
		{"sabit etiket", "FROM ubuntu:22.04\n", false},
		{"sabit etiket yol", "FROM myorg/app:1.2.3\n", false},
		{"scratch", "FROM scratch\nCOPY x /x\n", false},
		{"SCRATCH büyük", "FROM SCRATCH\n", false},
		{"önceki aşama", "FROM golang:1.22 AS build\nFROM build AS final\n", false},
		{"önceki aşama (resmi ad gibi)", "FROM golang:1.22 AS base\nFROM base\n", false},
		{"digest", "FROM ubuntu@" + digest + "\n", false},
		{"etiket+digest", "FROM ubuntu:22.04@" + digest + "\n", false},
		{"latest+digest", "FROM ubuntu:latest@" + digest + "\n", false},
		{"yol+digest", "FROM myorg/app@" + digest + "\n", false},
		{"ARG değişken", "ARG BASE=ubuntu:22.04\nFROM ${BASE}\n", false},
		{"ARG değişken yol", "ARG REG\nFROM $REG/app\n", false},
		{"yorum", "# FROM ubuntu\nFROM ubuntu:22.04\n", false},
		// K-052: external-from tabanlı
		{"AS node + FROM node (aşama)", "FROM golang:1.22 AS node\nFROM node\n", false},
		{"aşama adı büyük harf", "FROM golang:1.22 AS Node\nFROM NODE\n", false},
		{"sonradan tanımlanan ad dış imajdır", "FROM node\nFROM golang:1.22 AS node\n", true},
		{"aşama + dış etiketsiz", "FROM golang:1.22 AS node\nFROM node AS x\nFROM redis\n", true},
		{"ikinci aşama latest", "FROM golang:1.22 AS b\nFROM debian:LATEST\n", true},
		{"tanınmayan etiketsiz imaj", "FROM mycustombase\n", true},
		{"yol + port + latest", "FROM registry.local:5000/team/app:latest\n", true},
		{"yol + port + sürüm", "FROM registry.local:5000/team/app:1.0\n", false},
		{"platform + aşama", "FROM --platform=linux/amd64 golang:1.22 AS node\nFROM --platform=linux/arm64 node\n", false},
		{"$ değişken latest etiketi", "ARG T\nFROM ubuntu:$T\n", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rs := scanOne(t, tp, "Dockerfile", c.df)
			if (len(rs) > 0) != c.bad {
				t.Fatalf("bulgu=%v beklenen=%v: %+v", rs, c.bad, rs)
			}
		})
	}
}

// K-052: external-from bulgusu dosya satırını ve FROM satırını kanıt olarak taşır.
func TestK052_DockerLatestTagKeepsLine(t *testing.T) {
	tp := tplByID(t, "docker-latest-tag")
	rs := scanOne(t, tp, "Dockerfile", "FROM golang:1.22 AS node\nFROM node\nFROM ubuntu\n")
	if len(rs) != 1 || !strings.HasSuffix(rs[0].Location, "Dockerfile:3") || rs[0].Evidence != "FROM ubuntu" {
		t.Fatalf("%+v", rs)
	}
}
