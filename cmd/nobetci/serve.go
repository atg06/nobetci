package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"time"

	"github.com/atg06/nobetci/internal/serve"
)

// cmdServe OZ-019: yerel, salt-okunur panel (K-019: yalnız loopback).
func cmdServe(args []string, stdout, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	return serveRun(ctx, args, stdout, stderr)
}

func serveRun(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("serve", stderr)
	home, _ := os.UserHomeDir()
	stateDir := fs.String("state-dir", filepath.Join(home, ".nobetci", "watch"), "watch geçmiş dizini (<dir>/runs/*.json)")
	reports := fs.String("reports", "", "ek olarak *.json tarama raporlarının bulunduğu dizin")
	addr := fs.String("addr", "127.0.0.1:7878", "dinleme adresi (yalnız loopback: 127.0.0.0/8, ::1, localhost)")
	if ok, code := parseFlags(fs, args); !ok {
		return code
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "serve: beklenmeyen argüman %q\n", fs.Arg(0))
		return exitError
	}
	if _, err := serve.ValidateAddr(*addr); err != nil {
		fmt.Fprintf(stderr, "serve: %v\n", err)
		return exitError
	}
	if *reports != "" {
		if st, err := os.Stat(*reports); err != nil || !st.IsDir() {
			fmt.Fprintf(stderr, "serve: --reports bir dizin olmalı: %q\n", *reports)
			return exitError
		}
	}
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		fmt.Fprintf(stderr, "serve: dinlenemiyor: %v\n", err)
		return exitError
	}
	defer ln.Close()
	// Dinlenen gerçek adres de loopback olmalı (savunma derinliği; ör. :0 çözümlemesi).
	bound := ln.Addr().String()
	port, err := serve.ValidateAddr(bound)
	if err != nil {
		fmt.Fprintf(stderr, "serve: %v\n", err)
		return exitError
	}
	srv, err := serve.NewServer(serve.Config{StateDir: *stateDir, ReportsDir: *reports, Port: port})
	if err != nil {
		fmt.Fprintf(stderr, "serve: %v\n", err)
		return exitError
	}
	host, _, _ := net.SplitHostPort(bound)
	if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
		host = "[" + host + "]"
	}
	url := "http://" + host + ":" + strconv.Itoa(port) + "/?token=" + srv.Token()
	if _, err := os.Stat(*stateDir); err != nil {
		fmt.Fprintf(stderr, "bilgi: state-dir henüz yok (%s); geçmiş boş görünecek\n", *stateDir)
	}
	fmt.Fprintf(stdout, "Nöbetçi paneli (salt-okunur, yalnız yerel):\n  %s\nDurdurmak için Ctrl+C. Belirteci kimseyle paylaşmayın.\n", url)

	hs := &http.Server{
		Handler:           srv,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	errc := make(chan error, 1)
	go func() { errc <- hs.Serve(ln) }()
	select {
	case <-ctx.Done():
		sctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = hs.Shutdown(sctx)
		return exitOK
	case err := <-errc:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintf(stderr, "serve: %v\n", err)
			return exitError
		}
		return exitOK
	}
}
