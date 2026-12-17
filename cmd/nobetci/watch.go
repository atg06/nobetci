package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/atg06/nobetci/internal/engine"
	"github.com/atg06/nobetci/internal/fim"
	"github.com/atg06/nobetci/internal/notify"
	"github.com/atg06/nobetci/internal/protocols"
	"github.com/atg06/nobetci/internal/protocols/deps"
	"github.com/atg06/nobetci/internal/template"
	"github.com/atg06/nobetci/internal/watch"
)

// webhookEnv webhook URL'sini süreç listesinde göstermeden vermek içindir.
const webhookEnv = "NOBETCI_WEBHOOK_URL"

// cmdWatch OZ-016: nöbet modu.
func cmdWatch(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("watch", stderr)
	var (
		targets   stringList
		exclude   stringList
		interval  = fs.Duration("interval", time.Hour, "tur aralığı (örn. 30m, 1h)")
		listFile  = fs.String("l", "", "hedeflerin satır satır yazıldığı dosya")
		root      = fs.String("root", "", "YEREL denetim kökü (hedef adı otomatik `local`)")
		tdir      = fs.String("T", "", tdirHelp)
		conc      = fs.Int("c", engine.DefaultConcurrency, "eşzamanlı iş sayısı")
		rl        = fs.Float64("rl", defaultRateLimit, rlHelp)
		timeout   = fs.Duration("timeout", 10*time.Second, "protokol işlem zaman aşımı")
		stateDir  = fs.String("state-dir", "", "geçmiş dizini (varsayılan: ~/.nobetci/watch)")
		keep      = fs.Int("keep", watch.DefaultKeep, "saklanacak en çok tur sayısı")
		webhook   = fs.String("webhook", "", "bildirim webhook URL'si (ya da "+webhookEnv+" ortam değişkeni)")
		whFormat  = fs.String("webhook-format", "json", "webhook biçimi: slack|discord|json")
		fimSnap   = fs.String("fim", "", "fim anlık görüntüsü; her turda dosya bütünlüğü de denetlenir")
		dbDir     = fs.String("db", "", "OSV veritabanı dizini (deps şablonları)")
		allowDB   = fs.Bool("allow-missing-db", false, allowMissingDBHelp)
		allowDeps = fs.Bool("allow-deps-errors", false, allowDepsErrorsHelp)
		noIgnF    = fs.Bool("no-ignore-file", false, noIgnoreFileHelp)
		once      = fs.Bool("once", false, "tek tur çalış ve çık")
		notifyAll = fs.Bool("notify-first", false, "ilk turdaki tüm bulguları da YENİ say ve bildir")
		ff        filterFlags
	)
	fs.Var(&targets, "t", "hedef (tekrarlanabilir, virgülle ayrılabilir)")
	fs.Var(&exclude, "exclude", excludeHelp)
	ff.register(fs)
	if ok, code := parseStrict(fs, args, stderr); !ok {
		return code
	}
	fail := func(err error) int {
		fmt.Fprintf(stderr, "hata: %v\n", err)
		return exitError
	}
	if err := validateRunFlags(*conc, *rl, *timeout); err != nil {
		return fail(err)
	}
	if *interval < time.Second && !*once {
		return fail(fmt.Errorf("--interval en az 1s olmalı"))
	}
	filters, err := ff.toFilters()
	if err != nil {
		return fail(err)
	}
	if *listFile != "" {
		more, err := readTargets(*listFile)
		if err != nil {
			return fail(err)
		}
		targets = append(targets, more...)
	}
	rootDir, scanTargets, err := resolveScope(rootWasSet(fs), *root, dedupe(targets), stderr)
	if err != nil {
		return fail(err)
	}
	targets = scanTargets
	if err := checkExclude(rootDir, exclude, *noIgnF); err != nil {
		return fail(fmt.Errorf("--exclude: %w", err))
	}
	if *dbDir != "" {
		deps.SetDBDir(*dbDir) // OZ-013
	}

	dir := *stateDir
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return fail(fmt.Errorf("--state-dir verilmedi ve ev dizini bulunamadı: %w", err))
		}
		dir = filepath.Join(home, ".nobetci", "watch")
	}

	var notifier *notify.Notifier
	whURL := *webhook
	if whURL == "" {
		whURL = os.Getenv(webhookEnv)
	}
	if whURL != "" {
		notifier, err = notify.New(whURL, *whFormat)
		if err != nil {
			return fail(err)
		}
	}
	var snap *fim.Snapshot
	if *fimSnap != "" {
		snap, err = fim.Load(*fimSnap)
		if err != nil {
			return fail(err)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	scan := func(ctx context.Context) ([]protocols.Result, error) {
		loaded, tname, err := loadTemplates(*tdir, tdirSet(fs), template.LoadOptions{SkipUnderscore: true})
		if err != nil {
			return nil, fmt.Errorf("şablonlar yüklenemedi: %w", err)
		}
		for _, e := range loaded.Errors {
			fmt.Fprintf(stderr, "uyarı: şablon atlandı: %v\n", e)
		}
		if len(loaded.Templates) == 0 {
			return nil, fmt.Errorf("%s altında geçerli şablon yok", tname)
		}
		eng := &engine.Engine{
			Concurrency: *conc,
			RateLimit:   *rl,
			Filters:     filters,
			Root:        rootDir,
			Options:     protocols.Options{Timeout: *timeout, Exclude: exclude, NoIgnoreFile: *noIgnF},
		}
		res, runErr := eng.Collect(ctx, loaded.Templates, targets)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if runErr != nil {
			return nil, runErr
		}
		reportExcluded(res.Stats.Excluded, stderr)
		for _, e := range res.Errors {
			fmt.Fprintf(stderr, "uyarı: %v\n", e)
		}
		if reportDepsErrors(res.Errors, *allowDB, *allowDeps, stderr) {
			return nil, fmt.Errorf("deps hatası (K-034/K-062); tur kaydedilmedi")
		}
		return res.Findings, nil
	}

	host, _ := os.Hostname()
	if host == "" {
		host = "nobetci"
	}
	r := &watch.Runner{
		Scan:        scan,
		Store:       &watch.Store{Dir: dir, Keep: *keep},
		Notifier:    notifier,
		Host:        host,
		Interval:    *interval,
		NotifyFirst: *notifyAll,
		Once:        *once,
		Out:         stdout,
		Log:         stderr,
	}
	if snap != nil {
		r.FIM = func(ctx context.Context) ([]protocols.Result, error) {
			f, warns, err := fim.Check(snap, "")
			for _, w := range warns {
				fmt.Fprintf(stderr, "uyarı: fim: %s\n", w)
			}
			return f, err
		}
	}
	if !*once {
		fmt.Fprintf(stderr, "nöbet başladı: aralık %s, geçmiş %s\n", *interval, dir)
	}
	if err := r.Loop(ctx); err != nil {
		return fail(err)
	}
	return exitOK
}
