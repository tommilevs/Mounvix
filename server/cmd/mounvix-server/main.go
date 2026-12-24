package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/app"
	"github.com/tommilevs/Mounvix/server/internal/plugins"
	"github.com/tommilevs/Mounvix/server/internal/version"
)

// Bound incomplete headers and unused keep-alive connections on weak hosts.
// Deliberately leave ReadTimeout/WriteTimeout unset: authenticated WebDAV
// uploads, streamed downloads, and long handlers are not time-limited here.
func newLegacyHTTPServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
}

func main() {
	configPath := flag.String("config", "", "path to config.json (default <data>/config.json)")
	dataDir := flag.String("data", "", "data dir override")
	addr := flag.String("addr", "", "listen address (default :<config.port>)")
	guardedRequired := flag.Bool("guarded-required", false, "require an existing guarded configuration; never bootstrap a missing config")
	flag.Parse()

	var cfg app.Config
	var cfgPath string
	var err error
	if *guardedRequired {
		cfg, cfgPath, err = app.LoadExistingGuardedConfig(*configPath)
	} else {
		cfg, cfgPath, err = app.LoadConfig(*configPath)
	}
	if err != nil {
		log.Fatalf("config: %v", err)
	}
	if *dataDir != "" {
		cfg.DataDir = *dataDir
		if *configPath == "" {
			cfgPath = filepath.Join(cfg.DataDir, "config.json")
		}
	}
	a, err := app.New(cfg, cfgPath)
	if err != nil {
		log.Fatalf("app: %v", err)
	}
	a.SetCatalogSource(plugins.NewProductionCatalogFetcher())
	if *addr == "" {
		*addr = fmt.Sprintf(":%d", cfg.Port)
	}
	log.Printf("mounvix-server %s on %s (data=%s)", version.Version, *addr, cfg.DataDir)
	server := newLegacyHTTPServer(*addr, a)
	serveErr := make(chan error, 1)
	go func() { serveErr <- server.ListenAndServe() }()
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(signals)
	select {
	case sig := <-signals:
		log.Printf("shutdown requested: %s", sig)
	case err := <-serveErr:
		if err != nil && err != http.ErrServerClosed {
			log.Printf("http server: %v", err)
		}
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := server.Shutdown(shutdownCtx); err != nil {
		log.Printf("http shutdown: %v", err)
	}
	if err := a.Close(); err != nil {
		log.Printf("app shutdown: %v", err)
	}
}
