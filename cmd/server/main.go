package main

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/getpong/pong-backend-go/internal/alerter"
	"github.com/getpong/pong-backend-go/internal/api"
	"github.com/getpong/pong-backend-go/internal/checker"
	"github.com/getpong/pong-backend-go/internal/config"
	"github.com/getpong/pong-backend-go/internal/model"
	"github.com/getpong/pong-backend-go/internal/store"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		slog.Error("failed to load config", "error", err)
		os.Exit(1)
	}

	db, err := store.NewSQLite(cfg.DatabasePath, cfg.EncryptionKey)
	if err != nil {
		slog.Error("failed to open database", "error", err)
		os.Exit(1)
	}
	defer db.Close()

	migrationsDir := "migrations"
	if _, err := os.Stat("/app/migrations"); err == nil {
		migrationsDir = "/app/migrations"
	}
	if v := os.Getenv("MIGRATIONS_DIR"); v != "" {
		migrationsDir = v
	}

	if err := db.Migrate(migrationsDir); err != nil {
		slog.Error("failed to run migrations", "error", err)
		os.Exit(1)
	}

	// Bootstrap admin API key if configured (API-key-only mode).
	if cfg.AdminAPIKey != "" {
		if err := db.BootstrapAdminKey(context.Background(), cfg.AdminAPIKey); err != nil {
			slog.Error("failed to bootstrap admin key", "error", err)
			os.Exit(1)
		}
		if !cfg.Auth0Enabled() {
			slog.Info("running in API-key-only mode (no Auth0)")
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	alertCh := make(chan model.StateChangeEvent, 100)

	// Destination policy for every tenant-chosen outbound connection (checks,
	// webhook and Slack alerts), decided once from config. The API handlers
	// build the same guard from cfg (cfg.Guard) for request-time validation
	// and the "test contact" button.
	if cfg.Auth0PartiallyConfigured() {
		slog.Warn("partial Auth0 configuration: AUTH0_DOMAIN and AUTH0_AUDIENCE must both be set to enable Auth0; " +
			"running without Auth0 login, private targets are blocked by default (set ALLOW_PRIVATE_TARGETS to override)")
	}
	allowPrivate := cfg.AllowPrivateTargets()
	resolvers := make([]string, len(cfg.TenantDNSResolvers))
	for i, r := range cfg.TenantDNSResolvers {
		resolvers[i] = r.String()
	}
	blocked := make([]string, len(cfg.BlockedTargetCIDRs))
	for i, p := range cfg.BlockedTargetCIDRs {
		blocked[i] = p.String()
	}
	slog.Info("outbound destination policy",
		"private_targets_allowed", allowPrivate,
		"reason", cfg.PrivateTargetsReason(),
		"tenant_dns_resolvers", resolvers,
		"extra_blocked_cidrs", blocked,
	)
	if !allowPrivate && len(cfg.TenantDNSResolvers) == 0 {
		slog.Warn("TENANT_DNS_RESOLVERS is not set: tenant checks and alerts resolve names with the server's own resolver; " +
			"if it is an internal (split-horizon) resolver, tenants may observe records of names only it can resolve " +
			"(e.g. TXT records in DNS monitors, internal services on public addresses); " +
			"set TENANT_DNS_RESOLVERS to public resolvers (e.g. 1.1.1.1,8.8.8.8) to close this")
	}
	if allowPrivate && len(cfg.TenantDNSResolvers) > 0 {
		slog.Warn("TENANT_DNS_RESOLVERS is set while private targets are allowed: tenant names are not resolved fully qualified, " +
			"so resolv.conf search domains and ndots still apply, and internal names (e.g. single-label hosts) are sent " +
			"to the pinned resolvers and will not resolve")
	}
	if allowPrivate && len(cfg.BlockedTargetCIDRs) > 0 {
		slog.Warn("BLOCKED_TARGET_CIDRS is ignored because private targets are allowed")
	}
	guard := cfg.Guard()

	httpChecker := checker.NewHTTPChecker(guard, db.DecryptMonitorAuth)
	sched := checker.NewScheduler(db, guard, httpChecker, alertCh, cfg.WorkerCount, cfg.CheckTickSeconds)
	go sched.Start(ctx)

	alt := alerter.NewAlerter(db, alertCh, cfg, alerter.NewHTTPSender(guard))
	go alt.Start(ctx)

	pruner := checker.NewPruner(db, cfg.RetentionDays, 24*time.Hour)
	go pruner.Start(ctx)

	router := api.NewRouter(db, cfg)
	srv := &http.Server{
		Addr:    ":" + cfg.Port,
		Handler: router,
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		slog.Info("server starting", "port", cfg.Port)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			slog.Error("server error", "error", err)
			os.Exit(1)
		}
	}()

	sig := <-sigCh
	slog.Info("shutdown signal received", "signal", sig)

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutdownCancel()

	if err := srv.Shutdown(shutdownCtx); err != nil {
		slog.Error("server shutdown error", "error", err)
	}

	cancel()
	<-sched.Done()
	<-alt.Done()
	<-pruner.Done()

	slog.Info("shutdown complete")
}
