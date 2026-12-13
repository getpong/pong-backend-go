package main

import (
	"context"
	"fmt"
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

// HTTP server limits. They stop slow or idle clients from holding
// connections (and goroutines) open indefinitely, whether the server is
// exposed directly or sits behind a reverse proxy.
const (
	// serverReadHeaderTimeout bounds reading the request line and headers.
	// A client that connects and sends nothing (or trickles headers) is
	// disconnected after this.
	serverReadHeaderTimeout = 10 * time.Second
	// serverReadTimeout bounds reading the whole request, headers and body.
	// Bodies are capped at 1 MiB (api.BodyLimitMiddleware); 30s still allows
	// that on a ~35 KB/s link, and real payloads are a few KB.
	serverReadTimeout = 30 * time.Second
	// serverWriteTimeout runs from the end of the request headers to the end
	// of the response, so it must exceed the slowest handler. That is the
	// alert contact "test" button, which delivers synchronously: up to 15s
	// for email (alerter smtpSendTimeout) or 10s for webhook/Slack
	// (httpSendTimeout), possibly after waiting up to 5s for an Auth0 JWKS
	// fetch in the auth middleware (api jwksFetchTimeout) and SQLite busy
	// waits (5s each). Verification emails are
	// sent in the background, "check now" only queues, and nothing streams
	// or long-polls. A handler that overruns keeps running, but its response
	// cannot be written: the client sees the connection closed without a
	// response (a proxy in front reports a 502).
	serverWriteTimeout = 60 * time.Second
	// serverIdleTimeout closes keep-alive connections idle this long. It is
	// above nginx's default upstream keepalive (60s), so the proxy normally
	// closes first.
	serverIdleTimeout = 120 * time.Second
	// serverMaxHeaderBytes caps request headers (the default is 1 MiB).
	// Auth0 bearer tokens and status page cookies need a few KB.
	serverMaxHeaderBytes = 64 << 10
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		slog.Error("failed to load config", "error", err)
		os.Exit(1)
	}

	// Check workers hold a pooled connection while they wait for the write
	// lock: keep at least 16 more for the API, scheduler and pruner.
	maxConns := max(store.DefaultMaxOpenConns, cfg.WorkerCount+16)
	db, err := store.NewSQLiteWithOptions(cfg.DatabasePath, cfg.EncryptionKey, store.Options{
		Synchronous:  cfg.SQLiteSynchronous,
		MaxOpenConns: maxConns,
	})
	if err != nil {
		slog.Error("failed to open database", "error", err)
		os.Exit(1)
	}
	defer db.Close()
	syncMode, _ := store.NormalizeSynchronous(cfg.SQLiteSynchronous)
	slog.Info("database opened", "path", cfg.DatabasePath, "synchronous", syncMode,
		"max_connections", maxConns)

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

	if err := applyAdminKeyHousekeeping(context.Background(), db, cfg); err != nil {
		slog.Error("admin API key housekeeping failed", "error", err)
		os.Exit(1)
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
		"tenant_dns_resolvers_source", cfg.TenantDNSResolversSource,
		"extra_blocked_cidrs", blocked,
	)
	logHTTPPolicy(cfg)
	// Email contacts: whether new or changed addresses must confirm before
	// receiving anything (decided once from config, like the policy above).
	slog.Info("email verification policy",
		"required", cfg.RequireEmailVerification(),
		"reason", cfg.EmailVerificationReason(),
		"smtp_configured", cfg.SMTPConfigured(),
		"max_alert_emails_per_hour", cfg.MaxAlertEmailsPerHour,
	)
	if cfg.RequireEmailVerification() && !cfg.SMTPConfigured() {
		slog.Warn("email verification is required but SMTP is not configured (SMTP_HOST): verification emails cannot be sent, " +
			"so new email contacts stay unverified and receive no alerts; configure SMTP or set REQUIRE_EMAIL_VERIFICATION=false")
	}
	if cfg.SMTPFromDefaulted {
		slog.Warn("SMTP_FROM is not set: using a fallback sender address; set SMTP_FROM to the address your mail server accepts",
			"sender", cfg.SMTPFrom)
	}
	if !allowPrivate && len(cfg.TenantDNSResolvers) == 0 {
		slog.Warn("TENANT_DNS_RESOLVERS=system: tenant checks and alerts resolve names with the server's own resolver; " +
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
	if cfg.TenantDNSResolversSource == config.TenantDNSDefault {
		go probeTenantResolvers(ctx, guard.Resolver(), tenantResolverProbeTimeout)
	}

	httpChecker := checker.NewHTTPChecker(guard, db.DecryptMonitorAuth)
	sched := checker.NewScheduler(db, guard, httpChecker, alertCh, cfg.WorkerCount, cfg.CheckTickSeconds)
	go sched.Start(ctx)

	alt := alerter.NewAlerter(db, alertCh, cfg, alerter.NewHTTPSender(guard))
	go alt.Start(ctx)

	pruner := checker.NewPruner(db, cfg.RetentionDays, 24*time.Hour)
	go pruner.Start(ctx)

	// With synchronous=NORMAL commits become durable at WAL checkpoints:
	// checkpoint periodically so that a quiet server does not leave hours of
	// commits unsynced (no-op when there is nothing new).
	checkpointsDone := make(chan struct{})
	go func() {
		defer close(checkpointsDone)
		db.RunCheckpoints(ctx, store.CheckpointInterval)
	}()

	router := api.NewRouter(db, cfg)
	srv := &http.Server{
		Addr:              ":" + cfg.Port,
		Handler:           router,
		ReadHeaderTimeout: serverReadHeaderTimeout,
		ReadTimeout:       serverReadTimeout,
		WriteTimeout:      serverWriteTimeout,
		IdleTimeout:       serverIdleTimeout,
		MaxHeaderBytes:    serverMaxHeaderBytes,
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
	// Background components stop at their next ctx check; the slowest is the
	// pruner finishing its current window (at most busy_timeout plus one
	// window). Bound the wait so shutdown cannot hang; exiting with work in
	// flight is safe for SQLite (committed data is kept, the rest rolls back).
	stopped := make(chan struct{})
	go func() {
		<-sched.Done()
		<-alt.Done()
		<-pruner.Done()
		<-checkpointsDone
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(componentStopTimeout):
		slog.Error("background components did not stop in time, exiting without closing the database",
			"timeout", componentStopTimeout)
		os.Exit(1)
	}

	slog.Info("shutdown complete")
}

// componentStopTimeout bounds the wait for the scheduler, alerter, pruner
// and checkpointer after the HTTP server has shut down.
const componentStopTimeout = 10 * time.Second

// applyAdminKeyHousekeeping runs at every start, after the migrations:
// it purges published example keys, applies or revokes the ADMIN_API_KEY
// bootstrap key, and warns about leftovers an operator should review. It
// never logs a key or any part of one.
func applyAdminKeyHousekeeping(ctx context.Context, db *store.SQLiteStore, cfg *config.Config) error {
	purged, err := db.PurgePublishedAPIKeys(ctx)
	if err != nil {
		return err
	}
	if purged > 0 {
		slog.Warn("deleted API keys whose value is a published example key (such as pong_mykey); they no longer work",
			"deleted", purged)
	}

	var out store.BootstrapOutcome
	if cfg.AdminAPIKey != "" {
		// The "pong_" prefix is required exactly when the router installs
		// Auth0Middleware (cfg.Auth0Enabled), which treats only "pong_" bearer
		// tokens as API keys. A partial Auth0 configuration runs with
		// APIKeyOnlyMiddleware, so the prefix is optional there too; enabling
		// Auth0 later with a key without the prefix stops the start here.
		if out, err = db.ApplyBootstrapAdminKey(ctx, cfg.AdminAPIKey, cfg.Auth0Enabled()); err != nil {
			return err
		}
		if n := out.Revoked - out.LegacyRevoked; n > 0 {
			slog.Warn("ADMIN_API_KEY changed: the previous bootstrap key was revoked and no longer works",
				"revoked", n)
		}
		if !cfg.Auth0Enabled() {
			slog.Info("running in API-key-only mode (no Auth0)")
		}
	} else {
		if out, err = db.RevokeBootstrapAdminKey(ctx); err != nil {
			return err
		}
		if n := out.Revoked - out.LegacyRevoked; n > 0 {
			slog.Warn("ADMIN_API_KEY is not set: revoked the bootstrap admin key", "revoked", n)
		}
	}
	if out.LegacyRevoked > 0 {
		slog.Warn("removed bootstrap keys that earlier versions attached to a user other than the local admin; "+
			"the bootstrap key now belongs to the local admin only (their admin role and other API keys are kept, see the admin list below)",
			"removed", out.LegacyRevoked)
	}

	// Only a rotation or revocation of the local admin's own bootstrap key
	// (not the removal of legacy rows of other users) calls for this check.
	if out.Revoked-out.LegacyRevoked > 0 {
		n, err := db.CountAdminNonBootstrapKeys(ctx)
		if err != nil {
			return err
		}
		if n > 0 {
			slog.Warn("the admin user still has API keys created through the API; they were not revoked with the bootstrap key. "+
				"If the old key may have leaked, list them with GET /api/v1/api-keys and delete any you do not recognise",
				"keys", n)
		}
	}

	admins, err := db.ListOtherAdmins(ctx)
	if err != nil {
		return err
	}
	for _, a := range admins {
		slog.Warn("a user other than the local admin has the admin role; if that is not intended, "+
			"stop the server and demote it with the given SQL on the database file. "+
			"Also review its API keys (api_keys): if an earlier version attached the bootstrap key to this user, "+
			"keys created with that key belong to it and still work; delete any you do not recognise",
			"user_id", a.ID, "subject", a.Subject, "api_keys", a.APIKeys,
			"sql", fmt.Sprintf("UPDATE users SET is_admin = 0 WHERE id = %d;", a.ID))
	}
	return nil
}
