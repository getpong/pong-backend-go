package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"time"

	"github.com/getpong/pong-backend-go/internal/config"
)

// logHTTPPolicy logs the CORS and per-user limit settings, and warns when an
// Auth0 deployment leaves CORS open to every origin.
func logHTTPPolicy(cfg *config.Config) {
	origins := cfg.CORSAllowedOrigins
	if cfg.CORSAnyOrigin() {
		origins = []string{"*"}
	}
	slog.Info("API access policy",
		"cors_allowed_origins", origins,
		"user_rate_limit_per_minute", cfg.UserRateLimit,
		"user_rate_burst", cfg.UserRateBurst,
		"user_max_concurrent", cfg.UserMaxConcurrent,
	)
	if cfg.Auth0Enabled() && !cfg.CORSOriginsSet {
		slog.Warn("CORS_ALLOWED_ORIGINS is not set: any web site may call the authenticated API from a browser " +
			"(requests still need a valid token); set it to the web app's origin, e.g. CORS_ALLOWED_ORIGINS=https://app.example.com, " +
			"or to * to keep allowing every origin without this warning")
	}
}

// tenantResolverProbeTimeout bounds the startup check of the default tenant
// resolvers.
const tenantResolverProbeTimeout = 15 * time.Second

// tenantResolverProbeName is looked up once at startup through the default
// tenant resolvers (a name reserved by IANA that always resolves).
const tenantResolverProbeName = "example.com."

// probeTenantResolvers checks once, in the background, that the default
// tenant resolvers (8.8.8.8, 1.1.1.1) answer, and logs an error naming the
// fix when they do not (e.g. outbound DNS blocked by a firewall): every
// tenant check would otherwise report "host not found or not allowed".
func probeTenantResolvers(ctx context.Context, r *net.Resolver, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	_, err := r.LookupHost(ctx, tenantResolverProbeName)
	var dnsErr *net.DNSError
	if err == nil || (errors.As(err, &dnsErr) && dnsErr.IsNotFound) {
		return nil
	}
	if ctx.Err() != nil && errors.Is(ctx.Err(), context.Canceled) {
		return nil // shutting down
	}
	slog.Error("the default tenant DNS resolvers (8.8.8.8, 1.1.1.1) did not answer: tenant checks will report "+
		"\"host not found or not allowed\"; allow outbound DNS to them, set TENANT_DNS_RESOLVERS to public resolvers "+
		"this server can reach, or set TENANT_DNS_RESOLVERS=system to use the server's own resolver as earlier versions did",
		"error", err)
	return err
}
