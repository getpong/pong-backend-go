package main

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/getpong/pong-backend-go/internal/config"
	"github.com/getpong/pong-backend-go/internal/store"
)

func newHousekeepingStore(t *testing.T) *store.SQLiteStore {
	t.Helper()
	s, err := store.NewSQLite(filepath.Join(t.TempDir(), "test.db"), "")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	if err := s.Migrate(filepath.Join("..", "..", "migrations")); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return s
}

// The "pong_" prefix is required exactly when Auth0 is enabled (both
// AUTH0_DOMAIN and AUTH0_AUDIENCE), the condition under which the router
// installs Auth0Middleware.
func TestAdminKeyPrefixFollowsAuth0Mode(t *testing.T) {
	const bareKey = "3f9c1e7a5b2d4c6e8f0a1b3c5d7e9f1a2b4c6d8e0f1a3b5c"
	ctx := context.Background()
	s := newHousekeepingStore(t)

	// API-key-only and partial Auth0 configuration: accepted.
	for _, cfg := range []*config.Config{
		{AdminAPIKey: bareKey},
		{AdminAPIKey: bareKey, Auth0Domain: "tenant.example.com"},
		{AdminAPIKey: bareKey, Auth0Audience: "https://api.example.com"},
	} {
		if err := applyAdminKeyHousekeeping(ctx, s, cfg); err != nil {
			t.Fatalf("Auth0Enabled=%v: %v", cfg.Auth0Enabled(), err)
		}
	}

	// The same deployment then enables Auth0: startup fails with the reason.
	cfg := &config.Config{AdminAPIKey: bareKey, Auth0Domain: "tenant.example.com", Auth0Audience: "https://api.example.com"}
	err := applyAdminKeyHousekeeping(ctx, s, cfg)
	if !errors.Is(err, store.ErrInvalidBootstrapKey) || !strings.Contains(err.Error(), "Auth0") {
		t.Fatalf("err = %v, want the Auth0 prefix error", err)
	}
	if strings.Contains(err.Error(), bareKey) {
		t.Fatalf("error echoes the key: %v", err)
	}

	cfg.AdminAPIKey = "pong_" + bareKey
	if err := applyAdminKeyHousekeeping(ctx, s, cfg); err != nil {
		t.Fatalf("prefixed key with Auth0: %v", err)
	}
}
