package store

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	testBootstrapKeyA = "pong_3f9c1e7a5b2d4c6e8f0a1b3c5d7e9f1a2b4c6d8e0f1a3b5c" // 48 hex
	testBootstrapKeyB = "pong_9e8d7c6b5a4f3e2d1c0b9a8f7e6d5c4b3a2f1e0d9c8b7a6f"
)

func bootstrapKeyRows(t *testing.T, s *SQLiteStore) []string {
	t.Helper()
	rows, err := s.db.Query(
		"SELECT k.key_hash FROM api_keys k JOIN users u ON u.id = k.user_id WHERE u.oauth_sub = ? AND k.name = ?",
		adminSubject, BootstrapKeyName,
	)
	if err != nil {
		t.Fatalf("query bootstrap keys: %v", err)
	}
	defer rows.Close()
	var hashes []string
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			t.Fatalf("scan: %v", err)
		}
		hashes = append(hashes, h)
	}
	return hashes
}

func adminUserID(t *testing.T, s *SQLiteStore) int64 {
	t.Helper()
	var id int64
	if err := s.db.QueryRow("SELECT id FROM users WHERE oauth_sub = ?", adminSubject).Scan(&id); err != nil {
		t.Fatalf("admin user: %v", err)
	}
	return id
}

func TestBootstrapAdminKeyRejectsInvalid(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	cases := map[string]string{
		"empty":              "",
		"one char":           "p",
		"shorter than 8":     "pong_ab",
		"prefix only":        "pong_",
		"example mykey":      "pong_mykey",
		"example upper":      "PONG_MYKEY",
		"changeme":           "pong_changeme",
		"openapi example":    "pong_a3f8b2c1d4e5f6a7b8c9d0e1f2a3b4c5",
		"readme placeholder": "pong_<output of openssl rand -hex 24>",
		"31 chars":           "pong_" + strings.Repeat("0123456789abcdef", 2)[:31],
		"uniform":            "pong_" + strings.Repeat("a", 48),
		"two symbols":        "pong_" + strings.Repeat("01", 24),
		"non-ascii":          "pong_" + strings.Repeat("é", 40),
		"short non-ascii":    "pöng",
		"space":              "pong_" + strings.Repeat("ab12cd34", 5) + " x",
		"newline":            testBootstrapKeyA + "\n",
		"invalid utf8":       "pong_\xff\xfe" + strings.Repeat("ab12cd34", 5),
		// The denylist check comes before the prefix check, so published
		// values without the prefix are refused as such in both modes.
		"bare mykey":           "mykey",
		"bare changeme":        "CHANGEME",
		"bare openapi example": "a3f8b2c1d4e5f6a7b8c9d0e1f2a3b4c5",
	}
	// Keys without the prefix, refused by the rule in their name when the
	// prefix is optional (no Auth0). With the prefix required they would
	// fail on the prefix check first, which other tests cover.
	bareCases := map[string]string{
		"bare 31 chars":      strings.Repeat("0123456789abcdef", 2)[:31],
		"bare uniform":       strings.Repeat("a", 48),
		"bare two symbols":   strings.Repeat("01", 24),
		"bare seven symbols": strings.Repeat("abcdefg", 7),
		"bare non-ascii":     strings.Repeat("é", 40),
		"bare space":         strings.Repeat("ab12cd34", 5) + " x",
		"bare quote":         `"` + strings.Repeat("ab12cd34", 5) + `"`,
	}
	type tcase struct {
		name          string
		key           string
		requirePrefix bool
	}
	var all []tcase
	for _, requirePrefix := range []bool{true, false} {
		for name, key := range cases {
			all = append(all, tcase{name, key, requirePrefix})
		}
	}
	for name, key := range bareCases {
		all = append(all, tcase{name, key, false})
	}
	for _, tc := range all {
		t.Run(fmt.Sprintf("%s/requirePrefix=%v", tc.name, tc.requirePrefix), func(t *testing.T) {
			err := s.BootstrapAdminKey(ctx, tc.key, tc.requirePrefix)
			if !errors.Is(err, ErrInvalidBootstrapKey) {
				t.Fatalf("BootstrapAdminKey(%q) = %v, want ErrInvalidBootstrapKey", tc.key, err)
			}
			if tc.key != "" && len(tc.key) > 6 && strings.Contains(err.Error(), tc.key) {
				t.Errorf("error echoes the key: %v", err)
			}
		})
	}
	var users, keys int
	s.db.QueryRow("SELECT COUNT(*) FROM users").Scan(&users)
	s.db.QueryRow("SELECT COUNT(*) FROM api_keys").Scan(&keys)
	if users != 0 || keys != 0 {
		t.Fatalf("rejected keys changed the database: users=%d keys=%d", users, keys)
	}
}

func TestBootstrapAdminKeyValidAndIdempotent(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	// Exactly 32 characters after the prefix is the minimum accepted.
	minKey := "pong_" + strings.Repeat("0123456789abcdef", 2)
	if err := validateBootstrapKey(minKey, true); err != nil {
		t.Fatalf("32-char key rejected: %v", err)
	}

	if err := s.BootstrapAdminKey(ctx, testBootstrapKeyA, true); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	uid, err := s.GetUserIDByAPIKey(ctx, testBootstrapKeyA)
	if err != nil {
		t.Fatalf("lookup bootstrap key: %v", err)
	}
	if uid != adminUserID(t, s) {
		t.Fatalf("key maps to user %d, want admin", uid)
	}
	if ok, _ := s.IsAdmin(ctx, uid); !ok {
		t.Fatal("bootstrap user is not admin")
	}

	var id1 int64
	s.db.QueryRow("SELECT id FROM api_keys WHERE name = ?", BootstrapKeyName).Scan(&id1)

	if err := s.BootstrapAdminKey(ctx, testBootstrapKeyA, true); err != nil {
		t.Fatalf("second bootstrap: %v", err)
	}
	var id2 int64
	s.db.QueryRow("SELECT id FROM api_keys WHERE name = ?", BootstrapKeyName).Scan(&id2)
	if got := bootstrapKeyRows(t, s); len(got) != 1 || id1 != id2 {
		t.Fatalf("second call was not a no-op: rows=%d id %d -> %d", len(got), id1, id2)
	}
	var users int
	s.db.QueryRow("SELECT COUNT(*) FROM users").Scan(&users)
	if users != 1 {
		t.Fatalf("users = %d, want 1", users)
	}
}

func TestBootstrapAdminKeyRotationKeepsOtherKeys(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	if err := s.BootstrapAdminKey(ctx, testBootstrapKeyA, true); err != nil {
		t.Fatalf("bootstrap A: %v", err)
	}
	admin := adminUserID(t, s)

	// A key the admin created through the API.
	apiKey := "pong_0123456789abcdef0123456789abcdef"
	if _, err := s.CreateAPIKey(ctx, admin, "ci", apiKey[:8], sha256Hex(apiKey)); err != nil {
		t.Fatalf("create api key: %v", err)
	}
	// A stale duplicate bootstrap row (e.g. left by an older version).
	if _, err := s.db.Exec(
		"INSERT INTO api_keys (user_id, name, prefix, key_hash, created_at) VALUES (?, ?, ?, ?, ?)",
		admin, BootstrapKeyName, "pong_old", sha256Hex("pong_old"), ts(0),
	); err != nil {
		t.Fatalf("insert stale: %v", err)
	}

	if err := s.BootstrapAdminKey(ctx, testBootstrapKeyB, true); err != nil {
		t.Fatalf("bootstrap B: %v", err)
	}
	if got := bootstrapKeyRows(t, s); len(got) != 1 || got[0] != sha256Hex(testBootstrapKeyB) {
		t.Fatalf("bootstrap rows after rotation = %v, want only B", got)
	}
	if _, err := s.GetUserIDByAPIKey(ctx, testBootstrapKeyA); err == nil {
		t.Fatal("previous bootstrap key still valid")
	}
	if uid, err := s.GetUserIDByAPIKey(ctx, testBootstrapKeyB); err != nil || uid != admin {
		t.Fatalf("new bootstrap key: uid=%d err=%v", uid, err)
	}
	if uid, err := s.GetUserIDByAPIKey(ctx, apiKey); err != nil || uid != admin {
		t.Fatalf("admin's API-created key lost: uid=%d err=%v", uid, err)
	}
}

func TestBootstrapAdminKeyRejectsExistingNonBootstrapKey(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	other, err := s.EnsureUser(ctx, "auth0|someone", "someone@example.com")
	if err != nil {
		t.Fatalf("ensure user: %v", err)
	}
	if _, err := s.CreateAPIKey(ctx, other, "mine", testBootstrapKeyA[:8], sha256Hex(testBootstrapKeyA)); err != nil {
		t.Fatalf("create api key: %v", err)
	}
	if err := s.BootstrapAdminKey(ctx, testBootstrapKeyA, true); !errors.Is(err, ErrInvalidBootstrapKey) {
		t.Fatalf("reusing another user's key: err = %v", err)
	}
	if ok, _ := s.IsAdmin(ctx, other); ok {
		t.Fatal("other user promoted")
	}
}

func TestRevokeBootstrapAdminKey(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	if out, err := s.RevokeBootstrapAdminKey(ctx); err != nil || out != (BootstrapOutcome{}) {
		t.Fatalf("revoke on empty db: outcome %+v err=%v", out, err)
	}
	if err := s.BootstrapAdminKey(ctx, testBootstrapKeyA, true); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	admin := adminUserID(t, s)
	apiKey := "pong_fedcba9876543210fedcba9876543210"
	if _, err := s.CreateAPIKey(ctx, admin, "ci", apiKey[:8], sha256Hex(apiKey)); err != nil {
		t.Fatalf("create api key: %v", err)
	}
	// Another user's row with the reserved name is a legacy bootstrap key
	// (older versions attached it to the user whose email was "admin"; the
	// API refuses the name): it is revoked too. Its other keys are kept.
	other, _ := s.EnsureUser(ctx, "auth0|other", "other@example.com")
	otherKey := "pong_00112233445566778899aabbccddeeff"
	if _, err := s.CreateAPIKey(ctx, other, BootstrapKeyName, otherKey[:8], sha256Hex(otherKey)); err != nil {
		t.Fatalf("create other key: %v", err)
	}
	otherOwnKey := "pong_ffeeddccbbaa99887766554433221100"
	if _, err := s.CreateAPIKey(ctx, other, "mine", otherOwnKey[:8], sha256Hex(otherOwnKey)); err != nil {
		t.Fatalf("create other own key: %v", err)
	}

	out, err := s.RevokeBootstrapAdminKey(ctx)
	if err != nil || out != (BootstrapOutcome{Revoked: 2, LegacyRevoked: 1}) {
		t.Fatalf("revoke: outcome %+v err=%v, want 2 revoked, 1 legacy", out, err)
	}
	if _, err := s.GetUserIDByAPIKey(ctx, testBootstrapKeyA); err == nil {
		t.Fatal("bootstrap key still valid after revoke")
	}
	if _, err := s.GetUserIDByAPIKey(ctx, apiKey); err != nil {
		t.Fatalf("admin's API-created key revoked: %v", err)
	}
	if _, err := s.GetUserIDByAPIKey(ctx, otherKey); err == nil {
		t.Fatal("legacy bootstrap row of another user still valid")
	}
	if _, err := s.GetUserIDByAPIKey(ctx, otherOwnKey); err != nil {
		t.Fatalf("other user's own key revoked: %v", err)
	}
	if ok, _ := s.IsAdmin(ctx, admin); !ok {
		t.Fatal("admin user lost admin role")
	}

	// Setting the variable again re-creates the key.
	if err := s.BootstrapAdminKey(ctx, testBootstrapKeyA, true); err != nil {
		t.Fatalf("re-bootstrap: %v", err)
	}
	if _, err := s.GetUserIDByAPIKey(ctx, testBootstrapKeyA); err != nil {
		t.Fatalf("re-bootstrapped key: %v", err)
	}
}

func TestBootstrapAdminKeyDoesNotPromoteEmailMatch(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	// Users whose email collides with the admin's ("admin"), created before
	// the first bootstrap, e.g. through Auth0 auto-provisioning.
	impostor, err := s.EnsureUser(ctx, "auth0|impostor", "admin")
	if err != nil {
		t.Fatalf("ensure user: %v", err)
	}

	if err := s.BootstrapAdminKey(ctx, testBootstrapKeyA, true); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	if ok, _ := s.IsAdmin(ctx, impostor); ok {
		t.Fatal("user sharing the admin email was promoted")
	}
	uid, err := s.GetUserIDByAPIKey(ctx, testBootstrapKeyA)
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}
	if uid == impostor {
		t.Fatal("bootstrap key attached to the user sharing the admin email")
	}
	u, err := s.GetUserByID(ctx, uid)
	if err != nil || u.OAuthSub != adminSubject || !u.IsAdmin {
		t.Fatalf("key owner = %+v err=%v, want admin %q", u, err, adminSubject)
	}

	// Same after the admin exists: a later email collision changes nothing.
	late, _ := s.EnsureUser(ctx, "auth0|late", "admin")
	if err := s.BootstrapAdminKey(ctx, testBootstrapKeyB, true); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if ok, _ := s.IsAdmin(ctx, late); ok {
		t.Fatal("late email collision promoted")
	}
	if uid2, _ := s.GetUserIDByAPIKey(ctx, testBootstrapKeyB); uid2 != uid {
		t.Fatalf("rotated key owner %d, want %d", uid2, uid)
	}
}

func TestBootstrapAdminKeyRestoresDemotedAdmin(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	if err := s.BootstrapAdminKey(ctx, testBootstrapKeyA, true); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	admin := adminUserID(t, s)
	s.db.Exec("UPDATE users SET is_admin = 0 WHERE id = ?", admin)
	if err := s.BootstrapAdminKey(ctx, testBootstrapKeyA, true); err != nil {
		t.Fatalf("bootstrap again: %v", err)
	}
	if ok, _ := s.IsAdmin(ctx, admin); !ok {
		t.Fatal("admin role not restored")
	}
}

// legacyBootstrapAdminKey is BootstrapAdminKey as released before key
// validation (git HEAD 118a9d1, internal/store/sqlite.go), kept verbatim
// except for the receiver, so tests can build the rows old versions wrote.
func legacyBootstrapAdminKey(ctx context.Context, s *SQLiteStore, rawKey string) error {
	keyHash := sha256Hex(rawKey)
	prefix := rawKey[:8]

	// Create or get admin user.
	now := time.Now().UTC().Format(timeFormat)
	var userID int64
	err := s.db.QueryRowContext(ctx, "SELECT id FROM users WHERE email = 'admin'").Scan(&userID)
	if err != nil {
		res, err := s.db.ExecContext(ctx,
			"INSERT INTO users (oauth_sub, email, is_admin, plan, created_at, updated_at) VALUES (?, ?, 1, 'selfhosted', ?, ?)",
			"local|admin", "admin", now, now,
		)
		if err != nil {
			return fmt.Errorf("create admin user: %w", err)
		}
		userID, _ = res.LastInsertId()
	} else {
		s.db.ExecContext(ctx, "UPDATE users SET is_admin = 1 WHERE id = ?", userID)
	}

	// Check if key already exists.
	var exists int
	s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM api_keys WHERE key_hash = ?", keyHash).Scan(&exists)
	if exists > 0 {
		return nil
	}

	// Remove any previous bootstrap key, then insert the new one.
	s.db.ExecContext(ctx, "DELETE FROM api_keys WHERE user_id = ? AND name = 'Admin Bootstrap Key'", userID)

	_, err = s.db.ExecContext(ctx,
		"INSERT INTO api_keys (user_id, name, prefix, key_hash, created_at) VALUES (?, ?, ?, ?, ?)",
		userID, "Admin Bootstrap Key", prefix, keyHash, now,
	)
	if err != nil {
		return fmt.Errorf("create admin api key: %w", err)
	}

	return nil
}

func countRows(t *testing.T, s *SQLiteStore, query string, args ...any) int {
	t.Helper()
	var n int
	if err := s.db.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return n
}

func keyValid(s *SQLiteStore, key string) bool {
	_, err := s.GetUserIDByAPIKey(context.Background(), key)
	return err == nil
}

func TestBootstrapUpgradeLegacyLocalAdmin(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	// Old version, API-key-only deployment: creates local|admin.
	if err := legacyBootstrapAdminKey(ctx, s, testBootstrapKeyA); err != nil {
		t.Fatalf("legacy bootstrap: %v", err)
	}
	legacyAdmin := adminUserID(t, s)
	apiKey := "pong_0a1b2c3d4e5f60718293a4b5c6d7e8f9"
	if _, err := s.CreateAPIKey(ctx, legacyAdmin, "ci", apiKey[:8], sha256Hex(apiKey)); err != nil {
		t.Fatalf("create api key: %v", err)
	}

	// Upgrade, same key: found, nothing duplicated or changed.
	out, err := s.ApplyBootstrapAdminKey(ctx, testBootstrapKeyA, true)
	if err != nil {
		t.Fatalf("upgrade with same key: %v", err)
	}
	if out != (BootstrapOutcome{}) {
		t.Fatalf("outcome = %+v, want no change", out)
	}
	if n := countRows(t, s, "SELECT COUNT(*) FROM users"); n != 1 {
		t.Fatalf("users = %d, want 1", n)
	}
	if got := bootstrapKeyRows(t, s); len(got) != 1 || adminUserID(t, s) != legacyAdmin {
		t.Fatalf("bootstrap rows = %d, admin %d (legacy %d)", len(got), adminUserID(t, s), legacyAdmin)
	}

	// Rotation revokes the legacy key and keeps the API-created one.
	out, err = s.ApplyBootstrapAdminKey(ctx, testBootstrapKeyB, true)
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if !out.Created || out.Revoked != 1 || out.LegacyRevoked != 0 {
		t.Fatalf("outcome = %+v, want created, 1 revoked", out)
	}
	if keyValid(s, testBootstrapKeyA) {
		t.Fatal("legacy bootstrap key still valid after rotation")
	}
	if !keyValid(s, testBootstrapKeyB) || !keyValid(s, apiKey) {
		t.Fatal("new bootstrap key or API-created key not valid")
	}
	if n, err := s.CountAdminNonBootstrapKeys(ctx); err != nil || n != 1 {
		t.Fatalf("non-bootstrap admin keys = %d err=%v, want 1", n, err)
	}
	if admins, err := s.ListOtherAdmins(ctx); err != nil || len(admins) != 0 {
		t.Fatalf("other admins = %v err=%v, want none", admins, err)
	}
}

func TestBootstrapUpgradeLegacyEmailAdmin(t *testing.T) {
	for _, newKey := range []string{testBootstrapKeyA, testBootstrapKeyB} {
		name := "same key"
		if newKey != testBootstrapKeyA {
			name = "new key"
		}
		t.Run(name, func(t *testing.T) {
			s := newTestStore(t)
			ctx := context.Background()

			// Old version, Auth0 deployment: a real user whose email claim
			// is "admin" existed before the first bootstrap, was promoted
			// and received the key.
			legacy, err := s.EnsureUser(ctx, "auth0|legacy", "admin")
			if err != nil {
				t.Fatalf("ensure user: %v", err)
			}
			if err := legacyBootstrapAdminKey(ctx, s, testBootstrapKeyA); err != nil {
				t.Fatalf("legacy bootstrap: %v", err)
			}
			if uid, err := s.GetUserIDByAPIKey(ctx, testBootstrapKeyA); err != nil || uid != legacy {
				t.Fatalf("legacy setup: key owner %d err=%v, want %d", uid, err, legacy)
			}
			legacyOwnKey := "pong_1f2e3d4c5b6a79881f2e3d4c5b6a7988"
			if _, err := s.CreateAPIKey(ctx, legacy, "mine", legacyOwnKey[:8], sha256Hex(legacyOwnKey)); err != nil {
				t.Fatalf("create own key: %v", err)
			}

			out, err := s.ApplyBootstrapAdminKey(ctx, newKey, true)
			if err != nil {
				t.Fatalf("upgrade: %v", err)
			}
			if !out.Created || out.Revoked != 1 || out.LegacyRevoked != 1 {
				t.Fatalf("outcome = %+v, want created, 1 legacy row revoked", out)
			}
			admin := adminUserID(t, s)
			if uid, err := s.GetUserIDByAPIKey(ctx, newKey); err != nil || uid != admin {
				t.Fatalf("key owner %d err=%v, want local admin %d", uid, err, admin)
			}
			if newKey != testBootstrapKeyA && keyValid(s, testBootstrapKeyA) {
				t.Fatal("old bootstrap key still valid on the legacy user")
			}
			if n := countRows(t, s, "SELECT COUNT(*) FROM api_keys WHERE user_id = ? AND name = ?", legacy, BootstrapKeyName); n != 0 {
				t.Fatalf("legacy bootstrap rows left on the legacy user: %d", n)
			}
			if n := countRows(t, s, "SELECT COUNT(*) FROM api_keys WHERE name = ?", BootstrapKeyName); n != 1 {
				t.Fatalf("bootstrap rows = %d, want 1", n)
			}
			if !keyValid(s, legacyOwnKey) {
				t.Fatal("legacy user's own key removed")
			}
			if ok, _ := s.IsAdmin(ctx, legacy); !ok {
				t.Fatal("legacy user demoted automatically")
			}
			admins, err := s.ListOtherAdmins(ctx)
			if err != nil {
				t.Fatalf("list other admins: %v", err)
			}
			if len(admins) != 1 || admins[0] != (AdminRef{ID: legacy, Subject: "auth0|legacy", APIKeys: 1}) {
				t.Fatalf("other admins = %+v, want the legacy user", admins)
			}

			// Restarting is a no-op.
			if out, err := s.ApplyBootstrapAdminKey(ctx, newKey, true); err != nil || out != (BootstrapOutcome{}) {
				t.Fatalf("restart: outcome %+v err=%v", out, err)
			}
		})
	}
}

func TestBootstrapForeignKeyErrorAfterLegacyCleanup(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	if err := s.BootstrapAdminKey(ctx, testBootstrapKeyA, true); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	// The admin created a key through the API; reusing its value fails with
	// an accurate message and changes nothing.
	ci := "pong_5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d"
	if _, err := s.CreateAPIKey(ctx, adminUserID(t, s), "ci", ci[:8], sha256Hex(ci)); err != nil {
		t.Fatalf("create: %v", err)
	}
	err := s.BootstrapAdminKey(ctx, ci, true)
	if !errors.Is(err, ErrInvalidBootstrapKey) || !strings.Contains(err.Error(), "/api/v1/api-keys") {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(err.Error(), ci) {
		t.Fatalf("error echoes the key: %v", err)
	}
	if !keyValid(s, testBootstrapKeyA) || !keyValid(s, ci) {
		t.Fatal("failed bootstrap changed keys")
	}
}

func TestPurgePublishedAPIKeys(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	if n, err := s.PurgePublishedAPIKeys(ctx); err != nil || n != 0 {
		t.Fatalf("purge on empty db: n=%d err=%v", n, err)
	}

	// Old version with ADMIN_API_KEY=pong_mykey (local admin).
	if err := legacyBootstrapAdminKey(ctx, s, "pong_mykey"); err != nil {
		t.Fatalf("legacy bootstrap: %v", err)
	}
	u1, _ := s.EnsureUser(ctx, "auth0|u1", "u1@example.com")
	u2, _ := s.EnsureUser(ctx, "auth0|u2", "u2@example.com")
	published := []string{"pong_a3f8b2c1d4e5f6a7b8c9d0e1f2a3b4c5", "pong_changeme"}
	legit := []string{
		"PONG_MYKEY",  // case variant: never published
		"pong_mykey2", // superstring
		"pong_MyKey",
		"pong_0f1e2d3c4b5a69788796a5b4c3d2e1f0",
		testBootstrapKeyA,
	}
	for i, k := range published {
		if _, err := s.CreateAPIKey(ctx, []int64{u1, u2}[i], "k", k[:8], sha256Hex(k)); err != nil {
			t.Fatalf("create: %v", err)
		}
	}
	for _, k := range legit {
		if _, err := s.CreateAPIKey(ctx, u1, "k", k[:8], sha256Hex(k)); err != nil {
			t.Fatalf("create: %v", err)
		}
	}

	n, err := s.PurgePublishedAPIKeys(ctx)
	if err != nil || n != 3 {
		t.Fatalf("purge: n=%d err=%v, want 3", n, err)
	}
	for _, k := range append([]string{"pong_mykey"}, published...) {
		if keyValid(s, k) {
			t.Errorf("published key %q still valid", k)
		}
	}
	for _, k := range legit {
		if !keyValid(s, k) {
			t.Errorf("legitimate key %q purged", k)
		}
	}
	if n := countRows(t, s, "SELECT COUNT(*) FROM users"); n != 3 {
		t.Fatalf("users = %d, want 3 (purge must not delete users)", n)
	}
	if n, err := s.PurgePublishedAPIKeys(ctx); err != nil || n != 0 {
		t.Fatalf("second purge: n=%d err=%v", n, err)
	}
	// Every denylisted value is covered.
	for k := range deniedBootstrapKeys {
		if strings.ToLower(k) != k {
			t.Errorf("denylist entry %q is not lowercase; validation lowercases the input", k)
		}
	}
}

// startup mirrors the sequence cmd/server/main.go runs.
func startup(ctx context.Context, s *SQLiteStore, adminAPIKey string) error {
	if _, err := s.PurgePublishedAPIKeys(ctx); err != nil {
		return err
	}
	if adminAPIKey != "" {
		_, err := s.ApplyBootstrapAdminKey(ctx, adminAPIKey, true)
		return err
	}
	_, err := s.RevokeBootstrapAdminKey(ctx)
	return err
}

func TestBootstrapWeakKeyThenVariableRemoved(t *testing.T) {
	cases := []struct {
		name      string
		authUser  bool // Auth0 user with email "admin" existed (key attached to it)
		weakKey   string
		published bool
	}{
		{name: "published key on local admin", weakKey: "pong_mykey", published: true},
		{name: "published key on email-admin user", authUser: true, weakKey: "pong_mykey", published: true},
		{name: "short key on local admin", weakKey: "pong_mysecret123"},
		{name: "short key on email-admin user", authUser: true, weakKey: "pong_mysecret123"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestStore(t)
			ctx := context.Background()
			if tc.authUser {
				if _, err := s.EnsureUser(ctx, "auth0|legacy", "admin"); err != nil {
					t.Fatal(err)
				}
			}
			if err := legacyBootstrapAdminKey(ctx, s, tc.weakKey); err != nil {
				t.Fatalf("legacy bootstrap: %v", err)
			}

			// Upgrade with the variable unchanged: refused, and only the
			// purge changed something.
			if err := startup(ctx, s, tc.weakKey); !errors.Is(err, ErrInvalidBootstrapKey) {
				t.Fatalf("startup with weak key: err = %v", err)
			}
			if got := keyValid(s, tc.weakKey); got == tc.published {
				t.Fatalf("after refused start: weak key valid = %v, want %v", got, !tc.published)
			}

			// The operator removes the variable and restarts.
			if err := startup(ctx, s, ""); err != nil {
				t.Fatalf("startup without key: %v", err)
			}
			if keyValid(s, tc.weakKey) {
				t.Fatal("weak bootstrap key still valid after removing the variable")
			}
			if n := countRows(t, s, "SELECT COUNT(*) FROM api_keys WHERE name = ?", BootstrapKeyName); n != 0 {
				t.Fatalf("bootstrap rows left: %d", n)
			}
			for k := range deniedBootstrapKeys {
				if keyValid(s, k) {
					t.Fatalf("published key %q valid", k)
				}
			}
		})
	}
}

func TestCountAdminNonBootstrapKeys(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	if n, err := s.CountAdminNonBootstrapKeys(ctx); err != nil || n != 0 {
		t.Fatalf("empty db: n=%d err=%v", n, err)
	}
	if err := s.BootstrapAdminKey(ctx, testBootstrapKeyA, true); err != nil {
		t.Fatal(err)
	}
	if n, _ := s.CountAdminNonBootstrapKeys(ctx); n != 0 {
		t.Fatalf("after bootstrap: n=%d, want 0", n)
	}
	admin := adminUserID(t, s)
	other, _ := s.EnsureUser(ctx, "auth0|other", "o@example.com")
	for i, k := range []string{"pong_aa11bb22cc33dd44ee55ff6607182930", "pong_9f8e7d6c5b4a39281f2e3d4c5b6a7980"} {
		if _, err := s.CreateAPIKey(ctx, admin, fmt.Sprintf("ci%d", i), k[:8], sha256Hex(k)); err != nil {
			t.Fatal(err)
		}
	}
	ok := "pong_13579bdf02468ace13579bdf02468ace"
	if _, err := s.CreateAPIKey(ctx, other, "x", ok[:8], sha256Hex(ok)); err != nil {
		t.Fatal(err)
	}
	if n, _ := s.CountAdminNonBootstrapKeys(ctx); n != 2 {
		t.Fatalf("n=%d, want 2", n)
	}
	if err := s.BootstrapAdminKey(ctx, testBootstrapKeyB, true); err != nil {
		t.Fatal(err)
	}
	if n, _ := s.CountAdminNonBootstrapKeys(ctx); n != 2 {
		t.Fatalf("after rotation n=%d, want 2", n)
	}
	if _, err := s.RevokeBootstrapAdminKey(ctx); err != nil {
		t.Fatal(err)
	}
	if n, _ := s.CountAdminNonBootstrapKeys(ctx); n != 2 {
		t.Fatalf("after revoke n=%d, want 2", n)
	}
}

type codedErr int

func (e codedErr) Error() string { return fmt.Sprintf("sqlite error %d", int(e)) }
func (e codedErr) Code() int     { return int(e) }

func TestIsTransientTxError(t *testing.T) {
	cases := []struct {
		err  error
		want bool
	}{
		{codedErr(5), true},                                          // SQLITE_BUSY
		{fmt.Errorf("begin: %w", codedErr(5)), true},                 // wrapped
		{codedErr(261), true},                                        // SQLITE_BUSY_RECOVERY
		{codedErr(6), true},                                          // SQLITE_LOCKED
		{fmt.Errorf("create admin user: %w", codedErr(2067)), false}, // CONSTRAINT_UNIQUE: a real error
		{codedErr(19), false},                                        // SQLITE_CONSTRAINT
		{codedErr(1), false},                                         // SQLITE_ERROR
		{codedErr(13), false},                                        // SQLITE_FULL
		{errors.New("plain"), false},
		{fmt.Errorf("%w: x", ErrInvalidBootstrapKey), false},
	}
	for _, c := range cases {
		if got := isTransientTxError(c.err); got != c.want {
			t.Errorf("isTransientTxError(%v) = %v, want %v", c.err, got, c.want)
		}
	}
}

func TestRetryBootstrapTx(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	// A transient failure is retried once, from a fresh transaction.
	calls := 0
	err := s.retryBootstrapTx(ctx, func(c bootstrapConn) error {
		calls++
		if _, err := c.ExecContext(ctx, "INSERT INTO users (oauth_sub, email) VALUES (?, '')", fmt.Sprintf("t|%d", calls)); err != nil {
			return err
		}
		if calls == 1 {
			return codedErr(5)
		}
		return nil
	})
	if err != nil || calls != 2 {
		t.Fatalf("err=%v calls=%d, want success after 2 calls", err, calls)
	}
	if n := countRows(t, s, "SELECT COUNT(*) FROM users WHERE oauth_sub LIKE 't|%'"); n != 1 {
		t.Fatalf("users = %d, want 1 (first attempt rolled back)", n)
	}

	// Bounded: a persistent transient error is returned after 2 attempts.
	calls = 0
	err = s.retryBootstrapTx(ctx, func(bootstrapConn) error { calls++; return codedErr(5) })
	if !isTransientTxError(err) || calls != bootstrapTxAttempts {
		t.Fatalf("err=%v calls=%d", err, calls)
	}

	// Other errors are not retried.
	calls = 0
	err = s.retryBootstrapTx(ctx, func(bootstrapConn) error { calls++; return fmt.Errorf("%w: x", ErrInvalidBootstrapKey) })
	if !errors.Is(err, ErrInvalidBootstrapKey) || calls != 1 {
		t.Fatalf("err=%v calls=%d", err, calls)
	}

	// The connection is usable afterwards (no transaction left open).
	if err := s.BootstrapAdminKey(ctx, testBootstrapKeyA, true); err != nil {
		t.Fatalf("bootstrap after failed transactions: %v", err)
	}
}

// A panic in the body propagates, rolls the transaction back and does not
// leave the write lock held by a pooled connection.
func TestRunImmediateTxPanic(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	func() {
		defer func() {
			if r := recover(); r != "boom" {
				t.Fatalf("recovered %v, want boom", r)
			}
		}()
		_ = s.runImmediateTx(ctx, func(c bootstrapConn) error {
			if _, err := c.ExecContext(ctx, "INSERT INTO users (oauth_sub, email) VALUES ('t|panic', '')"); err != nil {
				t.Fatalf("insert: %v", err)
			}
			panic("boom")
		})
	}()

	// Well under busy_timeout (5s): a held lock would make this time out.
	wctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := s.BootstrapAdminKey(wctx, testBootstrapKeyA, true); err != nil {
		t.Fatalf("write after panic: %v", err)
	}
	if _, err := s.db.ExecContext(wctx, "INSERT INTO users (oauth_sub, email) VALUES ('t|after', '')"); err != nil {
		t.Fatalf("plain write after panic: %v", err)
	}
	if n := countRows(t, s, "SELECT COUNT(*) FROM users WHERE oauth_sub = 't|panic'"); n != 0 {
		t.Fatalf("panicked transaction committed: %d rows", n)
	}
}

// Two instances starting at once on the same database file both succeed
// and leave a single admin user and bootstrap key.
func TestBootstrapConcurrentInstances(t *testing.T) {
	for i := 0; i < 10; i++ {
		dir := t.TempDir()
		path := filepath.Join(dir, "shared.db")
		stores := make([]*SQLiteStore, 2)
		for j := range stores {
			st, err := NewSQLite(path, "")
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			t.Cleanup(func() { st.Close() })
			stores[j] = st
		}
		if err := stores[0].Migrate(filepath.Join("..", "..", "migrations")); err != nil {
			t.Fatalf("migrate: %v", err)
		}

		var wg sync.WaitGroup
		errs := make([]error, len(stores))
		start := make(chan struct{})
		for j, st := range stores {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				errs[j] = startup(context.Background(), st, testBootstrapKeyA)
			}()
		}
		close(start)
		wg.Wait()
		for j, err := range errs {
			if err != nil {
				t.Fatalf("iteration %d instance %d: %v", i, j, err)
			}
		}
		s := stores[0]
		if n := countRows(t, s, "SELECT COUNT(*) FROM users WHERE oauth_sub = ?", adminSubject); n != 1 {
			t.Fatalf("admin users = %d", n)
		}
		if got := bootstrapKeyRows(t, s); len(got) != 1 {
			t.Fatalf("bootstrap rows = %d", len(got))
		}
	}
}

// Keys without the "pong_" prefix: accepted only when the prefix is not
// required (no Auth0).
const (
	testBareKeyA = "3f9c1e7a5b2d4c6e8f0a1b3c5d7e9f1a2b4c6d8e0f1a3b5c" // 48 hex
	testBareKeyB = "Zq7-Lm2.Xv9~Rt4+Yp8/Kd3=Wn6_Hs1Bc5Fg0Jk"
)

func TestBootstrapBareKeyWithoutAuth0(t *testing.T) {
	for _, key := range []string{
		testBareKeyA,
		testBareKeyB,
		strings.Repeat("0123456789abcdef", 2),   // exactly 32 characters
		"PONG_" + strings.Repeat("ab12cd34", 6), // wrong-case prefix is a bare key
	} {
		s := newTestStore(t)
		ctx := context.Background()
		if err := s.BootstrapAdminKey(ctx, key, false); err != nil {
			t.Fatalf("bare key of %d chars refused without Auth0: %v", len(key), err)
		}
		uid, err := s.GetUserIDByAPIKey(ctx, key)
		if err != nil {
			t.Fatalf("lookup bare bootstrap key: %v", err)
		}
		if uid != adminUserID(t, s) {
			t.Fatalf("key maps to user %d, want admin", uid)
		}
		if ok, _ := s.IsAdmin(ctx, uid); !ok {
			t.Fatal("bootstrap user is not admin")
		}
		// Idempotent.
		if out, err := s.ApplyBootstrapAdminKey(ctx, key, false); err != nil || out != (BootstrapOutcome{}) {
			t.Fatalf("restart: outcome %+v err=%v", out, err)
		}
	}
}

func TestBootstrapBareKeyRefusedWithAuth0(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	for _, key := range []string{testBareKeyA, testBareKeyB, "PONG_" + strings.Repeat("ab12cd34", 6)} {
		err := s.BootstrapAdminKey(ctx, key, true)
		if !errors.Is(err, ErrInvalidBootstrapKey) {
			t.Fatalf("err = %v, want ErrInvalidBootstrapKey", err)
		}
		if !strings.Contains(err.Error(), `must start with "pong_"`) || !strings.Contains(err.Error(), "Auth0") {
			t.Errorf("error does not explain the Auth0 rule: %v", err)
		}
		if strings.Contains(err.Error(), key) {
			t.Errorf("error echoes the key: %v", err)
		}
	}
	var users, keys int
	s.db.QueryRow("SELECT COUNT(*) FROM users").Scan(&users)
	s.db.QueryRow("SELECT COUNT(*) FROM api_keys").Scan(&keys)
	if users != 0 || keys != 0 {
		t.Fatalf("refused keys changed the database: users=%d keys=%d", users, keys)
	}
}

func TestBootstrapPrefixedKeyBothModes(t *testing.T) {
	for _, requirePrefix := range []bool{true, false} {
		s := newTestStore(t)
		ctx := context.Background()
		if err := s.BootstrapAdminKey(ctx, testBootstrapKeyA, requirePrefix); err != nil {
			t.Fatalf("requirePrefix=%v: %v", requirePrefix, err)
		}
		if !keyValid(s, testBootstrapKeyA) {
			t.Fatalf("requirePrefix=%v: key does not work", requirePrefix)
		}
		var prefix string
		s.db.QueryRow("SELECT prefix FROM api_keys WHERE name = ?", BootstrapKeyName).Scan(&prefix)
		if prefix != testBootstrapKeyA[:8] {
			t.Fatalf("display prefix = %q, want %q", prefix, testBootstrapKeyA[:8])
		}
	}
}

func TestBootstrapBareKeyDisplayPrefix(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	if err := s.BootstrapAdminKey(ctx, testBareKeyA, false); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	keys, err := s.ListAPIKeys(ctx, adminUserID(t, s))
	if err != nil || len(keys) != 1 {
		t.Fatalf("list: %v %v", keys, err)
	}
	// Same length as for prefixed keys, and it must stay the lookup prefix.
	if keys[0].Prefix != testBareKeyA[:apiKeyLookupPrefixLen] {
		t.Fatalf("display prefix = %q, want the first %d characters", keys[0].Prefix, apiKeyLookupPrefixLen)
	}
}

func TestBootstrapRotateBareAndPrefixed(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	steps := []string{testBareKeyA, testBootstrapKeyA, testBareKeyB, testBareKeyA}
	for i, key := range steps {
		out, err := s.ApplyBootstrapAdminKey(ctx, key, false)
		if err != nil {
			t.Fatalf("step %d: %v", i, err)
		}
		wantRevoked := int64(1)
		if i == 0 {
			wantRevoked = 0
		}
		if !out.Created || out.Revoked != wantRevoked {
			t.Fatalf("step %d: outcome %+v", i, out)
		}
		if !keyValid(s, key) {
			t.Fatalf("step %d: new key does not work", i)
		}
		if i > 0 && keyValid(s, steps[i-1]) {
			t.Fatalf("step %d: previous key still works", i)
		}
		if n := len(bootstrapKeyRows(t, s)); n != 1 {
			t.Fatalf("step %d: %d bootstrap rows", i, n)
		}
	}
}

// A deployment that ran without Auth0 with a bare key and then enables
// Auth0 must fail at startup with the prefix error, not keep a key that the
// Auth0 middleware can never accept.
func TestBootstrapBareKeyThenAuth0Enabled(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	if err := s.BootstrapAdminKey(ctx, testBareKeyA, false); err != nil {
		t.Fatalf("bootstrap without Auth0: %v", err)
	}
	err := s.BootstrapAdminKey(ctx, testBareKeyA, true)
	if !errors.Is(err, ErrInvalidBootstrapKey) || !strings.Contains(err.Error(), "Auth0") {
		t.Fatalf("err = %v, want the Auth0 prefix error", err)
	}
	// Switching to a prefixed key fixes it and revokes the bare one.
	out, err := s.ApplyBootstrapAdminKey(ctx, testBootstrapKeyA, true)
	if err != nil || !out.Created || out.Revoked != 1 {
		t.Fatalf("rotate to prefixed: outcome %+v err=%v", out, err)
	}
	if keyValid(s, testBareKeyA) || !keyValid(s, testBootstrapKeyA) {
		t.Fatal("rotation did not replace the bare key")
	}
}
