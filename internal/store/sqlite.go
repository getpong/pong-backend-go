package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/getpong/pong-backend-go/internal/crypto"
	"github.com/getpong/pong-backend-go/internal/model"

	_ "modernc.org/sqlite"
)

const timeFormat = "2006-01-02T15:04:05Z"

const monitorColumns = `id, user_id, name, type, target, interval_secs, timeout_secs,
	keyword, keyword_type, keyword_match, expected_status, latency_warn_ms,
	confirmation_count, consecutive_fails, heartbeat_token, heartbeat_secret, heartbeat_last_ping,
	ssl_warn_days, ssl_expiry_at, protocol, http_auth_type, http_auth,
	dns_record_type, dns_expected_value, dns_resolver,
	enabled, status, last_checked_at, created_at, updated_at`

// SQLiteStore is the SQLite-backed implementation of the store interfaces.
type SQLiteStore struct {
	db            *sql.DB
	encryptionKey string

	// Pruning batch size and minimum pause (see pruneOlderThan); zero
	// values mean the defaults. pruneAfterBatch, when set (tests), is called
	// after each committed batch with the number of rows it deleted.
	pruneWindow     int
	pruneMinPause   time.Duration
	pruneAfterBatch func(deleted int64)

	// Migration lock wait (see Migrate); zero values mean the defaults.
	// migrateBusyTimeout, when set (tests), replaces busy_timeout on the
	// migration connection while Migrate runs; migrateOnLockWait, when set,
	// is called each time BEGIN IMMEDIATE gave up waiting for the write lock.
	migrateLockWait    time.Duration
	migrateBusyTimeout time.Duration
	migrateOnLockWait  func()
}

// Options are the SQLite settings an operator can choose (see NewSQLiteWithOptions).
type Options struct {
	// Synchronous is SQLite's synchronous setting, "NORMAL" or "FULL"
	// (case-insensitive); empty means DefaultSynchronous. In WAL mode
	// NORMAL does not fsync on each commit: a commit can be lost on power
	// loss or OS crash (never on a crash of this process alone), the
	// database stays consistent. FULL fsyncs the WAL on every commit.
	Synchronous string
	// MaxOpenConns bounds the connection pool; 0 means DefaultMaxOpenConns.
	// Every connection has its own page cache, and in-flight queries each
	// hold one: unbounded, a burst of slow API reads opened hundreds. Writers
	// (check workers) hold a connection while they wait for the write lock,
	// so the bound must leave room for the API above the number of workers.
	MaxOpenConns int
}

// DefaultSynchronous is the synchronous setting used when Options leaves it empty.
const DefaultSynchronous = "NORMAL"

// DefaultMaxOpenConns is the pool size used when Options leaves it 0.
const DefaultMaxOpenConns = 32

// NormalizeSynchronous returns the canonical form of a synchronous setting
// ("" means DefaultSynchronous) or an error if it is not NORMAL or FULL.
func NormalizeSynchronous(v string) (string, error) {
	switch strings.ToUpper(strings.TrimSpace(v)) {
	case "":
		return DefaultSynchronous, nil
	case "NORMAL":
		return "NORMAL", nil
	case "FULL":
		return "FULL", nil
	}
	return "", fmt.Errorf("synchronous must be NORMAL or FULL, got %q", v)
}

// NewSQLite opens the database with the default Options.
func NewSQLite(dbPath string, encryptionKey string) (*SQLiteStore, error) {
	return NewSQLiteWithOptions(dbPath, encryptionKey, Options{})
}

// NewSQLiteWithOptions opens (creating if needed) the database at dbPath.
//
// The pragmas are in the DSN: the driver runs them on every new connection
// of the pool, busy_timeout first. journal_mode is persistent in the file;
// busy_timeout, foreign_keys and synchronous are per connection.
//
// With the pool bounded, code must never hold one connection (an open rows
// cursor, a transaction or a Conn) while waiting for another from s.db:
// enough concurrent callers would each hold one and wait forever.
func NewSQLiteWithOptions(dbPath string, encryptionKey string, opts Options) (*SQLiteStore, error) {
	syncMode, err := NormalizeSynchronous(opts.Synchronous)
	if err != nil {
		return nil, err
	}

	dir := filepath.Dir(dbPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("create data directory: %w", err)
	}

	dsn := dbPath + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)" +
		"&_pragma=synchronous(" + syncMode + ")"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	maxConns := opts.MaxOpenConns
	if maxConns <= 0 {
		maxConns = DefaultMaxOpenConns
	}
	// The idle limit stays at database/sql's default (2): keeping more
	// connections spreads writes over more of them, and in WAL mode a
	// connection drops its page cache whenever another one has written,
	// which doubled the median check-result write time on a large database.
	db.SetMaxOpenConns(maxConns)

	if err := db.Ping(); err != nil {
		db.Close()
		return nil, fmt.Errorf("ping database: %w", err)
	}

	return &SQLiteStore{db: db, encryptionKey: encryptionKey}, nil
}

func (s *SQLiteStore) Close() error {
	return s.db.Close()
}

// CheckpointInterval is how often RunCheckpoints checkpoints the WAL.
const CheckpointInterval = time.Minute

// Checkpoint runs a PASSIVE WAL checkpoint and returns the WAL size in
// frames and how many of them are now in the database file.
//
// With synchronous=NORMAL a commit is not fsynced: it becomes durable when a
// checkpoint fsyncs the WAL (SQLite syncs the whole WAL file before copying
// frames into the database, then syncs the database file). SQLite's own
// automatic checkpoint only runs after 1000 pages of WAL, which a quiet
// server may take hours to write. PASSIVE never waits: it does not take the
// write lock, so writers carry on, and it copies only the frames no reader
// still needs (a reader that started before a commit defers that commit to
// a later checkpoint; nothing is copied, or synced, if no frame can be).
func (s *SQLiteStore) Checkpoint(ctx context.Context) (walFrames, checkpointed int, err error) {
	var busy int
	err = s.db.QueryRowContext(ctx, "PRAGMA wal_checkpoint(PASSIVE)").Scan(&busy, &walFrames, &checkpointed)
	return walFrames, checkpointed, err
}

// RunCheckpoints calls Checkpoint every interval until ctx is done, so that
// with synchronous=NORMAL a commit is durable within about one interval
// (see Checkpoint). Errors are logged and retried at the next interval.
func (s *SQLiteStore) RunCheckpoints(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if _, _, err := s.Checkpoint(ctx); err != nil && ctx.Err() == nil {
			slog.Warn("periodic WAL checkpoint failed", "error", err)
		}
	}
}

// DB returns the underlying *sql.DB for direct queries (e.g. benchmarks).
func (s *SQLiteStore) DB() *sql.DB {
	return s.db
}

// Bootstrap admin API key (ADMIN_API_KEY).
//
// The bootstrap key is the row of api_keys that belongs to the user with the
// fixed subject adminSubject and is named BootstrapKeyName. Keys the admin
// creates through the API belong to the same user but have other names, so
// they are never touched here. No schema change is needed.

const (
	// apiKeyPrefix is the prefix of API keys created through the API; the
	// Auth0 middleware only treats bearer tokens starting with it as API
	// keys. ADMIN_API_KEY may omit it when Auth0 is not enabled.
	apiKeyPrefix = "pong_"
	// apiKeyLookupPrefixLen is the length of the prefix column used by
	// GetUserIDByAPIKey and the API key handler to find candidate rows.
	apiKeyLookupPrefixLen = 8
	// minBootstrapSecretLen is the minimum length of the part after "pong_",
	// or of the whole key when it has no prefix (allowed only without Auth0).
	// It matches the 32 hex characters (128 bits) of keys generated by the
	// API; `openssl rand -hex 24` gives 48 (192 bits).
	minBootstrapSecretLen = 32
	// minBootstrapDistinctChars rejects long but trivially guessable values
	// such as "pong_aaaa..." or "pong_0101...". 32 random hex characters
	// have fewer than 8 distinct symbols with probability below 1e-7.
	minBootstrapDistinctChars = 8

	// adminSubject is the fixed oauth_sub of the local admin user.
	adminSubject = "local|admin"
	// BootstrapKeyName is the reserved name of the bootstrap key row.
	BootstrapKeyName = "Admin Bootstrap Key"
)

// deniedBootstrapKeys holds example keys that appeared in this repository's
// documentation and obvious placeholders. validateBootstrapKey compares them
// case-insensitively; PurgePublishedAPIKeys deletes stored keys equal to the
// exact (lowercase) values listed here.
var deniedBootstrapKeys = map[string]struct{}{
	"pong_mykey":                            {},
	"pong_changeme":                         {},
	"pong_change_me":                        {},
	"pong_x":                                {},
	"pong_example":                          {},
	"pong_secret":                           {},
	"pong_admin":                            {},
	"pong_test":                             {},
	"pong_your_key_here":                    {},
	"pong_a3f8b2c1d4e5f6a7b8c9d0e1f2a3b4c5": {}, // doc/openapi.yaml example
	"pong_<output of openssl rand -hex 24>": {}, // README placeholder
}

// ErrInvalidBootstrapKey is wrapped by every validation error returned by
// BootstrapAdminKey.
var ErrInvalidBootstrapKey = errors.New("invalid ADMIN_API_KEY")

// generateKeyHint ends the validation errors that call for a new key.
const generateKeyHint = `generate one with: echo "pong_$(openssl rand -hex 24)"`

// validateBootstrapKey checks that rawKey can serve as the admin secret. It
// never panics and never echoes the key in its error.
//
// requirePrefix must be true when the server authenticates with
// Auth0Middleware (Auth0 enabled): that middleware treats only bearer tokens
// starting with "pong_" as API keys and parses anything else as a JWT, so a
// key without the prefix could never be used. APIKeyOnlyMiddleware looks up
// any bearer token, so without Auth0 the prefix is optional. With the prefix,
// length and variety are counted on the part after it; without it, on the
// whole key. The other rules apply in both modes.
func validateBootstrapKey(rawKey string, requirePrefix bool) error {
	if rawKey == "" {
		return fmt.Errorf("%w: empty", ErrInvalidBootstrapKey)
	}
	// The denylist holds the prefixed forms; also refuse a published value
	// with the prefix left out (e.g. the openapi example without "pong_").
	lower := strings.ToLower(rawKey)
	_, denied := deniedBootstrapKeys[lower]
	if !denied {
		_, denied = deniedBootstrapKeys[apiKeyPrefix+lower]
	}
	if denied {
		return fmt.Errorf("%w: it is a published example value; %s", ErrInvalidBootstrapKey, generateKeyHint)
	}
	secret, hasPrefix := strings.CutPrefix(rawKey, apiKeyPrefix)
	if !hasPrefix && requirePrefix {
		return fmt.Errorf("%w: must start with %q when Auth0 is configured (AUTH0_DOMAIN and AUTH0_AUDIENCE): "+
			"with Auth0 only bearer tokens starting with %q are treated as API keys, anything else is parsed as a JWT and refused; %s",
			ErrInvalidBootstrapKey, apiKeyPrefix, apiKeyPrefix, generateKeyHint)
	}
	where := ""
	if hasPrefix {
		where = fmt.Sprintf(" after %q", apiKeyPrefix)
	}
	distinct := make(map[byte]struct{})
	for i := 0; i < len(secret); i++ {
		if !isBearerTokenChar(secret[i]) {
			return fmt.Errorf("%w: only A-Z a-z 0-9 - . _ ~ + / = are allowed%s", ErrInvalidBootstrapKey, where)
		}
		distinct[secret[i]] = struct{}{}
	}
	if len(secret) < minBootstrapSecretLen {
		return fmt.Errorf("%w: need at least %d characters%s, got %d; %s",
			ErrInvalidBootstrapKey, minBootstrapSecretLen, where, len(secret), generateKeyHint)
	}
	if len(distinct) < minBootstrapDistinctChars {
		return fmt.Errorf("%w: too little variety to be a random secret; %s", ErrInvalidBootstrapKey, generateKeyHint)
	}
	return nil
}

// isBearerTokenChar reports whether c is allowed in an RFC 6750 bearer token
// (token68 characters). Anything else (spaces, quotes, non-ASCII bytes) would
// not survive the Authorization header or indicates a copy/paste mistake.
func isBearerTokenChar(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	}
	return strings.IndexByte("-._~+/=", c) >= 0
}

// BootstrapOutcome describes what ApplyBootstrapAdminKey changed, so the
// caller can log rotations.
type BootstrapOutcome struct {
	// Created is true when a bootstrap key row was inserted: first start
	// with this key, rotation, or re-creation after a revocation.
	Created bool
	// Revoked is the number of previous bootstrap key rows deleted, including
	// LegacyRevoked. Non-zero means the previous ADMIN_API_KEY no longer works.
	Revoked int64
	// LegacyRevoked is the number of rows named BootstrapKeyName that
	// belonged to a user other than the local admin (written by versions that
	// attached the bootstrap key to any user whose email was "admin").
	LegacyRevoked int64
}

// BootstrapAdminKey is ApplyBootstrapAdminKey without the outcome.
func (s *SQLiteStore) BootstrapAdminKey(ctx context.Context, rawKey string, requirePrefix bool) error {
	_, err := s.ApplyBootstrapAdminKey(ctx, rawKey, requirePrefix)
	return err
}

// ApplyBootstrapAdminKey makes rawKey the only valid bootstrap key of the
// local admin user (subject "local|admin"), creating that user if needed.
// Used on startup when ADMIN_API_KEY is set, after PurgePublishedAPIKeys.
// requirePrefix must be true when Auth0 is enabled (see validateBootstrapKey).
//
//   - It returns an error wrapping ErrInvalidBootstrapKey, and changes nothing,
//     if rawKey is empty, lacks the "pong_" prefix while requirePrefix is set,
//     is a published example, is too short or too uniform to be a secret, or
//     equals an API key already stored that is not a bootstrap key.
//   - Calling it again with the same key is a no-op.
//   - Calling it with a different key revokes the previous bootstrap key.
//     Other API keys of the admin user (created through the API) are kept;
//     use CountAdminNonBootstrapKeys to report them.
//   - The admin user is found by its fixed subject only: no other user, even
//     one whose email is "admin", is promoted or receives the key.
//   - Rows named BootstrapKeyName that belong to any other user are legacy
//     bootstrap keys and are deleted, so the same key can move to the local
//     admin. Their owners keep is_admin (see ListOtherAdmins).
//
// The work runs in one BEGIN IMMEDIATE transaction, retried once if the
// write lock could not be taken (see isTransientTxError).
func (s *SQLiteStore) ApplyBootstrapAdminKey(ctx context.Context, rawKey string, requirePrefix bool) (BootstrapOutcome, error) {
	if err := validateBootstrapKey(rawKey, requirePrefix); err != nil {
		return BootstrapOutcome{}, err
	}
	keyHash := sha256Hex(rawKey)
	// The prefix column is what GetUserIDByAPIKey matches on, so it must be
	// the first 8 characters of the key, as for keys created through the API.
	// For a "pong_" key that shows 3 secret characters; for a key without the
	// prefix it shows 8 of at least minBootstrapSecretLen. The column is only
	// listed to the admin user itself. Validation guarantees
	// len(rawKey) >= minBootstrapSecretLen > apiKeyLookupPrefixLen.
	prefix := rawKey[:apiKeyLookupPrefixLen]

	var out BootstrapOutcome
	err := s.retryBootstrapTx(ctx, func(tx bootstrapConn) error {
		out = BootstrapOutcome{}
		now := time.Now().UTC().Format(timeFormat)
		var userID int64
		err := tx.QueryRowContext(ctx, "SELECT id FROM users WHERE oauth_sub = ?", adminSubject).Scan(&userID)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			res, err := tx.ExecContext(ctx,
				"INSERT INTO users (oauth_sub, email, is_admin, plan, created_at, updated_at) VALUES (?, ?, 1, 'selfhosted', ?, ?)",
				adminSubject, "admin", now, now,
			)
			if err != nil {
				return fmt.Errorf("create admin user: %w", err)
			}
			if userID, err = res.LastInsertId(); err != nil {
				return fmt.Errorf("create admin user: %w", err)
			}
		case err != nil:
			return fmt.Errorf("look up admin user: %w", err)
		default:
			if _, err := tx.ExecContext(ctx,
				"UPDATE users SET is_admin = 1, updated_at = ? WHERE id = ? AND is_admin = 0", now, userID,
			); err != nil {
				return fmt.Errorf("restore admin role: %w", err)
			}
		}

		legacy, err := deleteLegacyBootstrapKeys(ctx, tx)
		if err != nil {
			return err
		}
		out.LegacyRevoked = legacy

		// A key with this hash that is not a bootstrap key (one created
		// through the API, by the admin or by another user) must not be
		// reused: lookups would be ambiguous and revocation would hit it.
		var foreign int
		if err := tx.QueryRowContext(ctx,
			"SELECT COUNT(*) FROM api_keys WHERE key_hash = ? AND NOT (user_id = ? AND name = ?)",
			keyHash, userID, BootstrapKeyName,
		).Scan(&foreign); err != nil {
			return fmt.Errorf("check api key: %w", err)
		}
		if foreign > 0 {
			return fmt.Errorf("%w: it is identical to an API key created through /api/v1/api-keys that is already stored; use a newly generated value", ErrInvalidBootstrapKey)
		}

		// Revoke every previous bootstrap key, keeping the current one if present.
		res, err := tx.ExecContext(ctx,
			"DELETE FROM api_keys WHERE user_id = ? AND name = ? AND key_hash != ?",
			userID, BootstrapKeyName, keyHash,
		)
		if err != nil {
			return fmt.Errorf("revoke previous bootstrap key: %w", err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("revoke previous bootstrap key: %w", err)
		}
		out.Revoked = n + legacy

		var current int
		if err := tx.QueryRowContext(ctx,
			"SELECT COUNT(*) FROM api_keys WHERE user_id = ? AND name = ? AND key_hash = ?",
			userID, BootstrapKeyName, keyHash,
		).Scan(&current); err != nil {
			return fmt.Errorf("check bootstrap key: %w", err)
		}
		if current == 0 {
			if _, err := tx.ExecContext(ctx,
				"INSERT INTO api_keys (user_id, name, prefix, key_hash, created_at) VALUES (?, ?, ?, ?, ?)",
				userID, BootstrapKeyName, prefix, keyHash, now,
			); err != nil {
				return fmt.Errorf("create admin api key: %w", err)
			}
			out.Created = true
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrInvalidBootstrapKey) {
			return BootstrapOutcome{}, err
		}
		return BootstrapOutcome{}, fmt.Errorf("bootstrap admin key: %w", err)
	}
	return out, nil
}

// RevokeBootstrapAdminKey deletes the bootstrap key of the local admin user,
// and every legacy bootstrap row (named BootstrapKeyName, owned by another
// user), for use on startup when ADMIN_API_KEY is not set. In the outcome,
// Revoked counts all deleted rows and LegacyRevoked those of other users;
// Created is always false. Users, their admin role, and the API keys created
// through the API are kept.
func (s *SQLiteStore) RevokeBootstrapAdminKey(ctx context.Context) (BootstrapOutcome, error) {
	var out BootstrapOutcome
	err := s.retryBootstrapTx(ctx, func(tx bootstrapConn) error {
		out = BootstrapOutcome{}
		legacy, err := deleteLegacyBootstrapKeys(ctx, tx)
		if err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx,
			"DELETE FROM api_keys WHERE name = ? AND user_id IN (SELECT id FROM users WHERE oauth_sub = ?)",
			BootstrapKeyName, adminSubject,
		)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		out = BootstrapOutcome{Revoked: n + legacy, LegacyRevoked: legacy}
		return nil
	})
	if err != nil {
		return BootstrapOutcome{}, fmt.Errorf("revoke bootstrap admin key: %w", err)
	}
	return out, nil
}

// deleteLegacyBootstrapKeys deletes the rows named BootstrapKeyName that do
// not belong to the local admin. Older versions attached the bootstrap key to
// whichever user had the email "admin" (possibly an Auth0 user); the API now
// refuses that name, so such rows are bootstrap keys left behind.
func deleteLegacyBootstrapKeys(ctx context.Context, tx bootstrapConn) (int64, error) {
	res, err := tx.ExecContext(ctx,
		"DELETE FROM api_keys WHERE name = ? AND user_id NOT IN (SELECT id FROM users WHERE oauth_sub = ?)",
		BootstrapKeyName, adminSubject,
	)
	if err != nil {
		return 0, fmt.Errorf("delete legacy bootstrap keys: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("delete legacy bootstrap keys: %w", err)
	}
	return n, nil
}

// publishedAPIKeys lists the exact values in deniedBootstrapKeys. Only these
// exact strings are purged: case variants were never published, and a key
// generated by the API cannot equal any of them.
func publishedAPIKeys() []string {
	keys := make([]string, 0, len(deniedBootstrapKeys))
	for k := range deniedBootstrapKeys {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// PurgePublishedAPIKeys deletes every API key, of any user, whose value is
// exactly one of the example keys published in documentation (such as
// "pong_mykey"), and returns how many were deleted. Call it at every startup,
// whether or not ADMIN_API_KEY is set, before ApplyBootstrapAdminKey: older
// versions accepted those values as ADMIN_API_KEY and stored them.
func (s *SQLiteStore) PurgePublishedAPIKeys(ctx context.Context) (int64, error) {
	keys := publishedAPIKeys()
	args := make([]any, len(keys))
	for i, k := range keys {
		args[i] = sha256Hex(k)
	}
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(keys)), ",")
	res, err := s.db.ExecContext(ctx, "DELETE FROM api_keys WHERE key_hash IN ("+placeholders+")", args...)
	if err != nil {
		return 0, fmt.Errorf("purge published api keys: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("purge published api keys: %w", err)
	}
	return n, nil
}

// CountAdminNonBootstrapKeys returns how many API keys the local admin user
// holds besides the bootstrap key: keys created through /api/v1/api-keys,
// for example with the bootstrap key. Rotating or revoking the bootstrap key
// does not revoke them.
func (s *SQLiteStore) CountAdminNonBootstrapKeys(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM api_keys k JOIN users u ON u.id = k.user_id WHERE u.oauth_sub = ? AND k.name != ?",
		adminSubject, BootstrapKeyName,
	).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("count admin api keys: %w", err)
	}
	return n, nil
}

// AdminRef identifies a user with the admin role.
type AdminRef struct {
	ID      int64
	Subject string // oauth_sub
	APIKeys int    // API keys the user holds
}

// ListOtherAdmins returns the users with is_admin = 1 other than the local
// admin, ordered by id, with the number of API keys each holds. Older
// versions promoted any user whose email was "admin" when ADMIN_API_KEY was
// set and attached the bootstrap key to it, so keys created with that key
// belong to that user and survive the removal of the legacy bootstrap row.
// Nothing demotes these users or deletes their keys automatically because an
// operator may also have promoted users on purpose.
func (s *SQLiteStore) ListOtherAdmins(ctx context.Context) ([]AdminRef, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT u.id, u.oauth_sub, (SELECT COUNT(*) FROM api_keys k WHERE k.user_id = u.id)
		FROM users u WHERE u.is_admin = 1 AND u.oauth_sub != ? ORDER BY u.id`,
		adminSubject,
	)
	if err != nil {
		return nil, fmt.Errorf("list admins: %w", err)
	}
	defer rows.Close()
	var out []AdminRef
	for rows.Next() {
		var a AdminRef
		if err := rows.Scan(&a.ID, &a.Subject, &a.APIKeys); err != nil {
			return nil, fmt.Errorf("list admins: %w", err)
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list admins: %w", err)
	}
	return out, nil
}

// bootstrapTxAttempts bounds how many times a bootstrap transaction runs.
const bootstrapTxAttempts = 2

// bootstrapConn is the part of *sql.Conn used inside a bootstrap transaction.
type bootstrapConn interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// retryBootstrapTx runs fn in an immediate transaction (see runImmediateTx)
// and commits it. If the attempt fails with a transient error (see
// isTransientTxError), the whole transaction is run once more from scratch:
// fn must be idempotent and must reset any result it records.
func (s *SQLiteStore) retryBootstrapTx(ctx context.Context, fn func(bootstrapConn) error) error {
	for attempt := 1; ; attempt++ {
		err := s.runImmediateTx(ctx, fn)
		if err == nil || attempt >= bootstrapTxAttempts || ctx.Err() != nil || !isTransientTxError(err) {
			return err
		}
	}
}

// runImmediateTx runs fn inside BEGIN IMMEDIATE ... COMMIT on a dedicated
// connection. Taking the write lock up front makes a second instance starting
// on the same file wait (busy_timeout) instead of failing: a deferred
// transaction that reads and then writes gets SQLITE_BUSY at once, without
// the busy handler, when another connection writes in between. database/sql
// cannot begin an IMMEDIATE transaction, hence the manual statements.
//
// If fn panics, or the ROLLBACK after a failure fails, the connection may
// still be inside the transaction holding the write lock (the driver does not
// report that to the pool): it is discarded, which closes it and makes SQLite
// roll back. A panic then propagates unchanged.
func (s *SQLiteStore) runImmediateTx(ctx context.Context, fn func(bootstrapConn) error) error {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("get connection: %w", err)
	}
	finished := false // no transaction open on conn
	defer func() {
		if !finished {
			_ = conn.Raw(func(any) error { return driver.ErrBadConn })
		}
		conn.Close()
	}()
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		finished = true // BEGIN failed: still in autocommit mode
		return fmt.Errorf("begin: %w", err)
	}
	if err = fn(conn); err == nil {
		if _, err = conn.ExecContext(ctx, "COMMIT"); err != nil {
			err = fmt.Errorf("commit: %w", err)
		} else {
			finished = true
			return nil
		}
	}
	// Roll back even if ctx is done.
	if _, rbErr := conn.ExecContext(context.WithoutCancel(ctx), "ROLLBACK"); rbErr == nil {
		finished = true
	}
	return err
}

// SQLite primary result codes (the low byte of extended codes).
const (
	sqliteBusy   = 5
	sqliteLocked = 6
)

// isTransientTxError reports whether err is SQLITE_BUSY or SQLITE_LOCKED
// (any extended code). With BEGIN IMMEDIATE the write lock is taken before
// the first read, so another connection cannot write in between: the body
// never sees BUSY_SNAPSHOT, nor a UNIQUE clash on oauth_sub caused by another
// instance creating the admin user. What a concurrent writer can cause is
// BEGIN IMMEDIATE itself failing with BUSY/LOCKED, when the lock was not
// released within busy_timeout (or, in WAL mode, when SQLite returns BUSY
// without waiting, e.g. during recovery); a fresh attempt may then succeed.
// Constraint and validation errors are real errors and are not retried.
func isTransientTxError(err error) bool {
	var coded interface{ Code() int }
	if errors.Is(err, ErrInvalidBootstrapKey) || !errors.As(err, &coded) {
		return false
	}
	switch coded.Code() & 0xff {
	case sqliteBusy, sqliteLocked:
		return true
	}
	return false
}

func sha256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// migrateLockWaitDefault bounds how long Migrate keeps waiting for the
// write lock while another process holds it, typically another instance
// started on the same database that is applying a migration (008 takes
// several seconds per few million check results, longer on slow disks).
const migrateLockWaitDefault = 30 * time.Minute

// migrateWaitLogEvery is the most often Migrate logs that it is waiting.
const migrateWaitLogEvery = 30 * time.Second

// migrateRetryPause separates two attempts to take the write lock, in case
// SQLite answers BUSY without running the busy handler.
const migrateRetryPause = 50 * time.Millisecond

// Migrate reads .sql files from migrationsDir and executes unapplied ones.
// All migrations run on a single dedicated connection with foreign_keys
// temporarily disabled, so migrations may rebuild tables without cascading
// child rows through ON DELETE CASCADE foreign keys.
//
// Concurrent starts: several processes may run Migrate on the same file at
// once. The fresh-install baseline and each migration are applied in their
// own BEGIN IMMEDIATE transaction, and whether they are still needed is
// decided inside it (after the write lock is held), so exactly one process
// applies each; the others wait for the lock (busy_timeout, retried for up
// to migrateLockWaitDefault, logging every migrateWaitLogEvery) and then find
// it recorded. When every migration is already recorded Migrate only reads
// and never takes the write lock.
func (s *SQLiteStore) Migrate(migrationsDir string) error {
	ctx := context.Background()

	entries, err := os.ReadDir(migrationsDir)
	if err != nil {
		return fmt.Errorf("read migrations directory: %w", err)
	}
	var files []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".sql") {
			files = append(files, e.Name())
		}
	}
	sort.Strings(files)

	conn, err := s.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("acquire migration connection: %w", err)
	}
	defer func() {
		// Restore FK enforcement before returning the connection to the pool.
		conn.ExecContext(ctx, "PRAGMA foreign_keys = ON")
		conn.Close()
	}()

	if _, err := conn.ExecContext(ctx, "PRAGMA foreign_keys = OFF"); err != nil {
		return fmt.Errorf("disable foreign keys: %w", err)
	}
	if s.migrateBusyTimeout > 0 {
		var prev int
		if err := conn.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&prev); err != nil {
			return fmt.Errorf("read busy_timeout: %w", err)
		}
		if _, err := conn.ExecContext(ctx, fmt.Sprintf("PRAGMA busy_timeout = %d", s.migrateBusyTimeout.Milliseconds())); err != nil {
			return fmt.Errorf("set busy_timeout: %w", err)
		}
		defer conn.ExecContext(ctx, fmt.Sprintf("PRAGMA busy_timeout = %d", prev))
	}

	// Read-only first: a restart (or a second instance) with nothing to do
	// does not take the write lock.
	applied, err := appliedMigrations(ctx, conn)
	if err != nil {
		return err
	}

	for _, name := range files {
		if applied[name] {
			continue
		}
		baselineDone := false
		err := s.migrationTx(ctx, conn, func() error {
			if _, err := conn.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		filename TEXT PRIMARY KEY,
		applied_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
	)`); err != nil {
				return fmt.Errorf("create schema_migrations table: %w", err)
			}
			// Re-read under the write lock: another instance may have
			// applied it while this one waited.
			now, err := appliedMigrations(ctx, conn)
			if err != nil {
				return err
			}

			// Fresh install detection: no applied migrations.
			// Run only the baseline (first file) which contains the current
			// schema, and record all other migrations as already applied —
			// self-hosters get a clean DB without running historical fixup
			// migrations.
			if len(now) == 0 {
				baseline := files[0]
				content, err := os.ReadFile(filepath.Join(migrationsDir, baseline))
				if err != nil {
					return fmt.Errorf("read baseline %s: %w", baseline, err)
				}
				if _, err := conn.ExecContext(ctx, string(content)); err != nil {
					return fmt.Errorf("execute baseline %s: %w", baseline, err)
				}
				for _, f := range files {
					if _, err := conn.ExecContext(ctx, "INSERT INTO schema_migrations (filename) VALUES (?)", f); err != nil {
						return fmt.Errorf("record baseline migration %s: %w", f, err)
					}
				}
				baselineDone = true
				return nil
			}
			if now[name] {
				return nil
			}

			content, err := os.ReadFile(filepath.Join(migrationsDir, name))
			if err != nil {
				return fmt.Errorf("read migration %s: %w", name, err)
			}
			if _, err := conn.ExecContext(ctx, string(content)); err != nil {
				return fmt.Errorf("execute migration %s: %w", name, err)
			}
			if _, err := conn.ExecContext(ctx, "INSERT INTO schema_migrations (filename) VALUES (?)", name); err != nil {
				return fmt.Errorf("record migration %s: %w", name, err)
			}
			return nil
		})
		if err != nil {
			return err
		}
		if baselineDone {
			return nil
		}
	}

	return nil
}

// appliedMigrations returns the filenames recorded in schema_migrations
// (none if the table does not exist yet).
func appliedMigrations(ctx context.Context, conn *sql.Conn) (map[string]bool, error) {
	var n int
	if err := conn.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations'").Scan(&n); err != nil {
		return nil, fmt.Errorf("check schema_migrations table: %w", err)
	}
	applied := map[string]bool{}
	if n == 0 {
		return applied, nil
	}
	rows, err := conn.QueryContext(ctx, "SELECT filename FROM schema_migrations")
	if err != nil {
		return nil, fmt.Errorf("read schema_migrations: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, fmt.Errorf("read schema_migrations: %w", err)
		}
		applied[name] = true
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read schema_migrations: %w", err)
	}
	return applied, nil
}

// migrationTx runs fn inside BEGIN IMMEDIATE ... COMMIT on conn, waiting for
// the write lock as long as another connection holds it (see Migrate). If the
// ROLLBACK after a failure fails, the connection may still hold the
// transaction: it is marked bad so the pool closes it (SQLite rolls back).
func (s *SQLiteStore) migrationTx(ctx context.Context, conn *sql.Conn, fn func() error) error {
	if err := s.beginMigrationTx(ctx, conn); err != nil {
		return err
	}
	err := fn()
	if err == nil {
		if _, err = conn.ExecContext(ctx, "COMMIT"); err == nil {
			return nil
		}
		err = fmt.Errorf("commit migration: %w", err)
	}
	if _, rbErr := conn.ExecContext(context.WithoutCancel(ctx), "ROLLBACK"); rbErr != nil {
		_ = conn.Raw(func(any) error { return driver.ErrBadConn })
	}
	return err
}

// beginMigrationTx runs BEGIN IMMEDIATE on conn. While another connection
// holds the write lock, each attempt waits busy_timeout and fails with BUSY;
// it is retried until migrateLockWaitDefault (or s.migrateLockWait) has
// passed since the first attempt.
func (s *SQLiteStore) beginMigrationTx(ctx context.Context, conn *sql.Conn) error {
	bound := s.migrateLockWait
	if bound <= 0 {
		bound = migrateLockWaitDefault
	}
	start := time.Now()
	var lastLog time.Time
	for {
		_, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE")
		if err == nil {
			return nil
		}
		if !isTransientTxError(err) {
			return fmt.Errorf("begin migration transaction: %w", err)
		}
		if s.migrateOnLockWait != nil {
			s.migrateOnLockWait()
		}
		waited := time.Since(start)
		if waited >= bound {
			return fmt.Errorf("begin migration transaction: database still locked after %v (another instance applying migrations?): %w", waited.Round(time.Second), err)
		}
		if lastLog.IsZero() || time.Since(lastLog) >= migrateWaitLogEvery {
			slog.Info("waiting for another instance to finish database migrations",
				"waited", waited.Round(time.Second), "gives_up_after", bound)
			lastLog = time.Now()
		}
		if err := sleepCtx(ctx, migrateRetryPause); err != nil {
			return err
		}
	}
}

// ---------------------------------------------------------------------------
// Users
// ---------------------------------------------------------------------------

// EnsureUser returns the local user ID for an Auth0 subject, creating the user
// on first encounter. This implements the UserProvisioner interface.
func (s *SQLiteStore) EnsureUser(ctx context.Context, auth0Sub string, email string) (int64, error) {
	var id int64
	var stored string
	err := s.db.QueryRowContext(ctx,
		"SELECT id, email FROM users WHERE oauth_sub = ?", auth0Sub,
	).Scan(&id, &stored)
	if err == nil {
		// Update email if provided and changed. Only when the read shows a
		// difference: an UPDATE takes SQLite's write lock even when it
		// changes no row, and this runs on every authenticated request. The
		// UPDATE keeps its own condition, so a change made in between is
		// handled as before (last writer wins).
		if email != "" && email != stored {
			s.db.ExecContext(ctx,
				"UPDATE users SET email = ?, updated_at = ? WHERE id = ? AND email != ?",
				email, time.Now().UTC().Format(timeFormat), id, email,
			)
		}
		return id, nil
	}

	now := time.Now().UTC().Format(timeFormat)
	res, err := s.db.ExecContext(ctx,
		"INSERT INTO users (oauth_sub, email, created_at, updated_at) VALUES (?, ?, ?, ?)",
		auth0Sub, email, now, now,
	)
	if err != nil {
		// Handle race condition: another request may have inserted concurrently.
		err2 := s.db.QueryRowContext(ctx,
			"SELECT id FROM users WHERE oauth_sub = ?", auth0Sub,
		).Scan(&id)
		if err2 == nil {
			return id, nil
		}
		return 0, fmt.Errorf("insert user: %w", err)
	}

	return res.LastInsertId()
}

func (s *SQLiteStore) GetUserByID(ctx context.Context, id int64) (*model.User, error) {
	var u model.User
	var isAdmin int
	var createdAt, updatedAt string
	err := s.db.QueryRowContext(ctx,
		"SELECT id, oauth_sub, email, is_admin, plan, created_at, updated_at FROM users WHERE id = ?", id,
	).Scan(&u.ID, &u.OAuthSub, &u.Email, &isAdmin, &u.Plan, &createdAt, &updatedAt)
	if err != nil {
		return nil, err
	}
	u.IsAdmin = isAdmin == 1
	u.CreatedAt, _ = time.Parse(timeFormat, createdAt)
	u.UpdatedAt, _ = time.Parse(timeFormat, updatedAt)
	return &u, nil
}

// IsAdmin returns true if the user with the given ID has admin privileges.
func (s *SQLiteStore) IsAdmin(ctx context.Context, userID int64) (bool, error) {
	var isAdmin int
	err := s.db.QueryRowContext(ctx,
		"SELECT is_admin FROM users WHERE id = ?", userID,
	).Scan(&isAdmin)
	if err != nil {
		return false, err
	}
	return isAdmin == 1, nil
}

// ListUsers returns all users with monitor counts.
func (s *SQLiteStore) ListUsers(ctx context.Context) ([]model.User, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT u.id, u.oauth_sub, u.email, u.is_admin, u.plan, u.created_at, u.updated_at,
			COUNT(m.id) AS total_monitors,
			SUM(CASE WHEN m.enabled = 1 THEN 1 ELSE 0 END) AS active_monitors
		FROM users u
		LEFT JOIN monitors m ON m.user_id = u.id
		GROUP BY u.id
		ORDER BY u.id`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var users []model.User
	for rows.Next() {
		var u model.User
		var isAdmin int
		var createdAt, updatedAt string
		if err := rows.Scan(&u.ID, &u.OAuthSub, &u.Email, &isAdmin, &u.Plan, &createdAt, &updatedAt, &u.TotalMonitors, &u.ActiveMonitors); err != nil {
			return nil, err
		}
		u.IsAdmin = isAdmin == 1
		u.CreatedAt, _ = time.Parse(timeFormat, createdAt)
		u.UpdatedAt, _ = time.Parse(timeFormat, updatedAt)
		users = append(users, u)
	}
	return users, rows.Err()
}

// SetUserPlan updates a user's subscription plan.
func (s *SQLiteStore) SetUserPlan(ctx context.Context, userID int64, plan string) error {
	now := time.Now().UTC().Format(timeFormat)
	res, err := s.db.ExecContext(ctx,
		"UPDATE users SET plan = ?, updated_at = ? WHERE id = ?",
		plan, now, userID,
	)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// SetUserPlanMinInterval updates a user's plan and, in the same transaction,
// raises to minInterval the interval of every monitor of the user below it
// (paused ones too), so a downgrade does not leave monitors running faster
// than the new plan allows. Timeouts stay valid (the interval only grows).
// Returns the number of monitors raised; sql.ErrNoRows for an unknown user.
func (s *SQLiteStore) SetUserPlanMinInterval(ctx context.Context, userID int64, plan string, minInterval int) (int64, error) {
	now := time.Now().UTC().Format(timeFormat)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, "UPDATE users SET plan = ?, updated_at = ? WHERE id = ?", plan, now, userID)
	if err != nil {
		return 0, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return 0, sql.ErrNoRows
	}
	res, err = tx.ExecContext(ctx,
		"UPDATE monitors SET interval_secs = ?, updated_at = ? WHERE user_id = ? AND interval_secs < ?",
		minInterval, now, userID, minInterval,
	)
	if err != nil {
		return 0, fmt.Errorf("raise monitor intervals: %w", err)
	}
	raised, _ := res.RowsAffected()
	return raised, tx.Commit()
}

// ListWaitlist returns all waitlist entries.
func (s *SQLiteStore) ListWaitlist(ctx context.Context) ([]map[string]string, error) {
	rows, err := s.db.QueryContext(ctx,
		"SELECT id, email, created_at FROM waitlist ORDER BY id DESC",
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var entries []map[string]string
	for rows.Next() {
		var id int64
		var email, createdAt string
		if err := rows.Scan(&id, &email, &createdAt); err != nil {
			return nil, err
		}
		entries = append(entries, map[string]string{
			"id":         fmt.Sprintf("%d", id),
			"email":      email,
			"created_at": createdAt,
		})
	}
	return entries, rows.Err()
}

// UserStats returns summary counts for admin dashboard.
func (s *SQLiteStore) UserStats(ctx context.Context) (map[string]int64, error) {
	var totalUsers, totalMonitors, activeMonitors, waitlistCount int64
	s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM users").Scan(&totalUsers)
	s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM monitors").Scan(&totalMonitors)
	s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM monitors WHERE enabled = 1").Scan(&activeMonitors)
	s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM waitlist").Scan(&waitlistCount)
	return map[string]int64{
		"total_users":     totalUsers,
		"total_monitors":  totalMonitors,
		"active_monitors": activeMonitors,
		"waitlist_count":  waitlistCount,
	}, nil
}

// ---------------------------------------------------------------------------
// Monitors
// ---------------------------------------------------------------------------

func (s *SQLiteStore) CreateMonitor(ctx context.Context, m *model.Monitor) (*model.Monitor, error) {
	return s.createMonitor(ctx, m, -1)
}

// CreateMonitorWithinLimit is CreateMonitor refused with ErrPlanLimit when
// the user already has maxMonitors monitors (maxMonitors < 0: no limit). The
// count is checked by the insert itself: a writing statement takes SQLite's
// write lock before it reads, so concurrent creations are serialised and
// cannot exceed the limit.
func (s *SQLiteStore) CreateMonitorWithinLimit(ctx context.Context, m *model.Monitor, maxMonitors int) (*model.Monitor, error) {
	return s.createMonitor(ctx, m, maxMonitors)
}

func (s *SQLiteStore) createMonitor(ctx context.Context, m *model.Monitor, maxMonitors int) (*model.Monitor, error) {
	now := time.Now().UTC().Format(timeFormat)

	encryptedAuth := ""
	if m.HttpAuth != "" && s.encryptionKey != "" {
		enc, err := crypto.Encrypt([]byte(m.HttpAuth), s.encryptionKey)
		if err != nil {
			return nil, fmt.Errorf("encrypt auth: %w", err)
		}
		encryptedAuth = enc
	}

	res, err := s.db.ExecContext(ctx,
		`INSERT INTO monitors (user_id, name, type, target, interval_secs, timeout_secs,
			keyword, keyword_type, keyword_match, expected_status, latency_warn_ms,
			confirmation_count, heartbeat_token, heartbeat_secret, ssl_warn_days,
			protocol, http_auth_type, http_auth,
			dns_record_type, dns_expected_value, dns_resolver,
			enabled, status, created_at, updated_at)
		SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'unknown', ?, ?
		WHERE ? < 0 OR (SELECT COUNT(*) FROM monitors WHERE user_id = ?) < ?`,
		m.UserID, m.Name, m.Type, m.Target, m.IntervalSecs, m.TimeoutSecs,
		m.Keyword, m.KeywordType, m.KeywordMatch, m.ExpectedStatus, m.LatencyWarnMs,
		m.ConfirmationCount, m.HeartbeatToken, m.HeartbeatSecret, m.SSLWarnDays,
		m.Protocol, m.HttpAuthType, encryptedAuth,
		m.DnsRecordType, m.DnsExpectedValue, m.DnsResolver,
		boolToInt(m.Enabled),
		now, now,
		maxMonitors, m.UserID, maxMonitors,
	)
	if err != nil {
		return nil, fmt.Errorf("insert monitor: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return nil, err
	} else if n == 0 {
		return nil, ErrPlanLimit
	}

	id, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}

	if err := s.replaceAlertContacts(ctx, id, m.AlertContactIDs); err != nil {
		return nil, err
	}

	return s.GetMonitor(ctx, id, m.UserID)
}

func (s *SQLiteStore) GetMonitor(ctx context.Context, id, userID int64) (*model.Monitor, error) {
	m, err := s.scanMonitor(s.db.QueryRowContext(ctx,
		`SELECT `+monitorColumns+`
		FROM monitors WHERE id = ? AND user_id = ?`, id, userID,
	))
	if err != nil {
		return nil, err
	}

	ids, err := s.getAlertContactIDs(ctx, m.ID)
	if err != nil {
		return nil, err
	}
	m.AlertContactIDs = ids

	return m, nil
}

// CountMonitors returns the number of monitors owned by a user.
func (s *SQLiteStore) CountMonitors(ctx context.Context, userID int64) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM monitors WHERE user_id = ?", userID).Scan(&count)
	return count, err
}

// CountAlertContacts returns the number of alert contacts owned by a user.
func (s *SQLiteStore) CountAlertContacts(ctx context.Context, userID int64) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM alert_contacts WHERE user_id = ?", userID).Scan(&count)
	return count, err
}

// GetUserPlan returns the plan for a user.
func (s *SQLiteStore) GetUserPlan(ctx context.Context, userID int64) (string, error) {
	var plan string
	err := s.db.QueryRowContext(ctx, "SELECT plan FROM users WHERE id = ?", userID).Scan(&plan)
	if err != nil {
		return "free", err
	}
	return plan, nil
}

func (s *SQLiteStore) ListMonitors(ctx context.Context, userID int64) ([]model.Monitor, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+monitorColumns+`
		FROM monitors WHERE user_id = ? ORDER BY id`, userID,
	)
	if err != nil {
		return nil, fmt.Errorf("list monitors: %w", err)
	}
	defer rows.Close()

	var monitors []model.Monitor
	for rows.Next() {
		m, err := s.scanMonitorRow(rows)
		if err != nil {
			return nil, err
		}
		monitors = append(monitors, *m)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// Close the cursor before the next queries: a query inside the loop
	// would hold two pooled connections at once and, with the pool bounded,
	// enough concurrent calls would wait for each other forever.
	rows.Close()
	for i := range monitors {
		ids, err := s.getAlertContactIDs(ctx, monitors[i].ID)
		if err != nil {
			return nil, err
		}
		monitors[i].AlertContactIDs = ids
	}
	return monitors, nil
}

func (s *SQLiteStore) UpdateMonitor(ctx context.Context, m *model.Monitor) error {
	now := time.Now().UTC().Format(timeFormat)

	encryptedAuth := m.HttpAuth // may already be encrypted if unchanged
	if m.HttpAuth != "" && s.encryptionKey != "" && m.HttpAuthType != "none" {
		// Only re-encrypt if it looks like plaintext JSON (starts with '{').
		if len(m.HttpAuth) > 0 && m.HttpAuth[0] == '{' {
			enc, err := crypto.Encrypt([]byte(m.HttpAuth), s.encryptionKey)
			if err != nil {
				return fmt.Errorf("encrypt auth: %w", err)
			}
			encryptedAuth = enc
		}
	}
	if m.HttpAuthType == "none" {
		encryptedAuth = ""
	}

	// enabled is not written: it changes only through SetMonitorEnabled and
	// ResumeMonitorWithinLimit. Writing back the value the caller read would
	// undo a pause or resume made in between (and, with plan limits, let an
	// edit racing a pause keep more monitors enabled than the plan allows).
	_, err := s.db.ExecContext(ctx,
		`UPDATE monitors SET name=?, type=?, target=?, interval_secs=?, timeout_secs=?,
			keyword=?, keyword_type=?, keyword_match=?, expected_status=?, latency_warn_ms=?,
			confirmation_count=?, heartbeat_secret=?, ssl_warn_days=?,
			protocol=?, http_auth_type=?, http_auth=?,
			dns_record_type=?, dns_expected_value=?, dns_resolver=?,
			last_checked_at=?, updated_at=?
		WHERE id=? AND user_id=?`,
		m.Name, m.Type, m.Target, m.IntervalSecs, m.TimeoutSecs,
		m.Keyword, m.KeywordType, m.KeywordMatch, m.ExpectedStatus, m.LatencyWarnMs,
		m.ConfirmationCount, m.HeartbeatSecret, m.SSLWarnDays,
		m.Protocol, m.HttpAuthType, encryptedAuth,
		m.DnsRecordType, m.DnsExpectedValue, m.DnsResolver,
		nil, now, m.ID, m.UserID,
	)
	if err != nil {
		return fmt.Errorf("update monitor: %w", err)
	}

	return s.replaceAlertContacts(ctx, m.ID, m.AlertContactIDs)
}

func (s *SQLiteStore) DeleteMonitor(ctx context.Context, id, userID int64) error {
	res, err := s.db.ExecContext(ctx, "DELETE FROM monitors WHERE id = ? AND user_id = ?", id, userID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// ResetMonitorHistory wipes all check results and alert logs for a monitor
// and resets its state to unknown. Ownership is verified via user_id.
func (s *SQLiteStore) ResetMonitorHistory(ctx context.Context, id, userID int64) error {
	now := time.Now().UTC().Format(timeFormat)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	res, err := tx.ExecContext(ctx,
		`UPDATE monitors
		SET status = 'unknown', consecutive_fails = 0,
		    last_checked_at = NULL, ssl_expiry_at = NULL, updated_at = ?
		WHERE id = ? AND user_id = ?`,
		now, id, userID,
	)
	if err != nil {
		return fmt.Errorf("reset monitor state: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}

	if _, err := tx.ExecContext(ctx,
		"DELETE FROM check_results WHERE monitor_id = ?", id,
	); err != nil {
		return fmt.Errorf("delete check results: %w", err)
	}

	// The rollup of the deleted results (the trigger only adds).
	if _, err := tx.ExecContext(ctx,
		"DELETE FROM daily_uptime WHERE monitor_id = ?", id,
	); err != nil {
		return fmt.Errorf("delete daily uptime: %w", err)
	}

	// Deferred alerts are kept: they still go out in the contact's next
	// summary email, so the contact's inbox ends with the latest state.
	if _, err := tx.ExecContext(ctx,
		"DELETE FROM alert_log WHERE monitor_id = ? AND status != 'deferred'", id,
	); err != nil {
		return fmt.Errorf("delete alert log: %w", err)
	}

	return tx.Commit()
}

func (s *SQLiteStore) ResetLastChecked(ctx context.Context, id, userID int64) error {
	res, err := s.db.ExecContext(ctx,
		"UPDATE monitors SET last_checked_at = NULL WHERE id = ? AND user_id = ?", id, userID,
	)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *SQLiteStore) SetMonitorEnabled(ctx context.Context, id, userID int64, enabled bool) error {
	now := time.Now().UTC().Format(timeFormat)
	res, err := s.db.ExecContext(ctx,
		"UPDATE monitors SET enabled = ?, updated_at = ? WHERE id = ? AND user_id = ?",
		boolToInt(enabled), now, id, userID,
	)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// ResumeMonitorWithinLimit enables a monitor. A paused monitor is refused
// with ErrPlanLimit when the user already has maxEnabled enabled monitors
// (maxEnabled < 0: no limit); the count is checked by the update itself, so
// concurrent resumes cannot exceed it. An already enabled monitor is always
// accepted. sql.ErrNoRows when the monitor is not the user's.
func (s *SQLiteStore) ResumeMonitorWithinLimit(ctx context.Context, id, userID int64, maxEnabled int) error {
	now := time.Now().UTC().Format(timeFormat)
	res, err := s.db.ExecContext(ctx,
		`UPDATE monitors SET enabled = 1, updated_at = ?
		WHERE id = ? AND user_id = ?
			AND (enabled = 1 OR ? < 0 OR (SELECT COUNT(*) FROM monitors WHERE user_id = ? AND enabled = 1) < ?)`,
		now, id, userID, maxEnabled, userID, maxEnabled,
	)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		return nil
	}
	var one int
	if err := s.db.QueryRowContext(ctx, "SELECT 1 FROM monitors WHERE id = ? AND user_id = ?", id, userID).Scan(&one); err != nil {
		return sql.ErrNoRows
	}
	return ErrPlanLimit
}

// GetDueMonitors returns the enabled monitors whose next check is due, the
// longest-waiting first: never checked (NULL last_checked_at), then oldest
// last_checked_at, then id. Under saturation the scheduler dispatches in this
// order, so no monitor is starved. limit <= 0 means no limit.
//
// interval_secs is treated as at least 1 second: legacy rows with 0 or a
// negative interval would otherwise be due on every tick.
//
// AlertContactIDs is not populated: neither the checkers nor the alerter
// (which loads contacts with GetAlertContactsForMonitor) use it, and loading
// it cost one extra query per due monitor on every tick.
func (s *SQLiteStore) GetDueMonitors(ctx context.Context, limit int) ([]model.Monitor, error) {
	if limit <= 0 {
		limit = -1 // SQLite: no limit
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+monitorColumns+`
		FROM monitors
		WHERE enabled = 1
			AND (
				(type != 'heartbeat'
					AND (last_checked_at IS NULL
						OR last_checked_at <= strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '-' || MAX(interval_secs, 1) || ' seconds')))
				OR (type = 'heartbeat'
					AND heartbeat_last_ping IS NOT NULL
					AND heartbeat_last_ping <= strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '-' || MAX(interval_secs, 1) || ' seconds')
					-- Overdue. Evaluate it once when it becomes overdue (not yet
					-- checked since last_ping + interval), then at most once per
					-- interval while it stays overdue.
					AND (last_checked_at IS NULL
						OR last_checked_at < strftime('%Y-%m-%dT%H:%M:%SZ', heartbeat_last_ping, '+' || MAX(interval_secs, 1) || ' seconds')
						OR last_checked_at <= strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '-' || MAX(interval_secs, 1) || ' seconds')))
			)
		ORDER BY last_checked_at ASC NULLS FIRST, id ASC
		LIMIT ?`,
		limit,
	)
	if err != nil {
		return nil, fmt.Errorf("get due monitors: %w", err)
	}
	defer rows.Close()

	var monitors []model.Monitor
	for rows.Next() {
		m, err := s.scanMonitorRow(rows)
		if err != nil {
			return nil, err
		}
		monitors = append(monitors, *m)
	}
	return monitors, rows.Err()
}

// MarkMonitorChecked sets only last_checked_at, never moving it backwards
// (a check that finished in the meantime may already have written a later
// value). Status and consecutive_fails are left untouched.
func (s *SQLiteStore) MarkMonitorChecked(ctx context.Context, id int64, at time.Time) error {
	ts := at.UTC().Format(timeFormat)
	_, err := s.db.ExecContext(ctx,
		`UPDATE monitors SET last_checked_at = ?
		WHERE id = ? AND (last_checked_at IS NULL OR last_checked_at < ?)`,
		ts, id, ts,
	)
	return err
}

func (s *SQLiteStore) UpdateMonitorStatus(ctx context.Context, id int64, status string, lastCheckedAt time.Time) error {
	_, err := s.db.ExecContext(ctx,
		"UPDATE monitors SET status = ?, last_checked_at = ?, updated_at = ? WHERE id = ?",
		status, lastCheckedAt.UTC().Format(timeFormat), time.Now().UTC().Format(timeFormat), id,
	)
	return err
}

func (s *SQLiteStore) replaceAlertContacts(ctx context.Context, monitorID int64, contactIDs []int64) error {
	if _, err := s.db.ExecContext(ctx,
		"DELETE FROM monitor_alert_contacts WHERE monitor_id = ?", monitorID,
	); err != nil {
		return fmt.Errorf("delete monitor alert contacts: %w", err)
	}

	for _, cid := range contactIDs {
		if _, err := s.db.ExecContext(ctx,
			"INSERT INTO monitor_alert_contacts (monitor_id, alert_contact_id) VALUES (?, ?)",
			monitorID, cid,
		); err != nil {
			return fmt.Errorf("insert monitor alert contact: %w", err)
		}
	}
	return nil
}

func (s *SQLiteStore) getAlertContactIDs(ctx context.Context, monitorID int64) ([]int64, error) {
	rows, err := s.db.QueryContext(ctx,
		"SELECT alert_contact_id FROM monitor_alert_contacts WHERE monitor_id = ?", monitorID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

type scannable interface {
	Scan(dest ...any) error
}

func (s *SQLiteStore) scanMonitor(row *sql.Row) (*model.Monitor, error) {
	var m model.Monitor
	var enabled int
	var lastChecked, createdAt, updatedAt sql.NullString
	var heartbeatLastPing, sslExpiryAt sql.NullString

	err := row.Scan(
		&m.ID, &m.UserID, &m.Name, &m.Type, &m.Target,
		&m.IntervalSecs, &m.TimeoutSecs, &m.Keyword, &m.KeywordType, &m.KeywordMatch,
		&m.ExpectedStatus, &m.LatencyWarnMs,
		&m.ConfirmationCount, &m.ConsecutiveFails, &m.HeartbeatToken, &m.HeartbeatSecret, &heartbeatLastPing,
		&m.SSLWarnDays, &sslExpiryAt, &m.Protocol,
		&m.HttpAuthType, &m.HttpAuth,
		&m.DnsRecordType, &m.DnsExpectedValue, &m.DnsResolver,
		&enabled, &m.Status,
		&lastChecked, &createdAt, &updatedAt,
	)
	if err != nil {
		return nil, err
	}

	m.Enabled = enabled == 1
	m.HttpAuthConfigured = m.HttpAuthType != "" && m.HttpAuthType != "none"
	if lastChecked.Valid {
		t, _ := time.Parse(timeFormat, lastChecked.String)
		m.LastCheckedAt = &t
	}
	if heartbeatLastPing.Valid {
		t, _ := time.Parse(timeFormat, heartbeatLastPing.String)
		m.HeartbeatLastPing = &t
	}
	if sslExpiryAt.Valid {
		t, _ := time.Parse(timeFormat, sslExpiryAt.String)
		m.SSLExpiryAt = &t
	}
	if createdAt.Valid {
		m.CreatedAt, _ = time.Parse(timeFormat, createdAt.String)
	}
	if updatedAt.Valid {
		m.UpdatedAt, _ = time.Parse(timeFormat, updatedAt.String)
	}
	return &m, nil
}

func (s *SQLiteStore) scanMonitorRow(rows *sql.Rows) (*model.Monitor, error) {
	var m model.Monitor
	var enabled int
	var lastChecked, createdAt, updatedAt sql.NullString
	var heartbeatLastPing, sslExpiryAt sql.NullString

	err := rows.Scan(
		&m.ID, &m.UserID, &m.Name, &m.Type, &m.Target,
		&m.IntervalSecs, &m.TimeoutSecs, &m.Keyword, &m.KeywordType, &m.KeywordMatch,
		&m.ExpectedStatus, &m.LatencyWarnMs,
		&m.ConfirmationCount, &m.ConsecutiveFails, &m.HeartbeatToken, &m.HeartbeatSecret, &heartbeatLastPing,
		&m.SSLWarnDays, &sslExpiryAt, &m.Protocol,
		&m.HttpAuthType, &m.HttpAuth,
		&m.DnsRecordType, &m.DnsExpectedValue, &m.DnsResolver,
		&enabled, &m.Status,
		&lastChecked, &createdAt, &updatedAt,
	)
	if err != nil {
		return nil, err
	}

	m.Enabled = enabled == 1
	m.HttpAuthConfigured = m.HttpAuthType != "" && m.HttpAuthType != "none"
	if lastChecked.Valid {
		t, _ := time.Parse(timeFormat, lastChecked.String)
		m.LastCheckedAt = &t
	}
	if heartbeatLastPing.Valid {
		t, _ := time.Parse(timeFormat, heartbeatLastPing.String)
		m.HeartbeatLastPing = &t
	}
	if sslExpiryAt.Valid {
		t, _ := time.Parse(timeFormat, sslExpiryAt.String)
		m.SSLExpiryAt = &t
	}
	if createdAt.Valid {
		m.CreatedAt, _ = time.Parse(timeFormat, createdAt.String)
	}
	if updatedAt.Valid {
		m.UpdatedAt, _ = time.Parse(timeFormat, updatedAt.String)
	}
	return &m, nil
}

// DecryptMonitorAuth decrypts the HttpAuth field of a monitor.
// Returns the plaintext JSON or empty string if no auth is configured.
func (s *SQLiteStore) DecryptMonitorAuth(m *model.Monitor) (string, error) {
	if m.HttpAuth == "" || s.encryptionKey == "" {
		return "", nil
	}
	plaintext, err := crypto.Decrypt(m.HttpAuth, s.encryptionKey)
	if err != nil {
		return "", fmt.Errorf("decrypt monitor auth: %w", err)
	}
	return string(plaintext), nil
}

// ---------------------------------------------------------------------------
// Heartbeat
// ---------------------------------------------------------------------------

func (s *SQLiteStore) UpdateHeartbeatPing(ctx context.Context, token string) (int64, error) {
	now := time.Now().UTC().Format(timeFormat)
	var id int64
	err := s.db.QueryRowContext(ctx,
		`UPDATE monitors SET heartbeat_last_ping = ?, updated_at = ?
		WHERE heartbeat_token = ? AND type = 'heartbeat'
		RETURNING id`,
		now, now, token,
	).Scan(&id)
	if err != nil {
		return 0, fmt.Errorf("update heartbeat ping: %w", err)
	}
	return id, nil
}

func (s *SQLiteStore) GetMonitorByHeartbeatToken(ctx context.Context, token string) (*model.Monitor, error) {
	m, err := s.scanMonitor(s.db.QueryRowContext(ctx,
		`SELECT `+monitorColumns+`
		FROM monitors WHERE heartbeat_token = ? AND type = 'heartbeat'`, token,
	))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrMonitorNotFound
	}
	if err != nil {
		return nil, err
	}

	ids, err := s.getAlertContactIDs(ctx, m.ID)
	if err != nil {
		return nil, err
	}
	m.AlertContactIDs = ids
	return m, nil
}

// heartbeatPingMessage is the message of the check result a ping records.
const heartbeatPingMessage = "Heartbeat ping received"

// RecordHeartbeatPing records a ping for the heartbeat monitor holding token
// in one transaction: heartbeat_last_ping, status "up", consecutive_fails 0
// and last_checked_at on the monitor, and an "up" check result. Either all
// of it is written or nothing. It returns the monitor's id, or
// ErrMonitorNotFound when no heartbeat monitor holds token; any other error
// (busy database, I/O) means the ping may not have been written and may be
// retried: an error before COMMIT wrote nothing, a failed COMMIT has an
// unknown outcome (a retry may then record the ping twice).
func (s *SQLiteStore) RecordHeartbeatPing(ctx context.Context, token string) (int64, error) {
	now := time.Now().UTC().Format(timeFormat)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback()

	// The UPDATE comes first, so the transaction takes the write lock before
	// it reads anything (no SQLITE_BUSY upgrade failure in WAL mode).
	var id int64
	err = tx.QueryRowContext(ctx,
		`UPDATE monitors SET heartbeat_last_ping = ?, status = 'up', consecutive_fails = 0,
			last_checked_at = ?, updated_at = ?
		WHERE heartbeat_token = ? AND type = 'heartbeat'
		RETURNING id`,
		now, now, now, token,
	).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrMonitorNotFound
	}
	if err != nil {
		return 0, fmt.Errorf("record heartbeat ping: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO check_results (monitor_id, status, latency_ms, status_code, message, region, checked_at)
		VALUES (?, 'up', 0, 0, ?, '', ?)`,
		id, heartbeatPingMessage, now,
	); err != nil {
		return 0, fmt.Errorf("insert heartbeat check result: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit: %w", err)
	}
	return id, nil
}

// ---------------------------------------------------------------------------
// Confirmation Count
// ---------------------------------------------------------------------------

func (s *SQLiteStore) IncrementConsecutiveFails(ctx context.Context, monitorID int64) (int, error) {
	var newVal int
	err := s.db.QueryRowContext(ctx,
		`UPDATE monitors SET consecutive_fails = consecutive_fails + 1
		WHERE id = ?
		RETURNING consecutive_fails`,
		monitorID,
	).Scan(&newVal)
	if err != nil {
		return 0, fmt.Errorf("increment consecutive fails: %w", err)
	}
	return newVal, nil
}

func (s *SQLiteStore) ResetConsecutiveFails(ctx context.Context, monitorID int64) error {
	_, err := s.db.ExecContext(ctx,
		"UPDATE monitors SET consecutive_fails = 0 WHERE id = ?", monitorID,
	)
	return err
}

// SaveCheckResult persists a check result and updates the monitor state in a
// single transaction. The monitor's current status, consecutive_fails and
// heartbeat_last_ping are read inside the transaction and passed to decide,
// so a heartbeat ping or another write that landed after the scheduler's due
// query is taken into account instead of being overwritten.
//
// The transaction starts with the INSERT so that it takes SQLite's write lock
// before reading the monitor row: the read then sees the latest committed
// state and no other writer can change the row before the UPDATE (a deferred
// transaction that read first could also fail with SQLITE_BUSY when
// upgrading to a write lock in WAL mode).
//
// Every error returned before COMMIT is attempted is marked as not committed
// (see RetryableSaveError); a COMMIT error is not, since its outcome is not
// certain to the caller.
func (s *SQLiteStore) SaveCheckResult(ctx context.Context, monitorID int64, result *model.CheckResult, decide func(cur MonitorCheckState) CheckStateUpdate) (MonitorCheckState, CheckStateUpdate, error) {
	var cur MonitorCheckState
	var upd CheckStateUpdate
	now := time.Now().UTC().Format(timeFormat)
	checkedAt := result.CheckedAt.UTC().Format(timeFormat)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return cur, upd, notCommitted(fmt.Errorf("begin tx: %w", err))
	}
	defer tx.Rollback()

	// 1. Insert check result (takes the write lock).
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO check_results (monitor_id, status, latency_ms, status_code, message, region, checked_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		result.MonitorID, result.Status, result.LatencyMs, result.StatusCode, result.Message, result.Region, checkedAt,
	); err != nil {
		return cur, upd, notCommitted(fmt.Errorf("insert check result: %w", err))
	}

	// 2. Read the current monitor state.
	var lastPing sql.NullString
	if err := tx.QueryRowContext(ctx,
		"SELECT status, consecutive_fails, heartbeat_last_ping FROM monitors WHERE id = ?", monitorID,
	).Scan(&cur.Status, &cur.ConsecutiveFails, &lastPing); err != nil {
		return cur, upd, notCommitted(fmt.Errorf("read monitor state: %w", err))
	}
	if lastPing.Valid {
		if t, err := time.Parse(timeFormat, lastPing.String); err == nil {
			cur.HeartbeatLastPing = &t
		}
	}

	upd = decide(cur)
	if upd.Discard {
		return cur, upd, nil // rollback: nothing written
	}

	// 3. Update monitor: status, last_checked_at and consecutive_fails.
	// last_checked_at never moves backwards (the dispatch mark is later than
	// the check start).
	if _, err := tx.ExecContext(ctx,
		`UPDATE monitors SET status = ?, consecutive_fails = ?, updated_at = ?,
			last_checked_at = CASE WHEN last_checked_at IS NULL OR last_checked_at < ? THEN ? ELSE last_checked_at END
		WHERE id = ?`,
		upd.Status, upd.ConsecutiveFails, now, checkedAt, checkedAt, monitorID,
	); err != nil {
		return cur, upd, notCommitted(fmt.Errorf("update monitor: %w", err))
	}

	if err := commitCheckResult(tx); err != nil {
		return cur, upd, fmt.Errorf("commit: %w", err)
	}
	return cur, upd, nil
}

// ---------------------------------------------------------------------------
// SSL
// ---------------------------------------------------------------------------

func (s *SQLiteStore) UpdateSSLExpiry(ctx context.Context, monitorID int64, expiryAt time.Time) error {
	now := time.Now().UTC().Format(timeFormat)
	_, err := s.db.ExecContext(ctx,
		"UPDATE monitors SET ssl_expiry_at = ?, updated_at = ? WHERE id = ?",
		expiryAt.UTC().Format(timeFormat), now, monitorID,
	)
	return err
}

// ---------------------------------------------------------------------------
// Status Pages
// ---------------------------------------------------------------------------

func (s *SQLiteStore) CreateStatusPage(ctx context.Context, sp *model.StatusPage) (*model.StatusPage, error) {
	tokenBytes := make([]byte, 16)
	if _, err := rand.Read(tokenBytes); err != nil {
		return nil, fmt.Errorf("generate token: %w", err)
	}
	token := hex.EncodeToString(tokenBytes)

	now := time.Now().UTC().Format(timeFormat)
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO status_pages (user_id, name, slug, token, description, password_hash, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		sp.UserID, sp.Name, token, token, sp.Description, sp.PasswordHash, now, now,
	)
	if err != nil {
		return nil, fmt.Errorf("insert status page: %w", err)
	}

	id, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}

	if err := s.replaceStatusPageMonitors(ctx, id, sp.MonitorIDs); err != nil {
		return nil, err
	}

	return s.GetStatusPage(ctx, id, sp.UserID)
}

func (s *SQLiteStore) GetStatusPage(ctx context.Context, id, userID int64) (*model.StatusPage, error) {
	var sp model.StatusPage
	var passwordHash string
	var createdAt, updatedAt string
	err := s.db.QueryRowContext(ctx,
		`SELECT id, user_id, name, token, description, password_hash, created_at, updated_at
		FROM status_pages WHERE id = ? AND user_id = ?`, id, userID,
	).Scan(&sp.ID, &sp.UserID, &sp.Name, &sp.Token, &sp.Description, &passwordHash, &createdAt, &updatedAt)
	if err != nil {
		return nil, err
	}
	sp.PasswordHash = passwordHash
	sp.HasPassword = passwordHash != ""
	sp.CreatedAt, _ = time.Parse(timeFormat, createdAt)
	sp.UpdatedAt, _ = time.Parse(timeFormat, updatedAt)

	monitorIDs, err := s.getStatusPageMonitorIDs(ctx, sp.ID)
	if err != nil {
		return nil, err
	}
	sp.MonitorIDs = monitorIDs
	return &sp, nil
}

func (s *SQLiteStore) GetStatusPageByToken(ctx context.Context, token string) (*model.StatusPage, error) {
	var sp model.StatusPage
	var passwordHash string
	var createdAt, updatedAt string
	err := s.db.QueryRowContext(ctx,
		`SELECT id, user_id, name, token, description, password_hash, created_at, updated_at
		FROM status_pages WHERE token = ?`, token,
	).Scan(&sp.ID, &sp.UserID, &sp.Name, &sp.Token, &sp.Description, &passwordHash, &createdAt, &updatedAt)
	if err != nil {
		return nil, err
	}
	sp.PasswordHash = passwordHash
	sp.HasPassword = passwordHash != ""
	sp.CreatedAt, _ = time.Parse(timeFormat, createdAt)
	sp.UpdatedAt, _ = time.Parse(timeFormat, updatedAt)

	monitorIDs, err := s.getStatusPageMonitorIDs(ctx, sp.ID)
	if err != nil {
		return nil, err
	}
	sp.MonitorIDs = monitorIDs
	return &sp, nil
}

func (s *SQLiteStore) ListStatusPages(ctx context.Context, userID int64) ([]model.StatusPage, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, user_id, name, token, description, password_hash, created_at, updated_at
		FROM status_pages WHERE user_id = ? ORDER BY id`, userID,
	)
	if err != nil {
		return nil, fmt.Errorf("list status pages: %w", err)
	}
	defer rows.Close()

	var pages []model.StatusPage
	for rows.Next() {
		var sp model.StatusPage
		var passwordHash string
		var createdAt, updatedAt string
		if err := rows.Scan(&sp.ID, &sp.UserID, &sp.Name, &sp.Token, &sp.Description, &passwordHash, &createdAt, &updatedAt); err != nil {
			return nil, err
		}
		sp.PasswordHash = passwordHash
		sp.HasPassword = passwordHash != ""
		sp.CreatedAt, _ = time.Parse(timeFormat, createdAt)
		sp.UpdatedAt, _ = time.Parse(timeFormat, updatedAt)
		pages = append(pages, sp)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close() // before the next queries, see ListMonitors
	for i := range pages {
		monitorIDs, err := s.getStatusPageMonitorIDs(ctx, pages[i].ID)
		if err != nil {
			return nil, err
		}
		pages[i].MonitorIDs = monitorIDs
	}
	return pages, nil
}

func (s *SQLiteStore) UpdateStatusPage(ctx context.Context, sp *model.StatusPage) error {
	now := time.Now().UTC().Format(timeFormat)
	_, err := s.db.ExecContext(ctx,
		`UPDATE status_pages SET name=?, description=?, password_hash=?, updated_at=?
		WHERE id=? AND user_id=?`,
		sp.Name, sp.Description, sp.PasswordHash, now, sp.ID, sp.UserID,
	)
	if err != nil {
		return fmt.Errorf("update status page: %w", err)
	}

	return s.replaceStatusPageMonitors(ctx, sp.ID, sp.MonitorIDs)
}

func (s *SQLiteStore) DeleteStatusPage(ctx context.Context, id, userID int64) error {
	res, err := s.db.ExecContext(ctx,
		"DELETE FROM status_pages WHERE id = ? AND user_id = ?", id, userID,
	)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *SQLiteStore) GetStatusPageMonitors(ctx context.Context, statusPageID int64) ([]model.Monitor, error) {
	// Prefix each column with "m." for the JOIN query.
	prefixed := "m." + strings.ReplaceAll(strings.ReplaceAll(monitorColumns, "\n", ""), "\t", "")
	prefixed = strings.ReplaceAll(prefixed, ", ", ", m.")
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+prefixed+`
		FROM monitors m
		JOIN status_page_monitors spm ON m.id = spm.monitor_id
		WHERE spm.status_page_id = ?
		ORDER BY spm.sort_order`, statusPageID,
	)
	if err != nil {
		return nil, fmt.Errorf("get status page monitors: %w", err)
	}
	defer rows.Close()

	var monitors []model.Monitor
	for rows.Next() {
		m, err := s.scanMonitorRow(rows)
		if err != nil {
			return nil, err
		}
		monitors = append(monitors, *m)
	}
	return monitors, rows.Err()
}

// VerifyAlertContactOwnership checks that all given alert contact IDs belong to the specified user.
func (s *SQLiteStore) VerifyAlertContactOwnership(ctx context.Context, userID int64, contactIDs []int64) (bool, error) {
	if len(contactIDs) == 0 {
		return true, nil
	}

	placeholders := make([]string, len(contactIDs))
	args := make([]any, 0, len(contactIDs)+1)
	args = append(args, userID)
	for i, id := range contactIDs {
		placeholders[i] = "?"
		args = append(args, id)
	}

	query := fmt.Sprintf(
		"SELECT COUNT(*) FROM alert_contacts WHERE user_id = ? AND id IN (%s)",
		strings.Join(placeholders, ","),
	)

	var count int
	if err := s.db.QueryRowContext(ctx, query, args...).Scan(&count); err != nil {
		return false, err
	}
	return count == len(contactIDs), nil
}

// VerifyMonitorOwnership checks that all given monitor IDs belong to the specified user.
// Returns false if any monitor does not exist or belongs to another user.
func (s *SQLiteStore) VerifyMonitorOwnership(ctx context.Context, userID int64, monitorIDs []int64) (bool, error) {
	if len(monitorIDs) == 0 {
		return true, nil
	}

	placeholders := make([]string, len(monitorIDs))
	args := make([]any, 0, len(monitorIDs)+1)
	args = append(args, userID)
	for i, id := range monitorIDs {
		placeholders[i] = "?"
		args = append(args, id)
	}

	query := fmt.Sprintf(
		"SELECT COUNT(*) FROM monitors WHERE user_id = ? AND id IN (%s)",
		strings.Join(placeholders, ","),
	)

	var count int
	if err := s.db.QueryRowContext(ctx, query, args...).Scan(&count); err != nil {
		return false, err
	}
	return count == len(monitorIDs), nil
}

func (s *SQLiteStore) replaceStatusPageMonitors(ctx context.Context, statusPageID int64, monitorIDs []int64) error {
	if _, err := s.db.ExecContext(ctx,
		"DELETE FROM status_page_monitors WHERE status_page_id = ?", statusPageID,
	); err != nil {
		return fmt.Errorf("delete status page monitors: %w", err)
	}

	for i, mid := range monitorIDs {
		if _, err := s.db.ExecContext(ctx,
			"INSERT INTO status_page_monitors (status_page_id, monitor_id, sort_order) VALUES (?, ?, ?)",
			statusPageID, mid, i,
		); err != nil {
			return fmt.Errorf("insert status page monitor: %w", err)
		}
	}
	return nil
}

func (s *SQLiteStore) getStatusPageMonitorIDs(ctx context.Context, statusPageID int64) ([]int64, error) {
	rows, err := s.db.QueryContext(ctx,
		"SELECT monitor_id FROM status_page_monitors WHERE status_page_id = ? ORDER BY sort_order",
		statusPageID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// ---------------------------------------------------------------------------
// Check Results
// ---------------------------------------------------------------------------

func (s *SQLiteStore) InsertCheckResult(ctx context.Context, cr *model.CheckResult) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO check_results (monitor_id, status, latency_ms, status_code, message, region, checked_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		cr.MonitorID, cr.Status, cr.LatencyMs, cr.StatusCode, cr.Message, cr.Region,
		cr.CheckedAt.UTC().Format(timeFormat),
	)
	return err
}

func (s *SQLiteStore) ListCheckResults(ctx context.Context, monitorID, userID int64, day *time.Time, limit, offset int) ([]model.CheckResult, int, error) {
	// Verify ownership.
	var ownerID int64
	err := s.db.QueryRowContext(ctx, "SELECT user_id FROM monitors WHERE id = ?", monitorID).Scan(&ownerID)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && ownerID != userID) {
		return nil, 0, ErrMonitorNotFound
	}
	if err != nil {
		return nil, 0, err
	}

	// A day is a text range on checked_at ('YYYY-MM-DD' <= checked_at <
	// next 'YYYY-MM-DD'): every value starting with the day sorts inside it,
	// whatever follows (fractional seconds, another separator), so it selects
	// what substr(checked_at,1,10) = day selects (the daily_uptime day) while
	// staying a range on the (monitor_id, checked_at) index.
	where, args := "monitor_id = ?", []any{monitorID}
	if day != nil {
		d := day.UTC()
		next := time.Date(d.Year(), d.Month(), d.Day()+1, 0, 0, 0, 0, time.UTC).Format(DayFormat)
		if d.Year() == 9999 && d.Month() == 12 && d.Day() == 31 {
			next = "9999-12-32" // "10000-01-01" would sort before the day
		}
		where += " AND checked_at >= ? AND checked_at < ?"
		args = append(args, d.Format(DayFormat), next)
	}

	var total int
	err = s.db.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM check_results WHERE "+where, args...,
	).Scan(&total)
	if err != nil {
		return nil, 0, err
	}

	rows, err := s.db.QueryContext(ctx,
		`SELECT id, monitor_id, status, latency_ms, status_code, message, region, checked_at
		FROM check_results WHERE `+where+`
		ORDER BY checked_at DESC LIMIT ? OFFSET ?`,
		append(args, limit, offset)...,
	)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var results []model.CheckResult
	for rows.Next() {
		var cr model.CheckResult
		var checkedAt string
		if err := rows.Scan(&cr.ID, &cr.MonitorID, &cr.Status, &cr.LatencyMs,
			&cr.StatusCode, &cr.Message, &cr.Region, &checkedAt); err != nil {
			return nil, 0, err
		}
		cr.CheckedAt, _ = time.Parse(timeFormat, checkedAt)
		results = append(results, cr)
	}
	return results, total, rows.Err()
}

func (s *SQLiteStore) GetUptimePercentage(ctx context.Context, monitorID, userID int64, hours int) (float64, error) {
	// Verify ownership.
	var ownerID int64
	err := s.db.QueryRowContext(ctx, "SELECT user_id FROM monitors WHERE id = ?", monitorID).Scan(&ownerID)
	if err != nil {
		return 0, fmt.Errorf("monitor not found: %w", err)
	}
	if ownerID != userID {
		return 0, fmt.Errorf("monitor not found")
	}

	total, up, err := s.uptimeCounts(ctx, monitorID, hours, time.Now())
	if err != nil {
		return 0, err
	}

	if total == 0 {
		return 100.0, nil
	}
	return float64(up) / float64(total) * 100.0, nil
}

// uptimeCounts returns the number of check results of the monitor, and of
// 'up' ones, with checked_at >= now - hours (whole seconds, UTC, as stored),
// without reading every raw row of the window: raw rows only for the window's
// first UTC day (from the window start to the next midnight), the rollup for
// every later day (no upper bound, like the raw query: rows dated in the
// future count). One statement, so both parts come from one snapshot.
//
// Exact as long as no raw row after the window start was ever pruned (for
// example when the window is shorter than the shortest RETENTION_DAYS used
// since the upgrade): a later day is then untouched by the pruner and its
// rollup row equals its raw rows. Raising RETENTION_DAYS or disabling pruning
// does not bring pruned rows back, so a window that starts inside the new
// retention can still reach days pruned under an older, shorter one. Where
// rows were pruned, the later days keep the counts the rollup has (as the
// daily timeline), while the first day counts only the raw rows left. Callers pass hours <=
// 24*DailyUptimeMinKeepDays, so no later day was deleted by PruneDailyUptime.
// The first day's raw rows are selected by checked_at range plus their day
// prefix, and the rollup by day > first day, so the two parts split the raw
// query's rows exactly whatever the stored strings look like.
//
// hours < 0 counts nothing, as the raw query did (its modifier was invalid).
func (s *SQLiteStore) uptimeCounts(ctx context.Context, monitorID int64, hours int, now time.Time) (total, up int, err error) {
	if hours < 0 {
		return 0, 0, nil
	}
	now = now.UTC()
	start := now.AddDate(0, 0, -(hours / 24)).Add(-time.Duration(hours%24) * time.Hour)
	firstDay := start.Format(DayFormat)
	nextDay := time.Date(start.Year(), start.Month(), start.Day()+1, 0, 0, 0, 0, time.UTC).Format(DayFormat)
	err = s.db.QueryRowContext(ctx,
		`SELECT COALESCE(SUM(t), 0), COALESCE(SUM(u), 0) FROM (
			SELECT COUNT(*) AS t, SUM(status = 'up') AS u FROM check_results
			WHERE monitor_id = ? AND checked_at >= ? AND checked_at < ?
				AND substr(checked_at, 1, 10) = ?
			UNION ALL
			SELECT SUM(total_checks), SUM(up_checks) FROM daily_uptime
			WHERE monitor_id = ? AND day > ?
		)`,
		monitorID, start.Format(timeFormat), nextDay, firstDay,
		monitorID, firstDay,
	).Scan(&total, &up)
	return total, up, err
}

// ---------------------------------------------------------------------------
// Alert Contacts
// ---------------------------------------------------------------------------

func (s *SQLiteStore) CreateAlertContact(ctx context.Context, ac *model.AlertContact, verifyToken string, maxUnverified int) (*model.AlertContact, error) {
	return s.createAlertContact(ctx, ac, verifyToken, maxUnverified, -1)
}

// CreateAlertContactWithinLimit is CreateAlertContact also refused, with
// ErrPlanLimit, when the user already has maxContacts contacts (maxContacts
// < 0: no limit), checked by the insert itself like the unverified cap.
func (s *SQLiteStore) CreateAlertContactWithinLimit(ctx context.Context, ac *model.AlertContact, verifyToken string, maxUnverified, maxContacts int) (*model.AlertContact, error) {
	return s.createAlertContact(ctx, ac, verifyToken, maxUnverified, maxContacts)
}

func (s *SQLiteStore) createAlertContact(ctx context.Context, ac *model.AlertContact, verifyToken string, maxUnverified, maxContacts int) (*model.AlertContact, error) {
	now := time.Now().UTC().Format(timeFormat)
	verified := 1
	verifyAddress := ""
	capLimit := 0 // no cap
	if ac.Type == "email" && verifyToken != "" {
		verified = 0
		verifyAddress = ac.Value
		capLimit = maxUnverified
	} else {
		verifyToken = ""
	}
	// The cap is checked by the insert itself: a writing statement takes
	// SQLite's write lock before it reads, so concurrent creations are
	// serialised and cannot exceed it. The insert runs in a transaction so
	// that, when it inserts nothing, the count telling which cap refused it
	// is read under the same write lock (no concurrent delete in between).
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx,
		`INSERT INTO alert_contacts (user_id, type, value, name, verified, verify_token, verify_address, created_at)
		SELECT ?, ?, ?, ?, ?, ?, ?, ?
		WHERE (? <= 0 OR (SELECT COUNT(*) FROM alert_contacts WHERE user_id = ? AND type = 'email' AND verified = 0) < ?)
			AND (? < 0 OR (SELECT COUNT(*) FROM alert_contacts WHERE user_id = ?) < ?)`,
		ac.UserID, ac.Type, ac.Value, ac.Name, verified, verifyToken, verifyAddress, now,
		capLimit, ac.UserID, capLimit,
		maxContacts, ac.UserID, maxContacts,
	)
	if err != nil {
		return nil, fmt.Errorf("insert alert contact: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return nil, err
	} else if n == 0 {
		if maxContacts >= 0 {
			var count int
			if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM alert_contacts WHERE user_id = ?", ac.UserID).Scan(&count); err != nil {
				return nil, err
			}
			if count >= maxContacts {
				return nil, ErrPlanLimit
			}
		}
		return nil, ErrTooManyUnverified
	}

	id, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("insert alert contact: %w", err)
	}

	ac.ID = id
	ac.Verified = verified == 1
	ac.CreatedAt, _ = time.Parse(timeFormat, now)
	return ac, nil
}

// VerifyAlertContact marks an alert contact as verified by token. The token
// verifies only the address it was issued for (verify_address): if the
// contact's address changed since, nothing happens. Tokens stored before
// verify_address existed have it empty and verify nothing (the user resends).
func (s *SQLiteStore) VerifyAlertContact(ctx context.Context, token string) error {
	if token == "" {
		return sql.ErrNoRows
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE alert_contacts SET verified = 1, verify_token = '', verify_address = ''
		WHERE verify_token = ? AND verified = 0 AND type = 'email'
			AND verify_address != '' AND value = verify_address`,
		token,
	)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// ResendVerification sets a new verify token for an unverified email contact,
// bound to its current address, and returns that address. One statement, so
// the address returned (and mailed) is the one the token was stored for even
// if the address is changed concurrently.
func (s *SQLiteStore) ResendVerification(ctx context.Context, id, userID int64, token string) (string, error) {
	if token == "" {
		return "", errors.New("empty verification token")
	}
	var email string
	err := s.db.QueryRowContext(ctx,
		`UPDATE alert_contacts SET verify_token = ?, verify_address = value
		WHERE id = ? AND user_id = ? AND type = 'email' AND verified = 0
		RETURNING value`,
		token, id, userID,
	).Scan(&email)
	if err != nil {
		return "", err
	}
	return email, nil
}

func (s *SQLiteStore) ListAlertContacts(ctx context.Context, userID int64) ([]model.AlertContact, error) {
	rows, err := s.db.QueryContext(ctx,
		"SELECT id, user_id, type, value, name, verified, created_at FROM alert_contacts WHERE user_id = ? ORDER BY id",
		userID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var contacts []model.AlertContact
	for rows.Next() {
		var ac model.AlertContact
		var verified int
		var createdAt string
		if err := rows.Scan(&ac.ID, &ac.UserID, &ac.Type, &ac.Value, &ac.Name, &verified, &createdAt); err != nil {
			return nil, err
		}
		ac.Verified = verified == 1
		ac.CreatedAt, _ = time.Parse(timeFormat, createdAt)
		contacts = append(contacts, ac)
	}
	return contacts, rows.Err()
}

func (s *SQLiteStore) GetAlertContact(ctx context.Context, id, userID int64) (*model.AlertContact, error) {
	var ac model.AlertContact
	var verified int
	var createdAt string
	err := s.db.QueryRowContext(ctx,
		"SELECT id, user_id, type, value, name, verified, created_at FROM alert_contacts WHERE id = ? AND user_id = ?",
		id, userID,
	).Scan(&ac.ID, &ac.UserID, &ac.Type, &ac.Value, &ac.Name, &verified, &createdAt)
	if err != nil {
		return nil, err
	}
	ac.Verified = verified == 1
	ac.CreatedAt, _ = time.Parse(timeFormat, createdAt)
	return &ac, nil
}

func (s *SQLiteStore) UpdateAlertContact(ctx context.Context, ac *model.AlertContact, verified int, verifyToken string, maxUnverified int) error {
	var res sql.Result
	var err error
	switch {
	case ac.Type == "email" && verifyToken != "":
		// New pending token, bound to the new address, under the cap on
		// unverified email contacts (not counting this one), checked by the
		// update itself.
		res, err = s.db.ExecContext(ctx,
			`UPDATE alert_contacts SET type = ?, value = ?, name = ?, verified = 0, verify_token = ?, verify_address = ?
			WHERE id = ? AND user_id = ?
				AND (? <= 0 OR (SELECT COUNT(*) FROM alert_contacts
					WHERE user_id = ? AND type = 'email' AND verified = 0 AND id != ?) < ?)`,
			ac.Type, ac.Value, ac.Name, verifyToken, ac.Value, ac.ID, ac.UserID,
			maxUnverified, ac.UserID, ac.ID, maxUnverified,
		)
	case verified == 1:
		res, err = s.db.ExecContext(ctx,
			"UPDATE alert_contacts SET type = ?, value = ?, name = ?, verified = 1, verify_token = '', verify_address = '' WHERE id = ? AND user_id = ?",
			ac.Type, ac.Value, ac.Name, ac.ID, ac.UserID,
		)
	default:
		// Still unverified, no new token (e.g. a rename): the pending token
		// is kept, and still verifies only the address it was issued for. A
		// verification that happened since the caller read the row is kept
		// if the address is unchanged.
		res, err = s.db.ExecContext(ctx,
			`UPDATE alert_contacts SET type = ?, value = ?, name = ?,
				verified = CASE WHEN verified = 1 AND type = ? AND value = ? THEN 1 ELSE 0 END
			WHERE id = ? AND user_id = ?`,
			ac.Type, ac.Value, ac.Name, ac.Type, ac.Value, ac.ID, ac.UserID,
		)
	}
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		if verifyToken != "" {
			var one int
			if s.db.QueryRowContext(ctx, "SELECT 1 FROM alert_contacts WHERE id = ? AND user_id = ?", ac.ID, ac.UserID).Scan(&one) == nil {
				return ErrTooManyUnverified
			}
		}
		return sql.ErrNoRows
	}
	return nil
}

func (s *SQLiteStore) DeleteAlertContact(ctx context.Context, id, userID int64) error {
	res, err := s.db.ExecContext(ctx,
		"DELETE FROM alert_contacts WHERE id = ? AND user_id = ?", id, userID,
	)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *SQLiteStore) GetAlertContactsForMonitor(ctx context.Context, monitorID int64) ([]model.AlertContact, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT ac.id, ac.user_id, ac.type, ac.value, ac.name, ac.verified, ac.created_at
		FROM alert_contacts ac
		JOIN monitor_alert_contacts mac ON ac.id = mac.alert_contact_id
		WHERE mac.monitor_id = ?`, monitorID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var contacts []model.AlertContact
	for rows.Next() {
		var ac model.AlertContact
		var verified int
		var createdAt string
		if err := rows.Scan(&ac.ID, &ac.UserID, &ac.Type, &ac.Value, &ac.Name, &verified, &createdAt); err != nil {
			return nil, err
		}
		ac.Verified = verified == 1
		ac.CreatedAt, _ = time.Parse(timeFormat, createdAt)
		contacts = append(contacts, ac)
	}
	return contacts, rows.Err()
}

// ---------------------------------------------------------------------------
// Alert Log
// ---------------------------------------------------------------------------

// PruneCheckResults deletes check results older than the given number of
// days, in short batches (see pruneOlderThan). Returns the number of deleted
// rows, also when it stops early on an error or a canceled ctx. retentionDays
// below 1 is refused with an error (0 would delete everything; the config
// treats it as "pruning disabled" and does not call this).
func (s *SQLiteStore) PruneCheckResults(ctx context.Context, retentionDays int) (int64, error) {
	if retentionDays < 1 {
		return 0, fmt.Errorf("prune check results: retention of %d days refused (must be at least 1)", retentionDays)
	}
	n, err := s.pruneOlderThan(ctx, "check_results", "checked_at", retentionCutoff(retentionDays))
	if err != nil {
		return n, fmt.Errorf("prune check results: %w", err)
	}
	return n, nil
}

// PruneAlertLogs deletes alert logs older than the given number of days, in
// short batches (see pruneOlderThan). Returns the number of deleted rows,
// also when it stops early on an error or a canceled ctx.
func (s *SQLiteStore) PruneAlertLogs(ctx context.Context, retentionDays int) (int64, error) {
	if retentionDays < 1 {
		return 0, fmt.Errorf("prune alert logs: retention of %d days refused (must be at least 1)", retentionDays)
	}
	n, err := s.pruneOlderThan(ctx, "alert_log", "sent_at", retentionCutoff(retentionDays))
	if err != nil {
		return n, fmt.Errorf("prune alert logs: %w", err)
	}
	return n, nil
}

// retentionCutoff is the timestamp before which rows are pruned: now minus
// retentionDays whole days (the same instant as SQLite's
// strftime(..., 'now', '-N days')), in the stored text format.
func retentionCutoff(retentionDays int) string {
	return time.Now().UTC().AddDate(0, 0, -retentionDays).Format(timeFormat)
}

// Pruning batch defaults (see pruneOlderThan). Measured on 8.6M check
// results with 100 writes/s (README, "Database: retention and durability"):
// a window of 2000 ids holds the write lock for 15-30 ms on a laptop SSD; a
// 2.2M row backlog takes ~37 s and writers waited at most ~350 ms (p99
// ~70 ms). Windows of 1000 or a 100 ms pause cut the worst wait to ~110-190
// ms but made the backlog 2-4 times slower.
const (
	defaultPruneWindow   = 2000
	defaultPruneMinPause = 20 * time.Millisecond
	pruneBusyRetries     = 5
	pruneBusyBackoff     = time.Second
)

// pruneOlderThan deletes the rows of table whose timeCol is before cutoff
// without holding SQLite's write lock for long, so concurrent writers (check
// results, heartbeats, API) keep going while a large backlog is deleted.
//
// A single DELETE ... WHERE timeCol < cutoff scans the whole table (no index
// starts with the time column) inside one write transaction: seconds on a
// large table, longer than busy_timeout, so concurrent inserts failed.
// Instead:
//
//  1. Upper bound, read-only (no write lock): for every monitor_id present in
//     the table (walked with MIN(monitor_id) > ?, one index seek each), the
//     highest id among its rows older than cutoff, through the index that
//     starts with monitor_id ((monitor_id, checked_at) for check_results).
//     Every row to delete has id <= hi.
//  2. Delete in id windows: DELETE ... WHERE id BETWEEN lo AND lo+window-1
//     AND timeCol < cutoff, each its own short transaction. Ids are
//     AUTOINCREMENT and rows are inserted roughly in time order, so old rows
//     are at the low end of the table and a window touches few, contiguous
//     pages. The timeCol test keeps the retention semantics exact: a
//     newer row inside a window is kept. Each window starts at the next old
//     row, found by a read-only probe, so id ranges without old rows (empty,
//     or holding only rows inside retention below a stray old row with a
//     high id) cost no write transaction.
//  3. Between windows, pause at least as long as the window held the lock
//     (and at least pruneMinPause): SQLite's busy handler polls with growing
//     sleeps, so without a pause a waiting writer can keep missing the short
//     gaps between batches.
//
// ctx is checked before each window, ends the pause at once and the wait for
// a pooled connection; a window already started runs to completion (at most
// busy_timeout waiting for the write lock plus the window itself), so the
// count returned is exact. There
// is no saved position: a later run starts again from the lowest remaining
// id and only redoes the read-only step 1. A window that fails with
// SQLITE_BUSY (writers held the lock for all of busy_timeout) is retried
// after a backoff, pruneBusyRetries times in a row at most.
func (s *SQLiteStore) pruneOlderThan(ctx context.Context, table, timeCol, cutoff string) (int64, error) {
	window := s.pruneWindow
	if window <= 0 {
		window = defaultPruneWindow
	}
	minPause := s.pruneMinPause
	if minPause <= 0 {
		minPause = defaultPruneMinPause
	}

	// 1. Upper bound.
	hi := int64(-1)
	for cur := int64(math.MinInt64); ; {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		var next sql.NullInt64
		if err := s.db.QueryRowContext(ctx,
			"SELECT MIN(monitor_id) FROM "+table+" WHERE monitor_id > ?", cur,
		).Scan(&next); err != nil {
			return 0, err
		}
		if !next.Valid {
			break
		}
		cur = next.Int64
		var maxID sql.NullInt64
		if err := s.db.QueryRowContext(ctx,
			"SELECT MAX(id) FROM "+table+" WHERE monitor_id = ? AND "+timeCol+" < ?", cur, cutoff,
		).Scan(&maxID); err != nil {
			return 0, err
		}
		if maxID.Valid && maxID.Int64 > hi {
			hi = maxID.Int64
		}
	}
	if hi < 0 {
		return 0, nil
	}

	// 2-3. Delete in id windows.
	var total int64
	busyRetries := 0
	lo := int64(math.MinInt64)
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		// Next old row from lo, read-only (no write lock): rows inside
		// retention are skipped without a write transaction each, so a stray
		// old row with a high id (e.g. after the clock stepped backwards)
		// costs one rowid scan, not one window per 2000 ids up to it. The
		// scan stops at hi even if the row there was deleted meanwhile
		// (e.g. its monitor was deleted): no row above hi is old.
		var next sql.NullInt64
		if err := s.db.QueryRowContext(ctx,
			"SELECT MIN(id) FROM "+table+" WHERE id >= ? AND id <= ? AND "+timeCol+" < ?", lo, hi, cutoff,
		).Scan(&next); err != nil {
			return total, err
		}
		if !next.Valid || next.Int64 > hi {
			return total, nil
		}
		lo = next.Int64
		end := hi
		if lo <= hi-int64(window) {
			end = lo + int64(window) - 1
		}
		n, held, err := s.deleteWindow(ctx, table, timeCol, cutoff, lo, end)
		if err != nil {
			if busyRetries < pruneBusyRetries && isTransientTxError(err) {
				busyRetries++
				if err := sleepCtx(ctx, pruneBusyBackoff); err != nil {
					return total, err
				}
				continue
			}
			return total, err
		}
		busyRetries = 0
		total += n
		if s.pruneAfterBatch != nil {
			s.pruneAfterBatch(n)
		}
		if end >= hi {
			return total, nil
		}
		lo = end + 1
		if err := sleepCtx(ctx, max(held, minPause)); err != nil {
			return total, err
		}
	}
}

// deleteWindow deletes the rows of one id window older than cutoff and
// reports how many and how long the statement took. Waiting for a pooled
// connection follows ctx (an exhausted pool must not block shutdown); once it
// has one, the statement runs to completion even if ctx is canceled
// meanwhile (one window is short): an interrupted statement is rolled back,
// but the driver may also report ctx's error for a statement that did
// commit, and the count would be wrong. Its own wait for the write lock is
// bounded by busy_timeout.
func (s *SQLiteStore) deleteWindow(ctx context.Context, table, timeCol, cutoff string, lo, end int64) (int64, time.Duration, error) {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return 0, 0, err
	}
	defer conn.Close()
	start := time.Now()
	res, err := conn.ExecContext(context.WithoutCancel(ctx),
		"DELETE FROM "+table+" WHERE id BETWEEN ? AND ? AND "+timeCol+" < ?", lo, end, cutoff)
	held := time.Since(start)
	if err != nil {
		return 0, held, err
	}
	n, _ := res.RowsAffected()
	return n, held, nil
}

// sleepCtx waits for d or until ctx is done, whichever comes first.
func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// InsertAlertLog records the outcome of one alert delivery. An empty
// al.Status is stored as model.AlertStatusUnknown.
func (s *SQLiteStore) InsertAlertLog(ctx context.Context, al *model.AlertLog) error {
	status := al.Status
	if status == "" {
		status = model.AlertStatusUnknown
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO alert_log (monitor_id, alert_contact_id, type, message, sent_at, status, detail, channel)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		al.MonitorID, al.AlertContactID, al.Type, al.Message,
		al.SentAt.UTC().Format(timeFormat), status, al.Detail, al.Channel,
	)
	return err
}

// ---------------------------------------------------------------------------
// Waitlist
// ---------------------------------------------------------------------------

func (s *SQLiteStore) AddToWaitlist(ctx context.Context, email string) error {
	_, err := s.db.ExecContext(ctx,
		"INSERT OR IGNORE INTO waitlist (email) VALUES (?)", email,
	)
	return err
}

// ---------------------------------------------------------------------------
// Daily Uptime
// ---------------------------------------------------------------------------

// Daily uptime is read from the daily_uptime rollup (migration 008): one row
// per monitor and UTC day ('YYYY-MM-DD', the first 10 characters of
// checked_at) with the number of checks and of 'up' checks. A trigger on
// check_results adds every inserted result to its day in the same statement,
// so today's row is always current and the rollup equals the aggregation of
// the raw rows for every day the pruner has not touched.
// ResetMonitorHistory deletes the monitor's rows, deleting a monitor
// cascades, and PruneCheckResults leaves the rollup alone: a pruned day keeps
// the counts its raw rows had (PruneDailyUptime deletes rollup rows past
// max(RETENTION_DAYS, DailyUptimeMinKeepDays)).

// DayFormat is a UTC day as daily_uptime stores it (YYYY-MM-DD).
const DayFormat = "2006-01-02"

// dayCounts are the counts of one rollup row.
type dayCounts struct{ total, up int }

// dailyWindow returns the first and last day (UTC) of a timeline of days
// days ending today. With days < 1 the first day is after the last.
func dailyWindow(now time.Time, days int) (first, last string) {
	return now.AddDate(0, 0, -days+1).Format(DayFormat), now.Format(DayFormat)
}

// fillDaily builds the timeline of days days ending today from the counts by
// day: one entry per day, the oldest first; a day without checks is 100%
// with total_checks 0 (as before the rollup existed). nil when days < 1.
func fillDaily(now time.Time, days int, byDay map[string]dayCounts) []model.DailyUptime {
	start := now.AddDate(0, 0, -days+1)
	var result []model.DailyUptime
	for d := start; !d.After(now); d = d.AddDate(0, 0, 1) {
		date := d.Format(DayFormat)
		c := byDay[date]
		pct := 100.0
		if c.total > 0 {
			pct = float64(c.up) / float64(c.total) * 100.0
		}
		result = append(result, model.DailyUptime{Date: date, Percentage: pct, TotalChecks: c.total})
	}
	return result
}

// GetDailyUptime returns the monitor's timeline of days days ending today
// (UTC), from the rollup: at most days rows, one primary key range.
func (s *SQLiteStore) GetDailyUptime(ctx context.Context, monitorID int64, days int) ([]model.DailyUptime, error) {
	now := time.Now().UTC()
	first, last := dailyWindow(now, days)
	rows, err := s.db.QueryContext(ctx,
		`SELECT day, total_checks, up_checks FROM daily_uptime
		WHERE monitor_id = ? AND day >= ? AND day <= ?`,
		monitorID, first, last,
	)
	if err != nil {
		return nil, fmt.Errorf("get daily uptime: %w", err)
	}
	defer rows.Close()

	byDay := make(map[string]dayCounts)
	for rows.Next() {
		var day string
		var c dayCounts
		if err := rows.Scan(&day, &c.total, &c.up); err != nil {
			return nil, err
		}
		byDay[day] = c
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return fillDaily(now, days, byDay), nil
}

// GetDailyUptimeForUser returns the timelines of the user's monitors (all
// of them when monitorIDs is nil, otherwise those listed), ordered by
// monitor id, in one query: the user's monitors (idx_monitors_user_id), each
// joined with at most days rollup rows. A listed monitor that does not exist
// or is another user's gives ErrMonitorNotFound. With maxEntries > 0, an
// answer of more than maxEntries day entries (monitors x days) gives
// ErrTooManyDailyEntries: for listed monitors before any query, for all
// monitors as soon as the rows read reach one monitor too many, so the rows
// read and the entries built stay within the bound.
func (s *SQLiteStore) GetDailyUptimeForUser(ctx context.Context, userID int64, monitorIDs []int64, days, maxEntries int) ([]MonitorDailyUptime, error) {
	tooMany := func(monitors int) bool {
		return maxEntries > 0 && days > 0 && monitors > maxEntries/days
	}
	now := time.Now().UTC()
	first, last := dailyWindow(now, days)

	query := `SELECT m.id, d.day, d.total_checks, d.up_checks
		FROM monitors m
		LEFT JOIN daily_uptime d ON d.monitor_id = m.id AND d.day >= ? AND d.day <= ?
		WHERE m.user_id = ?`
	args := []any{first, last, userID}
	want := map[int64]bool{}
	if monitorIDs != nil {
		if len(monitorIDs) == 0 {
			return []MonitorDailyUptime{}, nil
		}
		for _, id := range monitorIDs {
			want[id] = true
		}
		if tooMany(len(want)) {
			return nil, ErrTooManyDailyEntries
		}
		query += " AND m.id IN (" + strings.TrimSuffix(strings.Repeat("?,", len(want)), ",") + ")"
		for id := range want {
			args = append(args, id)
		}
	}
	// Rows come in (monitor, day) order straight from idx_monitors_user_id
	// and the rollup's primary key (no sort), so each monitor's timeline is
	// filled in place as its rows arrive.
	query += " ORDER BY m.id, d.day"

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("get daily uptime for user: %w", err)
	}
	defer rows.Close()

	// Every timeline starts as a copy of the empty one (the date strings are
	// shared); a rollup row overwrites its day.
	empty := fillDaily(now, days, nil)
	dayIndex := make(map[string]int, len(empty))
	for i, d := range empty {
		dayIndex[d.Date] = i
	}
	out := []MonitorDailyUptime{}
	for rows.Next() {
		var id int64
		var day sql.NullString
		var total, up sql.NullInt64
		if err := rows.Scan(&id, &day, &total, &up); err != nil {
			return nil, err
		}
		if len(out) == 0 || out[len(out)-1].MonitorID != id {
			if tooMany(len(out) + 1) {
				return nil, ErrTooManyDailyEntries
			}
			out = append(out, MonitorDailyUptime{MonitorID: id, Daily: slices.Clone(empty)})
		}
		if !day.Valid {
			continue
		}
		if i, ok := dayIndex[day.String]; ok && total.Int64 > 0 {
			out[len(out)-1].Daily[i].TotalChecks = int(total.Int64)
			out[len(out)-1].Daily[i].Percentage = float64(up.Int64) / float64(total.Int64) * 100.0
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if monitorIDs != nil && len(out) != len(want) {
		return nil, ErrMonitorNotFound
	}
	return out, nil
}

// PruneDailyUptime deletes rollup rows of days before
// max(retentionDays, DailyUptimeMinKeepDays) days ago, so every day that
// still has raw check results keeps its row. The rollup is small (one row
// per monitor and day); the monitors with old rows are listed first
// (read-only), then deleted one monitor (a primary key range) per statement.
// Returns the number of rows deleted, also when it stops early; retention
// below 1 is refused, as for the other prune methods.
func (s *SQLiteStore) PruneDailyUptime(ctx context.Context, retentionDays int) (int64, error) {
	if retentionDays < 1 {
		return 0, fmt.Errorf("prune daily uptime: retention of %d days refused (must be at least 1)", retentionDays)
	}
	cutoff := time.Now().UTC().AddDate(0, 0, -max(retentionDays, DailyUptimeMinKeepDays)).Format(DayFormat)

	rows, err := s.db.QueryContext(ctx, "SELECT DISTINCT monitor_id FROM daily_uptime WHERE day < ?", cutoff)
	if err != nil {
		return 0, fmt.Errorf("prune daily uptime: %w", err)
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, fmt.Errorf("prune daily uptime: %w", err)
		}
		ids = append(ids, id)
	}
	err = rows.Err()
	rows.Close() // before the deletes: never hold a cursor while asking for a connection
	if err != nil {
		return 0, fmt.Errorf("prune daily uptime: %w", err)
	}

	var total int64
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		res, err := s.db.ExecContext(ctx, "DELETE FROM daily_uptime WHERE monitor_id = ? AND day < ?", id, cutoff)
		if err != nil {
			return total, fmt.Errorf("prune daily uptime: %w", err)
		}
		n, _ := res.RowsAffected()
		total += n
	}
	return total, nil
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// ---------------------------------------------------------------------------
// API Keys
// ---------------------------------------------------------------------------

// CreateAPIKey stores a new API key (hashed). Returns the created APIKey.
func (s *SQLiteStore) CreateAPIKey(ctx context.Context, userID int64, name, prefix, keyHash string) (*model.APIKey, error) {
	now := time.Now().UTC().Format(timeFormat)
	res, err := s.db.ExecContext(ctx,
		"INSERT INTO api_keys (user_id, name, prefix, key_hash, created_at) VALUES (?, ?, ?, ?, ?)",
		userID, name, prefix, keyHash, now,
	)
	if err != nil {
		return nil, fmt.Errorf("insert api key: %w", err)
	}

	id, err := res.LastInsertId()
	if err != nil {
		return nil, fmt.Errorf("get last insert id: %w", err)
	}

	createdAt, _ := time.Parse(timeFormat, now)
	return &model.APIKey{
		ID:        id,
		UserID:    userID,
		Name:      name,
		Prefix:    prefix,
		CreatedAt: createdAt,
	}, nil
}

// ListAPIKeys returns all API keys for a user (no raw keys or hashes).
func (s *SQLiteStore) ListAPIKeys(ctx context.Context, userID int64) ([]model.APIKey, error) {
	rows, err := s.db.QueryContext(ctx,
		"SELECT id, user_id, name, prefix, last_used_at, created_at FROM api_keys WHERE user_id = ? ORDER BY created_at DESC",
		userID,
	)
	if err != nil {
		return nil, fmt.Errorf("list api keys: %w", err)
	}
	defer rows.Close()

	var keys []model.APIKey
	for rows.Next() {
		var k model.APIKey
		var lastUsed, created string
		var lastUsedPtr *string
		if err := rows.Scan(&k.ID, &k.UserID, &k.Name, &k.Prefix, &lastUsedPtr, &created); err != nil {
			return nil, fmt.Errorf("scan api key: %w", err)
		}
		k.CreatedAt, _ = time.Parse(timeFormat, created)
		if lastUsedPtr != nil {
			lastUsed = *lastUsedPtr
			t, _ := time.Parse(timeFormat, lastUsed)
			k.LastUsedAt = &t
		}
		keys = append(keys, k)
	}
	return keys, rows.Err()
}

// DeleteAPIKey deletes an API key by ID for a user.
func (s *SQLiteStore) DeleteAPIKey(ctx context.Context, id, userID int64) error {
	res, err := s.db.ExecContext(ctx,
		"DELETE FROM api_keys WHERE id = ? AND user_id = ?",
		id, userID,
	)
	if err != nil {
		return fmt.Errorf("delete api key: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// GetUserIDByAPIKey looks up a user by API key. It extracts the prefix,
// queries candidate rows, compares SHA-256 hashes, updates last_used_at
// on match, and returns the user ID.
func (s *SQLiteStore) GetUserIDByAPIKey(ctx context.Context, key string) (int64, error) {
	if len(key) < 8 {
		return 0, fmt.Errorf("invalid api key")
	}

	prefix := key[:8]
	hash := sha256.Sum256([]byte(key))
	keyHash := hex.EncodeToString(hash[:])

	type candidate struct {
		id, userID int64
		hash       string
	}
	rows, err := s.db.QueryContext(ctx,
		"SELECT id, user_id, key_hash FROM api_keys WHERE prefix = ?",
		prefix,
	)
	if err != nil {
		return 0, fmt.Errorf("query api keys: %w", err)
	}
	var candidates []candidate
	for rows.Next() {
		var c candidate
		if err := rows.Scan(&c.id, &c.userID, &c.hash); err != nil {
			rows.Close()
			return 0, fmt.Errorf("scan api key: %w", err)
		}
		candidates = append(candidates, c)
	}
	// Close the cursor before the UPDATE: holding its connection while
	// waiting for another one deadlocks a bounded pool under concurrent
	// requests (see NewSQLiteWithOptions). As before, an iteration error
	// after the matching row does not reject the key (nor is it reported
	// when no row matched).
	rows.Close()

	for _, c := range candidates {
		if c.hash == keyHash {
			now := time.Now().UTC().Format(timeFormat)
			_, _ = s.db.ExecContext(ctx,
				"UPDATE api_keys SET last_used_at = ? WHERE id = ?",
				now, c.id,
			)
			return c.userID, nil
		}
	}

	return 0, fmt.Errorf("invalid api key")
}
