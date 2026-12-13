# pong-backend-go (Pong API)

Uptime/health monitoring REST API built in Go.

## Tech Stack

- Go 1.25, stdlib `net/http` router (Go 1.22+ pattern matching)
- SQLite via `modernc.org/sqlite` (pure Go, no CGO)
- Auth0 RS256 JWT validation + API key auth (`pong_` prefix, Bearer token; `ADMIN_API_KEY` may omit the prefix when Auth0 is not enabled)
- No ORM — raw SQL queries in `internal/store/`

## Monitor Types

- **HTTP/HTTPS** — GET/HEAD request, status code check, optional Basic Auth or custom header auth
- **Port (TCP/UDP)** — connects to host:port, checks if open (TCP dial or UDP probe)
- **Keyword** — HTTP request with keyword or regex match in response body
- **Heartbeat** — expects periodic pings; optional `X-Secret` header validation
- **SSL** — TLS certificate expiry check with configurable warning threshold
- **DNS** — resolves A/AAAA/MX/TXT/CNAME/NS records; optional expected-value substring match; optional custom resolver

## Project Structure

- `cmd/server/main.go` — entry point, wires all components
- `internal/api/` — HTTP handlers, middleware, router
- `internal/checker/` — health check engine, scheduler, worker pool
- `internal/alerter/` — alert dispatcher (webhook, email, slack)
- `internal/netguard/` — outbound destination guard (SSRF protection) and tenant-safe error messages
- `internal/store/` — store interfaces (`iface.go`) and SQLite implementation (`sqlite.go`), migrations runner
- `internal/crypto/` — AES-256-GCM encryption for monitor credentials
- `internal/model/` — domain types
- `internal/config/` — env var parsing
- `internal/checker/pruner.go` — data pruning loop for check results and alert logs (batched deletes in `internal/store/sqlite.go`)
- `migrations/` — SQL migration files
- `scripts/docker-entrypoint.sh` — container entrypoint (POSIX sh, busybox): runs the server as the DB directory's owner (10001 when root-owned), handing root-owned DB files to it, then execs the server
- `.github/workflows/docker.yml` — CI on push to `main`: gofmt check, `go vet`, `go test -race`, then (only if they pass) multi-arch image build and push to ghcr.io

## API Routes

Routes are defined in `internal/api/router.go`.

- `/healthz` — health check (public)
- `/api/v1/me` — current user
- `/api/v1/monitors` — monitor CRUD, pause/resume, check now, reset history, results, uptime, daily uptime timeline (`/{id}/uptime/daily`)
- `GET /api/v1/uptime/daily` — daily uptime of all the caller's monitors, or `?ids=1,2` (comma-separated or repeated, max 500, any id not the caller's -> 404, empty -> `[]`), `days` as `/{id}/uptime/daily` (default 90, clamped 1-365); `{"days", "monitors": [{"monitor_id", "daily"}]}` ordered by monitor id. At most `maxDailyUptimeEntries` (100,000) day entries per answer (monitors x days, listed or not; else 400 "too much data: ..."): the store refuses listed ids before querying and stops reading all monitors at the first one over the bound (the query streams in `(m.id, d.day)` order, no temp sort: tested); the handler writes the JSON one monitor at a time (`writeDailyUptimeBatch`, byte-identical to `respondJSON`). Worst case ~7.3 MB body, ~23 MB allocated, ~57 ms on a laptop. Kept outside `/api/v1/monitors/` so it never collides with `{id}` (dashboard: one request instead of one per monitor)
- `/api/v1/alert-contacts` — alert contact CRUD, resend verification, test button
- `/api/v1/api-keys` — API key management (`pong_` prefixed keys; name "Admin Bootstrap Key" is reserved)
- `/api/v1/status-pages` — status page CRUD
- `/api/v1/admin/` — admin-only: stats, users, plan management, waitlist
- Public, rate limited per client (429 + Retry-After): `POST /api/v1/waitlist`, `GET|POST /api/v1/heartbeat/{token}`, `GET|POST /status/{token}` (public status page, password form), `GET|POST /verify-email/{token}` (GET renders `templates/verify_confirm.html` and changes nothing; only the POST verifies)
- Every request body is capped at 1 MiB (413)

## Commands

- `go build ./...` — build
- `go test ./...` — test
- `go vet ./...` — lint
- `go run ./cmd/server` — run (requires AUTH0_DOMAIN, AUTH0_AUDIENCE env vars)
- `docker build -t ghm .` — build Docker image
- `gofmt -l .` — must print nothing (CI fails otherwise)

## Key Design Decisions

- Auth is handled by Auth0; the API only validates tokens via JWKS
- JWKS cache (`jwksCache` in `internal/api/middleware.go`, fixed constants; ages count from the start of a fetch): keys under 5 min old are used as is; 5-10 min used at once while a background fetch runs; past 10 min a request waits (single-flight, at most 5 s) for a fetch and uses the old keys only if it fails. While fetches fail (also an empty, oversized >256 KiB or invalid answer), requests do not wait as long as the last failed attempt started under 10 min ago (`lastFailure`; with traffic, background attempts every 15 s keep it recent), and old keys stop being used at 6 h. Fetches start at most once per 15 s whatever triggers them, one in flight; one warning per failed fetch. Bound on a key removed at Auth0, with or without traffic: 10 min after the last successful fetch; while fetches are failing, extended to 10 min after the last failed attempt; never past 6 h after the last successful fetch. 503 + `Retry-After` when keys are unavailable (cold or >6 h cache with failing fetch; unknown `kid` within 15 s of a failed fetch), never 401 (the frontend logs out on 401). 401 for invalid tokens, including an unknown `kid` within 15 s of a successful fetch that lacked it (assumes Auth0 publishes the next signing key before using it). API keys never touch the JWKS
- API key auth supported alongside JWT (keys use `pong_` prefix, sent as Bearer tokens; exception: `ADMIN_API_KEY` may omit it when Auth0 is not enabled)
- Users are auto-provisioned on first authenticated request (from `sub` claim)
- Admin role: users with `admin` role get access to `/api/v1/admin/` endpoints
- Alerts fire on state transitions only (up->down, down->up), not on every check
- Confirmation count: N consecutive failures required before marking a monitor as down
- Alert contacts require email verification before alerts are sent (when `RequireEmailVerification()`). Tokens are stored hashed and bound to the address they were mailed to (`alert_contacts.verify_address`, migration 006): `VerifyAlertContact` only verifies while `value = verify_address`; `ResendVerification` is one `UPDATE ... RETURNING`; the cap of 10 unverified email contacts is enforced inside the insert/update statement. Email recipients: ASCII, no domain literals/IP domains; internal-only domains refused when strict (`alerter.CheckRecipientPolicy`)
- Scheduler uses a tick-based design (1s tick, queries DB for due monitors)
- Worker pool is bounded (default 20 workers, buffered channel)
- Post-check writes are batched in a single transaction (insert result + update monitor status/fails)
- Store layer uses interfaces (CheckerStore, AlerterStore, PrunerStore, APIStore) for backend swappability
- Monitor credentials encrypted at rest with AES-256-GCM (ENCRYPTION_KEY env var)
- Status pages use token-based public URLs with optional password protection
- Pruner runs on a schedule (at startup, then every 24h), deleting check results and alert logs older than `RETENTION_DAYS`, then daily uptime rows older than `max(RETENTION_DAYS, 366)` days
- Data pruning (`pruneOlderThan` in `sqlite.go`): never one big `DELETE` (it scanned the whole table under the write lock for seconds and made concurrent check-result inserts fail after `busy_timeout`). It finds the highest old id per monitor through the `monitor_id`-first index (read-only), then deletes in id windows (`DELETE ... WHERE id BETWEEN ? AND ? AND checked_at < cutoff`, 2000 ids, ~15-30 ms each on a laptop SSD), each its own transaction, pausing at least as long as the window held the lock (min 20 ms) so writers waiting in SQLite's busy handler get in; BUSY on a window is retried. Each window starts at the next old row found by a read-only probe (`MIN(id) WHERE id >= ? AND id <= hi AND checked_at < ?`, a bounded rowid range search), so ranges with no old rows cost no write transaction. A window gets its pooled connection with ctx (an exhausted pool cannot block shutdown) and then runs to completion (`context.WithoutCancel`: exact counts, at most busy_timeout + the window); ctx is checked between windows, so a canceled run stops after the current window and the next run resumes (no saved state needed). Same for `alert_log` (`sent_at`). `RETENTION_DAYS` < 1 disables pruning (config maps negatives to 0, the pruner idles, the store refuses retention < 1)
- SQLite settings (`NewSQLiteWithOptions`): DSN pragmas `busy_timeout(5000)`, `journal_mode(WAL)`, `foreign_keys(1)`, `synchronous(NORMAL|FULL)` (`SQLITE_SYNCHRONOUS`, default NORMAL), applied by the modernc driver on every new pooled connection. Pool: `SetMaxOpenConns` = `Options.MaxOpenConns` (main: `max(32, WORKER_COUNT+16)`, workers hold a connection while waiting for the write lock); idle limit left at the default 2 on purpose (more idle connections rotate writes over more connections, each dropping its page cache after another's write: median write time doubled on a large DB). Never hold a connection (cursor, tx, Conn) while asking `s.db` for another: `TestEveryStoreMethodWorksWithOneConnection` runs every exported store method on a 1-connection pool and must get a step for every new method; it only covers the paths its data exercises, so a method with data-dependent queries (status, match/no match, error paths) needs matching data or steps there; `SaveCheckResult`'s `decide` must not call the store. Periodic `PRAGMA wal_checkpoint(PASSIVE)` every minute (`RunCheckpoints`, started in main) bounds what synchronous=NORMAL can lose on power loss to about a minute
- Daily uptime rollup (`daily_uptime`, migration 008, also in `001_init.sql`): one row per monitor and UTC day (`substr(checked_at,1,10)`) with `total_checks`/`up_checks`, `WITHOUT ROWID`, PK `(monitor_id, day)`, FK to monitors with cascade. Maintained by the `AFTER INSERT` trigger `check_results_daily_uptime` (covers every insert path: `SaveCheckResult`, `InsertCheckResult`; a discarded `SaveCheckResult` rolls it back). No delete trigger on purpose: `ResetMonitorHistory` deletes the monitor's rows itself, monitor deletion cascades, and `PruneCheckResults` leaves the rollup alone so pruned days keep their counts; `PruneDailyUptime` (pruner, after alert logs) deletes rows older than `max(RETENTION_DAYS, DailyUptimeMinKeepDays=366)`. Invariant (tested): for every day not touched by the pruner, rollup = aggregation of raw rows. `GetDailyUptime`/`GetDailyUptimeForUser` read only the rollup (same values as the old raw `GROUP BY`; today is exact). Any new code that inserts into `check_results` gets the rollup for free; code that deletes from it (other than the pruner) must delete/adjust `daily_uptime` in the same transaction; a migration that rebuilds `check_results` must recreate the trigger. The 008 backfill runs in the migration transaction (`NOT INDEXED` table scan + sort; ~4.5-6.5 s for 5.2M rows on a laptop SSD; interrupted or out of temp space = rolled back, startup fails, rerun at next start; idempotent upsert; the sort's temp files take ~42 bytes per check result in `SQLITE_TMPDIR`/`TMPDIR`/`/var/tmp`). A previous binary on an upgraded DB keeps the trigger running but its reset does not clear the rollup (README has the rebuild SQL); measured cost on the insert path ~12-18 µs per write (trigger compile at prepare + upsert)
- Public status page figure cache (`internal/api/statuscache.go`): per (monitor, page owner) 24h uptime + 90-day timeline, TTL 30s, max 1024 entries (expired first, then oldest), stamped with the UTC day the computation started (the `statusFiguresTicket` from `get`, so figures computed just before midnight are not served after it), dropped at a new UTC day and by `forget` on history reset (`MonitorHandler.onHistoryReset`, wired in the router; a generation counter keeps figures computed during a reset from being stored). Only figures are cached, never the page, monitor list or rendered HTML, and they are computed/served only after the password check. `GetUptimePercentage` (24h) still reads raw rows (~0.15 ms for a 5-min monitor, a few ms for 10-s intervals); the cache bounds it to once per monitor per TTL
- Do not hold a `rows` cursor open while running another query on `s.db` (e.g. `ListMonitors`, `ListStatusPages`, `GetUserIDByAPIKey` read all rows, close, then query again): with a bounded pool, concurrent calls deadlock
- Shutdown: HTTP drain up to 10s, then up to 10s (`componentStopTimeout`) for scheduler, alerter, pruner, checkpointer; normally they stop and the DB is closed. Only if they have not stopped by then does main log an error and `os.Exit(1)` without closing the DB (`db.Close` would wait for their in-flight queries)
- Docker image: the container starts as root; `scripts/docker-entrypoint.sh` (POSIX sh, busybox) runs the server, via util-linux `setpriv --clear-groups --no-new-privs` and `exec` (PID 1, gets SIGTERM), as the owner of the DB directory: root-owned -> `10001:10001` (`pong`), the directory handed over only if unusable by 10001, on a mount other than `/` per `/proc/self/mountinfo` (allowed if undeterminable) and empty or holding the DB; owned by uid X -> X and the directory's gid (X if gid 0), directory never changed. Root-owned `ghm.db`/`-wal`/`-shm`/`-journal` the server user cannot use are chowned to it (never anything else, never recursively, all logged); `SQLITE_TMPDIR` created as that user. Plans every change first and changes nothing on refusal; any path still unusable = exit 1 with the paths and the host command. Started as non-root (`--user`, `user:`, `runAsUser`) it changes nothing. Dockerfile checks at build time (no emulated syscalls) that `setpriv` is util-linux's with `--reuid/--regid/--clear-groups/--no-new-privs`. `docker-compose.yml`: read-only root fs, `SQLITE_TMPDIR=/app/data/tmp`, `cap_drop: ALL` + CHOWN/DAC_OVERRIDE/SETUID/SETGID (entrypoint only; the server has no capabilities), `no-new-privileges`, `stop_grace_period: 30s`. No image HEALTHCHECK (every request is logged; a check would also count a long migration as unhealthy)
- Plan limits enforced when `ENFORCE_PLAN_LIMITS=true` (monitor count, min interval, contact count)
- Auth0 is optional: set `ADMIN_API_KEY` for API-key-only mode (self-hosted)
- HTTP server limits are constants in `cmd/server/main.go` (read header 10s, read 30s, write 60s, idle 120s, 64 KiB headers); the write timeout must stay above the slowest handler (contact test button, up to ~15s SMTP)
- SSRF protection (`internal/netguard`): tenant-chosen destinations (HTTP/keyword/SSL/port/DNS checks, custom DNS resolver, webhook and Slack contacts, including the "test contact" button) are checked at connection time by a `net.Dialer` Control hook, after DNS resolution, so redirects, multi-address hosts and DNS rebinding are covered. When private targets are not allowed (strict) it refuses loopback, RFC 1918, link-local (incl. 169.254.169.254), the Azure platform address 168.63.129.16, CGNAT, ULA, multicast, reserved/documentation ranges and IPv6 forms embedding them (list in the package doc), plus the operator's `BLOCKED_TARGET_CIDRS`. Every component builds its guard with `cfg.Guard()` (policy from `cfg.AllowPrivateTargets()`, logged once at startup with its reason). When strict, the checker uses no HTTP proxy (alerts never use one); request-time validation also rejects literal non-public IPs, `localhost` and internal-only names (single label, `.local`, `.internal`, ...; DNS monitors accept single-label public names such as `com`). A refused literal address reports the fixed message "destination not allowed" with no latency or status code. SMTP is operator-configured and not guarded
- Tenant name resolution when strict: host names are resolved fully qualified (trailing dot), so the server's resolv.conf search domains are never appended (Go's resolver applies them to unrooted names even with a custom Dial). A name that does not exist, fails to resolve (except timeouts) or resolves only to refused addresses gives the same fixed message "host not found or not allowed" (zero latency) for HTTP/keyword, SSL and port checks, redirects and the test-contact response, so existence of internal names is not revealed. `TENANT_DNS_RESOLVERS` pins every tenant-driven lookup (guarded dialer of checks and alerts, default resolver of DNS monitors) to the given resolvers, dialled through the guard and tried in order; a resolver is tried last for 30s after a dial, read or write error other than a timeout while the caller's context is alive (e.g. "connection refused"), or a read timeout when nothing was read from that resolver since the connection was opened and either the query had Go's full per-attempt time (resolv.conf `timeout`, default 5s) and was not canceled, or (deadline cut short or canceled by the tenant check) the resolver's previous timeout came after its last successful read and before this connection was opened. So a dead resolver is demoted after two consecutive timed-out lookups even with 1s monitors, a single slow answer does not demote an idle resolver, and a resolver that keeps answering other queries is never demoted by a tenant monitoring a black-holed name. A successful read clears the mark. Residual without it, when the server's resolver is internal (split-horizon): names only it resolves to public addresses are reachable, and DNS monitors see the records of such names (TXT, CNAME/MX/NS targets outside the internal suffixes); a startup warning says so. When private targets are allowed, names are not rooted, so with `TENANT_DNS_RESOLVERS` set the search domains and ndots still apply and internal names (e.g. single-label hosts) go to the pinned resolvers and stop resolving; a startup warning says so. `/etc/hosts` is still consulted by Go's resolver
- HTTP checks follow up to 10 redirects. Authorization (Basic Auth) and the custom auth header are kept only while every hop stays on the target's exact host name with the same scheme and port, or is the http:80 -> https:443 upgrade of it; any other hop (other host or subdomain, other port, https -> http downgrade) drops them for the rest of the chain, even if it later returns to the target (A -> B -> A)
- DNS monitors when strict: the name is queried fully qualified (IP literals are checked as addresses and not rooted), a custom resolver must be public, and these all give the same "no public answer (...)" message (down, zero latency, whatever the expected value) instead of being echoed or described: a failed lookup, an empty answer, an A/AAAA answer with any non-public IP, a CNAME/MX/NS target with an internal-only suffix, a CNAME whose canonical name (Go returns the queried name itself when it has addresses but no CNAME, and the first alias target for a chain) has any non-public address, and a TXT/MX/NS query whose own name has any non-public address. These follow-up A+AAAA lookups (same resolver, rooted) are made only when strict and the main lookup succeeded; "not found" (no such name or no A/AAAA) is accepted, so `_dmarc.example.com` TXT and DKIM/`_acme-challenge`/certificate-validation CNAMEs to TXT-only names work, while any other follow-up failure, a timeout included, gives the fixed message (a follow-up timeout would otherwise tell such names from missing ones). MX/NS targets are not resolved. Only main-lookup timeouts stay distinct. Residual: like TXT records, a CNAME target without address records is echoed, including an internal-only alias to a name without A/AAAA and a dangling alias
- Check results and the test-contact response carry sanitized error messages (no resolved or resolver addresses)

## Project Structure (additional)

- `bench/` — benchmark tool (`go run ./bench -monitors=500 -workers=20 -duration=30s`)
- `internal/config/plans.go` — plan tier definitions (free/pro/business/selfhosted)

## Environment Variables

- `AUTH0_DOMAIN` — Auth0 tenant (required unless ADMIN_API_KEY is set)
- `AUTH0_AUDIENCE` — Auth0 API identifier
- `ADMIN_API_KEY` — bootstrap admin API key (enables API-key-only mode); >= 32 random chars (counted after `pong_` if present); the `pong_` prefix is required only when Auth0 is enabled (`cfg.Auth0Enabled()`, the condition that selects `Auth0Middleware`, which routes only `pong_` bearers to the API-key lookup), recommended otherwise; published examples (with or without the prefix) refused. At every start `main.go` purges published example keys, applies (rotates) or, when unset, revokes the bootstrap key, and warns about remaining admin API keys and other admin users
- `BASE_URL` (default: `http://localhost:8080`) — public URL for email verification links
- `DATABASE_PATH` (default: `data/ghm.db`)
- `PORT` (default: `8080`)
- `WORKER_COUNT` (default: `20`)
- `CHECK_TICK_SECONDS` (default: `1`)
- `RETENTION_DAYS` (default: `90`) — how long to keep check results and alert logs; `0` or negative disables pruning
- `SQLITE_SYNCHRONOUS` (`NORMAL`/`FULL`, case-insensitive, invalid values stop startup; default: `NORMAL`) — SQLite `synchronous` pragma; NORMAL in WAL mode can lose the last commits on power loss/OS crash (not on a process crash), never corrupts
- `ENFORCE_PLAN_LIMITS` (default: `false`) — enable plan-based resource limits
- `REQUIRE_EMAIL_VERIFICATION` (`true`/`false`, invalid values stop startup; default: `true` when `AUTH0_DOMAIN` or `AUTH0_AUDIENCE` is set and `SMTP_HOST` is set, else `false`) — require new email contacts to confirm before receiving alerts. Policy logged at startup (`cfg.RequireEmailVerification()`, `EmailVerificationReason()`)
- `ALLOW_PRIVATE_TARGETS` (`true`/`false`; default: `false` when `AUTH0_DOMAIN` or `AUTH0_AUDIENCE` is set, even partially; `true` only in pure API-key-only mode) — allow monitors and webhook/Slack contacts to reach private, loopback, link-local and other non-public addresses
- `TENANT_DNS_RESOLVERS` (default: unset = system resolver) — comma-separated resolver IPs (`ip` or `ip:port`, port 53 by default) used for every tenant-driven name resolution; must be public when private targets are not allowed; invalid values stop startup. Recommended when the server's own resolver is internal
- `BLOCKED_TARGET_CIDRS` (default: unset) — comma-separated CIDR prefixes (or single IPs) refused, when private targets are not allowed, in addition to the built-in list (e.g. internal services on public-range addresses); invalid values stop startup
- `ENCRYPTION_KEY` — 64-char hex key for AES-256-GCM encryption of monitor credentials (required for HTTP auth)
- `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`, `SMTP_FROM` — for email alerts; with `SMTP_HOST` set, `SMTP_FROM`/`SMTP_FROM_NOREPLY` must parse as one address (else startup fails); unset `SMTP_FROM` falls back to `SMTP_USER` (if an address) or `pong@<BASE_URL host>` with a warning
- `SMTP_FROM_NOREPLY` — noreply sender address for verification emails
- `TRUSTED_PROXY_HEADER` (default: unset) — single-value header with the client address set by the reverse proxy (e.g. `CF-Connecting-IP`, `X-Real-IP`); used for rate-limit buckets; wins over hops
- `TRUSTED_PROXY_HOPS` (default: `0` = use the connection address) — number of trusted proxies appending to `X-Forwarded-For`; behind a proxy with neither set, all clients share one bucket
