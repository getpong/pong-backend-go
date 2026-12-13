# Pong

Uptime monitoring with a real API. Monitor HTTP endpoints, TCP/UDP ports, SSL certificates, DNS records, and background services. Get alerts via webhook, Slack, or email. Self-host with a single Docker command.

## Quick Start

```bash
# Generate your admin key once and keep it secret
export ADMIN_API_KEY="pong_$(openssl rand -hex 24)"
echo "$ADMIN_API_KEY"   # your admin credential: store it somewhere safe
docker run -e ADMIN_API_KEY -p 127.0.0.1:8080:8080 ghcr.io/getpong/pong-backend-go
```

That's it. Open `http://localhost:8080/healthz` to verify.

See [Admin API key](#admin-api-key) for the rules the key must follow.

## Features

- **HTTP monitoring** — status code checks, keyword/regex matching, optional Basic Auth or custom header authentication
- **TCP/UDP port monitoring** — check if databases, Redis, DNS servers, game servers are accepting connections
- **SSL certificate monitoring** — alert before certificates expire
- **DNS monitoring** — resolve A/AAAA/MX/TXT/CNAME/NS records, optional expected-value match, optional custom resolver
- **Heartbeat monitoring** — your services ping Pong; alert if they stop
- **Alerts** — webhook, Slack, email. Fire on state transitions only (no spam)
- **Public status pages** — shareable URLs with 90-day uptime timeline, optional password
- **Full REST API** — every feature is API-accessible, OpenAPI spec included
- **API keys** — `pong_` prefixed keys for scripts and CI/CD
- **Confirmation count** — N consecutive failures before alerting
- **Data pruning** — automatic cleanup of old check results

## Monitor Types

| Type | What it checks |
|------|---------------|
| `http` | HTTP/HTTPS endpoint, status code, optional keyword/regex |
| `port` | TCP or UDP connection to host:port |
| `ssl` | TLS certificate expiry date |
| `dns` | DNS record resolution, optional expected value match |
| `heartbeat` | Expects periodic pings, alerts if they stop |


## Status pages
Status pages are rendered directely via template files, here's and example.
![Public status page example](doc/images/pong-statuspage.png)

## API Usage

```bash
# Create a monitor
curl -X POST http://localhost:8080/api/v1/monitors \
  -H "Authorization: Bearer $ADMIN_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"name":"My API","type":"http","target":"https://api.example.com/health"}'

# Check uptime
curl http://localhost:8080/api/v1/monitors/1/uptime \
  -H "Authorization: Bearer $ADMIN_API_KEY"

# Check results of one UTC day (newest first, paginated within the day)
curl "http://localhost:8080/api/v1/monitors/1/results?day=2026-02-03&limit=50&offset=0" \
  -H "Authorization: Bearer $ADMIN_API_KEY"

# Daily uptime of all your monitors for the last 30 days, in one request
curl "http://localhost:8080/api/v1/uptime/daily?days=30" \
  -H "Authorization: Bearer $ADMIN_API_KEY"

# Heartbeat ping (public, no auth)
curl http://localhost:8080/api/v1/heartbeat/YOUR_TOKEN
```

A heartbeat ping answers `200` once recorded, `404` only when no heartbeat monitor has the token, and `503` with `Retry-After` (seconds) when the server could not confirm it was recorded (for example a database busy for more than its 5 second lock timeout; rarely, a failed commit whose outcome is unknown): send it again. `curl --retry 3` retries a `503` and honours `Retry-After`.

Daily uptime timelines (`GET /api/v1/monitors/{id}/uptime/daily`, `GET /api/v1/uptime/daily` and the public status pages) use UTC days. `GET /api/v1/uptime/daily` returns the timelines of all your monitors, or of those listed in `ids` (`?ids=1,2,3`, at most 500), ordered by monitor id, each exactly as the per-monitor endpoint returns it (`days` defaults to 90 and is clamped to 1-365); it answers `404` if a listed monitor is not yours. One answer holds at most 100,000 day entries (monitors × days: for example 3,333 monitors at 30 days, 1,111 at 90, 273 at 365), under 8 MB of JSON; a larger request, with or without `ids`, answers `400` (`too much data: ...`): ask for fewer days or split the monitors with `ids`. A day without checks shows 100% with `total_checks: 0`.

Check results (`GET /api/v1/monitors/{id}/results`, `limit` 1-500, default 50, and `offset`) can be limited to one UTC day, the day of a timeline bar, with `day=YYYY-MM-DD`: `total` then counts that day's results and the answer echoes `"day"`; a day without stored results gives an empty list, any other `day` value (also `day=`) answers `400` (`invalid day: use YYYY-MM-DD`). Without `day` the answer is unchanged. An unknown monitor and another user's monitor both answer `404` (`monitor not found`).

Full API documentation: [docs.getpong.dev](https://docs.getpong.dev)

## Self-Hosting

### Admin API key

`ADMIN_API_KEY` is the bootstrap admin key: anyone who knows it has full admin access. Generate a random one, never reuse an example from documentation:

```bash
echo "pong_$(openssl rand -hex 24)"
```

The `pong_` prefix is required when Auth0 is configured (`AUTH0_DOMAIN` and `AUTH0_AUDIENCE` both set): with Auth0, only bearer tokens starting with `pong_` are treated as API keys, and anything else is parsed as an Auth0 token and refused. Without Auth0 (API-key-only mode, including when only one of the two Auth0 variables is set) the prefix is optional but recommended, so the same key keeps working if you enable Auth0 later.

The server refuses to start if the key lacks the `pong_` prefix while Auth0 is configured (also when you enable Auth0 on a deployment that used a key without the prefix: generate a new key and restart), has fewer than 32 characters (counted after `pong_` when the key has the prefix, on the whole key otherwise), contains characters other than `A-Z a-z 0-9 - . _ ~ + / =`, is not random-looking, is a value published in documentation, with or without the prefix (such as `pong_mykey`, or `pong_<output of openssl rand -hex 24>`, a placeholder that never works), or is identical to an API key already created through `/api/v1/api-keys`.

The first 8 characters of every API key are stored in clear (they are the lookup prefix) and shown in the key list (`GET /api/v1/api-keys`, field `prefix`). For a `pong_` key that is `pong_` plus 3 characters of the secret; for an `ADMIN_API_KEY` without `pong_` all 8 are part of the secret, one more reason to prefer the `pong_` form.

The bootstrap key is stored in the database as the key named "Admin Bootstrap Key" of the local admin user; that name is reserved and `POST /api/v1/api-keys` refuses it. At every start the server:

1. deletes any stored API key, of any user, whose value is one of the published example keys, and logs a warning with the number deleted;
2. with `ADMIN_API_KEY` set, makes it the only bootstrap key (a different value replaces the previous one); without `ADMIN_API_KEY`, revokes the bootstrap key;
3. logs a warning listing users other than the local admin that have the admin role (see [Upgrading](#upgrading-from-earlier-versions)).

- **Rotation:** set a new value and restart. The previous bootstrap key stops working. API keys created through `/api/v1/api-keys` are kept (on purpose: CI or scripts may use them); if the admin user still has any, the startup log warns with their number.
- **Revocation:** starting without `ADMIN_API_KEY` revokes the bootstrap key. This is meant for deployments with Auth0 fully configured (`AUTH0_DOMAIN` and `AUTH0_AUDIENCE`). Without `AUTH0_DOMAIN` the server does not start without the variable, so rotate it instead; with `AUTH0_DOMAIN` but no `AUTH0_AUDIENCE` it starts without Auth0 login, and only API keys created earlier through `/api/v1/api-keys` work. To regain admin access, set `ADMIN_API_KEY` again and restart. Deleting the key with `DELETE /api/v1/api-keys/{id}` while the variable is still set does not last: the next start re-creates it.
- **After a suspected leak:** rotating (or revoking) is not enough, because whoever had the old key may have created more keys for the admin user. Rotate first, then list every key of the admin user and delete all of them except "Admin Bootstrap Key":

  ```bash
  curl -s http://localhost:8080/api/v1/api-keys -H "Authorization: Bearer $ADMIN_API_KEY"
  curl -X DELETE http://localhost:8080/api/v1/api-keys/ID -H "Authorization: Bearer $ADMIN_API_KEY"   # for each other id
  ```

  Recreate the keys your automation needs afterwards. Also review the admin user's monitors, alert contacts and status pages.

#### Upgrading from earlier versions

- A server configured with a short key or a published example key (such as `pong_mykey`) now refuses to start: generate a key as shown above. Published example keys are deleted from the database at every start, whether or not `ADMIN_API_KEY` is set, so they stop working even if you remove the variable.
- Every API key named exactly "Admin Bootstrap Key", of any user, is deleted at every start, whether or not `ADMIN_API_KEY` is set: the name is now reserved for the bootstrap key of the local admin, which is kept only while it matches `ADMIN_API_KEY`.
- Earlier versions attached the bootstrap key to any existing user whose email was `admin` (possibly an Auth0 user) and gave that user the admin role. That key is now removed and the bootstrap key authenticates as a separate local admin user (subject `local|admin`). Monitors, alert contacts, status pages and API keys created with the old key remain owned by that user: they do not move to the local admin, and those API keys keep working. The startup log shows this as a warning "removed bootstrap keys that earlier versions attached to a user other than the local admin" (once, on the first start after the upgrade), followed by a warning for every admin other than the local admin with its id, subject and number of API keys (`api_keys`), at every start. The role and the keys are not removed automatically, because you may have granted the role or created the keys on purpose: review that user's API keys as well as its role. To demote it, stop the server and run, on the database file (`DATABASE_PATH`):

  ```sql
  UPDATE users SET is_admin = 0 WHERE id = <id>;
  ```

  To list its API keys, or delete one (`id` from the list):

  ```sql
  SELECT id, name, prefix, created_at FROM api_keys WHERE user_id = <id>;
  DELETE FROM api_keys WHERE id = <key id>;
  ```

- The Docker Compose file now publishes the port on `127.0.0.1` only and requires `ADMIN_API_KEY` (it no longer has a default).
- Without Auth0, `ADMIN_API_KEY` no longer needs the `pong_` prefix (the other rules still apply, counted on the whole key). With Auth0 configured the prefix is still required.
- The Docker image no longer runs the server as root: it runs as `10001:10001`, or as the owner of the data directory when that is not root. At the first start the entrypoint gives the database files written by earlier images (owned by root) to that user, so `docker compose pull && docker compose up -d` needs nothing else in the usual cases; run the check in [Data volume ownership](#data-volume-ownership) first to see what will happen to your volume or bind mount, and see that section for a custom `user:`, Kubernetes and rootless Docker. The Compose file now also runs the container with a read-only root filesystem, no capabilities beyond the four the entrypoint needs, `no-new-privileges`, `SQLITE_TMPDIR` on the data volume and a 30 s `stop_grace_period`. If you hardened your own Compose file with `cap_drop: ALL`, add `SETUID`, `SETGID`, `CHOWN` and `DAC_OVERRIDE` to `cap_add`, or the container exits at start with a message naming them (the same message also names an unmapped uid under rootless Docker or Podman as a possible cause). A `DATABASE_PATH` under `/app` itself (such as `ghm.db`), `:memory:` and `file:` URIs no longer start (see [Data volume ownership](#data-volume-ownership)).

The examples below publish the port on `127.0.0.1` only. To make the API reachable from other machines, put a TLS reverse proxy (nginx, Caddy, Traefik) in front of it rather than publishing the port on all interfaces.

### Docker

```bash
export ADMIN_API_KEY="pong_$(openssl rand -hex 24)"
echo "$ADMIN_API_KEY"   # your admin credential: store it, and reuse the same value on every start
docker run -d \
  -e ADMIN_API_KEY \
  -p 127.0.0.1:8080:8080 \
  -v pong-data:/app/data \
  --stop-timeout 30 \
  ghcr.io/getpong/pong-backend-go
```

### Docker Compose

```yaml
services:
  pong:
    image: ghcr.io/getpong/pong-backend-go
    ports:
      - "127.0.0.1:8080:8080"
    volumes:
      - pong-data:/app/data
    environment:
      # Required: put ADMIN_API_KEY=pong_... in a .env file next to this file
      - ADMIN_API_KEY=${ADMIN_API_KEY:?set ADMIN_API_KEY}
      # SQLite temporary files on the volume (the root filesystem is read-only)
      - SQLITE_TMPDIR=/app/data/tmp
    restart: unless-stopped
    stop_grace_period: 30s
    read_only: true
    tmpfs:
      - /tmp:size=16m
    cap_drop: [ALL]
    cap_add: [CHOWN, DAC_OVERRIDE, SETUID, SETGID]
    security_opt:
      - no-new-privileges:true

volumes:
  pong-data:
```

Put the key in a `.env` file next to `docker-compose.yml`, as a single `ADMIN_API_KEY=pong_...` line. The command below adds it only if `.env` has no such line yet; to rotate, replace the existing line rather than appending another one:

```bash
grep -q '^ADMIN_API_KEY=' .env 2>/dev/null || echo "ADMIN_API_KEY=pong_$(openssl rand -hex 24)" >> .env
chmod 600 .env
grep '^ADMIN_API_KEY=' .env   # your admin credential
docker compose up -d
```

An `ADMIN_API_KEY` exported in your shell takes precedence over `.env` (run `unset ADMIN_API_KEY` if you followed the Docker example in the same shell).

### Data volume ownership

The container starts as root only for its entrypoint, which then runs the server, as PID 1 (so it receives `SIGTERM` directly), as the owner of the database directory (the directory of `DATABASE_PATH`, `/app/data` by default):

- **Directory owned by root** (a named volume or bind mount written by earlier images, which ran as root, or a new bind mount created by Docker): the server runs as `10001:10001` (`pong`). If that user cannot use the directory, it is given to `10001:10001`, but only if it is on a mounted volume (not the container's own filesystem) and is empty (apart from `lost+found`) or holds the database file; a root-owned directory with other content, or whose content root cannot list, (for example `/srv` or a home directory mounted by mistake) is refused and nothing is changed.
- **Directory owned by another uid** (for example `1000`, after `mkdir ~/pong-data` as the deploy user, or `65534` on NFS with `root_squash` or a NAS share): the directory is not changed, and the server runs as that uid, with the directory's group (or, if that group is root's, the gid equal to the uid). The uid needs no account in the image. If the directory is not writable by its own owner (for example mode `500`), the container exits and changes nothing.

In both cases the database file and its `-wal`, `-shm` and `-journal` files are given to the server's uid and gid if they are owned by root and it cannot use them (as earlier images left them), and `SQLITE_TMPDIR`, if set, is created as that user. A root-owned file the server's user can already read and write (for example mode `666`) is left as it is; if `chown` is refused (NFS with `root_squash`), the container exits with the command to run on the host. A symlinked database is followed: the target's directory and the target's `-wal`, `-shm` and `-journal` are the ones checked, as SQLite uses them. Nothing else is ever changed, nothing recursively, and every change is logged (`pong-entrypoint: changing the owner of ...`), as is the uid the server runs as when it is not 10001 (`pong-entrypoint: running the server as uid ...`). Whenever the server's user still cannot use a path, the container exits before the server starts with `pong-entrypoint: the server cannot read and write these paths ...`, the paths and the command to run on the host (`chown <uid>:<gid> ...` or `chmod u+rw ...`; the paths are as the container sees them, so apply them to the mounted host directory).

**Check before you upgrade.** See who owns the data directory and files:

```bash
# named volume; Compose names it <project>_app-data (find it with: docker volume ls)
docker run --rm --entrypoint ls -v pong-data:/data ghcr.io/getpong/pong-backend-go -lan /data
# bind mount
ls -lan /srv/pong
```

- `.` owned by `0` (root): the directory and root-owned database files go to `10001:10001`, provided the directory is empty or holds `ghm.db` and is a mounted volume; the server runs as 10001. On a bind mount, the host directory itself then belongs to uid 10001. Its group becomes 10001 too, so a group that had access (for example `root:1000` with mode `0775`) loses it.
- `.` owned by another uid `X`: the directory stays as it is; root-owned `ghm.db*` files become `X`'s, the server runs as `X`. It must be writable by `X` (`drwx` for the owner).
- Database files owned by some other non-root uid that the server's user cannot write: not changed; the container exits with the `chown` command to run.

Other setups:

- **Custom user** (`--user`, Compose `user:`): the entrypoint changes nothing and runs the server as that user; if a path is not usable by it, the container exits with the error above (for example after switching `--user` on data that an earlier start handed to another uid: give it back with the `chown` the error shows, or drop `--user`).
- **Kubernetes**: set `runAsUser: 10001`, `runAsGroup: 10001` and `fsGroup: 10001` in the pod's `securityContext` (`runAsNonRoot: true` needs `runAsUser`, the image's default user is root). For volume types that support `fsGroup` (not `hostPath`, and not NFS), the kubelet then makes the volume group-writable for 10001 and the entrypoint only checks it. Otherwise, a volume written by the earlier root image must be chowned once (for example by an init container running `chown -R 10001:10001` on it). With `readOnlyRootFilesystem: true`, set `SQLITE_TMPDIR` to a directory on the volume (such as `/app/data/tmp`), as the Compose file does.
- **Capabilities and user namespaces**: the entrypoint needs `SETUID` and `SETGID` to start the server as another user, and `CHOWN` and `DAC_OVERRIDE` to hand over data from earlier images. A Compose file or `docker run` with `cap_drop: ALL` (`--cap-drop ALL`) must add these four (`cap_add`), as the Compose file in this repository does. With rootless Docker or Podman (or another user namespace), the uid the server runs as (10001, or the directory's owner) must also be inside the subordinate uid range mapped into the container (`/etc/subuid`, `/etc/subgid`; the default 65536-wide range covers 10001). Either problem makes the container exit with `pong-entrypoint: cannot switch to uid ...`, naming both causes.

These configurations started with earlier images (as root) and now exit at once with an explicit message: a `DATABASE_PATH` directly under `/app` or relative to it without a directory of its own (such as `ghm.db`), a database in a new directory on the container's own filesystem (no volume mounted there, such as `/srv/ghm.db`), and `:memory:` or `file:` URIs (their directory is `/app`, which belongs to root and is not a volume). Use a path on a volume, such as the default `data/ghm.db`. `SQLITE_TMPDIR` should likewise be a directory of its own on a volume (the Compose file uses `/app/data/tmp`).

### Build from Source

```bash
git clone https://github.com/getpong/pong-backend-go.git
cd pong-backend-go
go build -o pong ./cmd/server
export ADMIN_API_KEY="pong_$(openssl rand -hex 24)"
echo "$ADMIN_API_KEY"   # your admin credential: store it, and reuse the same value on every start
./pong
```

Generate the key once: starting with a new value rotates it and the previous one stops working.

### Outbound destinations (SSRF protection)

Monitors and webhook/Slack alert contacts make the server connect to addresses chosen by users. The destination policy decides whether those may be private:

- `ALLOW_PRIVATE_TARGETS` unset: private targets are **allowed** in pure API-key-only mode (neither `AUTH0_DOMAIN` nor `AUTH0_AUDIENCE` set: you are the only tenant and may want to monitor your LAN), and **refused** (strict) as soon as either Auth0 variable is set, even if the other is missing and Auth0 login is therefore not enabled. Set `ALLOW_PRIVATE_TARGETS=true` or `false` to override. The startup log line `outbound destination policy` shows the result and why.
- When strict, the server refuses loopback, RFC 1918, link-local (including the cloud metadata address 169.254.169.254), CGNAT, IPv6 unique-local, multicast, documentation and other reserved ranges, plus any prefix in `BLOCKED_TARGET_CIDRS` (use it for internal services that live on public-range addresses). The check happens on every connection after DNS resolution, so redirects, hosts with several addresses and DNS rebinding are covered. Environment HTTP proxies are not used for checks.
- `TENANT_DNS_RESOLVERS` sends every name lookup made for users (checks, alert deliveries, DNS monitors without their own resolver) to the given resolvers instead of the server's own. If the server's resolver is internal (split-horizon), users could otherwise reach or read the records of names only it resolves. When strict and the variable is unset, the server uses `8.8.8.8` and `1.1.1.1` (in that order); with private targets allowed (self-hosted default) unset still means the server's own resolver, so internal host names keep resolving. `TENANT_DNS_RESOLVERS=system` uses the server's own resolver in every mode (the behaviour of earlier versions when unset; the server then warns at startup when strict). With the default resolvers, the server checks once at startup that they answer and logs an error naming these options if they do not (for example when a firewall blocks outbound DNS). With private targets allowed, setting resolvers makes internal names (such as single-label hosts) stop resolving, and the server warns about that. When strict, every resolver must be a public address (and not in `BLOCKED_TARGET_CIDRS`), otherwise the server does not start. The startup log line `outbound destination policy` shows the resolvers in use and where they come from (`tenant_dns_resolvers_source`).
- What users see: creating or editing a monitor, custom DNS resolver or webhook/Slack contact with a literal private address, `localhost` or an internal-only name (`.local`, `.internal`, single-label hosts; DNS monitors may query single-label public names such as `com`) is rejected with `400`. At check time a refused address gives the result message `destination not allowed`, and a name that does not exist or resolves only to refused addresses gives `host not found or not allowed` (one message for both, so users cannot probe which internal names exist). DNS monitors report `no public answer (...)` instead of echoing private records. The alert contact test button answers `502` with the same messages.
- HTTP checks follow up to 10 redirects; Basic Auth and the custom auth header are only sent while the redirect stays on the target's exact host, scheme and port (or the http to https upgrade of it), and are dropped for the rest of the chain otherwise.

Switching an existing installation to strict does not change stored data: monitors and contacts that already point at private addresses stay, but their checks report `destination not allowed` (the monitor goes down and alerts fire) and alerts to such webhook/Slack contacts fail. They can still be renamed; changing their target requires an allowed one. Point them at public addresses, delete them, or set `ALLOW_PRIVATE_TARGETS=true` if every user is trusted.

### Email contacts and verification

When verification is required, a new email alert contact (or a contact whose address or type changes to email) receives nothing until its address is confirmed:

- Default: **required** when `AUTH0_DOMAIN` or `AUTH0_AUDIENCE` is set and SMTP is configured (`SMTP_HOST`); **not required** in pure API-key-only (self-hosted) mode or without SMTP. `REQUIRE_EMAIL_VERIFICATION=true`/`false` overrides it; any other value stops startup. The startup log line `email verification policy` shows the result and why. If verification is required while SMTP is not configured, the server warns at startup: contacts can be created but stay unverified, and Resend answers `503` instead of claiming an email was sent.
- The verification email is sent while the request waits (up to about 15 seconds for the SMTP server). Creating or updating a contact answers the contact plus `verification_email_sent`: `true` only when this request sent a verification email and the SMTP server accepted it, `false` when none was needed and when none could be sent (no SMTP, or the SMTP server failed; the contact then stays unverified with no link on its way). Resend answers `200` only once the SMTP server accepted the email, `503` without SMTP and `502` when sending failed. Two consequences: a shutdown waits at most 10 seconds for requests, so a verification email still being sent then is abandoned (the contact is saved; the user presses Resend); and a client that gives up on a slow create and sends it again creates a second contact (the first is saved too): delete the duplicate.
- The server emails a link (valid for 72 hours, single use). Opening it shows a confirmation page naming the service; only pressing its button (a `POST` to the same URL) verifies the address, so mail security scanners that fetch links do not verify anything. Malformed or expired links answer `404` when opened; unknown or already-used links show the confirmation page and answer `404` when confirmed. A link verifies only the address it was sent to: earlier links work only while the contact's address is the one they were sent to. Renaming a contact keeps its pending link.
- Limits: the test button allows 3 tests per contact then 1 per 20 seconds, and 10 per user then 1 per 6 minutes; an unverified email contact cannot be tested. Verification emails (new contact, address change, Resend) share a per-user budget of 5, then 1 per 12 minutes (a contact or address change that fails to save gives its unit back); Resend is also limited to 1 per minute per contact. A user can hold at most 10 unverified email contacts (enforced atomically with the insert or update); verify or delete some to add more.
- Addresses must be a single plain address (no display name), ASCII only (enter an internationalised domain in its `xn--` form) and use a domain name: `user@[192.0.2.1]` and IP-address domains are refused. When private targets are refused (see above), internal-only domains (`localhost`, single-label names, `.local`, `.internal`, ...) are refused too, when saving, and when sending alerts, test emails and verification emails.
- Contacts created while verification was off stay verified when it is turned on; only new or changed addresses need confirmation. With verification off, saving a contact marks it verified.
- Alert email cap: a contact is sent at most `MAX_ALERT_EMAILS_PER_HOUR` alert emails one by one (default 20, `0` = no cap) in any rolling hour. Further alerts are not dropped: they are recorded in the alert log as `deferred` and delivered in a summary email, sent no earlier than 1 minute after the first deferred alert (so a burst arrives as one email). A summary lists each monitor with deferred alerts (up to 100 per email; more follow in the next summary) with its state when the summary is written (up, down, paused, or unknown after a history reset, with its latest check message) and how many alerts were deferred and when; so after a burst the last email about each monitor gives its real state. While any alert of the contact waits for a summary, new alerts join it; once the summary is accepted and fewer than the cap were emailed one by one in the last hour, alerts are emailed one by one again. The last individual email the cap allows says so. Deferred alerts are in the database: a restart or a stop with alerts pending delivers them after the start; a contact changed to another type or back to unverified gets them recorded as `refused`; a deleted contact or monitor takes them with it; a history reset keeps them. Alerts still deferred after 24 hours (summaries kept failing) are given up: recorded as `failed` with a detail saying so, logged once as an error, and the contact gets individual emails again. With the cap on, an email alert that a full backlog (more than 16 waiting for one contact) would drop is deferred instead, unless the server's queue of alert log rows waiting to be written (1000) is full too (a database that stays busy): then it is dropped and only counted in the server log. Setting `MAX_ALERT_EMAILS_PER_HOUR=0` stops new deferrals; alerts deferred before still go out in a summary (or are given up after 24 hours), while new alerts are emailed one by one. The count is read from the alert log, so a restart does not reset it; only alert emails count (sent rows with `channel = 'email'`): test and verification emails have their own limits (above), Slack and webhook alerts are not capped, and the webhook alerts of a contact changed to email do not count.
- Bounds of the cap. Emails: at most the cap plus 12 summaries per contact in any rolling hour, whatever the SMTP server does, because summaries are spaced at least 5 minutes after the previous attempt, failed or not (plus one per restart: the spacing is kept in memory). Delay, with an SMTP server that answers within a few seconds: an alert is in the inbox at most 5.5 minutes after it was deferred, plus 5 minutes per further 100 monitors waiting for the same contact. With a slow SMTP server, summaries share the alert send slots (64 at once) and a summary round does not wait for slow sends, so N contacts due at once take about N / 64 × 15 seconds more (the send timeout). With a failing SMTP server: retries 5, 10, 20, 40 and then every 60 minutes, given up after 24 hours. A relay that accepts a summary but answers after the timeout can cause a duplicate, at most one per retry. Known limit: several instances on one database each send summaries, so a contact can get duplicates. Stopping the server with the database locked by another process takes up to about 8 seconds for the alerter: SQLite's 5-second lock wait is not cut short, and the alerter starts no new log write 3 seconds after the stop.
- Finding deferred alerts: the summary emails list them; the server log has `alert email deferred to a summary (contact over its hourly cap)` per alert and `alert summary email sent` per summary (`failed to send alert summary email` on failure); an operator can query the database, for example `SELECT sent_at, monitor_id, alert_contact_id, status, detail FROM alert_log WHERE status IN ('deferred', 'summarized') ORDER BY sent_at DESC LIMIT 50;` (`deferred` = still waiting, `summarized` = delivered in a summary email, with its time in `detail`). The API does not expose the alert log.
- Alert log: every alert delivery is recorded in the `alert_log` table with its outcome in `status`: `sent` (accepted by the SMTP server, webhook or Slack), `failed` (attempted and failed: SMTP error, webhook error or non-2xx answer, SMTP not configured), `refused` (not attempted: unverified email contact, address or destination not allowed), `deferred` and `summarized` (over the cap above), the reason in `detail`, and the contact type at the time in `channel`. Rows written before this version have `unknown` (they recorded failed deliveries too) and an empty `channel`. Alerts dropped because a contact's backlog was full (more than 16 waiting for one contact), coalesced into a newer alert for the same monitor, or abandoned at shutdown are not recorded (the server log counts them); with the cap on, an email alert that would be dropped for a full backlog is recorded as `deferred` and goes into the next summary instead.

Upgrading:

- On Auth0 deployments with SMTP configured, verification is now on by default (set `REQUIRE_EMAIL_VERIFICATION=false` to keep the old behaviour).
- `REQUIRE_EMAIL_VERIFICATION` accepts only boolean values (`true`, `false`, `1`, `0`, ...); anything else stops startup (before, any value other than `true` meant off).
- With `SMTP_HOST` set, `SMTP_FROM` and `SMTP_FROM_NOREPLY` must each be one address with an optional display name (`alerts@example.com` or `Pong <alerts@example.com>`), otherwise the server does not start. If `SMTP_FROM` is not set (earlier versions then sent mail with an empty sender), the server uses `SMTP_USER` when it is an email address, otherwise `pong@` and the `BASE_URL` host name, and warns at startup: set `SMTP_FROM` explicitly.
- Verification links mailed before the upgrade no longer work (they are not bound to an address): users press Resend. The database migration `006_alert_contact_verify_address.sql` adds the column for this and runs automatically.
- Existing email contacts whose address is no longer accepted (display-name forms, IP or bracketed domains, non-ASCII addresses and, when private destinations are refused, internal domains) are no longer sent alerts; the failure is logged on the server, and the alert log records the alert as `refused`.
- Alert emails beyond 20 per contact per rolling hour are grouped into summary emails by default (see above); nothing is dropped. Set `MAX_ALERT_EMAILS_PER_HOUR=0` to keep the old behaviour (every alert emailed one by one).
- The migration `009_alert_log_status.sql` runs automatically at startup: it adds the `status`, `detail` and `channel` columns to `alert_log` (existing rows get `unknown` and an empty channel, so they do not count towards the cap) and two indexes; it takes about as long as reading the alert log once. Queries that read `alert_log` directly and treated every row as sent should filter on `status = 'sent'`. Unverified email contacts now get a `refused` row per alert instead of none.
- Creating or updating an email contact that needs verification, and Resend, now wait for the SMTP server instead of answering at once (up to about 15 seconds). Responses to create and update gain the field `verification_email_sent`; Resend can answer `502` when the SMTP server refused or failed (before, it answered `200` "sent" and the failure was only logged).

### Behind a reverse proxy: client address and rate limits

Public endpoints are rate limited per client address:

- `POST /api/v1/waitlist`
- `GET`/`POST /api/v1/heartbeat/{token}` (per client, then per monitor, plus a limit on wrong `X-Secret` guesses)
- `GET`/`POST /status/{token}` (page views, and password attempts per client, per page, per account and overall)
- `GET`/`POST /verify-email/{token}` (confirmation page and confirmation, one shared limit per client)

Some authenticated endpoints that make the server send email or requests on a user's behalf are limited per user and per contact rather than per client address (see [Email contacts and verification](#email-contacts-and-verification) for the numbers): `POST /api/v1/alert-contacts/{id}/test`, `POST /api/v1/alert-contacts/{id}/resend`, and creating or changing the address of an email contact.

Over the limit the server answers `429 Too Many Requests` with a `Retry-After` header (seconds), which cross-origin browser clients can read (`Access-Control-Expose-Headers: Retry-After`). Every request body is capped at 1 MiB (`413` above that).

By default the client address is the address of the TCP connection, because any client can forge forwarding headers. Behind a reverse proxy that address is the proxy's, so **every client shares one bucket** and a single busy client can get everyone limited. Tell the server how to find the real client, using exactly one of:

- **Cloudflare:** `TRUSTED_PROXY_HEADER=CF-Connecting-IP`.
- **nginx:** `proxy_set_header X-Real-IP $remote_addr;` and `TRUSTED_PROXY_HEADER=X-Real-IP`, or `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;` and `TRUSTED_PROXY_HOPS=1` (one more per additional proxy that appends to `X-Forwarded-For`, e.g. 2 for Cloudflare in front of nginx).

The header must be one your proxy always overwrites, and the server must only be reachable through that proxy: otherwise clients can set the header themselves and pick their own bucket. If both are set, the header wins; a missing or malformed value falls back to the connection address. IPv6 clients are grouped by /64.

The HTTP server also closes connections that do not send their request headers within 10 seconds or their whole request within 30 seconds, gives each response 60 seconds, and accepts at most 64 KiB of request headers.

The server's request log shows the path without its query string, with the token of heartbeat, status page and email verification URLs replaced by `{token}` (for example `path=/api/v1/heartbeat/{token}`); failed webhook and Slack deliveries are logged with the destination's scheme and host only. Your reverse proxy keeps its own access log: if it records full URLs, those tokens appear there (configure it to drop or mask them if its logs are shared).

The session cookie of password-protected status pages is marked `Secure` when the connection is TLS, when `BASE_URL` starts with `https://`, or when any `X-Forwarded-Proto` value says `https` (a TLS-terminating proxy). Forwarding headers can only add the attribute, never remove it, so a client forging them can only affect its own cookie. If you serve the API over HTTPS behind a proxy that does not send `X-Forwarded-Proto`, set `BASE_URL` to the `https://` address. With an `https://` `BASE_URL`, status page passwords do not work for visitors reaching the server over plain HTTP (browsers drop `Secure` cookies set over HTTP, except on `localhost`).

### Per-user limits on the authenticated API

Each account (all its API keys and browser sessions together) is limited on every authenticated endpoint (`/api/v1/` except the public ones above):

- `USER_MAX_CONCURRENT` requests in progress at once (default 10), and at most 3 at once for `GET /api/v1/uptime/daily` (up to about 23 MB of memory each, held until a slow client has read the answer). The count covers the whole response, so slow readers cannot hold more than that.
- A token bucket of `USER_RATE_BURST` requests (default 1000) refilled at `USER_RATE_LIMIT` requests per minute (default 1200, that is 20 per second).

Over a limit the server answers `429` with `Retry-After` and `{"error": "rate limit exceeded"}`. The defaults apply when `AUTH0_DOMAIN` or `AUTH0_AUDIENCE` is set; in pure API-key-only (self-hosted) mode there is no per-user limit unless you set the variables. `0` disables a limit (`USER_RATE_LIMIT=0`, `USER_MAX_CONCURRENT=0`); values above 1,000,000 (`USER_RATE_LIMIT`, `USER_RATE_BURST`) or 100,000 (`USER_MAX_CONCURRENT`), and other invalid values, stop startup. The startup log line `API access policy` shows the values.

Why these numbers: the web app polls the dashboard every 30 seconds with one monitors request plus one timeline request (`GET /api/v1/uptime/daily`; for accounts above 3,000 monitors, one timeline request per 500 monitors, sent one after another), or the monitor detail every 15 seconds with a few, about 0.3 requests per second for 5 open tabs of an ordinary account, far below 20 per second; 10 concurrent requests fit several tabs refreshing at the same moment. A script creating or updating 1000 monitors in a row at full speed fits in the burst, and a longer sequential script slows to 20 requests per second only after that (it sees `429` with `Retry-After: 1`). A single account can no longer hold hundreds of slow connections: at most 10 requests, of which 3 daily uptime batches (about 70 MB). Memory for the limiter is bounded (at most 20,000 accounts tracked, about 3 MB; counters exist only for requests in progress).

### Browser access (CORS)

`CORS_ALLOWED_ORIGINS` lists the web origins allowed to call the authenticated API from a browser, comma-separated, each as `scheme://host[:port]` (for example `CORS_ALLOWED_ORIGINS=https://app.example.com,http://localhost:4200`; a trailing `/` and default ports are ignored, paths, wildcards and `null` are refused and stop startup). Every origin must be listed explicitly, there are no wildcards: list each preview hostname of the web app, and `http://localhost:4200` if you run the web app locally against this server. With it set:

- authenticated endpoints send `Access-Control-Allow-Origin` only to listed origins, always with `Vary: Origin`; preflight requests from other origins get no `Access-Control-Allow-*` headers, so the browser refuses the call. Credentials (cookies) are never allowed: the web app sends bearer tokens;
- `GET /healthz`, heartbeat pings and `POST /api/v1/waitlist` stay open to every origin (`*`): they need no credentials (a browser may send a heartbeat secret in `X-Secret`);
- status pages and email verification pages send no CORS headers (they are opened as pages, not fetched).

Unset (or `*`), every origin is allowed everywhere, as in earlier versions; the server warns at startup when Auth0 is configured and the variable is unset. CORS only restricts browsers: API keys keep working from scripts and servers.

Upgrading:

- No action needed. To restrict browser access, set `CORS_ALLOWED_ORIGINS` to your web app's origin (`*` silences the warning and keeps every origin).
- On servers with `AUTH0_DOMAIN` or `AUTH0_AUDIENCE` set, the per-user limits above are now on: a client sending more than 1000 requests in a burst and then over 20 per second, or more than 10 at once, gets `429`. Set `USER_RATE_LIMIT=0` and `USER_MAX_CONCURRENT=0` to turn them off.
- When strict, tenant lookups now go to `8.8.8.8` and `1.1.1.1` unless `TENANT_DNS_RESOLVERS` is set (see [Outbound destinations](#outbound-destinations-ssrf-protection)). If the server cannot reach them (outbound DNS blocked), every tenant check reports `host not found or not allowed` and the startup log has an error: allow outbound DNS to them, set other public resolvers, or set `TENANT_DNS_RESOLVERS=system` for the previous behaviour. If `BLOCKED_TARGET_CIDRS` covers one of them, the server does not start until you choose resolvers. Self-hosted servers with private targets allowed are not affected.
- The status page session cookie is now also `Secure` when `BASE_URL` is `https://`, and an `X-Forwarded-Proto` list containing `https` anywhere marks it `Secure` (earlier versions read only the first value).

### Plan limits

With `ENFORCE_PLAN_LIMITS=true` each user's plan (`free`, `pro`, `business`, `selfhosted`, see `internal/config/plans.go`) limits the number of monitors (paused ones included), the minimum check interval (heartbeat monitors included) and the number of alert contacts. Over a limit the API answers `403` with a message such as `monitor limit reached (25/25 on free plan)`.

- The counts are checked in the same statement as the insert, so parallel requests cannot go past them.
- Editing a monitor checks the minimum interval only when `interval_secs` changes; other edits of a monitor whose interval is below the minimum (for example one created before enforcement was turned on) still work.
- Resuming a paused monitor is refused while the user already has as many enabled monitors as the plan allows (possible only after a downgrade) or while its interval is below the plan's minimum.
- An admin plan change (`PUT /api/v1/admin/users/{id}/plan`) raises, in the same transaction, the interval of the user's monitors below the new plan's minimum to that minimum, and answers with the user's counts against the new limits (`monitors`, `max_monitors`, `alert_contacts`, `max_alert_contacts`, `over_limit`, `intervals_raised`; `-1` means unlimited). Nothing is deleted or paused: a user above a count keeps what they have but cannot add monitors or contacts, nor resume paused monitors past the monitor count, until under it.
- Turning `ENFORCE_PLAN_LIMITS` on does not change existing monitors: intervals below a plan's minimum stay until edited or until the next plan change. To apply the minimum of the free plan at once, stop the server and run `UPDATE monitors SET interval_secs = 300 WHERE interval_secs < 300 AND user_id IN (SELECT id FROM users WHERE plan = 'free');` (likewise 60 for `pro`, 30 for `business`).
- Without `ENFORCE_PLAN_LIMITS` (the default) none of this applies.

### Database: retention and durability

**Retention.** Check results and alert logs older than `RETENTION_DAYS` are deleted at startup and then every 24 hours. `RETENTION_DAYS=0` (or any negative value) disables pruning: everything is kept (a warning is logged at startup). Earlier versions deleted all check results and alert logs with `0`, and nothing with a negative value. The pruner deletes in small batches (2000 row ids per transaction, each holding SQLite's write lock for a few tens of milliseconds) and pauses between batches, so checks, heartbeats and the API keep writing while it runs; a large backlog (for example after lowering `RETENTION_DAYS`) takes minutes instead of blocking writes. Stopping the server interrupts it after the current batch; the next start continues. The log shows `pruned check results` with the number deleted and the time taken.

Earlier versions deleted everything in one statement that scanned the whole `check_results` table while holding the write lock. Once the table had a few million rows this took longer than the 5 second lock timeout, and check results written meanwhile failed and were lost (`failed to save check result ... database is locked`). Measured on a laptop SSD with 8.6 million check results (300 monitors, 120 days) and 100 check results written per second: the old daily prune held the lock for 3.3 to 4.8 seconds (3.5 seconds even with nothing to delete), and deleting a 30-day backlog (2.2 million rows) held it for 6 to 12 seconds, during which inserts failed. The batched pruner takes 1.3 seconds for the daily prune and 37 seconds for that backlog; no insert failed and the slowest one waited under 350 ms (35 ms without pruning). Slower disks (small cloud volumes) make each batch and the whole prune slower; the pause between batches grows with the batch time, so writers keep at least half of the time.

**Daily uptime.** Uptime timelines are read from a small table with one row per monitor and UTC day (number of checks and of successful ones), updated in the same transaction as every check result, so a timeline reads at most one row per day instead of every check of the period. These rows are kept for `RETENTION_DAYS` or 366 days, whichever is longer, even after the check results of that day were pruned: with `RETENTION_DAYS` shorter than the timeline (for example 30 days with the 90-day status page), days older than the retention keep showing their real uptime and number of checks instead of 100% with 0 checks. Days whose check results were deleted before the upgrade cannot be recovered and still show 100% with 0 checks, and the day at the retention boundary, partly pruned at upgrade time, shows only the checks that were left. Resetting a monitor's history deletes its daily rows too. With pruning disabled (`RETENTION_DAYS=0`) they are kept forever, like everything else.

**Uptime percentages** (`GET /api/v1/monitors/{id}/uptime?hours=N` and the 24-hour figure of status pages) read the check results only for the first, partial UTC day of the window and the daily uptime table for the following days, so a 90-day percentage reads at most one day of check results instead of all 90 (measured for a monitor checked every 30 seconds: about 42 ms before, 0.4 ms after; the 24-hour figure reads between 0 and 24 hours of check results depending on the time of day). The values are the same as before as long as no check result after the window start was ever pruned, for example when the window is shorter than the shortest `RETENTION_DAYS` used since the upgrade (raising `RETENTION_DAYS` or disabling pruning does not bring back check results already deleted). A window reaching into pruned days (for example `hours=2160` with `RETENTION_DAYS=30`, or after `RETENTION_DAYS` was raised from 30 to 90) now counts the checks recorded for the days older than the retention, like the timelines, instead of only the check results still stored; its first, partial day counts only the check results left of it.

**Public status pages** cache each monitor's 24-hour uptime and 90-day timeline for 30 seconds (at most 1024 monitors, about 5 MB), so a page viewed often costs two small queries per view. Changes to the page (name, description, password, monitors) and to monitors (name, status, pause) show at once; a history reset shows at once; new check results show within 30 seconds. Passwords and sessions are checked on every view as before.

**Durability (`SQLITE_SYNCHRONOUS`).** The database runs in WAL mode with `synchronous=NORMAL` by default (earlier versions used SQLite's default, `FULL`):

- `NORMAL`: a commit is written to the WAL file but not fsynced. The WAL is fsynced at each checkpoint: SQLite checkpoints on its own after about 4 MB of WAL (1000 pages), which a quiet server can take hours to write, so the server also checkpoints every minute. If the process crashes or is killed, nothing committed is lost. If the machine loses power or the OS crashes, the commits made since the last checkpoint may be rolled back: normally up to about one minute of writes (check results, but also monitor, contact and API key changes and email verifications made in that minute); a commit made while a read that started before it was still running waits for the next checkpoint after that read. The database is never corrupted.
- `FULL`: the WAL is also fsynced on every commit, so a committed transaction survives a power loss, at the cost of one fsync per write. With a real flush on every fsync (as on Linux), a single writer on a laptop SSD committed about 210 check results per second with `FULL` and 8,400 with `NORMAL`; on a cloud volume where an fsync takes a few milliseconds, `FULL` caps writes at a few hundred per second, shared by checks, heartbeats and the API.

Set `SQLITE_SYNCHRONOUS=FULL` if you need every committed write to survive a power loss (for example on hardware without a reliable write cache).

**Connections.** The server opens at most `max(32, WORKER_COUNT + 16)` SQLite connections (each has its own page cache, up to about 2 MB); earlier versions had no limit, and a burst of slow API reads could open hundreds of them.

Upgrading:

- The default `synchronous` setting changes from `FULL` to `NORMAL` (see above); set `SQLITE_SYNCHRONOUS=FULL` to keep the old behaviour.
- `RETENTION_DAYS=0` now disables pruning instead of deleting all history.
- On shutdown the server waits up to 10 seconds for in-flight HTTP requests, then up to 10 seconds for the scheduler, alerter, pruner (which finishes its current batch: at most the 5 second lock timeout plus the batch) and the checkpointer, then exits. Docker sends `SIGKILL` 10 seconds after `SIGTERM` by default (`stop_grace_period` in Compose, `--stop-timeout` for `docker run`); being killed at that point is safe for the database (committed data is kept, unfinished transactions roll back), set 25s or more to let the server finish cleanly.
- The migration `007_drop_redundant_check_results_index.sql` runs automatically at startup and drops the index `idx_check_results_monitor_id`, which duplicated the `(monitor_id, checked_at)` index. On a large database it delays startup by a few seconds (2.3 seconds for 8.6 million check results on a laptop SSD, longer on slow disks); the freed space is reused by new rows, the file does not shrink (run `VACUUM` offline if you want the space back). The first prune after the upgrade may run for a while if a backlog accumulated (for example because earlier prunes failed); it runs in the background.
- The migration `008_daily_uptime.sql` runs automatically at the first start after the upgrade and builds the daily uptime table from the existing check results. The server does not serve requests or run checks until it is done: 4.5 to 6.5 seconds for 5.2 million check results on a laptop SSD, so roughly 8 to 12 seconds for 9 million (extrapolated, not measured; slower disks take longer). It sorts the results in SQLite temporary files: about 42 bytes per check result were measured (125 MB for 3 million on a laptop SSD), so plan for about 400 MB per 9 million. They go to the directory in `SQLITE_TMPDIR`, else `TMPDIR`, else `/var/tmp`, `/usr/tmp`, `/tmp` (the first writable one); set `SQLITE_TMPDIR` to put them on a disk with room (for Docker, a mounted volume). They are deleted when the migration ends. Its own new table is small (one row per monitor and day). It runs in one transaction: if the server is stopped or killed meanwhile, or the temporary files cannot be written (disk full), nothing is kept, the server logs `failed to run migrations` and exits, and the next start runs it again from the beginning (checked with a write failure during the sort: database intact, the restart completed it). Heartbeat pings sent while it runs fail as during any restart.
- Downgrading after this upgrade and upgrading again: the previous version keeps working on the upgraded database (the trigger keeps filling the daily uptime table), but its history reset does not clear that table, and the migration does not run a second time. If you reset a monitor's history while downgraded, its timeline keeps the counts from before the reset (plus the new ones) for up to 366 days. To repair, stop the server and run on the database file (`DATABASE_PATH`) either, for one monitor (`7` here):

  ```sql
  BEGIN;
  DELETE FROM daily_uptime WHERE monitor_id = 7;
  INSERT INTO daily_uptime (monitor_id, day, total_checks, up_checks)
  SELECT monitor_id, substr(checked_at, 1, 10), COUNT(*), SUM(status = 'up')
  FROM check_results WHERE monitor_id = 7
  GROUP BY monitor_id, substr(checked_at, 1, 10);
  COMMIT;
  ```

  or for all monitors (as long as the migration takes):

  ```sql
  BEGIN;
  DELETE FROM daily_uptime;
  INSERT INTO daily_uptime (monitor_id, day, total_checks, up_checks)
  SELECT monitor_id, substr(checked_at, 1, 10), COUNT(*), SUM(status = 'up')
  FROM check_results NOT INDEXED
  WHERE monitor_id IN (SELECT id FROM monitors)
  GROUP BY monitor_id, substr(checked_at, 1, 10);
  COMMIT;
  ```

  A rebuild can only use the check results still stored: days older than `RETENTION_DAYS` lose their counts and show 100% with 0 checks again.
- After the upgrade, check results take slightly longer to write (one more row update in the same transaction: on a laptop SSD a scheduler result went from about 52 to 70 microseconds, a heartbeat ping from 26 to 38); the daily uptime timelines and status pages no longer read the check results of every day of the period.
- Timelines for days older than `RETENTION_DAYS` now show the uptime recorded for those days (see Daily uptime above) once the upgraded server has seen them; for days still inside `RETENTION_DAYS` the values are unchanged.
- Uptime percentages over windows reaching into pruned days (longer than `RETENTION_DAYS`, or than a shorter `RETENTION_DAYS` used earlier) now include the checks recorded for those days (see Uptime percentages above); windows with no pruned check results give the same values as before.
- Several instances may start on the same database at the same time: each migration is applied by exactly one of them inside a write-locked transaction, and the others wait (logging `waiting for another instance to finish database migrations` at most every 30 seconds, for up to 30 minutes, which covers a long `008` backfill) and then continue without applying it again. Before, a second instance starting during a migration could fail with `database is locked` or try to apply the same migration twice. A start with nothing to migrate does not take the write lock. A supervisor that kills a server which does not become ready in time kills a waiting instance too, which then waits again at its next start: if instances can start together during an upgrade, give the start more time than the longest migration (systemd `TimeoutStartSec`, a Kubernetes `startupProbe` with `failureThreshold` × `periodSeconds`, or Docker health check `start_period`), up to 30 minutes, or start one instance first and the others once it serves requests.
- A check result that cannot be saved because the database stayed locked for more than its 5 second lock timeout is retried twice (after about 0.5 and 1.5 seconds), with the monitor's next check held back meanwhile, instead of being dropped at once. A result that still cannot be saved is dropped (logged as `failed to save check result after retries, dropped`): no row, no state change, no alert from it; the next check records the condition again, and with a confirmation count above 1 the dropped failure does not count. After such a drop, results get a single attempt (no retries, so a database that keeps failing is not loaded further) until one is saved again. A result is never written twice: only failures before the commit are retried.
- Heartbeat pings are now recorded in one transaction (ping time, status, failure count and check result together) and answer `503` with `Retry-After` instead of `404` when the database is busy (see [API Usage](#api-usage)); scripts that treated any non-200 answer as "wrong token" should retry `503`. A database write waiting for the lock (up to its 5 second timeout) is not interrupted when the client disconnects or the server shuts down: the request ends when the wait does (a ping whose client left is logged at Info level, not as an error).
- The `-wal` file next to the database no longer grows with the size of a prune: deleting a 2.2 million row backlog in one statement grew it to about 190 MB, the batched prune keeps it between 10 and 45 MB (SQLite does not shrink it afterwards while the server runs).

## Configuration

| Variable | Default | Description |
|----------|---------|-------------|
| `ADMIN_API_KEY` | — | Bootstrap admin API key (enables API-key-only mode); at least 32 random characters, `pong_` prefix required with Auth0 and recommended otherwise (`echo "pong_$(openssl rand -hex 24)"`), see [Admin API key](#admin-api-key) |
| `AUTH0_DOMAIN` | — | Auth0 tenant domain (for hosted service) |
| `AUTH0_AUDIENCE` | — | Auth0 API identifier |
| `BASE_URL` | `http://localhost:8080` | Public URL for email verification links |
| `PORT` | `8080` | HTTP server port |
| `DATABASE_PATH` | `data/ghm.db` | SQLite database path |
| `WORKER_COUNT` | `20` | Concurrent check workers |
| `CHECK_TICK_SECONDS` | `1` | Scheduler tick interval |
| `RETENTION_DAYS` | `90` | Days to keep check results and alert logs; `0` or negative disables pruning (keep everything), see [Database](#database-retention-and-durability) |
| `SQLITE_TMPDIR` | — (`TMPDIR`, else `/var/tmp`, `/usr/tmp`, `/tmp`) | Directory for SQLite temporary files (large sorts, such as the `008_daily_uptime.sql` migration, about 42 bytes per check result); put it on a disk with room, and on a volume with a read-only root filesystem (the Compose file uses `/app/data/tmp`). The Docker entrypoint creates it as the server's user, see [Data volume ownership](#data-volume-ownership) |
| `SQLITE_SYNCHRONOUS` | `NORMAL` | SQLite `synchronous` setting, `NORMAL` or `FULL`: with `NORMAL` the last commits can be lost on power loss or OS crash (not on a crash of the server process), see [Database](#database-retention-and-durability); invalid values stop startup |
| `SMTP_HOST` | — | SMTP server for email alerts |
| `SMTP_PORT` | — | SMTP port (typically 587) |
| `SMTP_USER` | — | SMTP username |
| `SMTP_PASS` | — | SMTP password |
| `SMTP_FROM` | `SMTP_USER` if an email address, else `pong@<BASE_URL host>` (with a warning) | Sender for alerts: one address, optional display name; invalid values stop startup when `SMTP_HOST` is set |
| `SMTP_FROM_NOREPLY` | `SMTP_FROM` | Sender for verification emails; same format and check |
| `MAX_ALERT_EMAILS_PER_HOUR` | `20` | Most alert emails one contact is sent one by one in any rolling hour; further alerts go into summary emails (at most one per 5 minutes, none dropped); `0` = no cap; see [Email contacts](#email-contacts-and-verification); invalid or negative values stop startup |
| `ENFORCE_PLAN_LIMITS` | `false` | Enable plan-based resource limits |
| `REQUIRE_EMAIL_VERIFICATION` | `true` if `AUTH0_DOMAIN` or `AUTH0_AUDIENCE` is set and `SMTP_HOST` is set, otherwise `false` | Require new email contacts to confirm their address before receiving alerts, see [Email contacts and verification](#email-contacts-and-verification); invalid (non-boolean) values stop startup |
| `ENCRYPTION_KEY` | — | 64-char hex key for encrypting monitor credentials (required for HTTP auth) |
| `ALLOW_PRIVATE_TARGETS` | `true` without Auth0, `false` if `AUTH0_DOMAIN` or `AUTH0_AUDIENCE` is set | Let monitors and webhook/Slack contacts reach private and other non-public addresses, see [Outbound destinations](#outbound-destinations-ssrf-protection) |
| `BLOCKED_TARGET_CIDRS` | — | Comma-separated CIDRs or IPs refused in addition to the built-in list (only when private targets are refused); invalid values stop startup |
| `TENANT_DNS_RESOLVERS` | `8.8.8.8,1.1.1.1` when private targets are refused, otherwise the system resolver | Comma-separated resolver IPs (`ip` or `ip:port`, port 53 by default) for every lookup made for users, or `system` for the server's own resolver; must be public when private targets are refused; invalid values stop startup |
| `TRUSTED_PROXY_HEADER` | — | Single-value header set by your reverse proxy with the client address (e.g. `CF-Connecting-IP`, `X-Real-IP`), used for rate limits, see [Behind a reverse proxy](#behind-a-reverse-proxy-client-address-and-rate-limits) |
| `TRUSTED_PROXY_HOPS` | `0` | Number of trusted proxies appending to `X-Forwarded-For`; `0` ignores the header. `TRUSTED_PROXY_HEADER` wins if both are set |
| `CORS_ALLOWED_ORIGINS` | — (any origin) | Comma-separated origins (`https://app.example.com`) allowed to call the authenticated API from a browser, or `*`; invalid values stop startup, see [Browser access](#browser-access-cors) |
| `USER_RATE_LIMIT` | `1200` if `AUTH0_DOMAIN` or `AUTH0_AUDIENCE` is set, else `0` | Authenticated requests per minute per account (sustained); `0` disables, see [Per-user limits](#per-user-limits-on-the-authenticated-api) |
| `USER_RATE_BURST` | `1000` | Requests an account may send at once before `USER_RATE_LIMIT` applies |
| `USER_MAX_CONCURRENT` | `10` if `AUTH0_DOMAIN` or `AUTH0_AUDIENCE` is set, else `0` | Authenticated requests in progress at once per account (3 for `GET /api/v1/uptime/daily`); `0` disables |

Either `ADMIN_API_KEY` or `AUTH0_DOMAIN` must be set.

With Auth0, the server fetches the tenant's signing keys (JWKS) when the first Auth0 token arrives, refreshes them in the background once they are 5 minutes old, and refetches them before use once they are 10 minutes old. It contacts Auth0 at most once every 15 seconds, whatever clients send. A key removed at Auth0 stops being accepted at the latest 10 minutes after the last successful fetch, or, while fetches are failing, 10 minutes after the last failed attempt, and never later than 6 hours after the last successful fetch. If Auth0 cannot be reached, the last keys fetched therefore keep working for up to 6 hours; when no usable keys are available, requests with an Auth0 token get `503` with `Retry-After` (not `401`, so the web app does not log users out), and API keys keep working.

Generate an encryption key with `openssl rand -hex 32`.

## Architecture

Single Go binary, SQLite (WAL mode), no external dependencies.

```
Scheduler (1s tick)
  - query due monitors
  - dispatch to worker pool (20 goroutines)
  - workers run checks (HTTP/SSL/port/DNS/heartbeat)
  - write results to SQLite
  - on state change -> alert via webhook/Slack/email
```

## Hosted Service

Don't want to self-host? Use the hosted version at [getpong.dev](https://www.getpong.dev) — free tier includes 25 monitors.

## License

[MIT](LICENSE)
