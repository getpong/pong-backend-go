FROM --platform=$BUILDPLATFORM golang:1.25-alpine AS builder

ARG TARGETARCH

WORKDIR /build

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN CGO_ENABLED=0 GOOS=linux GOARCH=$TARGETARCH go build -o pong-backend-go ./cmd/server

FROM alpine:3.21

# The server runs as pong (10001:10001). setpriv (util-linux) lets the
# entrypoint drop from root to that user with exec, so the server stays PID 1
# and receives SIGTERM directly. /app/data is owned by that user, so a new
# named volume mounted there starts with that owner; data created as root by
# earlier images is handed over by the entrypoint.
# setpriv is its own package on Alpine 3.21 (setpriv-2.40.x, from util-linux);
# util-linux-misc is the fallback should it be folded back in. The build then
# fails at once unless the setpriv found first in PATH is util-linux's and
# lists every flag the entrypoint uses (busybox's /bin/setpriv applet has no
# --reuid). It only reads --help/--version, so it does not depend on how QEMU
# emulates setgroups or prctl in the arm64 and arm/v7 builds.
RUN apk add --no-cache ca-certificates tzdata \
    && { apk add --no-cache setpriv || apk add --no-cache util-linux-misc; } \
    && setpriv --version | grep -q util-linux \
    && help="$(setpriv --help)" \
    && for flag in --reuid --regid --clear-groups --no-new-privs; do \
           case "$help" in *"$flag"*) ;; *) echo "setpriv lacks $flag" >&2; exit 1 ;; esac; \
       done \
    && addgroup -S -g 10001 pong \
    && adduser -S -D -H -u 10001 -G pong -h /app -s /sbin/nologin pong \
    && mkdir -p /app/data \
    && chown 10001:10001 /app/data

WORKDIR /app

COPY --from=builder /build/pong-backend-go .
COPY --from=builder /build/migrations/ ./migrations/
COPY --from=builder /build/templates/ ./templates/
COPY --chmod=0755 scripts/docker-entrypoint.sh /usr/local/bin/pong-entrypoint

EXPOSE 8080

# Starts as root only to make the database usable by 10001:10001, then execs the
# server as that user. Started with --user / user: / runAsUser, it changes
# nothing and execs the server as that user. See "Data volume ownership" in
# README.md.
ENTRYPOINT ["/usr/local/bin/pong-entrypoint"]
