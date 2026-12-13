#!/bin/sh
# Container entrypoint: work out which user the server runs as, make sure that
# user can use the SQLite database, then exec the server so that it is PID 1
# and receives SIGTERM directly (graceful shutdown needs it).
#
# Started as root (the default), the server runs as the owner of the database
# directory (the directory of DATABASE_PATH):
#   - owned by root (a new bind mount, or data written by earlier images, which
#     ran as root): if the server's user 10001 cannot use the directory, it is
#     given to 10001:10001, provided it is on a mounted volume and is empty or
#     holds the database file; the server runs as 10001:10001;
#   - owned by another uid X: the directory is not changed; the server runs as
#     X with the directory's group (X if that group is root's).
# In both cases the database file and its -wal, -shm and -journal files are
# given to that user only if they are owned by root and it cannot use them,
# and SQLITE_TMPDIR is created as that user if missing (or given to it if it
# is an empty, root-owned directory on a mounted volume). Nothing else is ever
# changed, never recursively, and every change is logged.
# Started as another user (docker run --user, compose user:, Kubernetes
# runAsUser): nothing is changed; the same paths are checked as that user.
# If the server's user cannot use a path, the container exits before the
# server starts, with an error naming the paths and the command that fixes
# them; when it refuses to change something, it changes nothing at all.
set -eu
set -f # paths are expanded unquoted below (split on newlines only): no globbing
nl='
'
IFS=$nl

PONG_UID=10001
PONG_GID=10001
SERVER=/app/pong-backend-go

err() {
	echo "pong-entrypoint: $1" >&2
}

fail() {
	err "$1"
	exit 1
}

is_root() {
	[ "$(id -u)" = 0 ]
}

run_uid=$(id -u)
run_gid=$(id -g)

# Runs a command as the server's user (run_uid:run_gid).
as_run() {
	if is_root; then
		setpriv --reuid="$run_uid" --regid="$run_gid" --clear-groups -- "$@"
	else
		"$@"
	fi
}

# shellcheck disable=SC2016 # expanded by the inner sh, not here
usable_script='if [ -d "$1" ]; then [ -w "$1" ] && [ -x "$1" ]; else [ -r "$1" ] && [ -w "$1" ]; fi'

# Succeeds if the server's user can use path $1: a directory needs write and
# search permission, a file read and write.
usable() {
	as_run sh -c "$usable_script" sh "$1" 2>/dev/null
}

exists() {
	[ -e "$1" ] || [ -L "$1" ]
}

owner() {
	stat -L -c %u -- "$1"
}

# Prints the mount point (from /proc/self/mountinfo, octal escapes such as
# \040 decoded) that holds absolute path $1: the longest one that is a prefix
# of it on a path boundary. Fails if it cannot be determined.
mount_point() {
	[ -r /proc/self/mountinfo ] || return 1
	P=$1 awk '
		function unescape(s,   r, i, c, o) {
			r = ""
			for (i = 1; i <= length(s); i++) {
				c = substr(s, i, 1)
				o = substr(s, i + 1, 3)
				if (c == "\\" && o ~ /^[0-7][0-7][0-7]$/) {
					r = r sprintf("%c", substr(o, 1, 1) * 64 + substr(o, 2, 1) * 8 + substr(o, 3, 1))
					i += 3
				} else {
					r = r c
				}
			}
			return r
		}
		BEGIN { p = ENVIRON["P"]; best = "" }
		{
			m = unescape($5)
			if (m == "/" || p == m || index(p, m "/") == 1) {
				if (length(m) > length(best)) best = m
			}
		}
		END { if (best == "") exit 1; print best }
	' /proc/self/mountinfo
}

# Succeeds unless path $1 (if missing, its nearest existing parent) is on the
# container's own root filesystem rather than on a mounted volume. Without a
# usable /proc/self/mountinfo, it compares the device with that of /.
on_volume() {
	p=$1
	while ! exists "$p"; do
		p=$(dirname -- "$p")
	done
	if [ ! -d "$p" ]; then
		p=$(dirname -- "$p")
	fi
	# readlink -f, unlike cd, needs no search permission on $p itself.
	r=$(readlink -f -- "$p") || return 1
	if m=$(mount_point "$r"); then
		[ "$m" != / ]
	else
		d=$(stat -L -c %d -- "$r") && [ "$d" != "$(stat -L -c %d /)" ]
	fi
}

# Prints the command that makes path $1 usable by the server's user.
fix_command() {
	if [ "$(owner "$1" 2>/dev/null)" = "$run_uid" ]; then
		if [ -d "$1" ]; then
			echo "chmod u+rwx '$1'"
		else
			echo "chmod u+rw '$1'"
		fi
	else
		echo "chown $run_uid:$run_gid '$1'"
	fi
}

db_path=${DATABASE_PATH:-data/ghm.db}
# SQLite follows a symlinked database and keeps -wal, -shm and -journal next
# to its target, in the target's directory: check and fix those.
if [ -L "$db_path" ]; then
	target=$(readlink -f -- "$db_path") || fail "cannot resolve the symlink DATABASE_PATH=$db_path"
	err "DATABASE_PATH=$db_path is a symlink to $target: using $target"
	db_path=$target
fi
db_dir=$(dirname -- "$db_path")
files=$db_path$nl$db_path-wal$nl$db_path-shm$nl$db_path-journal
tmp_dir=${SQLITE_TMPDIR:-}
chowns=
create_db_dir=

if is_root; then
	# Plan: decide the user and every change before making any.
	if [ ! -d "$db_dir" ]; then
		on_volume "$db_dir" || fail "not creating $db_dir (from DATABASE_PATH=$db_path): it would be on the container's own filesystem, not on a mounted volume; mount a volume there or set DATABASE_PATH to a path on one"
		create_db_dir=1
		# Owned like its nearest existing parent: root's, or that of the
		# owner of a mounted directory, as which it is then created.
		anc=$(dirname -- "$db_dir")
		while [ ! -d "$anc" ]; do
			anc=$(dirname -- "$anc")
		done
		dir_uid=$(owner "$anc")
		dir_gid=$(stat -L -c %g -- "$anc")
	else
		dir_uid=$(owner "$db_dir")
		dir_gid=$(stat -L -c %g -- "$db_dir")
	fi
	if [ "$dir_uid" = 0 ]; then
		run_uid=$PONG_UID
		run_gid=$PONG_GID
	else
		run_uid=$dir_uid
		run_gid=$dir_gid
		if [ "$run_gid" = 0 ]; then
			run_gid=$run_uid
		fi
	fi
	if ! as_run true; then
		fail "cannot switch to uid $run_uid gid $run_gid: the container needs the SETUID and SETGID capabilities (with cap_drop: ALL, add them with cap_add, plus CHOWN and DAC_OVERRIDE to hand over data from earlier images); with rootless Docker or Podman, or another user namespace, uid $run_uid must also be in the subordinate uid range mapped into the container (/etc/subuid, /etc/subgid). See \"Data volume ownership\" in README.md"
	fi
	if [ -n "$create_db_dir" ]; then
		if [ "$dir_uid" = 0 ]; then
			chowns=$db_dir
		fi
	elif [ "$dir_uid" = 0 ] && ! usable "$db_dir"; then
		on_volume "$db_dir" || fail "not changing the owner of $db_dir: it belongs to root and is on the container's own filesystem, not on a mounted volume; mount a volume there or set DATABASE_PATH to a path on one"
		# lost+found alone (a freshly formatted disk) counts as empty.
		listing=$(ls -A -- "$db_dir" 2>/dev/null) || fail "not changing the owner of $db_dir: it belongs to root and its content cannot be listed"
		listing=$(printf '%s\n' "$listing" | grep -vx 'lost+found' || true)
		if exists "$db_path" || [ -z "$listing" ]; then
			chowns=$db_dir
		else
			fail "not changing the owner of $db_dir: it belongs to root and is neither empty nor holds the database ($db_path), so it may not be a Pong data directory (was the wrong directory mounted?). If it is the right one, give the mounted directory to $PONG_UID:$PONG_GID on the host"
		fi
	fi
	for f in $files; do
		if exists "$f" && [ "$(owner "$f")" = 0 ] && ! usable "$f"; then
			chowns=$chowns$nl$f
		fi
	done
	if [ -n "$tmp_dir" ] && [ -d "$tmp_dir" ] && ! usable "$tmp_dir"; then
		if [ "$(owner "$tmp_dir")" = 0 ] && on_volume "$tmp_dir" && [ -z "$(ls -A "$tmp_dir")" ]; then
			chowns=$chowns$nl$tmp_dir
		else
			fail "SQLITE_TMPDIR=$tmp_dir cannot be used by uid $run_uid gid $run_gid and is not changed (it is not an empty, root-owned directory on a mounted volume); fix it with: $(fix_command "$tmp_dir")"
		fi
	fi
	# The database directory must be usable by the server's user once the
	# planned changes are made; otherwise change nothing.
	if [ -z "$create_db_dir" ] && ! usable "$db_dir"; then
		case "$nl$chowns$nl" in
		*"$nl$db_dir$nl"*) ;;
		*) fail "the server cannot use $db_dir as uid $run_uid gid $run_gid (its owner) and nothing was changed; fix it on the host, in the directory mounted there, with: $(fix_command "$db_dir")" ;;
		esac
	fi

	# Apply. Files before their directory: once the directory belongs to the
	# server's user, root may not see inside it without DAC_OVERRIDE.
	if [ -n "$create_db_dir" ]; then
		if [ "$dir_uid" = 0 ]; then
			mkdir -p -- "$db_dir" || fail "cannot create directory $db_dir (from DATABASE_PATH=$db_path)"
		else
			as_run mkdir -p -- "$db_dir" || fail "cannot create directory $db_dir (from DATABASE_PATH=$db_path) as uid $run_uid gid $run_gid, the owner of $anc"
		fi
		err "created $db_dir"
	fi
	for p in $chowns; do
		if [ "$p" != "$db_dir" ]; then
			err "changing the owner of $p from $(stat -L -c %u:%g -- "$p") to $run_uid:$run_gid"
			chown -- "$run_uid:$run_gid" "$p" || err "could not change the owner of $p (NFS with root_squash, or no CHOWN capability)"
		fi
	done
	case "$nl$chowns$nl" in
	*"$nl$db_dir$nl"*)
		err "changing the owner of $db_dir from $(stat -L -c %u:%g -- "$db_dir") to $run_uid:$run_gid"
		chown -- "$run_uid:$run_gid" "$db_dir" || err "could not change the owner of $db_dir (NFS with root_squash, or no CHOWN capability)"
		;;
	esac
fi

# Only once the database directory is usable: otherwise the final check
# reports that, the real problem.
if [ -n "$tmp_dir" ] && [ ! -d "$tmp_dir" ] && usable "$db_dir"; then
	if ! as_run mkdir -p -- "$tmp_dir" 2>/dev/null; then
		# The parent is not writable by the server's user: as root, create
		# the directory, only on a mounted volume, and give it to that user.
		if is_root && on_volume "$tmp_dir" && mkdir -p -- "$tmp_dir" && chown -- "$run_uid:$run_gid" "$tmp_dir"; then
			err "created $tmp_dir for $run_uid:$run_gid"
		else
			fail "cannot create SQLITE_TMPDIR=$tmp_dir as uid $run_uid gid $run_gid; create it on a mounted volume, owned by that user"
		fi
	fi
fi

# Final check, as the server's user, of everything it needs.
bad=
for p in $db_dir $files $tmp_dir; do
	if exists "$p" && ! usable "$p"; then
		bad=$bad$p$nl
	fi
done
if [ -n "$bad" ]; then
	err "the server cannot read and write these paths as uid $run_uid gid $run_gid:"
	for p in $bad; do
		echo "  $p" >&2
	done
	err "fix them on the host, in the directory mounted at $db_dir (the paths above are as the container sees them), with:"
	for p in $bad; do
		echo "  $(fix_command "$p")" >&2
	done
	if is_root; then
		err "see \"Data volume ownership\" in README.md"
	else
		err "or run the container as their owner; see \"Data volume ownership\" in README.md"
	fi
	exit 1
fi

if is_root; then
	if [ "$run_uid" != "$PONG_UID" ] || [ "$run_gid" != "$PONG_GID" ]; then
		err "running the server as uid $run_uid gid $run_gid, the owner of $db_dir"
	fi
	exec setpriv --reuid="$run_uid" --regid="$run_gid" --clear-groups --no-new-privs -- "$SERVER" "$@"
fi
exec "$SERVER" "$@"
