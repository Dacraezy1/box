#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Integration tests for the isolation guarantees.  Run through "make test";
# the Makefile sets BOX and PROBE.

set -eu
export LC_ALL=C

BOX=${BOX:-./box}
PROBE=${PROBE:-./tests/probe}
TMP=${TMPDIR:-/tmp}
home=
ro_dir=

fail() {
	echo "FAIL: $*" >&2
	exit 1
}

cleanup() {
	if [ -n "$home" ]; then
		rm -rf "$home"
	fi
	if [ -n "$ro_dir" ]; then
		rm -rf "$ro_dir"
	fi
}
trap cleanup EXIT

"$BOX" --version | grep -q '^box ' || fail "--version output"
"$BOX" --help | grep -q '^usage: box' || fail "--help output"

expect_usage_error() {
	set +e
	"$@" >/dev/null 2>&1
	rc=$?
	set -e
	[ "$rc" -eq 2 ] || fail "expected exit 2 for '$*', got $rc"
}

expect_usage_error "$BOX"
expect_usage_error "$BOX" --no-such-option -- true
expect_usage_error "$BOX" --mem 0 -- true
expect_usage_error "$BOX" --cpu 101 -- true
expect_usage_error "$BOX" --timeout 0 -- true

# A trivial command first.  If user namespaces are unavailable, the rest of
# the tests cannot say anything useful.
if ! out=$("$BOX" -- true 2>&1); then
	case "$out" in
	*"unshare user namespace"*|*"unshare namespaces"*|*"Operation not permitted"*)
		echo "$out" >&2
		echo "SKIP: unprivileged namespaces are unavailable" >&2
		exit 77
		;;
	*)
		echo "$out" >&2
		fail "box cannot run a trivial command"
		;;
	esac
fi

# Network namespace: only loopback should remain.  /sys/class/net still
# reflects the sysfs mount created in the host network namespace, so read
# the names from the freshly mounted /proc instead.
out=$("$BOX" --no-net -- sh -c \
	"grep ':' /proc/net/dev | cut -d: -f1 | tr -d ' ' | grep -v '^lo\$'" || true)
[ -z "$out" ] || fail "--no-net exposes interfaces: $out"

# Read-only home: writes must fail with EROFS and must not reach the host.
home=$(mktemp -d "$TMP/box-home.XXXXXX")
echo keep > "$home/keep"
set +e
out=$(HOME="$home" "$BOX" --ro-home -- touch "$home/new" 2>&1)
rc=$?
set -e
[ "$rc" -ne 0 ] || fail "--ro-home allowed a write"
case "$out" in
*"Read-only file system"*) ;;
*) fail "--ro-home failed for the wrong reason: $out" ;;
esac
[ ! -e "$home/new" ] || fail "--ro-home write reached the host"
[ -f "$home/keep" ] || fail "--ro-home hid existing files"

# Writable exception inside the read-only home.
mkdir "$home/rw"
HOME="$home" "$BOX" --ro-home --rw "$home/rw" -- touch "$home/rw/new" ||
	fail "--rw did not override --ro-home"
[ -f "$home/rw/new" ] || fail "--rw write did not reach the host"

# Credential directories must be empty inside and untouched outside.
mkdir -p "$home/.ssh" "$home/.gnupg" "$home/.aws"
echo secret > "$home/.ssh/id_ed25519"
HOME="$home" "$BOX" --hide-ssh -- sh -c '
	[ -z "$(ls -A "$HOME/.ssh")" ] &&
	[ -z "$(ls -A "$HOME/.gnupg")" ] &&
	[ -z "$(ls -A "$HOME/.aws")" ]
' || fail "--hide-ssh left credentials visible"
[ -f "$home/.ssh/id_ed25519" ] || fail "--hide-ssh modified the host"

# Explicit read-only mount.
ro_dir=$(mktemp -d "$TMP/box-ro.XXXXXX")
echo x > "$ro_dir/file"
set +e
out=$("$BOX" --ro "$ro_dir" -- touch "$ro_dir/new" 2>&1)
rc=$?
set -e
[ "$rc" -ne 0 ] || fail "--ro allowed a write"
case "$out" in
*"Read-only file system"*) ;;
*) fail "--ro failed for the wrong reason: $out" ;;
esac
[ ! -e "$ro_dir/new" ] || fail "--ro write reached the host"

# Scratch tmpfs: writable inside, invisible outside.
rm -f "$TMP/box-tmpfs-test"
"$BOX" --tmpfs "$TMP" -- sh -c 'touch "$1/box-tmpfs-test"' sh "$TMP" ||
	fail "--tmpfs is not writable"
[ ! -e "$TMP/box-tmpfs-test" ] || fail "--tmpfs write reached the host"

# Environment scrubbing.
out=$(HOME="$home" BOX_TEST_SECRET=yes "$BOX" --env-clean -- sh -c \
	'printf "%s|%s|%s\n" "${BOX_TEST_SECRET-unset}" "${PATH:+set}" "$HOME"')
[ "$out" = "unset|set|$home" ] ||
	fail "--env-clean produced: $out"

# Wall-clock timeout.
start=$(date +%s)
set +e
"$BOX" --timeout 1 -- sleep 30
rc=$?
set -e
[ "$rc" -eq 124 ] || fail "--timeout exit status $rc, expected 124"
elapsed=$(( $(date +%s) - start ))
[ "$elapsed" -le 3 ] || fail "--timeout took ${elapsed}s"

# Seccomp: mount is blocked and the supervisor reports the SIGSYS death.
set +e
out=$("$BOX" -- "$PROBE" 2>&1)
rc=$?
set -e
[ "$rc" -eq 159 ] || fail "seccomp probe exit $rc (expected 159): $out"
case "$out" in
*"blocked syscall"*) ;;
*) fail "seccomp violation not reported: $out" ;;
esac

# cgroup limits either work or produce a delegation diagnostic.
set +e
out=$("$BOX" --mem 64 -- true 2>&1)
rc=$?
set -e
if [ "$rc" -eq 0 ]; then
	echo "ok: cgroup limits are available"
else
	case "$out" in
	*delegat*) ;;
	*) fail "unclear cgroup diagnostic: $out" ;;
	esac
fi

# When a user systemd manager is present, the documented delegation recipe
# must actually apply both limits.
if command -v systemd-run >/dev/null 2>&1 &&
   systemctl --user is-system-running >/dev/null 2>&1; then
	if ! systemd-run --user --scope -q -p Delegate=yes -- \
		"$BOX" --mem 64 --cpu 50 -- sh -c '
			d=/sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup)
			[ "$(cat "$d/memory.max")" = 67108864 ] &&
			[ "$(cat "$d/cpu.max")" = "50000 100000" ]
		'; then
		fail "delegated cgroup limits did not apply"
	fi
	echo "ok: delegated cgroup limits"
fi

echo "all tests passed"
