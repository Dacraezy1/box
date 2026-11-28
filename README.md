# box

`box` runs one command inside a Linux sandbox built from namespaces, mount
controls, cgroup v2 limits and a seccomp-bpf filter. It is a single C11 binary
that needs nothing beyond libc and Linux kernel headers, and it does not
require root.

It is meant for build scripts, test suites and one-off programs that should
not see your SSH keys, should not reach the network, and should not be able to
fill the disk or run forever. It is not a container runtime and not a
replacement for a virtual machine.

## Requirements

- Linux 5.12 or newer. `mount_setattr(2)` is used to make nested mounts under
  `$HOME` read-only in one call; older kernels fall back to
  `MS_REMOUNT | MS_BIND`.
- Unprivileged user namespaces. Most distributions enable them; some disable
  them with `kernel.unprivileged_userns_clone=0` or an AppArmor policy.
- cgroup v2 for `--mem` and `--cpu`. The current cgroup must be delegated to
  your user; see [cgroup limits](#cgroup-limits).
- seccomp-bpf enabled in the kernel (standard on x86_64 and aarch64).

## Build and install

```sh
make
make test
sudo make install
```

`PREFIX` and `DESTDIR` are honoured:

```sh
make PREFIX=/usr
make DESTDIR=/tmp/pkg PREFIX=/usr install
```

For a static binary:

```sh
make static
```

The binary is built with `-std=c11 -Wall -Wextra -Wpedantic -Wshadow
-Wformat=2 -Wconversion -Werror` and compiles against both glibc and musl.

## Usage

```
box [options] [--] command [args...]
```

Options must come before the command. Use `--` when the command itself starts
with a dash.

| Option | Meaning |
| --- | --- |
| `--no-net` | Create a network namespace. Only loopback exists and it is down. |
| `--ro-home` | Bind `$HOME` onto itself and make it read-only, including nested mounts. |
| `--hide-ssh` | Cover `~/.ssh`, `~/.gnupg` and `~/.aws` with empty read-only tmpfs mounts. |
| `--rw PATH` | Bind `PATH` read-write. Applied after `--ro-home`, so it creates writable exceptions. |
| `--ro PATH` | Bind `PATH` read-only. |
| `--tmpfs PATH` | Mount an empty tmpfs on `PATH`. |
| `--mem MB` | Set `memory.max` for the sandbox cgroup. |
| `--cpu PERCENT` | Set a `cpu.max` quota from 1 to 100 percent of one CPU. |
| `--timeout SECONDS` | Kill the command after the given wall-clock time. |
| `--env-clean` | Keep only `PATH`, `HOME`, `TERM`, `LANG` and `USER`. |
| `-h`, `--help` | Print usage. |
| `-v`, `--version` | Print the version. |

`--ro`, `--rw` and `--tmpfs` may be repeated and are applied in command-line
order. Paths must exist. `--ro-home` is always applied first.

### Examples

Run a build without network access:

```sh
box --no-net -- make
```

Give a project a writable tree while the rest of the home directory stays
read-only, and keep credentials out of view:

```sh
box --ro-home --hide-ssh --rw "$HOME/src/project" -- make -C "$HOME/src/project"
```

Use a throwaway `/tmp` and a time limit:

```sh
box --tmpfs /tmp --timeout 120 -- ./run-tests.sh
```

Limit memory and CPU inside a delegated systemd scope:

```sh
systemd-run --user --scope -p Delegate=yes -- \
    box --mem 512 --cpu 50 -- python3 analyze.py
```

## How it works

### User and PID namespaces

`box` first calls `unshare(CLONE_NEWUSER)`, writes `deny` to
`/proc/self/setgroups`, then maps the caller's UID and GID to 0 inside the new
namespace. This is what allows the remaining setup to run without root.
It then creates mount, UTS, IPC and PID namespaces (and a network namespace
with `--no-net`) and forks. The child is PID 1 in the new PID namespace and
its `/proc` is replaced, so host processes are not visible.

### Mounts

The mount namespace is made private with
`mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)` before any bind mount, so
nothing propagates back to the host. `--ro-home` binds `$HOME` recursively and
sets `MOUNT_ATTR_RDONLY` with `AT_RECURSIVE`. `--rw` clears the read-only
attribute on the requested subtree. `--hide-ssh` mounts a 4 KiB tmpfs with
mode 000 over each credential directory and marks it read-only.

### cgroup limits

The parent creates `<current-cgroup>/box-<pid>`, moves itself there, enables
the requested controllers in the current cgroup, and creates
`<current-cgroup>/sandbox-<pid>` for the target. This works around the cgroup
v2 rule that a cgroup with processes cannot enable controllers for its
children. The supervisor stays outside the limited cgroup so the OOM killer
cannot take it down with the target. Limits are removed and the cgroups are
deleted when the command exits.

### seccomp

The filter checks `seccomp_data.arch` against `AUDIT_ARCH_X86_64` or
`AUDIT_ARCH_AARCH64` and kills the process on a mismatch, so a 32-bit compat
ABI cannot be used to reach a different syscall table. On x86_64 the x32 range
is rejected as well. The blocked syscalls are:

`ptrace`, `kexec_load`, `init_module`, `finit_module`, `bpf`, `mount`,
`umount2`, `reboot`, `swapon`, `swapoff`.

A blocked syscall returns `SECCOMP_RET_TRAP`. Because signal handlers are reset
by `execve`, the target cannot keep a `SIGSYS` handler; the process is killed
by `SIGSYS` and `box` reports the violation on exit. This is deliberate: a
filter that returned `EPERM` could not be audited after exec.

### Timeout and environment

The parent sets `alarm(2)` and sends `SIGKILL` to the child when it fires.
`SIGINT`, `SIGTERM` and `SIGHUP` are forwarded. With `--env-clean`, the child
execs with a fresh environment containing only the five variables listed
above.

## cgroup limits

Unprivileged cgroup v2 limits require a delegated subtree. If the current
cgroup is owned by root, `--mem` and `--cpu` fail before the command starts:

```
box: cgroup: cannot create /sys/fs/cgroup/.../box-1234: Permission denied
box: cgroup v2 limits need a delegated, writable cgroup subtree
box: run box inside one, for example:
box:   systemd-run --user --scope -p Delegate=yes -- box --mem 256 -- command
```

The `systemd-run` form creates a transient scope owned by your user. The same
works for any delegated cgroup with the `memory` and `cpu` controllers
available. `box` never runs the command if the limit cannot be applied.

## Exit status

| Status | Meaning |
| --- | --- |
| 0-255 | The command's own exit status. |
| 124 | `--timeout` expired. |
| 125 | `box` failed to set up the sandbox. |
| 126 | The command could not be executed. |
| 127 | The command was not found. |
| 159 | The command was killed by `SIGSYS` after a blocked syscall. |

If the command is killed by another signal, `box` returns `128 + signal`.

## Security considerations

`box` is a useful barrier against accidents and against code that should not
read credentials or use the network. It is not a hardened multi-tenant
container.

What it does not do:

- It does not make the root filesystem read-only. `/etc`, `/var`, `/tmp` and
  anything else the user can write remain writable unless you add `--ro`.
- It does not hide the host's `/sys`, `/dev` or shared sockets. `/sys` still
  shows host devices and interface names, even inside `--no-net`.
- It does not isolate the user identity. Files created inside the sandbox are
  owned by your host UID.
- It does not stop kernel bugs. User namespaces, seccomp and filesystems are
  kernel attack surface; keep the host patched.
- It does not limit the number of processes, open files or disk usage.
- `--hide-ssh` covers only the three named directories. Other credentials,
  environment variables and agent sockets remain visible.
- A seccomp violation kills the command; it does not return an error the
  program can handle.
- cgroup delegation is a host configuration requirement, not something `box`
  can grant itself.

Do not run untrusted code as root. The namespace setup still works, but the
consequences of a kernel or configuration mistake are much larger.

## Testing

```sh
make test
```

The test script checks network isolation, read-only home, writable exceptions,
credential hiding, explicit read-only mounts, tmpfs isolation, environment
scrubbing, timeout handling, seccomp blocking, and cgroup diagnostics. It runs
under a delegated `systemd-run` scope when a user systemd manager is
available. If user namespaces are unavailable, it exits with status 77 and
prints why.

## Packaging

Distribution recipes live in `packaging/`:

- `packaging/arch/PKGBUILD`
- `packaging/gentoo/box-9999.ebuild`
- `packaging/alpine/APKBUILD`
- `packaging/appimage/`

Tagged releases are built by GitHub Actions and published with static
x86_64 and aarch64 binaries, tarballs, AppImages, `.deb`, `.rpm`, Arch and
Alpine packages, and `SHA256SUMS.txt`.

## License

GPL-3.0-or-later. See `LICENSE`.
