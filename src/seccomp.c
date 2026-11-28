// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * seccomp.c - architecture-checked seccomp-bpf filter.
 *
 * The filter rejects the wrong audit architecture before looking at syscall
 * numbers, so a 32-bit compat process cannot reach a syscall through a
 * different ABI.  On x86_64 the x32 range is rejected as well.
 *
 * A blocked syscall returns SECCOMP_RET_TRAP.  There is no SIGSYS handler:
 * signal handlers are reset by execve, so a handler installed here would not
 * survive into the target.  The target therefore dies on the first blocked
 * syscall and the supervisor reports it.
 */
#include "box.h"

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/prctl.h>
#include <sys/syscall.h>

#if defined(__has_include)
#if __has_include(<linux/audit.h>) && \
    __has_include(<linux/filter.h>) && \
    __has_include(<linux/seccomp.h>)
#define BOX_HAVE_LINUX_HEADERS 1
#endif
#else
#define BOX_HAVE_LINUX_HEADERS 1
#endif

#ifdef BOX_HAVE_LINUX_HEADERS
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#else
/*
 * Debian/Ubuntu musl-tools omits the linux kernel header directory from
 * musl-gcc's default include path; provide the stable UAPI definitions when
 * those headers are absent.
 */
#define AUDIT_ARCH_X86_64  0xc000003eU
#define AUDIT_ARCH_AARCH64 0xc00000b7U

#define BPF_LD   0x00
#define BPF_JMP  0x05
#define BPF_RET  0x06
#define BPF_W    0x00
#define BPF_ABS  0x20
#define BPF_JEQ  0x10
#define BPF_JGE  0x30
#define BPF_K    0x00

#define BPF_STMT(code, k) { (unsigned short)(code), 0, 0, (k) }
#define BPF_JUMP(code, k, jt, jf) { (unsigned short)(code), (jt), (jf), (k) }

struct sock_filter {
	uint16_t code;
	uint8_t jt;
	uint8_t jf;
	uint32_t k;
};

struct sock_fprog {
	unsigned short len;
	struct sock_filter *filter;
};

#define SECCOMP_MODE_FILTER      2
#define SECCOMP_RET_KILL_PROCESS 0x80000000U
#define SECCOMP_RET_TRAP         0x00030000U
#define SECCOMP_RET_ALLOW        0x7fff0000U

struct seccomp_data {
	int nr;
	uint32_t arch;
	uint64_t instruction_pointer;
	uint64_t args[6];
};
#endif

#if defined(__x86_64__)
#define BOX_AUDIT_ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define BOX_AUDIT_ARCH AUDIT_ARCH_AARCH64
#else
#error "box: unsupported architecture (x86_64 and aarch64 only)"
#endif

#ifndef SECCOMP_RET_KILL_PROCESS
#define SECCOMP_RET_KILL_PROCESS 0x80000000U
#endif

struct blocked_syscall {
	const char *name;
	int nr;
};

static const struct blocked_syscall blocked[] = {
	{ "ptrace", SYS_ptrace },
	{ "kexec_load", SYS_kexec_load },
	{ "init_module", SYS_init_module },
	{ "finit_module", SYS_finit_module },
	{ "bpf", SYS_bpf },
	{ "mount", SYS_mount },
	{ "umount2", SYS_umount2 },
	{ "reboot", SYS_reboot },
	{ "swapon", SYS_swapon },
	{ "swapoff", SYS_swapoff },
};

#define BOX_NBLOCKED (sizeof blocked / sizeof blocked[0])

int seccomp_install(void)
{
	struct sock_filter filter[BOX_NBLOCKED * 2 + 8];
	struct sock_fprog prog;
	size_t i;
	size_t n = 0;

	filter[n++] = (struct sock_filter)BPF_STMT(
		BPF_LD | BPF_W | BPF_ABS,
		(unsigned int)offsetof(struct seccomp_data, arch));
	filter[n++] = (struct sock_filter)BPF_JUMP(
		BPF_JMP | BPF_JEQ | BPF_K, (unsigned int)BOX_AUDIT_ARCH, 1, 0);
	filter[n++] = (struct sock_filter)BPF_STMT(
		BPF_RET | BPF_K, (unsigned int)SECCOMP_RET_KILL_PROCESS);

	filter[n++] = (struct sock_filter)BPF_STMT(
		BPF_LD | BPF_W | BPF_ABS,
		(unsigned int)offsetof(struct seccomp_data, nr));

#ifdef __x86_64__
	filter[n++] = (struct sock_filter)BPF_JUMP(
		BPF_JMP | BPF_JGE | BPF_K, 0x40000000U, 0, 1);
	filter[n++] = (struct sock_filter)BPF_STMT(
		BPF_RET | BPF_K, (unsigned int)SECCOMP_RET_KILL_PROCESS);
#endif

	for (i = 0; i < BOX_NBLOCKED; i++) {
		filter[n++] = (struct sock_filter)BPF_JUMP(
			BPF_JMP | BPF_JEQ | BPF_K,
			(unsigned int)blocked[i].nr, 0, 1);
		filter[n++] = (struct sock_filter)BPF_STMT(
			BPF_RET | BPF_K, (unsigned int)SECCOMP_RET_TRAP);
	}

	filter[n++] = (struct sock_filter)BPF_STMT(
		BPF_RET | BPF_K, (unsigned int)SECCOMP_RET_ALLOW);

	prog.len = (unsigned short)n;
	prog.filter = filter;

	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0)
		return -1;
	return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog);
}
