// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * probe.c - test helper: make a syscall that box is expected to block.
 *
 * The probe is killed by SIGSYS before this code can print anything when the
 * filter works.  If it runs to completion, mount was not blocked.
 */
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

int main(void)
{
	long r;

	errno = 0;
	r = syscall(SYS_mount, "none", "/tmp", "tmpfs", 0UL, NULL);
	fprintf(stderr, "probe: mount returned %ld, errno %d (%s)\n",
		r, errno, strerror(errno));
	return 1;
}
