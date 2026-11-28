// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * ns.c - user, mount, PID, UTS, IPC and network namespaces.
 *
 * The user namespace is created first so the remaining namespaces are owned
 * by it and CAP_SYS_ADMIN is available without root.  The UID/GID maps are
 * written before the second unshare because the kernel only allows a single
 * mapping write per namespace.
 */
#include "box.h"

#include <errno.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int ns_user_unshare(void)
{
	uid_t uid = getuid();
	gid_t gid = getgid();
	char map[64];

	if (unshare(CLONE_NEWUSER) < 0)
		return -1;

	/*
	 * Unprivileged processes must deny setgroups before gid_map can be
	 * written; the file is absent on kernels without user namespaces.
	 */
	if (write_file("/proc/self/setgroups", "deny") < 0 && errno != ENOENT)
		return -1;

	snprintf(map, sizeof map, "0 %u 1\n", (unsigned int)uid);
	if (write_file("/proc/self/uid_map", map) < 0)
		return -1;

	snprintf(map, sizeof map, "0 %u 1\n", (unsigned int)gid);
	if (write_file("/proc/self/gid_map", map) < 0)
		return -1;

	return 0;
}

int ns_unshare_rest(const struct box_config *cfg)
{
	int flags = CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWPID;

	if (cfg->no_net)
		flags |= CLONE_NEWNET;
	return unshare(flags);
}

int ns_set_hostname(const char *name)
{
	return sethostname(name, strlen(name));
}
