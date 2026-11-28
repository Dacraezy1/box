// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * box.h - shared types and module interfaces.
 *
 * The sandbox is built in two processes: the parent sets up namespaces and
 * supervises the target; the child (PID 1 of the new PID namespace) builds
 * the filesystem view, applies seccomp, and execs the command.  Anything
 * that can fail is reported by the module and aborts before exec.
 */
#ifndef BOX_H
#define BOX_H

#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>

#define BOX_PATH_MAX 4096

enum mount_kind {
	MOUNT_RO,
	MOUNT_RW,
	MOUNT_TMPFS,
};

struct mount_op {
	enum mount_kind kind;
	char *path;
};

struct box_config {
	bool no_net;
	bool ro_home;
	bool hide_ssh;
	bool env_clean;
	long mem_mb;
	long cpu_pct;
	long timeout;
	struct mount_op *ops;
	size_t nops;
	size_t ops_cap;
	char **argv;
};

struct cgroup {
	char base[BOX_PATH_MAX];
	char base_procs[BOX_PATH_MAX];
	char subtree[BOX_PATH_MAX];
	char self_dir[BOX_PATH_MAX];
	char self_procs[BOX_PATH_MAX];
	char dir[BOX_PATH_MAX];
	char ctrl_add[32];
	char ctrl_del[32];
	bool active;
	bool self_moved;
	bool ctrls_enabled;
	bool dir_created;
};

/* util.c */
_Noreturn void die(const char *fmt, ...)
	__attribute__((format(printf, 1, 2)));
char *xasprintf(const char *fmt, ...)
	__attribute__((format(printf, 1, 2)));
char *xstrdup(const char *s);
int write_file(const char *path, const char *data);
ssize_t read_file(const char *path, char *buf, size_t len);
int parse_long(const char *s, long min, long max, long *out);

/* ns.c */
int ns_user_unshare(void);
int ns_unshare_rest(const struct box_config *cfg);
int ns_set_hostname(const char *name);

/* fs.c */
int fs_isolate(const struct box_config *cfg);

/* cgroup.c */
int cgroup_setup(const struct box_config *cfg, struct cgroup *cg);
int cgroup_place(struct cgroup *cg, pid_t pid);
int cgroup_report(struct cgroup *cg, bool *oom);
void cgroup_cleanup(struct cgroup *cg);

/* seccomp.c */
int seccomp_install(void);

#endif
