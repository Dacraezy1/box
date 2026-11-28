// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * cgroup.c - cgroup v2 memory and CPU limits.
 *
 * cgroup v2 does not allow controllers to be enabled in a cgroup that still
 * has processes (the "no internal processes" rule).  An unprivileged process
 * therefore cannot simply create a child of the cgroup it is running in.
 * The sequence used here is:
 *
 *   1. create <current>/box-<pid> and move the supervisor into it
 *   2. enable the requested controllers in <current>/cgroup.subtree_control
 *   3. create <current>/sandbox-<pid>, write the limits, and put the target
 *      process there
 *
 * The supervisor stays outside the limited cgroup so it cannot be killed by
 * the sandbox's OOM killer.  Cleanup reverses the sequence.
 */
#include "box.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/statfs.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#ifndef CGROUP2_SUPER_MAGIC
#define CGROUP2_SUPER_MAGIC 0x63677270
#endif

static int cg_path(char *out, size_t len, const char *dir, const char *name)
{
	int n = snprintf(out, len, "%s/%s", dir, name);

	if (n < 0 || (size_t)n >= len) {
		errno = ENAMETOOLONG;
		return -1;
	}
	return 0;
}

static int read_trim(const char *path, char *buf, size_t len)
{
	ssize_t n = read_file(path, buf, len);

	if (n < 0)
		return -1;
	while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == ' '))
		buf[--n] = '\0';
	return 0;
}

static bool has_word(const char *list, const char *word)
{
	size_t wl = strlen(word);
	const char *p = list;

	while ((p = strstr(p, word)) != NULL) {
		if ((p == list || p[-1] == ' ') &&
		    (p[wl] == ' ' || p[wl] == '\0'))
			return true;
		p += wl;
	}
	return false;
}

static int cgroup_base(char *out, size_t len)
{
	char buf[BOX_PATH_MAX];
	char *line;
	char *save = NULL;

	if (read_file("/proc/self/cgroup", buf, sizeof buf) < 0)
		return -1;

	for (line = strtok_r(buf, "\n", &save); line != NULL;
	     line = strtok_r(NULL, "\n", &save)) {
		const char *rel;
		int n;

		if (strncmp(line, "0::", 3) != 0)
			continue;
		rel = line + 3;
		if (strcmp(rel, "/") == 0)
			rel = "";
		n = snprintf(out, len, "/sys/fs/cgroup%s", rel);
		if (n < 0 || (size_t)n >= len) {
			errno = ENAMETOOLONG;
			return -1;
		}
		return 0;
	}
	errno = ENOENT;
	return -1;
}

static void cgroup_hint(void)
{
	fprintf(stderr,
		"box: cgroup v2 limits need a delegated, writable cgroup subtree\n"
		"box: run box inside one, for example:\n"
		"box:   systemd-run --user --scope -p Delegate=yes -- box --mem 256 -- command\n");
}

static int write_limit(const struct cgroup *cg, const char *name,
		       const char *value)
{
	char path[BOX_PATH_MAX];

	if (cg_path(path, sizeof path, cg->dir, name) < 0) {
		fprintf(stderr, "box: cgroup path: %s\n", strerror(errno));
		return -1;
	}
	if (write_file(path, value) < 0) {
		fprintf(stderr, "box: cgroup %s: %s\n", path, strerror(errno));
		return -1;
	}
	return 0;
}

int cgroup_setup(const struct box_config *cfg, struct cgroup *cg)
{
	struct statfs sf;
	char controllers[256];
	char path[BOX_PATH_MAX];
	size_t wl = 0;
	bool mem = cfg->mem_mb > 0;
	bool cpu = cfg->cpu_pct > 0;

	memset(cg, 0, sizeof *cg);
	if (!mem && !cpu)
		return 0;

	if (statfs("/sys/fs/cgroup", &sf) < 0) {
		fprintf(stderr, "box: statfs /sys/fs/cgroup: %s\n",
			strerror(errno));
		return -1;
	}
	if ((unsigned long)sf.f_type != (unsigned long)CGROUP2_SUPER_MAGIC) {
		fprintf(stderr, "box: /sys/fs/cgroup is not a cgroup v2 mount\n");
		return -1;
	}

	if (cgroup_base(cg->base, sizeof cg->base) < 0) {
		fprintf(stderr, "box: cannot find cgroup v2 path: %s\n",
			strerror(errno));
		return -1;
	}
	if (cg_path(path, sizeof path, cg->base, "cgroup.controllers") < 0 ||
	    read_trim(path, controllers, sizeof controllers) < 0) {
		fprintf(stderr, "box: read %s: %s\n", path, strerror(errno));
		cgroup_hint();
		return -1;
	}

	if (mem && !has_word(controllers, "memory")) {
		fprintf(stderr, "box: memory controller is not delegated to %s\n",
			cg->base);
		cgroup_hint();
		return -1;
	}
	if (cpu && !has_word(controllers, "cpu")) {
		fprintf(stderr, "box: cpu controller is not delegated to %s\n",
			cg->base);
		cgroup_hint();
		return -1;
	}

	if (mem) {
		memcpy(cg->ctrl_add + wl, "+memory", 7);
		wl += 7;
	}
	if (cpu) {
		if (wl > 0)
			cg->ctrl_add[wl++] = ' ';
		memcpy(cg->ctrl_add + wl, "+cpu", 4);
		wl += 4;
	}
	cg->ctrl_add[wl] = '\0';
	memcpy(cg->ctrl_del, cg->ctrl_add, wl + 1);
	for (wl = 0; cg->ctrl_del[wl] != '\0'; wl++) {
		if (cg->ctrl_del[wl] == '+')
			cg->ctrl_del[wl] = '-';
	}

	if (cg_path(cg->base_procs, sizeof cg->base_procs, cg->base,
		    "cgroup.procs") < 0) {
		fprintf(stderr, "box: cgroup path: %s\n", strerror(errno));
		return -1;
	}
	{
		char name[32];
		int n = snprintf(name, sizeof name, "box-%ld", (long)getpid());

		if (n < 0 || (size_t)n >= sizeof name) {
			fprintf(stderr, "box: cgroup name too long\n");
			return -1;
		}
		if (cg_path(cg->self_dir, sizeof cg->self_dir, cg->base,
			    name) < 0 ||
		    cg_path(cg->self_procs, sizeof cg->self_procs,
			    cg->self_dir, "cgroup.procs") < 0) {
			fprintf(stderr, "box: cgroup path: %s\n", strerror(errno));
			return -1;
		}
	}

	if (mkdir(cg->self_dir, 0755) < 0) {
		fprintf(stderr, "box: cgroup: cannot create %s: %s\n",
			cg->self_dir, strerror(errno));
		cgroup_hint();
		return -1;
	}
	cg->active = true;

	if (write_file(cg->self_procs, "0") < 0) {
		fprintf(stderr, "box: cgroup: cannot move supervisor: %s\n",
			strerror(errno));
		cgroup_hint();
		goto fail;
	}
	cg->self_moved = true;

	if (cg_path(cg->subtree, sizeof cg->subtree, cg->base,
		    "cgroup.subtree_control") < 0 ||
	    write_file(cg->subtree, cg->ctrl_add) < 0) {
		fprintf(stderr, "box: cgroup: cannot enable controllers: %s\n",
			strerror(errno));
		cgroup_hint();
		goto fail;
	}
	cg->ctrls_enabled = true;

	{
		char name[32];
		int n = snprintf(name, sizeof name, "sandbox-%ld",
				 (long)getpid());

		if (n < 0 || (size_t)n >= sizeof name ||
		    cg_path(cg->dir, sizeof cg->dir, cg->base, name) < 0) {
			fprintf(stderr, "box: cgroup path: %s\n", strerror(errno));
			goto fail;
		}
	}
	if (mkdir(cg->dir, 0755) < 0) {
		fprintf(stderr, "box: cgroup: cannot create %s: %s\n",
			cg->dir, strerror(errno));
		goto fail;
	}
	cg->dir_created = true;

	if (mem) {
		char value[32];
		unsigned long long bytes;

		bytes = (unsigned long long)cfg->mem_mb * 1024ULL * 1024ULL;
		snprintf(value, sizeof value, "%llu\n", bytes);
		if (write_limit(cg, "memory.max", value) < 0)
			goto fail;
		if (write_limit(cg, "memory.oom.group", "1\n") < 0)
			goto fail;
	}
	if (cpu) {
		char value[32];

		snprintf(value, sizeof value, "%ld 100000\n",
			 cfg->cpu_pct * 1000);
		if (write_limit(cg, "cpu.max", value) < 0)
			goto fail;
	}

	return 0;

fail:
	cgroup_cleanup(cg);
	return -1;
}

int cgroup_place(struct cgroup *cg, pid_t pid)
{
	char procs[BOX_PATH_MAX];
	char value[32];

	if (!cg->active)
		return 0;
	if (cg_path(procs, sizeof procs, cg->dir, "cgroup.procs") < 0) {
		fprintf(stderr, "box: cgroup path: %s\n", strerror(errno));
		return -1;
	}
	snprintf(value, sizeof value, "%ld\n", (long)pid);
	if (write_file(procs, value) < 0) {
		fprintf(stderr, "box: cgroup: cannot add pid %ld: %s\n",
			(long)pid, strerror(errno));
		return -1;
	}
	return 0;
}

int cgroup_report(struct cgroup *cg, bool *oom)
{
	char path[BOX_PATH_MAX];
	char buf[256];
	char *p;

	*oom = false;
	if (!cg->active)
		return 0;
	if (cg_path(path, sizeof path, cg->dir, "memory.events") < 0)
		return -1;
	if (read_file(path, buf, sizeof buf) < 0)
		return 0;

	p = strstr(buf, "oom_kill ");
	if (p != NULL) {
		long v = strtol(p + 9, NULL, 10);

		if (v > 0)
			*oom = true;
	}
	return 0;
}

void cgroup_cleanup(struct cgroup *cg)
{
	struct timespec delay = { 0, 10000000 };

	if (!cg->active)
		return;

	if (cg->dir_created) {
		int i;
		int e = 0;

		for (i = 0; i < 50; i++) {
			if (rmdir(cg->dir) == 0)
				break;
			e = errno;
			if (e == ENOENT)
				break;
			if (i == 0) {
				char kill[BOX_PATH_MAX];

				if (cg_path(kill, sizeof kill, cg->dir,
					    "cgroup.kill") == 0)
					(void)write_file(kill, "1");
			}
			nanosleep(&delay, NULL);
		}
		if (i == 50 && e != ENOENT)
			fprintf(stderr,
				"box: warning: cannot remove %s: %s\n",
				cg->dir, strerror(e));
		cg->dir_created = false;
	}

	if (cg->ctrls_enabled) {
		if (write_file(cg->subtree, cg->ctrl_del) < 0)
			fprintf(stderr,
				"box: warning: cannot disable cgroup controllers: %s\n",
				strerror(errno));
		cg->ctrls_enabled = false;
	}

	if (cg->self_moved) {
		if (write_file(cg->base_procs, "0") < 0)
			fprintf(stderr,
				"box: warning: cannot leave %s: %s\n",
				cg->self_dir, strerror(errno));
		else if (rmdir(cg->self_dir) < 0)
			fprintf(stderr,
				"box: warning: cannot remove %s: %s\n",
				cg->self_dir, strerror(errno));
		cg->self_moved = false;
	}

	cg->active = false;
}
