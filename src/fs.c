// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * fs.c - mount namespace setup.
 *
 * All mounts are made private first, otherwise a bind mount created here
 * would propagate back to the host mount namespace.  The read-only home is
 * applied before explicit path operations so --rw can carve writable
 * exceptions out of it.  mount_setattr(AT_RECURSIVE) covers nested mounts in
 * one call; on kernels without it the MS_REMOUNT|MS_BIND fallback remounts
 * each mountpoint under $HOME separately.
 */
#include "box.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef MOUNT_ATTR_RDONLY
struct mount_attr {
	unsigned long long attr_set;
	unsigned long long attr_clr;
	unsigned long long propagation;
	unsigned long long userns_fd;
};
#define MOUNT_ATTR_RDONLY 0x00000001
#endif
#ifndef AT_RECURSIVE
#define AT_RECURSIVE 0x8000
#endif

static int remount_children_ro(const char *home);

static int set_ro(const char *path, bool read_only, bool recursive)
{
	unsigned long flags;

#ifdef SYS_mount_setattr
	{
		struct mount_attr attr;
		int at_flags = recursive ? AT_RECURSIVE : 0;

		memset(&attr, 0, sizeof attr);
		if (read_only)
			attr.attr_set = MOUNT_ATTR_RDONLY;
		else
			attr.attr_clr = MOUNT_ATTR_RDONLY;
		if (syscall(SYS_mount_setattr, AT_FDCWD, path, at_flags,
			    &attr, sizeof attr) == 0)
			return 0;
		if (errno != ENOSYS) {
			fprintf(stderr, "box: mount_setattr %s: %s\n",
				path, strerror(errno));
			return -1;
		}
	}
#endif

	flags = MS_REMOUNT | MS_BIND;
	if (read_only)
		flags |= MS_RDONLY;
	if (mount(NULL, path, NULL, flags, NULL) < 0) {
		fprintf(stderr, "box: remount %s: %s\n", path, strerror(errno));
		return -1;
	}
	if (read_only && recursive)
		return remount_children_ro(path);
	return 0;
}

static int bind_path(const char *path, bool read_only)
{
	if (mount(path, path, NULL, MS_BIND | MS_REC, NULL) < 0) {
		fprintf(stderr, "box: bind %s: %s\n", path, strerror(errno));
		return -1;
	}
	return set_ro(path, read_only, read_only);
}

static void unescape_mountinfo(char *s)
{
	char *r = s;
	char *w = s;

	while (*r != '\0') {
		if (r[0] == '\\' && r[1] >= '0' && r[1] <= '7' &&
		    r[2] >= '0' && r[2] <= '7' && r[3] >= '0' && r[3] <= '7') {
			*w++ = (char)(((r[1] - '0') << 6) |
				      ((r[2] - '0') << 3) |
				      (r[3] - '0'));
			r += 4;
		} else {
			*w++ = *r++;
		}
	}
	*w = '\0';
}

static int remount_children_ro(const char *home)
{
	size_t hlen = strlen(home);
	char *line = NULL;
	size_t cap = 0;
	ssize_t n;
	FILE *f;

	f = fopen("/proc/self/mountinfo", "r");
	if (f == NULL) {
		fprintf(stderr, "box: open mountinfo: %s\n", strerror(errno));
		return -1;
	}

	while ((n = getline(&line, &cap, f)) > 0) {
		char *p = line;
		char *mp;
		char *sp;
		int field;

		for (field = 0; field < 4; field++) {
			p = strchr(p, ' ');
			if (p == NULL)
				break;
			p++;
		}
		if (p == NULL)
			continue;

		mp = p;
		sp = strchr(mp, ' ');
		if (sp == NULL)
			continue;
		*sp = '\0';
		unescape_mountinfo(mp);

		if (strncmp(mp, home, hlen) != 0 || mp[hlen] != '/')
			continue;
		if (mount(NULL, mp, NULL,
			  MS_REMOUNT | MS_BIND | MS_RDONLY, NULL) < 0) {
			fprintf(stderr, "box: remount %s read-only: %s\n",
				mp, strerror(errno));
			free(line);
			fclose(f);
			return -1;
		}
	}

	free(line);
	if (ferror(f)) {
		fprintf(stderr, "box: read mountinfo: %s\n", strerror(errno));
		fclose(f);
		return -1;
	}
	fclose(f);
	return 0;
}

static int hide_path(const char *home, const char *name)
{
	char path[BOX_PATH_MAX];
	char *target;
	int n;

	n = snprintf(path, sizeof path, "%s/%s", home, name);
	if (n < 0 || (size_t)n >= sizeof path) {
		fprintf(stderr, "box: hide %s: path too long\n", name);
		return -1;
	}

	target = realpath(path, NULL);
	if (target == NULL) {
		if (errno == ENOENT)
			return 0;
		fprintf(stderr, "box: hide %s: %s\n", path, strerror(errno));
		return -1;
	}

	if (mount("tmpfs", target, "tmpfs", MS_NOSUID | MS_NODEV,
		  "size=4k,mode=000") < 0) {
		fprintf(stderr, "box: hide %s: %s\n", target, strerror(errno));
		free(target);
		return -1;
	}
	if (set_ro(target, true, false) < 0) {
		free(target);
		return -1;
	}

	free(target);
	return 0;
}

int fs_isolate(const struct box_config *cfg)
{
	char *home = NULL;
	size_t i;

	if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) < 0) {
		fprintf(stderr, "box: make mounts private: %s\n",
			strerror(errno));
		return -1;
	}

	if (cfg->ro_home || cfg->hide_ssh) {
		const char *h = getenv("HOME");

		if (h == NULL || h[0] != '/') {
			fprintf(stderr, "box: HOME is not set to an absolute path\n");
			return -1;
		}
		home = realpath(h, NULL);
		if (home == NULL) {
			fprintf(stderr, "box: HOME %s: %s\n", h, strerror(errno));
			return -1;
		}
		if (strcmp(home, "/") == 0) {
			fprintf(stderr, "box: refusing to remount / as HOME\n");
			free(home);
			return -1;
		}
	}

	if (cfg->ro_home) {
		if (bind_path(home, true) < 0)
			goto fail;
	}

	for (i = 0; i < cfg->nops; i++) {
		const struct mount_op *op = &cfg->ops[i];
		char *path = realpath(op->path, NULL);
		int rc;

		if (path == NULL) {
			fprintf(stderr, "box: %s: %s\n", op->path, strerror(errno));
			goto fail;
		}

		switch (op->kind) {
		case MOUNT_RO:
			rc = bind_path(path, true);
			break;
		case MOUNT_RW:
			rc = bind_path(path, false);
			break;
		case MOUNT_TMPFS:
			if (mount("tmpfs", path, "tmpfs",
				  MS_NOSUID | MS_NODEV, "mode=0755") < 0) {
				fprintf(stderr, "box: tmpfs %s: %s\n",
					path, strerror(errno));
				rc = -1;
			} else {
				rc = 0;
			}
			break;
		default:
			fprintf(stderr, "box: unknown mount operation\n");
			rc = -1;
			break;
		}
		free(path);
		if (rc < 0)
			goto fail;
	}

	if (cfg->hide_ssh) {
		if (hide_path(home, ".ssh") < 0 ||
		    hide_path(home, ".gnupg") < 0 ||
		    hide_path(home, ".aws") < 0)
			goto fail;
	}

	if (mount("proc", "/proc", "proc",
		  MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) < 0) {
		fprintf(stderr, "box: mount /proc: %s\n", strerror(errno));
		goto fail;
	}

	free(home);
	return 0;

fail:
	free(home);
	return -1;
}
