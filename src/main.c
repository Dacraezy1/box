// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * main.c - option parsing, process supervision and exit status.
 *
 * The parent stays outside the sandboxed process: it owns the cgroup, waits
 * for the child, forwards signals and turns the child's wait status into a
 * shell-compatible exit code.
 */
#include "box.h"

#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

enum {
	OPT_NO_NET = 1000,
	OPT_RO_HOME,
	OPT_HIDE_SSH,
	OPT_RW,
	OPT_RO,
	OPT_TMPFS,
	OPT_MEM,
	OPT_CPU,
	OPT_TIMEOUT,
	OPT_ENV_CLEAN,
};

static volatile sig_atomic_t timed_out;
static volatile sig_atomic_t stop_signal;

static void on_alarm(int sig)
{
	(void)sig;
	timed_out = 1;
}

static void on_stop(int sig)
{
	stop_signal = sig;
}

static void usage(FILE *out)
{
	fputs("usage: box [options] [--] command [args...]\n"
	      "\n"
	      "  --no-net            create a new network namespace\n"
	      "  --ro-home           bind-mount $HOME read-only\n"
	      "  --hide-ssh          hide ~/.ssh, ~/.gnupg and ~/.aws\n"
	      "  --rw PATH           bind-mount PATH writable\n"
	      "  --ro PATH           bind-mount PATH read-only\n"
	      "  --tmpfs PATH        mount a scratch tmpfs on PATH\n"
	      "  --mem MB            cgroup v2 memory limit\n"
	      "  --cpu PERCENT       cgroup v2 CPU quota (1-100)\n"
	      "  --timeout SECONDS   kill the command after SECONDS\n"
	      "  --env-clean         keep only PATH, HOME, TERM, LANG and USER\n"
	      "  -h, --help          show this help\n"
	      "  -v, --version       show the version\n", out);
}

static _Noreturn void usage_error(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	fputs("box: ", stderr);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
	usage(stderr);
	exit(2);
}

static void add_op(struct box_config *cfg, enum mount_kind kind,
		   const char *path)
{
	struct mount_op *ops;

	if (cfg->nops == cfg->ops_cap) {
		size_t cap = cfg->ops_cap == 0 ? 8 : cfg->ops_cap * 2;

		ops = realloc(cfg->ops, cap * sizeof *ops);
		if (ops == NULL)
			die("out of memory");
		cfg->ops = ops;
		cfg->ops_cap = cap;
	}
	cfg->ops[cfg->nops].kind = kind;
	cfg->ops[cfg->nops].path = xstrdup(path);
	cfg->nops++;
}

static void parse_args(struct box_config *cfg, int argc, char **argv)
{
	static const struct option longopts[] = {
		{ "no-net", no_argument, NULL, OPT_NO_NET },
		{ "ro-home", no_argument, NULL, OPT_RO_HOME },
		{ "hide-ssh", no_argument, NULL, OPT_HIDE_SSH },
		{ "rw", required_argument, NULL, OPT_RW },
		{ "ro", required_argument, NULL, OPT_RO },
		{ "tmpfs", required_argument, NULL, OPT_TMPFS },
		{ "mem", required_argument, NULL, OPT_MEM },
		{ "cpu", required_argument, NULL, OPT_CPU },
		{ "timeout", required_argument, NULL, OPT_TIMEOUT },
		{ "env-clean", no_argument, NULL, OPT_ENV_CLEAN },
		{ "help", no_argument, NULL, 'h' },
		{ "version", no_argument, NULL, 'v' },
		{ NULL, 0, NULL, 0 },
	};
	long v;
	int c;

	while ((c = getopt_long(argc, argv, "+hv", longopts, NULL)) != -1) {
		switch (c) {
		case 'h':
			usage(stdout);
			exit(0);
		case 'v':
			printf("box %s\n", BOX_VERSION);
			exit(0);
		case OPT_NO_NET:
			cfg->no_net = true;
			break;
		case OPT_RO_HOME:
			cfg->ro_home = true;
			break;
		case OPT_HIDE_SSH:
			cfg->hide_ssh = true;
			break;
		case OPT_ENV_CLEAN:
			cfg->env_clean = true;
			break;
		case OPT_RW:
			add_op(cfg, MOUNT_RW, optarg);
			break;
		case OPT_RO:
			add_op(cfg, MOUNT_RO, optarg);
			break;
		case OPT_TMPFS:
			add_op(cfg, MOUNT_TMPFS, optarg);
			break;
		case OPT_MEM:
			if (parse_long(optarg, 1, 1024 * 1024, &v) < 0)
				usage_error("invalid --mem value: %s", optarg);
			cfg->mem_mb = v;
			break;
		case OPT_CPU:
			if (parse_long(optarg, 1, 100, &v) < 0)
				usage_error("invalid --cpu value: %s", optarg);
			cfg->cpu_pct = v;
			break;
		case OPT_TIMEOUT:
			if (parse_long(optarg, 1, 86400, &v) < 0)
				usage_error("invalid --timeout value: %s", optarg);
			cfg->timeout = v;
			break;
		default:
			usage(stderr);
			exit(2);
		}
	}

	if (optind >= argc)
		usage_error("no command given");
	cfg->argv = &argv[optind];
}

static void validate(const struct box_config *cfg)
{
	const char *home;

	if (!cfg->ro_home && !cfg->hide_ssh)
		return;

	home = getenv("HOME");
	if (home == NULL || home[0] != '/')
		die("HOME is not set to an absolute path");
	if (strcmp(home, "/") == 0)
		die("HOME is /; refusing to use it as the sandbox home");
}

static char **clean_env(void)
{
	static const char *keep[] = { "HOME", "TERM", "LANG", "USER" };
	const char *path = getenv("PATH");
	char **envp;
	size_t n = 0;
	size_t i;

	envp = calloc(6, sizeof *envp);
	if (envp == NULL)
		die("out of memory");

	if (path == NULL)
		path = "/usr/local/bin:/usr/bin:/bin";
	envp[n++] = xasprintf("PATH=%s", path);
	for (i = 0; i < sizeof keep / sizeof keep[0]; i++) {
		const char *value = getenv(keep[i]);

		if (value != NULL)
			envp[n++] = xasprintf("%s=%s", keep[i], value);
	}
	envp[n] = NULL;
	return envp;
}

static void run_child(const struct box_config *cfg, int sync_fd)
{
	char **envp = cfg->env_clean ? clean_env() : NULL;
	char byte;
	ssize_t r;
	int e;

	if (prctl(PR_SET_PDEATHSIG, SIGKILL) < 0)
		die("prctl(PR_SET_PDEATHSIG): %s", strerror(errno));

	do {
		r = read(sync_fd, &byte, 1);
	} while (r < 0 && errno == EINTR);
	if (r != 1)
		_exit(125);
	close(sync_fd);

	if (fs_isolate(cfg) < 0)
		_exit(125);
	if (ns_set_hostname("box") < 0)
		die("sethostname: %s", strerror(errno));

	if (seccomp_install() < 0)
		die("seccomp: %s", strerror(errno));

	if (envp != NULL)
		execvpe(cfg->argv[0], cfg->argv, envp);
	else
		execvp(cfg->argv[0], cfg->argv);

	e = errno;
	fprintf(stderr, "box: exec %s: %s\n", cfg->argv[0], strerror(e));
	_exit(e == ENOENT ? 127 : 126);
}

static _Noreturn void fail_cgroup(struct cgroup *cg, const char *what)
{
	int e = errno;

	fprintf(stderr, "box: %s: %s\n", what, strerror(e));
	cgroup_cleanup(cg);
	_exit(125);
}

static int install_handlers(void)
{
	struct sigaction sa;

	memset(&sa, 0, sizeof sa);
	sigemptyset(&sa.sa_mask);
	sa.sa_handler = on_alarm;
	if (sigaction(SIGALRM, &sa, NULL) < 0)
		return -1;
	sa.sa_handler = on_stop;
	if (sigaction(SIGINT, &sa, NULL) < 0)
		return -1;
	if (sigaction(SIGTERM, &sa, NULL) < 0)
		return -1;
	return sigaction(SIGHUP, &sa, NULL);
}

int main(int argc, char **argv)
{
	struct box_config cfg;
	struct cgroup cg;
	int sync_pipe[2];
	pid_t pid;
	int status = 0;
	bool oom = false;

	memset(&cfg, 0, sizeof cfg);
	parse_args(&cfg, argc, argv);
	validate(&cfg);

	if (cgroup_setup(&cfg, &cg) < 0)
		return 125;

	if (ns_user_unshare() < 0)
		fail_cgroup(&cg, "unshare user namespace");
	if (ns_unshare_rest(&cfg) < 0)
		fail_cgroup(&cg, "unshare namespaces");

	if (pipe2(sync_pipe, O_CLOEXEC) < 0)
		fail_cgroup(&cg, "pipe2");

	pid = fork();
	if (pid < 0)
		fail_cgroup(&cg, "fork");
	if (pid == 0) {
		close(sync_pipe[1]);
		run_child(&cfg, sync_pipe[0]);
		_exit(125);
	}
	close(sync_pipe[0]);

	if (cgroup_place(&cg, pid) < 0) {
		kill(pid, SIGKILL);
		waitpid(pid, NULL, 0);
		cgroup_cleanup(&cg);
		return 125;
	}
	if (write(sync_pipe[1], "x", 1) != 1)
		fail_cgroup(&cg, "write sync pipe");
	close(sync_pipe[1]);

	if (install_handlers() < 0)
		fail_cgroup(&cg, "sigaction");
	if (cfg.timeout > 0)
		alarm((unsigned)cfg.timeout);

	for (;;) {
		pid_t r = waitpid(pid, &status, 0);

		if (r == pid)
			break;
		if (r < 0 && errno == EINTR) {
			if (timed_out) {
				kill(pid, SIGKILL);
			} else if (stop_signal != 0) {
				int sig = (int)stop_signal;

				stop_signal = 0;
				kill(pid, sig);
			}
			continue;
		}
		fail_cgroup(&cg, "waitpid");
	}
	alarm(0);

	if (cg.active) {
		cgroup_report(&cg, &oom);
		cgroup_cleanup(&cg);
	}

	if (timed_out) {
		fprintf(stderr, "box: timed out after %lds\n", cfg.timeout);
		return 124;
	}
	if (WIFSIGNALED(status)) {
		int sig = WTERMSIG(status);

		if (sig == SIGSYS)
			fprintf(stderr,
				"box: sandbox violation: blocked syscall (SIGSYS)\n");
		if (oom)
			fprintf(stderr, "box: memory limit exceeded\n");
		return 128 + sig;
	}
	if (oom)
		fprintf(stderr, "box: memory limit exceeded\n");
	return WIFEXITED(status) ? WEXITSTATUS(status) : 125;
}
