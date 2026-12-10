/*
 * Copyright (c) 2026 Pantacor Ltd.
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

// Runs the OCI hooks of a container's CDI specs from an LXC hook:
//
//   pv-oci-hook <stage> <hooks file> [what LXC appends]
//
// Pantavisor writes the hooks file, one array of hooks per OCI stage, when it
// starts the container. Each hook gets the OCI state on stdin; LXC has no
// config.json, so the state carries the non-standard "root" field, which
// nvidia-cdi-hook reads instead of opening one. A failing hook of a required
// driver exits non-zero, which makes LXC abort the start.

#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <sys/wait.h>

#include "utils/fs.h"
#include "utils/json.h"

#define HOOKS_MAX (1024 * 1024)

static char **tok_strv(const char *buf, jsmntok_t *arr, jsmntok_t *end)
{
	jsmntok_t *t;
	char **v;
	int i;

	if (!arr)
		return calloc(1, sizeof(char *));
	if (arr->type != JSMN_ARRAY)
		return NULL;
	v = calloc(arr->size + 1, sizeof(char *));
	if (!v)
		return NULL;
	t = arr + 1;
	for (i = 0; i < arr->size && t < end; i++) {
		if (t->type != JSMN_STRING) {
			for (char **p = v; *p; p++)
				free(*p);
			free(v);
			return NULL;
		}
		v[i] = strndup(buf + t->start, t->end - t->start);
		t = pv_json_tok_next(t, end);
	}
	return v;
}

static int wait_hook(pid_t pid, int timeout)
{
	struct timespec tick = { 0, 100 * 1000 * 1000 };
	long ticks = timeout * 10L;
	int status;
	pid_t r;

	for (;;) {
		r = waitpid(pid, &status, timeout ? WNOHANG : 0);
		if (r == pid)
			break;
		if (r < 0 && errno != EINTR)
			return -1;
		if (r == 0 && ticks-- <= 0) {
			kill(pid, SIGKILL);
			waitpid(pid, &status, 0);
			fprintf(stderr, "pv-oci-hook: timed out after %ds\n",
				timeout);
			return -1;
		}
		if (r == 0)
			nanosleep(&tick, NULL);
	}
	if (WIFEXITED(status) && !WEXITSTATUS(status))
		return 0;
	return -1;
}

static int run_hook(const char *path, char **args, char **env, int timeout,
		    const char *state)
{
	char *argv0[] = { (char *)path, NULL };
	int fd[2];
	pid_t pid;

	if (pipe(fd))
		return -1;
	pid = fork();
	if (pid < 0) {
		close(fd[0]);
		close(fd[1]);
		return -1;
	}
	if (!pid) {
		dup2(fd[0], STDIN_FILENO);
		close(fd[0]);
		close(fd[1]);
		execve(path, args[0] ? args : argv0, env);
		fprintf(stderr, "pv-oci-hook: %s: %s\n", path, strerror(errno));
		_exit(127);
	}
	close(fd[0]);
	// a hook that never reads its stdin must not stop us
	signal(SIGPIPE, SIG_IGN);
	pv_fs_file_write_nointr(fd[1], state, strlen(state));
	close(fd[1]);
	return wait_hook(pid, timeout);
}

static const char *status_of(const char *stage)
{
	if (!strcmp(stage, "poststop"))
		return "stopped";
	if (!strcmp(stage, "createRuntime") ||
	    !strcmp(stage, "createContainer"))
		return "creating";
	return "created";
}

int main(int argc, char **argv)
{
	const char *stage, *file, *name, *root, *pid, *conf;
	char state[PATH_MAX * 4], bundle[PATH_MAX] = "", *slash;
	char *buf, *path, **args, **env;
	jsmntok_t *tokv, *end, *arr, *h, *t;
	int tokc, i, timeout, ret = 0;
	bool bad_timeout;
	bool required;

	if (argc < 3) {
		fprintf(stderr, "usage: pv-oci-hook <stage> <hooks file>\n");
		return 2;
	}
	stage = argv[1];
	file = argv[2];

	buf = pv_fs_file_load(file, HOOKS_MAX);
	if (!buf || jsmnutil_parse_json(buf, &tokv, &tokc) < 1) {
		fprintf(stderr, "pv-oci-hook: cannot read %s\n", file);
		return 1;
	}
	end = tokv + tokc;
	arr = pv_json_tok_member(buf, tokv, end, stage);
	if (!arr || arr->type != JSMN_ARRAY)
		return 0;

	name = getenv("LXC_NAME");
	root = getenv("LXC_ROOTFS_MOUNT");
	pid = getenv("LXC_PID");
	conf = getenv("LXC_CONFIG_FILE");
	if (conf) {
		snprintf(bundle, sizeof(bundle), "%s", conf);
		slash = strrchr(bundle, '/');
		if (slash)
			*slash = '\0';
	}
	// LXC names, paths and pids hold nothing that needs JSON escaping
	snprintf(state, sizeof(state),
		 "{\"ociVersion\":\"1.0.2\",\"id\":\"%s\",\"status\":\"%s\","
		 "\"pid\":%s,\"bundle\":\"%s\",\"root\":\"%s\"}",
		 name ? name : "", status_of(stage), pid && *pid ? pid : "0",
		 bundle, root ? root : "");

	h = arr + 1;
	for (i = 0; i < arr->size && h < end;
	     i++, h = pv_json_tok_next(h, end)) {
		t = pv_json_tok_member(buf, h, end, "path");
		if (!t || t->type != JSMN_STRING) {
			ret = 1;
			break;
		}
		path = strndup(buf + t->start, t->end - t->start);
		args = tok_strv(buf, pv_json_tok_member(buf, h, end, "args"),
				end);
		env = tok_strv(buf, pv_json_tok_member(buf, h, end, "env"),
			       end);
		t = pv_json_tok_member(buf, h, end, "timeout");
		timeout = t ? (int)strtol(buf + t->start, NULL, 10) : 0;
		bad_timeout = t && timeout <= 0;
		t = pv_json_tok_member(buf, h, end, "required");
		required = !t || buf[t->start] != 'f';

		if (!path || !args || !env || bad_timeout ||
		    run_hook(path, args, env, timeout, state)) {
			fprintf(stderr, "pv-oci-hook: %s hook %s failed%s\n",
				stage, path ? path : "?",
				required ? "" : " (optional driver, going on)");
			if (required)
				ret = 1;
		}
		free(path);
		for (char **p = args; p && *p; p++)
			free(*p);
		free(args);
		for (char **p = env; p && *p; p++)
			free(*p);
		free(env);
		if (ret)
			break;
	}

	free(tokv);
	free(buf);
	return ret;
}
