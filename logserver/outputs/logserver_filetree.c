/*
 * Copyright (c) 2023-2024 Pantacor Ltd.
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

#include "logserver_filetree.h"
#include "logserver/utils/logserver_utils.h"
#include "config.h"
#include "paths.h"
#include "utils/fs.h"
#include "log.h"

#include <limits.h>
#include <string.h>
#include <unistd.h>
#include <linux/limits.h>
#include <stdio.h>

#define PV_LS_MAIN_PLATFORM "pantavisor"
#define PV_LS_UNKNOWN_PLATFORM "unknown-platform"

static const char *pv_ls_filetree_get_plat(const struct pv_ls_log *log)
{
	const char *plat = log->plat;

	if (!*plat || strchr(plat, '/') || !strcmp(plat, ".") ||
	    !strcmp(plat, ".."))
		return PV_LS_UNKNOWN_PLATFORM;

	return plat;
}

static void pv_ls_filetree_get_src(const struct pv_ls_log *log, char *out)
{
	const char *src = log->src ? log->src : "";

	while (*src == '/')
		src++;

	char tmp[PATH_MAX] = { 0 };
	snprintf(tmp, sizeof(tmp), "%s", src);
	size_t len = strlen(tmp);
	while (len > 0 && tmp[len - 1] == '/')
		tmp[--len] = '\0';
	src = tmp;

	if (!*src || strstr(src, "../") || strstr(src, "/..") ||
	    !strcmp(src, ".."))
		src = "unknown-src";

	if (!strchr(src, '/'))
		pv_fs_path_concat(out, 2, "syslog", src);
	else
		snprintf(out, PATH_MAX, "%s", src);
}

static int pv_ls_filetree_create_dir(const struct pv_ls_log *log,
				     const char *plat, bool is_pv, char *path)
{
	if (!log->running_rev) {
		WARN_ONCE(
			"Log with no revision (null) arrives to filetree output: %s",
			log->data.buf);
		return -1;
	}

	char src[PATH_MAX] = { 0 };

	if (!is_pv)
		pv_ls_filetree_get_src(log, src);

	char tmp_path[PATH_MAX] = { 0 };
	pv_paths_pv_log_file(tmp_path, PATH_MAX, log->running_rev, plat,
			     is_pv ? "pantavisor.log" : src);

	char dir[PATH_MAX] = { 0 };
	pv_fs_dirname(tmp_path, dir);

	// Create directory for logged item according to platform and source.
	if (pv_fs_mkdir_p(dir, 0755) != 0) {
		return -1;
	}

	memset(path, 0, PATH_MAX);
	memccpy(path, tmp_path, 0, PATH_MAX);

	return 0;
}

static int pv_ls_filetree_add_log(struct pv_ls_out *out,
				  const struct pv_ls_log *log)
{
	if (log->lvl > pv_config_get_int(PV_LOG_LEVEL))
		return 0;

	const char *plat = pv_ls_filetree_get_plat(log);
	bool is_pv = !strncmp(plat, PV_LS_MAIN_PLATFORM,
			      strlen(PV_LS_MAIN_PLATFORM));

	if (pv_ls_filetree_create_dir(log, plat, is_pv, out->last_log) != 0)
		return -1;

	int fd = pv_ls_utils_open_datafile(out->last_log, log);

	if (fd < 0) {
		WARN_ONCE("Error opening file %s/%s, errno = %d\n", platform,
			  source, errno);

		memset(out->last_log, 0, PATH_MAX);
		return -1;
	}

	int len = 0;

	if (is_pv)
		len = pv_ls_utils_print_pvfmt(fd, log, "pantavisor", true);
	else
		len = pv_ls_utils_print_raw(fd, log);

	pv_ls_utils_close_datafile(fd, log);

	return len;
}

struct pv_ls_out *pv_ls_filetree_new()
{
	return pv_ls_out_new(LOG_SERVER_OUTPUT_FILE_TREE, "filetree",
			     pv_ls_filetree_add_log, NULL, NULL);
}
