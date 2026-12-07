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
#include "volumes_perms.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define MODULE_NAME "volumes"
#define pv_log(level, msg, ...)                                                \
	vlog(MODULE_NAME, level, "(%s:%d) " msg, __FUNCTION__,                 \
	     __LINE__, ##__VA_ARGS__)
#include "log.h"

#define PV_VOLUME_MODE_MAX 07777L

bool pv_volume_perms_any(const struct pv_volume_perms *perms)
{
	if (!perms)
		return false;

	return perms->has_uid || perms->has_gid || perms->has_mode;
}

static bool has_suffix(const char *str, const char *suffix)
{
	size_t slen;
	size_t xlen;

	if (!str || !suffix)
		return false;

	slen = strlen(str);
	xlen = strlen(suffix);
	if (slen < xlen)
		return false;

	return strcmp(str + (slen - xlen), suffix) == 0;
}

bool pv_volume_perms_name_ignored(const char *name)
{
	if (!name)
		return true;

	if (strcmp(name, "lxc-overlay") == 0)
		return true;

	if (has_suffix(name, ".bind") || has_suffix(name, ".data"))
		return true;

	return false;
}

static int parse_unsigned_id(const char *str, unsigned long long max_exclusive,
			     unsigned long long *out)
{
	char *end = NULL;
	unsigned long long val;

	if (!str || !out)
		return -1;

	if (str[0] < '0' || str[0] > '9')
		return -1;

	errno = 0;
	val = strtoull(str, &end, 10);
	if (errno != 0 || end == str || !end || *end != '\0')
		return -1;

	if (val >= max_exclusive)
		return -1;

	*out = val;
	return 0;
}

int pv_volume_perms_parse_uid(const char *str, uid_t *out)
{
	unsigned long long val = 0;

	if (!str || !out)
		return -1;

	if (parse_unsigned_id(str, (unsigned long long)(uid_t)-1, &val) < 0)
		return -1;

	*out = (uid_t)val;
	return 0;
}

int pv_volume_perms_parse_gid(const char *str, gid_t *out)
{
	unsigned long long val = 0;

	if (!str || !out)
		return -1;

	if (parse_unsigned_id(str, (unsigned long long)(gid_t)-1, &val) < 0)
		return -1;

	*out = (gid_t)val;
	return 0;
}

int pv_volume_perms_parse_mode(const char *str, mode_t *out)
{
	char *end = NULL;
	long val;

	if (!str || !out)
		return -1;

	if (str[0] < '0' || str[0] > '7')
		return -1;

	errno = 0;
	val = strtol(str, &end, 8);
	if (errno != 0 || end == str || !end || *end != '\0')
		return -1;

	if (val < 0 || val > PV_VOLUME_MODE_MAX)
		return -1;

	*out = (mode_t)val;
	return 0;
}

static int append_opt(char *buf, size_t size, size_t *pos, const char *fmt,
		      unsigned long val)
{
	int n;
	size_t rem;

	if (!buf || !pos || !fmt || *pos >= size)
		return -1;

	rem = size - *pos;
	n = snprintf(buf + *pos, rem, fmt, (*pos > 0) ? "," : "", val);
	if (n < 0 || (size_t)n >= rem)
		return -1;

	*pos += (size_t)n;
	return 0;
}

int pv_volume_perms_tmpfs_opts(const struct pv_volume_perms *perms, char *buf,
			       size_t size)
{
	size_t pos = 0;

	if (!perms || !buf || size == 0)
		return -1;

	buf[0] = '\0';

	if (perms->has_uid) {
		if (append_opt(buf, size, &pos, "%suid=%lu",
			       (unsigned long)perms->uid) < 0)
			return -1;
	}

	if (perms->has_gid) {
		if (append_opt(buf, size, &pos, "%sgid=%lu",
			       (unsigned long)perms->gid) < 0)
			return -1;
	}

	if (perms->has_mode) {
		if (perms->mode > (mode_t)PV_VOLUME_MODE_MAX)
			return -1;
		if (append_opt(buf, size, &pos, "%smode=%04lo",
			       (unsigned long)perms->mode) < 0)
			return -1;
	}

	return (int)pos;
}

int pv_volume_perms_apply(const char *path, const struct pv_volume_perms *perms)
{
	int fd;

	if (!path || !perms)
		return -1;

	if (!pv_volume_perms_any(perms))
		return 0;

	fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0) {
		pv_log(ERROR, "cannot open volume directory '%s': %s", path,
		       strerror(errno));
		return -1;
	}

	if (perms->has_uid || perms->has_gid) {
		uid_t uid = perms->has_uid ? perms->uid : (uid_t)-1;
		gid_t gid = perms->has_gid ? perms->gid : (gid_t)-1;

		if (fchown(fd, uid, gid) < 0) {
			pv_log(ERROR, "cannot fchown '%s': %s", path,
			       strerror(errno));
			(void)close(fd);
			return -1;
		}
	}

	if (perms->has_mode) {
		if (perms->mode > (mode_t)PV_VOLUME_MODE_MAX) {
			pv_log(ERROR, "invalid mode 0%o for '%s'",
			       (unsigned int)perms->mode, path);
			(void)close(fd);
			return -1;
		}
		if (fchmod(fd, perms->mode) < 0) {
			pv_log(ERROR, "cannot fchmod '%s': %s", path,
			       strerror(errno));
			(void)close(fd);
			return -1;
		}
	}

	(void)close(fd);
	return 0;
}
