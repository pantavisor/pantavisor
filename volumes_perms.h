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
#ifndef PV_VOLUMES_PERMS_H
#define PV_VOLUMES_PERMS_H

#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>

struct pv_volume_perms {
	bool has_uid;
	uid_t uid;
	bool has_gid;
	gid_t gid;
	bool has_mode;
	mode_t mode;
};

bool pv_volume_perms_any(const struct pv_volume_perms *perms);
bool pv_volume_perms_name_ignored(const char *name);

int pv_volume_perms_parse_uid(const char *str, uid_t *out);
int pv_volume_perms_parse_gid(const char *str, gid_t *out);
int pv_volume_perms_parse_mode(const char *str, mode_t *out);

int pv_volume_perms_tmpfs_opts(const struct pv_volume_perms *perms, char *buf,
			       size_t size);
int pv_volume_perms_apply(const char *path,
			  const struct pv_volume_perms *perms);

#endif // PV_VOLUMES_PERMS_H
