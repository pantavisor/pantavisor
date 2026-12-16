/*
 * Copyright (c) 2023-2025 Pantacor Ltd.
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

#ifndef UTILS_CGROUP_H_
#define UTILS_CGROUP_H_

#ifndef CGROUP2_SUPER_MAGIC
#define CGROUP2_SUPER_MAGIC 0x63677270
#endif

#include <sys/types.h>

typedef enum {
	CGROUP_UNKNOWN,
	CGROUP_LEGACY,
	CGROUP_HYBRID,
	CGROUP_UNIFIED
} cgroup_version_t;

void pv_cgroup_print(void);

// hybrid, legacy, unified or unknown
const char *pv_cgroup_get_layout_str(void);
// 1 or 2, unknown if the layout was not detected
const char *pv_cgroup_get_version_str(void);

int pv_cgroup_init(void);
void pv_cgroup_umount(void);

// name of the process connected to socket fd, NULL if it cannot be told
char *pv_cgroup_get_peer_name(int fd, pid_t *peer_pid);

void pv_cgroup_destroy(const char *name);

// cgroup v2: 0 when LXC puts the container and its monitor in <base>/lxc itself,
// 1 when lxc.cgroup.dir.container and lxc.cgroup.dir.monitor were filled in, -1 on error
int pv_cgroup_v2_lxc_dirs(const char *name, char *container_dir,
			  char *monitor_dir, size_t len);

#endif /* UTILS_CGROUP_H_ */
