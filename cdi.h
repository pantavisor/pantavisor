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
#ifndef PV_CDI_H
#define PV_CDI_H

#include <stdbool.h>
#include <limits.h>

#include "utils/list.h"

// What the CDI specs of a container's drivers add to it, already resolved to
// host paths. Built by the core, applied by the container plugin, which can
// only read plain data.

// OCI hook stages Pantavisor can run from LXC; startContainer and poststart
// have no LXC hook that runs on the host
enum pv_cdi_stage {
	PV_CDI_CREATE_RUNTIME,
	PV_CDI_CREATE_CONTAINER,
	PV_CDI_POSTSTOP,
	PV_CDI_STAGE_MAX
};

static inline const char *pv_cdi_stage_lxc_key(enum pv_cdi_stage stage)
{
	static const char *const keys[PV_CDI_STAGE_MAX] = {
		[PV_CDI_CREATE_RUNTIME] = "lxc.hook.start-host",
		[PV_CDI_CREATE_CONTAINER] = "lxc.hook.mount",
		[PV_CDI_POSTSTOP] = "lxc.hook.post-stop",
	};

	return stage < PV_CDI_STAGE_MAX ? keys[stage] : NULL;
}

struct pv_cdi_mount {
	char *host;
	char *container;
	bool dir;
	struct dl_list list;
};

struct pv_cdi_device {
	char *host;
	char *path;
	char type; // 'c' or 'b'
	unsigned int major;
	unsigned int minor;
	char perms[4];
	struct dl_list list;
};

struct pv_cdi_env {
	char *kv;
	struct dl_list list;
};

struct pv_cdi_hook {
	enum pv_cdi_stage stage;
	char *path;
	char **args;
	char **env;
	int timeout; // seconds, 0 for none
	bool required;
	struct dl_list list;
};

struct pv_cdi_edits {
	struct dl_list mounts; // pv_cdi_mount
	struct dl_list devices; // pv_cdi_device
	struct dl_list env; // pv_cdi_env
	struct dl_list hooks; // pv_cdi_hook
	// "<pv-oci-hook> <stage> <hooks file>" per stage that has hooks
	char *hook_cmd[PV_CDI_STAGE_MAX];
};

struct pv_state;
struct pv_platform;
struct pv_platform_driver;

// Find the spec for driver name: sets *path and *root, the mount point of the
// medium it was found on ("" for the initramfs), both to free. Returns 0 if
// found, 1 if there is none, -1 if more than one medium has it.
int pv_cdi_find(struct pv_state *s, const char *name, char **path, char **root);

// Add what the spec of d gives to p->cdi. Returns 0 if applied, 1 if there is
// no spec for d, -1 if the spec cannot be applied (duplicated, invalid, or
// mounting a file or node where another driver already put a different one),
// in which case p->cdi is left as it was.
int pv_cdi_add_driver(struct pv_platform *p, struct pv_platform_driver *d);

// Write the hooks file for p->cdi and fill in hook_cmd
int pv_cdi_write_hooks(struct pv_platform *p);

struct pv_cdi_edits *pv_cdi_edits_new(void);
void pv_cdi_edits_free(struct pv_cdi_edits *e);

#endif
