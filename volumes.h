/*
 * Copyright (c) 2017-2023 Pantacor Ltd.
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
#ifndef PV_VOLUMES_H
#define PV_VOLUMES_H

#include "utils/list.h"
#include "disk/disk.h"
#include "volumes_perms.h"

#include <stdbool.h>

typedef enum {
	VOL_LOOPIMG,
	VOL_PERMANENT,
	VOL_REVISION,
	VOL_BOOT,
	VOL_UNKNOWN
} pv_volume_t;

struct pv_volume {
	char *name;
	char *mode;
	char *src;
	char *dest;
	pv_volume_t type;
	int loop_fd;
	int file_fd;
	char *umount_cmd;
	bool mounted;
	struct pv_platform *plat;
	struct pv_disk *disk;
	char *disk_ref; // explicitly requested disk name (NULL = default)
	struct pv_volume_perms perms;
	struct dl_list list; // pv_volume
};

void pv_volume_free(struct pv_volume *v);

struct pv_volume *pv_volume_add_with_disk(struct pv_state *s, char *name,
					  char *disk);
struct pv_volume *pv_volume_add(struct pv_state *s, char *name);

int pv_volume_mount(struct pv_volume *v);
int pv_volume_unmount(struct pv_volume *v);

void pv_volumes_empty(struct pv_state *s);

bool pv_volumes_handlers_enabled(void);

// give every container the _devmode volume if the state is a devmode revision
void pv_volumes_add_devmode(struct pv_state *s);
// mount the _devmode volume of every container of the state
int pv_volumes_mount_devmode(struct pv_state *s);
// unmount the filesystem of every container shown to mgmt containers
void pv_volumes_umount_devmode(struct pv_state *s);
// mount or unmount the filesystem of one container at <pv dir>/devmode/<name>
int pv_volumes_devmode_fs_mount(struct pv_state *s, struct pv_platform *p);
void pv_volumes_devmode_fs_umount(struct pv_platform *p);
// swap the inlay of a container for an empty one
int pv_volumes_devmode_inlay_reset(struct pv_state *s, struct pv_platform *p);
// remove the inlays a reset left behind; the container must be stopped
void pv_volumes_devmode_sweep_old(struct pv_state *s, struct pv_platform *p);
// where pantavisor has the writable filesystem of a container, -1 if it is not mounted
int pv_volumes_devmode_fs_root(struct pv_platform *p, char *buf, size_t size);
// bind or unbind what the container wrote itself at <pv dir>/devmode/.container-layer/<name>, read-only
void pv_volumes_devmode_layer_mount(struct pv_state *s, struct pv_platform *p);
void pv_volumes_devmode_layer_umount(struct pv_platform *p);
// true if the container has such a layer; persistence is boot, revision, permanent or NULL
bool pv_volumes_devmode_layer_get(struct pv_state *s, struct pv_platform *p,
				  const char **persistence);

int pv_volumes_mount_firmware_modules(void);
int pv_volumes_umount_firmware_modules(void);

#endif // PV_VOLUMES_H
