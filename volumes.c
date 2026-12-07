/*
 * Copyright (c) 2017-2025 Pantacor Ltd.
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
#include <dirent.h>
#include <errno.h>
#include <time.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <ctype.h>
#include <libgen.h>

#include <sys/utsname.h>
#include <sys/mount.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <linux/limits.h>

#include "loop.h"

#include "paths.h"
#include "pantavisor.h"
#include "volumes.h"
#include "parser/parser.h"
#include "platforms.h"
#include "state.h"
#include "tsh.h"
#include "init.h"
#include "logserver/logserver.h"
#include "storage.h"
#include "utils/fs.h"
#include "utils/str.h"
#include "utils/tsh.h"

#define MODULE_NAME "volumes"
#define pv_log(level, msg, ...)                                                \
	vlog(MODULE_NAME, level, "(%s:%d) " msg, __FUNCTION__, __LINE__,       \
	     ##__VA_ARGS__)
#include "log.h"

#define FW_PATH "/lib/firmware"
#define FW_CLASS_PARAM_PATH "/sys/module/firmware_class/parameters/path"

static int pv_volumes_set_firmware_alt_path(void)
{
	char vol_path[PATH_MAX];
	char real_path[PATH_MAX];
	struct stat st;

	if (!pv_config_get_bool(PV_STORAGE_FIRMWARE_VOL)) {
		pv_log(DEBUG,
		       "PV_STORAGE_FIRMWARE_VOL not set; skip setting alt firmware load path");
		return 0;
	}

	pv_paths_volumes_plat_file(vol_path, PATH_MAX, BSP_DNAME,
				   FIRMWAREVOL_DNAME);

	if (stat(vol_path, &st) != 0) {
		pv_log(ERROR,
		       "'%s' does not exist but required by config (PV_STORAGE_FIRMWARE_VOL)",
		       vol_path);
		return -1;
	}

	// resolve symlinks (e.g. /volumes -> /run/...) so the kernel records
	// the real mount-point path
	if (!realpath(vol_path, real_path)) {
		pv_log(WARN, "cannot resolve real path for '%s': %s", vol_path,
		       strerror(errno));
		SNPRINTF_WTRUNC(real_path, sizeof(real_path), "%s", vol_path);
	}

	int fd = open(FW_CLASS_PARAM_PATH, O_WRONLY | O_SYNC);
	if (fd < 0) {
		pv_log(ERROR, "cannot open '%s': %s", FW_CLASS_PARAM_PATH,
		       strerror(errno));
		return -1;
	}

	if (write(fd, real_path, strlen(real_path)) < 0) {
		pv_log(ERROR, "cannot write '%s' to '%s': %s", real_path,
		       FW_CLASS_PARAM_PATH, strerror(errno));
		close(fd);
		return -1;
	}

	close(fd);
	pv_log(INFO, "firmware_class.path set to '%s'", real_path);
	return 0;
}

static const char *pv_volume_type_str(pv_volume_t vt)
{
	switch (vt) {
	case VOL_LOOPIMG:
		return "LOOP_IMG";
	case VOL_PERMANENT:
		return "PERMANENT";
	case VOL_REVISION:
		return "REVISION";
	case VOL_BOOT:
		return "TMPFS";
	default:
		return "UNKNOWN";
	}

	return "UNKNOWN";
}

void pv_volume_free(struct pv_volume *v)
{
	if (v->name)
		free(v->name);
	if (v->mode)
		free(v->mode);
	if (v->src)
		free(v->src);
	if (v->dest)
		free(v->dest);
	if (v->umount_cmd)
		free(v->umount_cmd);
	if (v->disk_ref)
		free(v->disk_ref);

	free(v);
}

void pv_volumes_empty(struct pv_state *s)
{
	int num_vol = 0;
	struct pv_volume *v, *tmp;
	struct dl_list *volumes = &s->volumes;

	// Iterate over all volumes from state
	dl_list_for_each_safe(v, tmp, volumes, struct pv_volume, list)
	{
		pv_log(DEBUG, "removing volume %s", v->name);
		dl_list_del(&v->list);
		pv_volume_free(v);
		num_vol++;
	}

	pv_log(INFO, "removed %d volumes", num_vol);
}

struct pv_volume *pv_volume_add_with_disk(struct pv_state *s, char *name,
					  char *disk)
{
	struct pv_volume *v = calloc(1, sizeof(struct pv_volume));
	struct pv_disk *d, *tmp;
	struct dl_list *disks = NULL;

	if (!v)
		return NULL;

	v->name = strdup(name);
	v->disk_ref = disk ? strdup(disk) : NULL;
	dl_list_init(&v->list);
	dl_list_add_tail(&s->volumes, &v->list);
	disks = &s->disks;

	dl_list_for_each_safe(d, tmp, disks, struct pv_disk, list)
	{
		// if no disk name requested: use the default
		if (!disk && d->def) {
			v->disk = d;
			break;
		}
		if (disk && pv_disk_has_name(d, disk)) {
			v->disk = d;
			if (strcmp(d->name, disk))
				pv_log(INFO,
				       "volume '%s' disk ref '%s' resolved to '%s' via alias",
				       name, disk, d->name);
			break;
		}
	}

	return v;
}

void pv_volumes_add_devmode(struct pv_state *s)
{
	struct pv_platform *p, *tmp;

	if (!pv_config_get_bool(PV_DEVMODE_ALLOWED) ||
	    !pv_storage_is_revision_devmode(s->rev))
		return;

	dl_list_for_each_safe(p, tmp, &s->platforms, struct pv_platform, list)
	{
		struct pv_volume *v;

		if (p->devmode_inlay)
			continue;

		v = pv_volume_add(s, DEVMODE_INLAY_DNAME);
		if (!v)
			continue;

		v->type = VOL_REVISION;
		v->plat = p;
		p->devmode_inlay = true;
	}
}

static struct pv_volume *pv_volumes_devmode_inlay(struct pv_state *s,
						  struct pv_platform *p)
{
	struct pv_volume *v, *tmp;

	dl_list_for_each_safe(v, tmp, &s->volumes, struct pv_volume, list)
	{
		if (v->plat == p && !strcmp(v->name, DEVMODE_INLAY_DNAME))
			return v;
	}

	return NULL;
}

// <pv dir>/devmode/<name>: where the filesystem of a container is shown to mgmt containers
static void pv_volumes_devmode_fs_path(char *buf, size_t size, const char *name)
{
	char rel[PATH_MAX];

	if (name)
		snprintf(rel, sizeof(rel), "%s/%s", DEVMODE_DNAME, name);
	else
		snprintf(rel, sizeof(rel), "%s", DEVMODE_DNAME);
	pv_paths_pv_file(buf, size, rel);
}

// <pv dir>/devmode.rw/<name>: the writable filesystem of a container, only for Pantavisor
static void pv_volumes_devmode_rw_path(char *buf, size_t size, const char *name)
{
	char rel[PATH_MAX];

	if (name)
		snprintf(rel, sizeof(rel), "%s.rw/%s", DEVMODE_DNAME, name);
	else
		snprintf(rel, sizeof(rel), "%s.rw", DEVMODE_DNAME);
	pv_paths_pv_file(buf, size, rel);
}

// image layers of a container below its inlay, topmost first, joined by ':'
static int pv_volumes_devmode_lowerdirs(struct pv_state *s,
					struct pv_platform *p, char *lowers,
					size_t size)
{
	char file[PATH_MAX], name[PATH_MAX], config[PATH_MAX];
	char line[PATH_MAX * 2], last[PATH_MAX * 2];
	char *value = NULL, *layer, *next, *save = NULL;
	FILE *f;
	size_t len = 0;

	if (!p->configs || !p->configs[0])
		return -1;

	if (pv_state_spec(s) == SPEC_SYSTEM1)
		snprintf(name, sizeof(name), "%s/%s", p->name, p->configs[0]);
	else
		snprintf(name, sizeof(name), "%s", p->configs[0]);
	pv_paths_storage_trail_file(file, PATH_MAX, s->rev, name);

	f = fopen(file, "r");
	if (!f)
		return -1;

	// the last rootfs path of the file is the one lxc uses
	while (fgets(line, sizeof(line), f)) {
		char *key = line + strspn(line, " \t");
		char *eq;

		if (strncmp(key, "lxc.rootfs.path", 15))
			continue;
		eq = strchr(key + 15, '=');
		if (!eq)
			continue;
		eq += 1 + strspn(eq + 1, " \t");
		eq[strcspn(eq, " \t\r\n")] = 0;
		snprintf(last, sizeof(last), "%s", eq);
		value = last;
	}
	fclose(f);

	if (!value || strncmp(value, "overlayfs:", 10))
		return 1;

	lowers[0] = 0;

	// the configs of the revision are the same files pantavisor copies to /configs/<name>
	// on every start; use them directly so the copy being renewed does not empty the layer
	pv_paths_storage_trail_config_file(config, PATH_MAX, s->rev, p->name);
	if (pv_fs_path_exist(config))
		len = snprintf(lowers, size, "%s", config);

	// everything between "overlayfs:" and the last entry; the last one is the upper
	layer = strtok_r(value + 10, ":", &save);
	while (layer) {
		next = strtok_r(NULL, ":", &save);
		if (!next)
			break;
		len += snprintf(lowers + len, size - len, "%s%s",
				len ? ":" : "", layer);
		if (len >= size)
			return -1;
		layer = next;
	}

	return len ? 0 : -1;
}

// mount the volumes that hold the lower layers, the container mounts the rest when it starts
static int pv_volumes_devmode_mount_layers(struct pv_state *s,
					   struct pv_platform *p,
					   const char *lowers)
{
	struct pv_volume *v, *tmp;

	dl_list_for_each_safe(v, tmp, &s->volumes, struct pv_volume, list)
	{
		char mnt[PATH_MAX];
		const char *name = strchr(v->name, ':');
		char *copy = strdup(lowers), *layer, *save = NULL;
		bool used = false;

		if (!copy)
			return -1;
		name = name ? name + 1 : v->name;
		pv_paths_volumes_plat_file(mnt, PATH_MAX, p->name, name);
		for (layer = strtok_r(copy, ":", &save); layer;
		     layer = strtok_r(NULL, ":", &save)) {
			if (!strcmp(layer, mnt))
				used = true;
		}
		free(copy);

		if (v->plat == p && used && !v->mounted && pv_volume_mount(v))
			return -1;
	}

	return 0;
}

static int pv_volumes_devmode_try_overlay(struct pv_state *s,
					  struct pv_platform *p,
					  struct pv_volume *inlay,
					  const char *mnt)
{
	char lowers[PATH_MAX], work[PATH_MAX], opts[PATH_MAX * 3];
	int ret = pv_volumes_devmode_lowerdirs(s, p, lowers, sizeof(lowers));

	// no overlay rootfs: the container has no inlay, so there is nothing to show
	if (ret > 0)
		return ret;
	if (ret || pv_volumes_devmode_mount_layers(s, p, lowers))
		return -1;

	snprintf(work, sizeof(work), "%s.work", inlay->src);
	pv_fs_mkdir_p(work, 0755);
	snprintf(opts, sizeof(opts), "lowerdir=%s,upperdir=%s,workdir=%s",
		 lowers, inlay->src, work);

	return mount("overlay", mnt, "overlay", 0, opts);
}

// show a read-only view of the writable filesystem to mgmt containers
static int pv_volumes_devmode_fs_show(const char *name, const char *rw)
{
	char stage[PATH_MAX], view[PATH_MAX];
	int ret;

	// read-only before it reaches the shared folder, a remount there would not follow the copies
	pv_volumes_devmode_rw_path(stage, PATH_MAX, ".stage");
	strncat(stage, "/", PATH_MAX - strlen(stage) - 1);
	strncat(stage, name, PATH_MAX - strlen(stage) - 1);
	pv_fs_mkdir_p(stage, 0755);
	if (mount(rw, stage, NULL, MS_BIND, NULL) ||
	    mount(NULL, stage, NULL, MS_BIND | MS_REMOUNT | MS_RDONLY, NULL)) {
		pv_log(WARN, "cannot prepare the devmode view of %s: %s", name,
		       strerror(errno));
		umount2(stage, MNT_DETACH);
		rmdir(stage);
		return -1;
	}

	pv_volumes_devmode_fs_path(view, PATH_MAX, name);
	pv_fs_mkdir_p(view, 0755);
	ret = mount(stage, view, NULL, MS_BIND, NULL);
	if (ret)
		pv_log(WARN, "cannot mount the devmode view of %s at %s: %s",
		       name, view, strerror(errno));
	umount2(stage, MNT_DETACH);
	rmdir(stage);

	return ret;
}

// mount the whole filesystem of the container, or only its inlay if no overlay is possible
int pv_volumes_devmode_fs_mount(struct pv_state *s, struct pv_platform *p)
{
	struct pv_volume *inlay = pv_volumes_devmode_inlay(s, p);
	char rw[PATH_MAX];
	int ret, mode = DEVMODE_FS_OVERLAY;

	if (!inlay || !inlay->src || p->devmode_fs)
		return 0;

	pv_volumes_devmode_rw_path(rw, PATH_MAX, p->name);
	pv_fs_mkdir_p(rw, 0755);

	ret = pv_volumes_devmode_try_overlay(s, p, inlay, rw);
	if (ret > 0)
		return 0;
	if (ret) {
		pv_log(WARN,
		       "cannot mount the devmode filesystem of %s (%s); showing only its inlay",
		       p->name, strerror(errno));
		if (mount(inlay->src, rw, NULL, MS_BIND, NULL)) {
			pv_log(ERROR, "cannot bind the devmode inlay of %s: %s",
			       p->name, strerror(errno));
			return -1;
		}
		mode = DEVMODE_FS_BIND;
	}

	if (pv_volumes_devmode_fs_show(p->name, rw)) {
		umount2(rw, MNT_DETACH);
		return -1;
	}

	p->devmode_fs = mode;
	pv_log(INFO, "devmode filesystem of %s mounted at %s", p->name, rw);

	return 0;
}

int pv_volumes_devmode_fs_root(struct pv_platform *p, char *buf, size_t size)
{
	if (!p->devmode_fs)
		return -1;

	pv_volumes_devmode_rw_path(buf, size, p->name);

	return 0;
}

// lazy, so a container still using the folder does not block it
void pv_volumes_devmode_fs_umount(struct pv_platform *p)
{
	char view[PATH_MAX], rw[PATH_MAX];

	if (!p->devmode_fs)
		return;

	pv_volumes_devmode_fs_path(view, PATH_MAX, p->name);
	if (umount2(view, MNT_DETACH))
		pv_log(WARN, "cannot unmount %s: %s", view, strerror(errno));
	pv_volumes_devmode_rw_path(rw, PATH_MAX, p->name);
	if (umount2(rw, MNT_DETACH))
		pv_log(WARN, "cannot unmount %s: %s", rw, strerror(errno));
	p->devmode_fs = DEVMODE_FS_NONE;
}

// where the inlay of a container is on the storage
static void pv_volumes_devmode_inlay_src(struct pv_state *s,
					 struct pv_platform *p, char *buf,
					 size_t size)
{
	struct pv_volume *v = pv_volumes_devmode_inlay(s, p);

	if (v && v->src)
		snprintf(buf, size, "%s", v->src);
	else
		pv_paths_storage_disks_rev_file(buf, size, s->rev, p->name,
						DEVMODE_INLAY_DNAME);
}

#define DEVMODE_OLD_INLAY_INFIX ".old."

// the inlay is renamed away in one step and a fresh one takes its place, so a
// reset is quick and a power loss never leaves a half emptied inlay; the old
// one goes when the container starts again (pv_volumes_devmode_sweep_old)
int pv_volumes_devmode_inlay_reset(struct pv_state *s, struct pv_platform *p)
{
	static unsigned int counter;
	char inlay[PATH_MAX], old[PATH_MAX + 64], work[PATH_MAX + 8];
	struct stat st;
	struct timespec now;

	pv_volumes_devmode_inlay_src(s, p, inlay, sizeof(inlay));
	snprintf(work, sizeof(work), "%s.work", inlay);

	// the folder is an overlay of the inlay: take it away first
	pv_volumes_devmode_fs_umount(p);

	clock_gettime(CLOCK_REALTIME, &now);
	snprintf(old, sizeof(old), "%s%s%ld.%u", inlay, DEVMODE_OLD_INLAY_INFIX,
		 (long)now.tv_sec, counter++);

	if (stat(inlay, &st)) {
		st.st_mode = 0755;
		st.st_uid = 0;
		st.st_gid = 0;
	} else if (rename(inlay, old)) {
		pv_log(ERROR, "cannot move the devmode inlay %s away: %s",
		       inlay, strerror(errno));
		pv_volumes_devmode_fs_mount(s, p);
		return -1;
	}

	if (mkdir(inlay, st.st_mode & 07777) && errno != EEXIST) {
		pv_log(ERROR, "cannot create the devmode inlay %s: %s", inlay,
		       strerror(errno));
		return -1;
	}
	if (chown(inlay, st.st_uid, st.st_gid))
		pv_log(WARN, "cannot set the owner of %s: %s", inlay,
		       strerror(errno));
	chmod(inlay, st.st_mode & 07777);

	pv_fs_path_remove(work, true);
	pv_volumes_devmode_fs_mount(s, p);

	return 0;
}

// remove inlays that a reset moved away; nothing uses them once the container
// is stopped, which is when this runs, and a power loss can leave them behind
void pv_volumes_devmode_sweep_old(struct pv_state *s, struct pv_platform *p)
{
	char inlay[PATH_MAX], dir[PATH_MAX], prefix[NAME_MAX + 8];
	struct dirent **arr = NULL;
	char *slash;
	int n;

	if (!p->devmode_inlay || !pv_storage_is_revision_devmode(s->rev))
		return;

	pv_volumes_devmode_inlay_src(s, p, inlay, sizeof(inlay));
	snprintf(dir, sizeof(dir), "%s", inlay);
	slash = strrchr(dir, '/');
	if (!slash)
		return;
	snprintf(prefix, sizeof(prefix), "%s%s", slash + 1,
		 DEVMODE_OLD_INLAY_INFIX);
	*slash = '\0';

	n = scandir(dir, &arr, NULL, alphasort);
	for (int i = 0; i < n; i++) {
		if (!strncmp(arr[i]->d_name, prefix, strlen(prefix))) {
			char old[PATH_MAX];

			pv_fs_path_concat(old, 2, dir, arr[i]->d_name);
			pv_log(INFO, "removing old devmode inlay %s", old);
			pv_fs_path_remove(old, true);
		}
		free(arr[i]);
	}
	free(arr);
}

static bool devmode_dir_shared;

// mgmt containers get the folder with rbind, so mounts made here later show up there too;
// the writable side is a private mount, so nothing writable is ever shown
static void pv_volumes_devmode_dir_setup(void)
{
	char dir[PATH_MAX], rw[PATH_MAX];

	if (devmode_dir_shared || !pv_config_get_bool(PV_DEVMODE_ALLOWED))
		return;

	pv_volumes_devmode_rw_path(rw, PATH_MAX, NULL);
	pv_fs_mkdir_p(rw, 0755);
	if (mount(rw, rw, NULL, MS_BIND, NULL) ||
	    mount(NULL, rw, NULL, MS_PRIVATE, NULL)) {
		pv_log(WARN, "cannot set up %s: %s", rw, strerror(errno));
		umount2(rw, MNT_DETACH);
		return;
	}

	pv_volumes_devmode_fs_path(dir, PATH_MAX, NULL);
	pv_fs_mkdir_p(dir, 0755);
	if (mount(dir, dir, NULL, MS_BIND | MS_REC, NULL) ||
	    mount(NULL, dir, NULL, MS_SHARED, NULL)) {
		pv_log(WARN, "cannot share %s: %s", dir, strerror(errno));
		umount2(dir, MNT_DETACH);
		umount2(rw, MNT_DETACH);
		return;
	}
	devmode_dir_shared = true;
}

#define DEVMODE_LAYER_DNAME ".container-layer"
#define DEVMODE_LAYER_VOLUME "lxc-overlay"

static struct pv_volume *pv_volumes_devmode_layer_volume(struct pv_state *s,
							 struct pv_platform *p)
{
	struct pv_volume *v, *tmp;

	dl_list_for_each_safe(v, tmp, &s->volumes, struct pv_volume, list)
	{
		if (v->plat == p && !strcmp(v->name, DEVMODE_LAYER_VOLUME))
			return v;
	}

	return NULL;
}

// the lxc-overlay of a container with an overlay rootfs, and how long it lives
bool pv_volumes_devmode_layer_get(struct pv_state *s, struct pv_platform *p,
				  const char **persistence)
{
	struct pv_volume *v = pv_volumes_devmode_layer_volume(s, p);
	char lowers[PATH_MAX];

	if (!v || !p->devmode_inlay ||
	    pv_volumes_devmode_lowerdirs(s, p, lowers, sizeof(lowers)) > 0)
		return false;

	switch (v->type) {
	case VOL_PERMANENT:
		*persistence = "permanent";
		break;
	case VOL_REVISION:
		*persistence = "revision";
		break;
	case VOL_BOOT:
		*persistence = "boot";
		break;
	default:
		*persistence = NULL;
	}

	return true;
}

// <pv dir>/devmode/.container-layer/<name>: what the container wrote itself, read-only
static void pv_volumes_devmode_layer_path(char *buf, size_t size,
					  const char *name)
{
	char rel[PATH_MAX];

	snprintf(rel, sizeof(rel), "%s/%s/%s", DEVMODE_DNAME,
		 DEVMODE_LAYER_DNAME, name);
	pv_paths_pv_file(buf, size, rel);
}

// bind the upper layer of the lxc-overlay of a container into the folder mgmt containers see
void pv_volumes_devmode_layer_mount(struct pv_state *s, struct pv_platform *p)
{
	struct pv_volume *v = pv_volumes_devmode_layer_volume(s, p);
	char upper[PATH_MAX], mnt[PATH_MAX], stage[PATH_MAX], rel[PATH_MAX];
	const char *persistence;

	if (p->devmode_layer || !v || !v->mounted || !v->dest ||
	    !pv_volumes_devmode_layer_get(s, p, &persistence))
		return;

	snprintf(upper, sizeof(upper), "%s/upper", v->dest);
	pv_fs_mkdir_p(upper, 0755);

	pv_volumes_devmode_dir_setup();
	pv_volumes_devmode_layer_path(mnt, PATH_MAX, p->name);
	pv_fs_mkdir_p(mnt, 0755);

	// make it read-only before it reaches the shared folder, so mgmt containers never see it writable
	snprintf(rel, sizeof(rel), "%s.stage/%s", DEVMODE_DNAME, p->name);
	pv_paths_pv_file(stage, PATH_MAX, rel);
	pv_fs_mkdir_p(stage, 0755);
	if (mount(upper, stage, NULL, MS_BIND, NULL) ||
	    mount(NULL, stage, NULL, MS_BIND | MS_REMOUNT | MS_RDONLY, NULL)) {
		pv_log(WARN, "cannot prepare the layer of %s: %s", p->name,
		       strerror(errno));
		umount2(stage, MNT_DETACH);
		return;
	}
	if (mount(stage, mnt, NULL, MS_BIND, NULL)) {
		pv_log(WARN, "cannot mount the layer of %s at %s: %s", p->name,
		       mnt, strerror(errno));
		umount2(stage, MNT_DETACH);
		return;
	}
	umount2(stage, MNT_DETACH);
	rmdir(stage);

	p->devmode_layer = true;
	pv_log(INFO, "devmode layer of %s mounted at %s", p->name, mnt);
}

// lazy, so the lxc-overlay volume can be unmounted
void pv_volumes_devmode_layer_umount(struct pv_platform *p)
{
	char mnt[PATH_MAX];

	if (!p->devmode_layer)
		return;

	pv_volumes_devmode_layer_path(mnt, PATH_MAX, p->name);
	if (umount2(mnt, MNT_DETACH))
		pv_log(WARN, "cannot unmount %s: %s", mnt, strerror(errno));
	p->devmode_layer = false;
}

void pv_volumes_umount_devmode(struct pv_state *s)
{
	struct pv_platform *p, *tmp;
	char dir[PATH_MAX];

	dl_list_for_each_safe(p, tmp, &s->platforms, struct pv_platform, list)
	{
		struct pv_volume *v, *vtmp;

		pv_volumes_devmode_layer_umount(p);
		if (!p->devmode_fs)
			continue;

		pv_volumes_devmode_fs_umount(p);
		// layers mounted for the folder of a container that never started
		dl_list_for_each_safe(v, vtmp, &s->volumes, struct pv_volume,
				      list)
		{
			if (v->plat == p && v->mounted)
				pv_volume_unmount(v);
		}
	}

	if (devmode_dir_shared) {
		pv_volumes_devmode_fs_path(dir, PATH_MAX, NULL);
		umount2(dir, MNT_DETACH);
		pv_volumes_devmode_rw_path(dir, PATH_MAX, NULL);
		umount2(dir, MNT_DETACH);
		devmode_dir_shared = false;
	}
}

int pv_volumes_mount_devmode(struct pv_state *s)
{
	struct pv_volume *v, *tmp;
	int inlays = 0;

	dl_list_for_each_safe(v, tmp, &s->volumes, struct pv_volume, list)
	{
		if (!v->plat || !v->plat->devmode_inlay ||
		    strcmp(v->name, DEVMODE_INLAY_DNAME))
			continue;

		inlays++;
		if (!v->mounted && pv_volume_mount(v))
			return -1;
	}

	// no inlays: devmode is off or not running, nothing to show or set up
	if (!inlays)
		return 0;

	pv_volumes_devmode_dir_setup();

	dl_list_for_each_safe(v, tmp, &s->volumes, struct pv_volume, list)
	{
		if (!v->plat || !v->plat->devmode_inlay ||
		    strcmp(v->name, DEVMODE_INLAY_DNAME))
			continue;

		// a folder that cannot be shown must not fail the revision
		pv_volumes_devmode_fs_mount(s, v->plat);
		pv_volumes_devmode_layer_mount(s, v->plat);
	}

	return 0;
}

struct pv_volume *pv_volume_add(struct pv_state *s, char *name)
{
	return pv_volume_add_with_disk(s, name, NULL);
}

bool pv_volumes_handlers_enabled(void)
{
	return !getenv("pv_verityoff") &&
	       pv_config_get_bool(PV_SECUREBOOT_HANDLERS);
}

int pv_volume_mount(struct pv_volume *v)
{
	int ret = -1;
	int loop_fd = -1, file_fd = -1;
	struct pantavisor *pv = pv_get_instance();
	struct pv_state *s = pv->state;
	char path[PATH_MAX], mntpoint[PATH_MAX], script[PATH_MAX];
	char *fstype;
	char *umount_cmd = NULL;
	char *handlercut = NULL;
	char *handler = NULL;
	char *name = NULL;
	const char *partname = NULL;
	struct stat buf;
	int wstatus;
	char *command;
	char *disk_name = NULL;
	char *verity_options = NULL;

	if (v->disk) {
		disk_name = v->disk->name;
	}

	/* if a disk was explicitly requested but not resolved, fail */
	if (v->disk_ref && !v->disk) {
		pv_log(ERROR,
		       "volume '%s' requires disk '%s' which was not found",
		       v->name, v->disk_ref);
		return -1;
	}

	if (v->disk && !v->disk->def && !v->disk->mounted) {
		ret = pv_disk_mount(v->disk);
		if (ret != 0) {
			pv_log(ERROR, "disk %s mount failed", disk_name);
			return ret;
		}

		v->disk->mounted = 1;
	}

	handlercut = strchr(v->name, ':');
	if (handlercut) {
		*handlercut = 0;
		handler = strdup(v->name);
		*handlercut = ':';
		name = handlercut + 1;
	} else {
		name = v->name;
	}

	switch (pv_state_spec(s)) {
	case SPEC_SYSTEM1:
		if (v->plat) {
			partname = v->plat->name;
		} else {
			partname = "bsp";
		}
		pv_paths_storage_trail_plat_file(path, PATH_MAX, s->rev,
						 partname, name);
		pv_paths_volumes_plat_file(mntpoint, PATH_MAX, partname, name);
		break;
	case SPEC_MULTI1:
		pv_paths_storage_trail_file(path, PATH_MAX, s->rev, name);
		pv_paths_volumes_file(mntpoint, PATH_MAX, name);
		break;
	default:
		pv_log(WARN, "cannot mount volumes for unknown state spec");
		goto out;
	}

	pv_log(DEBUG, "mounting '%s' from platform '%s'", v->name, partname);

	bool has_perms = pv_volume_perms_any(&v->perms);
	bool perms_ignored =
		(v->type == VOL_LOOPIMG) || pv_volume_perms_name_ignored(name);
	if (has_perms && perms_ignored) {
		pv_log(WARN, "ignoring owner/mode for volume '%s' (%s)",
		       v->name, pv_volume_type_str(v->type));
	}

	switch (v->type) {
	case VOL_LOOPIMG:
		fstype = strrchr(v->name, '.');
		fstype++;
		if (strcmp(fstype, "bind") == 0) {
			if (stat(mntpoint, &buf) != 0) {
				if (pv_fs_file_save(mntpoint, "", 0644) < 0)
					pv_log(WARN,
					       "could not save file %s: %s",
					       mntpoint, strerror(errno));
			}
			ret = mount(path, mntpoint, NULL, MS_BIND, NULL);
		} else if (strcmp(fstype, "data") == 0) {
			pv_log(INFO, "mounting proper .data dir");

			pv_fs_mkdir_p(mntpoint, 0755);
			ret = mount(path, mntpoint, NULL, MS_BIND | MS_REC,
				    NULL);
		} else if (handler && pv_volumes_handlers_enabled()) {
			pv_log(INFO, "with '%s' handler", handler);

			if (!partname) {
				pv_log(DEBUG, "No partname == null, aborting");
				goto out;
			}

			pv_paths_lib_volmount(script, PATH_MAX, "verity",
					      handler);

			if (pv_config_get_str(PV_VOLMOUNT_DM_EXTRA_ARGS) !=
			    NULL)
				verity_options = pv_config_get_str(
					PV_VOLMOUNT_DM_EXTRA_ARGS);

			pv_log(INFO, "PV_VOLMOUNT_DM_EXTRA_ARGS: %s",
			       verity_options);

			ret = asprintf(&command, "%s mount %s %s %s %s", script,
				       path, partname, name,
				       verity_options ? verity_options : "");

			if (ret < 0) {
				pv_log(ERROR,
				       " cannot allocate memory for volume mount");
				goto out;
			}

			ret = asprintf(&umount_cmd, "%s umount %s %s %s",
				       script, path, partname, name);

			if (ret < 0) {
				pv_log(ERROR,
				       " cannot allocate memory for volume umount");
				goto out;
			}

			pv_log(INFO, "command: %s", command);
			tsh_run_logserver(command, &wstatus, "volume-mount-out",
					  "volume-mount-err");
			if (!WIFEXITED(wstatus))
				ret = -1;
			else if (WEXITSTATUS(wstatus) != 0)
				ret = -1 * WEXITSTATUS(wstatus);
			else
				ret = 0;
			free(command);
		} else {
			ret = mount_loop(path, mntpoint, fstype, &loop_fd,
					 &file_fd);
		}
		break;
	case VOL_PERMANENT:
		if (disk_name)
			pv_paths_crypt_disks_perm_file(path, PATH_MAX,
						       "dmcrypt", disk_name,
						       partname, v->name);
		else
			pv_paths_storage_disks_perm_file(path, PATH_MAX,
							 partname, v->name);

		pv_fs_mkdir_p(path, 0755);
		pv_fs_mkdir_p(mntpoint, 0755);
		ret = mount(path, mntpoint, "none", MS_BIND, "rw");
		break;
	case VOL_REVISION:
		if (disk_name)
			pv_paths_crypt_disks_rev_file(path, PATH_MAX, "dmcrypt",
						      disk_name, s->rev,
						      partname, v->name);
		else
			pv_paths_storage_disks_rev_file(path, PATH_MAX, s->rev,
							partname, v->name);

		pv_fs_mkdir_p(path, 0755);
		pv_fs_mkdir_p(mntpoint, 0755);
		ret = mount(path, mntpoint, "none", MS_BIND, "rw");
		break;
	case VOL_BOOT:
		if (disk_name) {
			char *base_path = NULL;

			pv_paths_crypt_disks_boot_file(path, PATH_MAX,
						       "dmcrypt", disk_name,
						       partname, v->name);
			base_path = strdup(path);

			char full_path[PATH_MAX];
			pv_fs_path_concat(full_path, 2, dirname(base_path),
					  v->name);
			pv_fs_path_remove(full_path, true);

			free(base_path);

			pv_fs_mkdir_p(path, 0755);
			pv_fs_mkdir_p(mntpoint, 0755);
			ret = mount(path, mntpoint, "none", MS_BIND, "rw");
			break;
		}

		{
			const char *tmpfs_opts = NULL;
			char opts_buf[128];

			if (has_perms && !perms_ignored) {
				int opts_len = pv_volume_perms_tmpfs_opts(
					&v->perms, opts_buf, sizeof(opts_buf));
				if (opts_len < 0) {
					pv_log(ERROR,
					       "cannot format tmpfs mount options for volume '%s'",
					       v->name);
					goto out;
				}
				if (opts_len > 0)
					tmpfs_opts = opts_buf;
			}

			pv_fs_mkdir_p(mntpoint, 0755);
			ret = mount("none", mntpoint, "tmpfs", 0, tmpfs_opts);
		}
		break;
	default:
		pv_log(WARN, "unknown volume type %d", v->type);
		break;
	}

	if (ret < 0) {
		pv_log(ERROR, "error mounting '%s' (%s) at '%s' -> %s", path,
		       pv_volume_type_str(v->type), mntpoint, strerror(errno));
		goto out;
	}

	if (has_perms && !perms_ignored &&
	    (v->type == VOL_PERMANENT || v->type == VOL_REVISION ||
	     (v->type == VOL_BOOT && disk_name))) {
		// A volume whose owner/mode cannot be applied still mounts as
		// before: the container starts, and only its writes may fail.
		if (pv_volume_perms_apply(mntpoint, &v->perms) < 0)
			pv_log(ERROR,
			       "could not apply owner/mode to '%s' (%s) at '%s', mounted as is",
			       path, pv_volume_type_str(v->type), mntpoint);
	}

	pv_log(DEBUG, "mounted '%s' (%s) at '%s'", path,
	       pv_volume_type_str(v->type), mntpoint);
	// register mount state
	v->src = strdup(path);
	v->dest = strdup(mntpoint);
	v->loop_fd = loop_fd;
	v->file_fd = file_fd;
	v->mounted = true;
	if (umount_cmd)
		v->umount_cmd = strdup(umount_cmd);

out:
	if (umount_cmd)
		free(umount_cmd);

	if (handler)
		free(handler);
	return ret;
}

int pv_volume_unmount(struct pv_volume *v)
{
	int ret = 0;

	if (!v->dest)
		return ret;

	if (v->plat && !strcmp(v->name, DEVMODE_LAYER_VOLUME))
		pv_volumes_devmode_layer_umount(v->plat);

	if (v->umount_cmd != NULL) {
		pv_log(DEBUG, "umounting with handler...");
		pv_log(INFO, "umount_cmd: %s", v->umount_cmd);
		int wstatus;
		tsh_run_logserver(v->umount_cmd, &wstatus, "volume-umount-out",
				  "volume-umount-err");
		if (!WIFEXITED(wstatus))
			ret = -1;
		else if (WEXITSTATUS(wstatus) != 0)
			ret = -1;
		else
			ret = 0;
	} else if (v->loop_fd == -1) {
		pv_log(DEBUG, "umounting '%s'...", v->dest);
		ret = umount(v->dest);
	} else {
		pv_log(DEBUG, "loop umounting '%s'...", v->dest);
		ret = unmount_loop(v->dest, v->loop_fd, v->file_fd);
	}

	if (ret < 0)
		pv_log(ERROR, "error unmounting volume") else pv_log(
			DEBUG, "unmounted successfully");

	// clear even on error: umount may succeed before cleanup fails
	v->mounted = false;

	return ret;
}

int pv_volumes_mount_firmware_modules()
{
	int ret = 0;
	struct stat st;
	char path_volumes[PATH_MAX];
	char path_lib[PATH_MAX];
	struct utsname uts;
	struct pantavisor *pv = pv_get_instance();

	char *firmware = pv->state->bsp.firmware;
	char *modules = pv->state->bsp.modules;

	if (!firmware)
		goto modules;

	if (pv_fs_path_remove(FW_PATH, true) != 0)
		pv_log(WARN, "couldn't remove initial firmware");

	pv_fs_mkdir_p(FW_PATH, 0755);

	if (strchr(firmware, '/')) {
		pv_paths_root_file(path_volumes, PATH_MAX,
				   pv->state->bsp.firmware);
	} else if (strchr(firmware, ':')) {
		pv_paths_volumes_plat_file(path_volumes, PATH_MAX, "bsp",
					   strchr(firmware, ':') + 1);
	} else {
		pv_paths_volumes_plat_file(path_volumes, PATH_MAX, "bsp",
					   pv->state->bsp.firmware);
	}

	if (stat(path_volumes, &st)) {
		pv_log(DEBUG, "cannot mount firmware because %s does not exist",
		       path_volumes);
		goto modules;
	}

	ret = mount_bind(path_volumes, FW_PATH);

	if (ret < 0)
		goto out;

	pv_log(DEBUG, "bind mounted %s firmware to %s", path_volumes, FW_PATH);

modules:

	if (!modules)
		goto out;

	if (strchr(pv->state->bsp.modules, '/')) {
		pv_paths_root_file(path_volumes, PATH_MAX, modules);
		SNPRINTF_WTRUNC(path_volumes, sizeof(path_volumes), "%s",
				modules);
	} else if (strchr(modules, ':')) {
		pv_paths_volumes_plat_file(path_volumes, PATH_MAX, "bsp",
					   strchr(modules, ':') + 1);
	} else {
		pv_paths_volumes_plat_file(path_volumes, PATH_MAX, "bsp",
					   modules);
	}

	if (!uname(&uts) && (stat(path_volumes, &st) == 0)) {
		pv_paths_lib_modules(path_lib, PATH_MAX, uts.release);
		if (pv_fs_path_remove(path_lib, true) != 0)
			pv_log(WARN, "couldn't remove initial modules");

		pv_fs_mkdir_p(path_lib, 0755);
		ret = mount_bind(path_volumes, path_lib);
		pv_log(DEBUG, "bind mounted %s modules to %s", path_volumes,
		       path_lib);
	} else
		pv_log(DEBUG, "cannot mount modules because %s does not exist",
		       path_volumes);

out:
	if (ret < 0)
		return ret;
	return pv_volumes_set_firmware_alt_path();
}

int pv_volumes_umount_firmware_modules()
{
	int ret = 0;
	struct utsname uts;
	char path_lib[PATH_MAX];
	struct pantavisor *pv = pv_get_instance();

	if (!pv || !pv->state)
		return ret;

	if (!pv->state->bsp.firmware)
		goto modules;

	ret = umount(FW_PATH);
	if (ret < 0)
		pv_log(WARN, "cannot umount firmware path %s", FW_PATH);

modules:
	if (!pv->state->bsp.modules)
		goto out;

	if (!uname(&uts)) {
		pv_paths_lib_modules(path_lib, PATH_MAX, uts.release);
		ret = umount(path_lib);
		if (ret < 0)
			pv_log(WARN, "cannot umount modules %s: %s", path_lib,
			       strerror(errno));
	} else {
		pv_log(WARN, "cannot get utsinfo %s", strerror(errno));
	}

out:
	return ret;
}

static int pv_volume_early_init(struct pv_init *this)
{
	char path[PATH_MAX];

	pv_paths_volumes_file(path, PATH_MAX, "");
	mkdir(path, 0755);

	pv_paths_storage_disks(path, PATH_MAX);
	pv_fs_mkdir_p(path, 0755);

	return 0;
}

struct pv_init pv_init_volume = {
	.init_fn = pv_volume_early_init,
	.flags = 0,
};
