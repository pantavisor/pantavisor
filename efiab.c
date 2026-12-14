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

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "bootloader.h"
#include "utils/efi.h"
#include "utils/str.h"
#include "utils/fs.h"
#include "storage.h"
#include "state.h"
#include "objects.h"
#include "paths.h"
#include "pantavisor.h"
#include "signature.h"
#include "utils/json.h"
#include "update/update.h"
#include "update/update_progress.h"

#include <stdint.h>
#include <stdlib.h>
#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h> // IWYU pragma: keep
#include <linux/limits.h>
#include <sys/stat.h>
#include <sys/reboot.h>

#define MODULE_NAME "efiab"
#define pv_log(level, msg, ...)                                                \
	vlog(MODULE_NAME, level, "(%s:%d) " msg, __FUNCTION__, __LINE__,       \
	     ##__VA_ARGS__)
#include "log.h"

#define PV_EFIAB_UKI_NAME "pantavisor.efi"
#define PV_EFIAB_PATH "\\EFI\\pantavisor\\pv.efi"
// word on the kernel command line of the rescue image
#define PV_EFIAB_RESCUE_WORD "pv_efiab_rescue"
#define PV_EFIAB_FACTORY_REV "0"

#if defined(__x86_64__)
#define PV_EFIAB_FALLBACK_NAME "BOOTX64.EFI"
#elif defined(__i386__)
#define PV_EFIAB_FALLBACK_NAME "BOOTIA32.EFI"
#elif defined(__aarch64__)
#define PV_EFIAB_FALLBACK_NAME "BOOTAA64.EFI"
#elif defined(__arm__)
#define PV_EFIAB_FALLBACK_NAME "BOOTARM.EFI"
#elif defined(__riscv) && __riscv_xlen == 64
#define PV_EFIAB_FALLBACK_NAME "BOOTRISCV64.EFI"
#elif defined(__riscv) && __riscv_xlen == 32
#define PV_EFIAB_FALLBACK_NAME "BOOTRISCV32.EFI"
#elif defined(__loongarch64)
#define PV_EFIAB_FALLBACK_NAME "BOOTLOONGARCH64.EFI"
#else
#error "efiab: unknown UEFI removable-media file name for this architecture"
#endif

struct pv_efiab {
	struct pv_efi_esp esp_a;
	struct pv_efi_esp esp_b;
	struct pv_efi_esp *active;
	struct pv_efi_esp *inactive;
	bool degraded;
};

static struct pv_efiab efiab = { 0 };

static int pv_efiab_ensure_boot_var(struct pv_efi_esp *esp, const char *desc,
				    const char *path, uint16_t *out)
{
	uint8_t boot[PV_EFI_BOOT_SZ] = { 0 };

	size_t len = pv_efi_boot_var_init(esp, desc, path, boot);
	if (!len)
		return -1;

	uint16_t num = 0;
	bool exist = pv_efi_boot_var_exists(boot, len, &num);

	if (!exist && num < 1)
		return -1;

	// Boot#### + '\0'
	char var[9] = { 0 };
	snprintf(var, sizeof(var), "Boot%04X", num);

	if (exist)
		goto out;

	pv_log(DEBUG,
	       "Boot#### for esp_%c (%s) not found, "
	       "will be created as %s (%s)",
	       pv_efi_slot_to_char(esp->slot), esp->name, var, desc);

	if (pv_efi_var_write(var, PV_EFI_NS, boot, len) < 0) {
		pv_log(ERROR, "couldn't write Boot#### variable");
		return -1;
	}
out:
	*out = num;

	return 0;
}

// each slot has its own entry and one for its rescue image
static int pv_efiab_check_boot_var(struct pv_efi_esp *esp)
{
	char desc[32] = { 0 };
	char slot = pv_efi_slot_to_char(esp->slot);

	SNPRINTF_WTRUNC(desc, sizeof(desc), "Pantavisor %c", slot);
	if (pv_efiab_ensure_boot_var(esp, desc, PV_EFIAB_PATH, &esp->bootvar) !=
	    0)
		return -1;

	SNPRINTF_WTRUNC(desc, sizeof(desc), "Pantavisor rescue %c", slot);
	return pv_efiab_ensure_boot_var(esp, desc,
					"\\EFI\\BOOT\\" PV_EFIAB_FALLBACK_NAME,
					&esp->rescue_bootvar);
}

void pv_efiab_free()
{
}

int pv_efiab_init()
{
	if (pv_efi_esp_init(&efiab.esp_a, PV_EFI_SLOT_A) != 0)
		return -1;

	if (pv_efi_esp_init(&efiab.esp_b, PV_EFI_SLOT_B) != 0)
		return -1;

	if (efiab.esp_a.active && efiab.esp_b.active) {
		pv_log(ERROR, "bad state, both slots appears as active,"
			      "initialization isn't possible.");
		return -1;
	}

	if (efiab.esp_a.active) {
		efiab.active = &efiab.esp_a;
		efiab.inactive = &efiab.esp_b;
	} else if (efiab.esp_b.active) {
		efiab.active = &efiab.esp_b;
		efiab.inactive = &efiab.esp_a;
	} else {
		pv_log(ERROR, "No active ESP detected, something goes wrong"
			      "cannot initialize the system");
		return -1;
	}

	if (pv_efi_esp_read_rev(efiab.active) != 0)
		return -1;

	if (pv_efi_esp_read_rev(efiab.inactive) != 0) {
		pv_log(WARN, "slot %c can't be read, updates are disabled",
		       pv_efi_slot_to_char(efiab.inactive->slot));
		efiab.degraded = true;
	}

	if (pv_efiab_check_boot_var(&efiab.esp_a) != 0 ||
	    pv_efiab_check_boot_var(&efiab.esp_b) != 0)
		return -1;

	return 0;
}

int pv_efiab_set_env_key(char *key, char *value)
{
	if (pv_efi_var_write(key, PV_NS, value, strlen(value)) < 0)
		return -1;
	return 0;
}

char *pv_efiab_get_env_key(char *key)
{
	ssize_t len = 0;
	uint8_t *val = pv_efi_var_read(key, PV_NS, &len);
	if (!val)
		return NULL;

	char *buf = strdup((char *)val + 4);
	free(val);

	return buf;
}

int pv_efiab_unset_env_key(char *key)
{
	return pv_efi_var_unset(key, PV_NS);
}

int pv_efiab_flush_env()
{
	return 0;
}

static char *pv_efiab_sha_from_state(struct pv_state *state)
{
	if (!state || !state->bsp.uki)
		return NULL;

	char name[PATH_MAX];
	snprintf(name, sizeof(name), "bsp/%s", state->bsp.uki);
	struct pv_object *obj = pv_state_fetch_object(state, name);

	return obj ? obj->id : NULL;
}

static bool pv_efiab_uki_equals(const char *dst_path, const char *src_path,
				const char *src_sha)
{
	struct stat dst_st = { 0 };
	struct stat src_st = { 0 };

	if (stat(dst_path, &dst_st) != 0 || stat(src_path, &src_st) != 0)
		return false;

	if (dst_st.st_size != src_st.st_size)
		return false;

	char *cur_sha = pv_storage_calculate_sha256sum(dst_path);
	bool eq = cur_sha && !strcmp(cur_sha, src_sha);
	free(cur_sha);

	return eq;
}

static int pv_efiab_uki_copy(struct pv_efi_esp *esp, const char *src,
			     const char *dst, const char *src_sha)
{
	int ret = -1;
	int tmp_fd = -1;
	int src_fd = -1;

	char tmp[PATH_MAX] = { 0 };
	char *src_sha_copy = NULL;

	if (pv_efi_esp_mount(esp, true) != 0) {
		pv_log(WARN,
		       "couldn't mount ESP, error copying from "
		       "%s to %s: %s",
		       src, dst, strerror(errno));
		return -1;
	}

	if (!src_sha)
		src_sha_copy = pv_storage_calculate_sha256sum(src);
	else
		src_sha_copy = strdup(src_sha);

	if (!src_sha_copy) {
		pv_log(WARN, "couldn't copy %s to %s: sha is NULL", src, dst);
		goto out;
	}

	if (!pv_fs_path_exist(dst)) {
		char dst_dname[PATH_MAX] = { 0 };
		pv_fs_dirname(dst, dst_dname);
		pv_fs_mkdir_p(dst_dname, 0755);
	} else if (pv_efiab_uki_equals(dst, src, src_sha_copy)) {
		pv_log(INFO, "%s and %s are the same UKI, skipping copy", src,
		       dst);
		ret = 0;
		goto out;
	}

	tmp_fd = pv_fs_file_tmp(dst, tmp);
	if (tmp_fd < 0) {
		pv_log(DEBUG, "couldn't create temp file: %s", strerror(errno));
		goto out;
	}

	src_fd = open(src, O_RDONLY | O_CLOEXEC);
	if (src_fd < 0) {
		pv_log(DEBUG, "couldn't open src UKI: %s", strerror(errno));
		goto out;
	}

	struct stat st = { 0 };
	if (fstat(src_fd, &st) != 0) {
		pv_log(DEBUG, "couldn't stat the source file: %s",
		       strerror(errno));
		goto out;
	}

	ssize_t size = pv_fs_file_copy_fd(src_fd, tmp_fd, false);
	if (size != st.st_size || fsync(tmp_fd)) {
		pv_log(DEBUG, "couldn't copy new UKI at %s: %s", dst,
		       strerror(errno));
		goto out;
	}

	char *sha = pv_storage_calculate_sha256sum(tmp);
	bool ok = sha && !strcmp(sha, src_sha_copy);
	free(sha);

	if (!ok) {
		pv_log(DEBUG, "error copying new UKI sha256 mismatch");
		goto out;
	}

	if (pv_fs_path_rename(tmp, dst))
		goto out;

	ret = 0;

out:
	free(src_sha_copy);

	if (src_fd >= 0)
		close(src_fd);

	if (tmp_fd >= 0)
		close(tmp_fd);

	if (ret != 0 && tmp[0])
		pv_fs_path_remove(tmp, false);

	pv_efi_esp_umount(esp);

	return ret;
}

static int pv_efiab_slot_write_uki(struct pv_efi_esp *esp, const char *rev,
				   const char *src_sha)
{
	char src[PATH_MAX] = { 0 };
	pv_paths_storage_trail_pv_file(src, PATH_MAX, rev, PV_EFIAB_UKI_NAME);

	char dst[PATH_MAX] = { 0 };
	SNPRINTF_WTRUNC(dst, sizeof(dst), "%s/EFI/pantavisor/pv.efi",
			esp->mount);

	return pv_efiab_uki_copy(esp, src, dst, src_sha);
}

// write the UKI and the revision of a slot
static int pv_efiab_install(struct pv_efi_esp *target, const char *rev,
			    const char *sha)
{
	if (pv_efiab_slot_write_uki(target, rev, sha) != 0)
		return -1;

	return pv_efi_esp_write_rev(target, rev);
}

int pv_efiab_install_update(char *rev)
{
	if (efiab.degraded) {
		pv_log(ERROR,
		       "slot %c couldn't be read at boot, not installing %s",
		       pv_efi_slot_to_char(efiab.inactive->slot), rev);
		return -1;
	}

	const char *new = pv_efiab_sha_from_state(pv_update_get_state());
	if (!new) {
		pv_log(ERROR, "no uki sha for revision %s", rev);
		return -1;
	}

	const char *done = pv_bootloader_get_done();
	struct pv_efi_esp *target = efiab.inactive;
	if (strcmp(efiab.active->rev, done) &&
	    !strcmp(efiab.inactive->rev, done))
		target = efiab.active;

	if (pv_efiab_install(target, rev, new) != 0)
		return -1;

	uint16_t boot = htole16(target->bootvar);

	if (pv_efi_var_write("BootNext", PV_EFI_NS, &boot, sizeof(boot)) < 0)
		return -1;

	return 0;
}

// our four Boot#### entries: both slots and both rescue images
static bool pv_efiab_is_ours(uint16_t num)
{
	return num == efiab.esp_a.bootvar || num == efiab.esp_b.bootvar ||
	       num == efiab.esp_a.rescue_bootvar ||
	       num == efiab.esp_b.rescue_bootvar;
}

// committed slot first, the rescue images only after both slots
static void pv_efiab_order_normal(uint16_t order[4])
{
	order[0] = efiab.active->bootvar;
	order[1] = efiab.inactive->bootvar;
	order[2] = efiab.esp_a.rescue_bootvar;
	order[3] = efiab.esp_b.rescue_bootvar;
}

// the rescue images go first, so a failed try lands in rescue
static void pv_efiab_order_rescue(uint16_t order[4])
{
	order[0] = efiab.esp_a.rescue_bootvar;
	order[1] = efiab.esp_b.rescue_bootvar;
	order[2] = efiab.esp_a.bootvar;
	order[3] = efiab.esp_b.bootvar;
}

// write the 4 given entries first, then the BootOrder in data (with header)
// without our entries. data can be NULL.
static int pv_efiab_bootorder_write(const uint16_t first[4],
				    const uint8_t *data, ssize_t len)
{
	size_t extra = data && len > PV_EFI_VAR_HEADER_MAX ?
			       len - PV_EFI_VAR_HEADER_MAX :
			       0;
	uint8_t *order = calloc(4 * sizeof(uint16_t) + extra, sizeof(*order));
	if (!order)
		return -1;

	uint8_t *ptr = order;
	for (int i = 0; i < 4; i++) {
		uint16_t le = htole16(first[i]);
		ptr = mempcpy(ptr, &le, sizeof(le));
	}

	for (ssize_t i = PV_EFI_VAR_HEADER_MAX; data && i + 1 < len;
	     i += sizeof(uint16_t)) {
		uint16_t cur = 0;
		memcpy(&cur, &data[i], sizeof(cur));

		if (pv_efiab_is_ours(le16toh(cur)))
			continue;

		ptr = mempcpy(ptr, &cur, sizeof(cur));
	}

	ssize_t ret =
		pv_efi_var_write("BootOrder", PV_EFI_NS, order, ptr - order);

	free(order);

	return ret < 0 ? -1 : 0;
}

// 1. check the four first entries are our Boot####'s and they are in the right order
// 2. check the others Boot####'s are different than our Boot####'s
static bool pv_efiab_bootorder_ok(const uint8_t *data, ssize_t len)
{
	uint16_t want[4];

	if (len < PV_EFI_VAR_HEADER_MAX + 8 ||
	    (len - PV_EFI_VAR_HEADER_MAX) % 2)
		return false;

	pv_efiab_order_normal(want);

	off_t off = PV_EFI_VAR_HEADER_MAX;
	for (int i = 0; i < 4; i++, off += sizeof(uint16_t)) {
		uint16_t cur = 0;
		memcpy(&cur, &data[off], sizeof(cur));

		if (le16toh(cur) != want[i])
			return false;
	}

	for (; off + 1 < len; off += sizeof(uint16_t)) {
		uint16_t cur = 0;
		memcpy(&cur, &data[off], sizeof(cur));

		if (pv_efiab_is_ours(le16toh(cur)))
			return false;
	}

	return true;
}

static int pv_efiab_bootorder_sync(void)
{
	uint16_t order[4];
	ssize_t len = 0;
	uint8_t *data = pv_efi_var_read("BootOrder", PV_EFI_NS, &len);

	pv_efiab_order_normal(order);

	if (!data) {
		if (errno != ENOENT && errno != EIO)
			return -1;

		return pv_efiab_bootorder_write(order, NULL, 0);
	}

	int ret = 0;

	if (!pv_efiab_bootorder_ok(data, len))
		ret = pv_efiab_bootorder_write(order, data, len);

	free(data);

	return ret;
}

// the rescue order, used only by the rescue image
static int pv_efiab_bootorder_rescue(void)
{
	uint16_t order[4];
	ssize_t len = 0;
	uint8_t *data = pv_efi_var_read("BootOrder", PV_EFI_NS, &len);

	pv_efiab_order_rescue(order);

	int ret = pv_efiab_bootorder_write(order, data, data ? len : 0);

	free(data);

	return ret;
}

// the files under /storage/boot are written whole, via tmp + rename
static void pv_efiab_boot_file_path(char *path, size_t size, const char *name)
{
	char dir[PATH_MAX] = { 0 };

	pv_paths_storage_boot_file(dir, sizeof(dir), "");
	pv_fs_mkdir_p(dir, 0755);

	pv_paths_storage_boot_file(path, size, name);
}

static int pv_efiab_boot_file_save(const char *name, const char *data)
{
	char path[PATH_MAX] = { 0 };

	pv_efiab_boot_file_path(path, sizeof(path), name);

	return pv_fs_file_save(path, data, 0644) < 0 ? -1 : 0;
}

// the rescue record is only kept while a rescue attempt is open
static int pv_efiab_rescue_record_clear(void)
{
	char path[PATH_MAX] = { 0 };

	pv_paths_storage_boot_file(path, sizeof(path), EFIABRESCUETXT_FNAME);
	if (!pv_fs_path_exist(path))
		return 0;

	if (pv_fs_path_remove(path, false) != 0)
		return -1;

	pv_fs_path_sync(path);

	return 0;
}

int pv_efiab_commit_update()
{
	int ret = pv_efiab_bootorder_sync();

	if (ret == 0) {
		ret = pv_efi_var_unset("BootNext", PV_EFI_NS);
		if (ret != 0)
			pv_log(DEBUG, "couldn't remove BootNext");
	}

	if (ret != 0)
		return ret;

	// the recovery path of a commit that didn't finish never wrote this
	pv_storage_set_rev_done(efiab.active->rev);

	// rescue record first: a power cut in between leaves no record and an
	// older efiab.txt, both harmless
	if (pv_efiab_rescue_record_clear() != 0)
		pv_log(WARN, "couldn't remove the rescue record: %s",
		       strerror(errno));

	char data[sizeof(efiab.active->rev) + 2] = { 0 };
	SNPRINTF_WTRUNC(data, sizeof(data), "%s\n", efiab.active->rev);
	if (pv_efiab_boot_file_save(EFIABTXT_FNAME, data) != 0)
		pv_log(WARN, "couldn't save the committed revision: %s",
		       strerror(errno));

	sync();

	return ret;
}

static int pv_efiab_set_rev_out(char **pv_rev_out, const char *rev)
{
	*pv_rev_out = strdup(rev);
	if (!*pv_rev_out) {
		pv_log(ERROR, "couldn't allocate revision");
		return -1;
	}
	return 0;
}

static int pv_efiab_switch_committed_esp(struct pv_efi_esp *new_committed,
					 const char *why)
{
	struct pv_efi_esp *active = efiab.active;
	struct pv_efi_esp *inactive = efiab.inactive;

	if (new_committed == inactive) {
		efiab.active = inactive;
		efiab.inactive = active;
	}

	if (pv_efiab_commit_update() != 0) {
		efiab.active = active;
		efiab.inactive = inactive;
		return -1;
	}

	if (!new_committed->active) {
		fprintf(stderr,
			"efiab: %s, rebooting into slot %c (revision %s)\n",
			why, pv_efi_slot_to_char(new_committed->slot),
			new_committed->rev);
		sleep(2);
		sync();

		pv_bootloader_reboot_or_hang();
	}

	return 0;
}

// the log system is not up yet when rescue runs, so also print to the console
#define PV_EFIAB_RESCUE_LOG(level, fmt, ...)                                   \
	do {                                                                   \
		pv_log(level, fmt, ##__VA_ARGS__);                             \
		fprintf(stderr, "efiab: rescue: " fmt "\n", ##__VA_ARGS__);    \
	} while (0)

struct pv_efiab_rescue {
	char *trying;
	char **failed;
	size_t nfailed;
};

static bool pv_efiab_rescue_has_failed(const struct pv_efiab_rescue *r,
				       const char *rev)
{
	for (size_t i = 0; i < r->nfailed; i++) {
		if (!strcmp(r->failed[i], rev))
			return true;
	}

	return false;
}

static void pv_efiab_rescue_fail(struct pv_efiab_rescue *r, const char *rev)
{
	if (pv_efiab_rescue_has_failed(r, rev))
		return;

	char **list = realloc(r->failed, (r->nfailed + 1) * sizeof(*list));
	if (!list)
		return;

	r->failed = list;

	list[r->nfailed] = strdup(rev);
	if (!list[r->nfailed])
		return;

	r->nfailed++;
}

static void pv_efiab_rescue_load(struct pv_efiab_rescue *r)
{
	char path[PATH_MAX] = { 0 };

	pv_paths_storage_boot_file(path, sizeof(path), EFIABRESCUETXT_FNAME);

	char *data = pv_fs_file_load(path, 0);
	if (!data)
		return;

	char *save = NULL;
	for (char *line = strtok_r(data, "\n", &save); line;
	     line = strtok_r(NULL, "\n", &save)) {
		line[strcspn(line, "\r")] = '\0';

		char *val = strchr(line, '=');
		if (!val || !val[1])
			continue;
		*val++ = '\0';

		if (!strcmp(line, "try")) {
			free(r->trying);
			r->trying = strdup(val);
		} else if (!strcmp(line, "failed")) {
			pv_efiab_rescue_fail(r, val);
		}
	}

	free(data);
}

static int pv_efiab_rescue_save(const struct pv_efiab_rescue *r,
				const char *trying)
{
	size_t sz = 1;

	if (trying)
		sz += strlen(trying) + 6;
	for (size_t i = 0; i < r->nfailed; i++)
		sz += strlen(r->failed[i]) + 9;

	char *buf = calloc(sz, sizeof(*buf));
	if (!buf)
		return -1;

	char *end = buf + sz;
	char *p = buf;
	if (trying)
		p += snprintf(p, end - p, "try=%s\n", trying);
	for (size_t i = 0; i < r->nfailed; i++)
		p += snprintf(p, end - p, "failed=%s\n", r->failed[i]);

	int ret = pv_efiab_boot_file_save(EFIABRESCUETXT_FNAME, buf);

	free(buf);

	return ret;
}

// the committed revision from efiab.txt, NULL if there is none
static char *pv_efiab_read_committed(void)
{
	char path[PATH_MAX] = { 0 };

	pv_paths_storage_boot_file(path, sizeof(path), EFIABTXT_FNAME);

	char *rev = pv_fs_file_load(path, 0);
	if (!rev)
		return NULL;

	rev[strcspn(rev, "\r\n \t")] = '\0';
	if (!*rev) {
		free(rev);
		return NULL;
	}

	return rev;
}

// nothing left to boot: say so on the console and never return, never reboot
static void __attribute__((noreturn))
pv_efiab_rescue_stop(const struct pv_efiab_rescue *r)
{
	char list[1024] = { 0 };
	size_t used = 0;

	for (size_t i = 0; i < r->nfailed && used + 1 < sizeof(list); i++) {
		int n = snprintf(list + used, sizeof(list) - used, "%s%s",
				 i ? " " : "", r->failed[i]);
		if (n < 0)
			break;
		used += n;
	}

	if (!list[0])
		snprintf(list, sizeof(list), "none");

	pv_log(ERROR, "no revision left to boot (failed: %s)", list);
	fprintf(stderr,
		"efiab: rescue: no revision left to boot (failed: %s); this device needs to be reflashed\n",
		list);

	for (;;)
		pause();
}

static bool pv_efiab_is_rescue(void)
{
	struct pantavisor *pv = pv_get_instance();
	size_t n = strlen(PV_EFIAB_RESCUE_WORD);

	if (!pv || !pv->cmdline)
		return false;

	for (const char *p = pv->cmdline; (p = strstr(p, PV_EFIAB_RESCUE_WORD));
	     p += n) {
		bool start = p == pv->cmdline || isspace((unsigned char)p[-1]);
		bool end = !p[n] || isspace((unsigned char)p[n]);

		if (start && end)
			return true;
	}

	return false;
}

static bool pv_efiab_rescue_skip(const char *rev, void *ctx)
{
	return pv_efiab_rescue_has_failed(ctx, rev);
}

// the committed revision, then the newest committed one, then the factory one
static char *pv_efiab_rescue_next(const struct pv_efiab_rescue *r,
				  const char *committed)
{
	if (committed && !pv_efiab_rescue_has_failed(r, committed))
		return strdup(committed);

	char *rev =
		pv_storage_get_latest_done_rev(pv_efiab_rescue_skip, (void *)r);
	if (rev)
		return rev;

	if (!committed && !pv_efiab_rescue_has_failed(r, PV_EFIAB_FACTORY_REV))
		return strdup(PV_EFIAB_FACTORY_REV);

	return NULL;
}

// a readable slot that already holds the factory revision and its UKI
static struct pv_efi_esp *pv_efiab_rescue_factory_slot(void)
{
	struct pv_efi_esp *slots[] = { efiab.active,
				       efiab.degraded ? NULL : efiab.inactive };

	for (size_t i = 0; i < 2; i++) {
		if (slots[i] && !strcmp(slots[i]->rev, PV_EFIAB_FACTORY_REV) &&
		    pv_efi_esp_file_exists(slots[i], "EFI/pantavisor/pv.efi"))
			return slots[i];
	}

	return NULL;
}

// UKI hash read straight from the state JSON: the full parser is not safe
// before pantavisor's init (it registers network pools with IPAM)
static char *pv_efiab_rescue_uki_sha(const char *json)
{
	jsmntok_t *tokv = NULL, *run_tokv = NULL;
	int tokc, run_tokc;
	char *run = NULL, *uki = NULL, *sha = NULL;
	char key[PATH_MAX];

	if (jsmnutil_parse_json(json, &tokv, &tokc) < 0)
		goto out;

	run = pv_json_get_value_toplevel(json, "bsp/run.json", tokv, tokc);
	if (!run || jsmnutil_parse_json(run, &run_tokv, &run_tokc) < 0)
		goto out;

	uki = pv_json_get_value_toplevel(run, "uki", run_tokv, run_tokc);
	if (!uki)
		goto out;

	snprintf(key, sizeof(key), "bsp/%s", uki);
	sha = pv_json_get_value_toplevel(json, key, tokv, tokc);
out:
	free(tokv);
	free(run_tokv);
	free(run);
	free(uki);

	return sha;
}

// 0 if the revision can be booted. On success sha is a copy of the UKI hash,
// or NULL with slot set when the UKI is already on that slot.
static int pv_efiab_rescue_check(const char *rev, char **sha,
				 struct pv_efi_esp **slot)
{
	bool factory = !strcmp(rev, PV_EFIAB_FACTORY_REV);
	char uki[PATH_MAX] = { 0 };
	int ret = -1;

	*sha = NULL;
	*slot = NULL;

	if (!factory && !pv_storage_is_rev_done(rev)) {
		PV_EFIAB_RESCUE_LOG(WARN, "revision %s was never committed",
				    rev);
		return -1;
	}

	pv_paths_storage_trail_pv_file(uki, sizeof(uki), rev,
				       PV_EFIAB_UKI_NAME);
	if (!pv_fs_path_exist(uki)) {
		if (factory) {
			*slot = pv_efiab_rescue_factory_slot();
			if (*slot)
				return 0;
		}
		PV_EFIAB_RESCUE_LOG(WARN, "revision %s has no %s", rev,
				    PV_EFIAB_UKI_NAME);
		return -1;
	}

	char *json = pv_storage_get_state_json(rev);
	char *want = NULL;
	char *uki_sha = NULL;

	if (!json) {
		PV_EFIAB_RESCUE_LOG(WARN, "revision %s has no state json", rev);
		goto out;
	}

	sign_state_res_t sres = pv_signature_verify(json);
	if (sres != SIGN_STATE_OK) {
		PV_EFIAB_RESCUE_LOG(WARN, "revision %s: %s", rev,
				    pv_signature_sign_state_str(sres));
		goto out;
	}

	want = pv_efiab_rescue_uki_sha(json);
	if (!want) {
		PV_EFIAB_RESCUE_LOG(WARN, "revision %s: state has no UKI hash",
				    rev);
		goto out;
	}

	uki_sha = pv_storage_calculate_sha256sum(uki);
	if (!uki_sha || strcmp(uki_sha, want)) {
		PV_EFIAB_RESCUE_LOG(WARN,
				    "revision %s: %s does not match the state",
				    rev, PV_EFIAB_UKI_NAME);
		goto out;
	}

	*sha = uki_sha;
	uki_sha = NULL;
	ret = 0;
out:
	free(uki_sha);
	free(want);
	free(json);

	return ret;
}

// a slot already holding the revision, else one that is not the committed one
static struct pv_efi_esp *pv_efiab_rescue_target(const char *rev,
						 const char *committed)
{
	struct pv_efi_esp *slots[] = { efiab.active,
				       efiab.degraded ? NULL : efiab.inactive };

	for (size_t i = 0; i < 2; i++) {
		if (slots[i] && !strcmp(slots[i]->rev, rev))
			return slots[i];
	}

	for (size_t i = 0; i < 2; i++) {
		if (slots[i] &&
		    (!committed || strcmp(slots[i]->rev, committed)))
			return slots[i];
	}

	// an unreadable inactive slot is no target
	return efiab.degraded ? NULL : efiab.inactive;
}

// a committed revision has DONE as progress, which would make the update
// code skip its test and commit
static int pv_efiab_rescue_set_progress(const char *rev)
{
	struct pv_update_progress p = { 0 };

	pv_update_progress_init(&p, rev, pv_storage_set_rev_progress);
	pv_update_progress_set(&p, PV_UPDATE_PROGRESS_STATUS_INPROGRESS,
			       PV_UPDATE_PROGRESS_MSG_REBOOT);

	free(p.msg);
	free(p.logs);
	free(p.logged_msg);

	char *saved = pv_storage_get_rev_progress(rev);
	int ret = saved && strstr(saved, "INPROGRESS") ? 0 : -1;

	free(saved);

	return ret;
}

// set up the next boot and reboot. Only returns on failure.
// BootOrder goes first: a power cut before BootNext lands in rescue again,
// never in a normal boot with half-written variables.
static int pv_efiab_rescue_boot(const struct pv_efiab_rescue *r,
				const char *rev, struct pv_efi_esp *target)
{
	uint16_t boot = htole16(target->bootvar);

	if (pv_efiab_bootorder_rescue() != 0) {
		PV_EFIAB_RESCUE_LOG(ERROR, "couldn't set BootOrder");
		return -1;
	}

	if (strcmp(rev, PV_EFIAB_FACTORY_REV)) {
		if (pv_efiab_rescue_set_progress(rev) != 0) {
			PV_EFIAB_RESCUE_LOG(
				ERROR,
				"couldn't save the progress of revision %s",
				rev);
			return -1;
		}
		if (pv_efi_var_write("pv_try", PV_NS, rev, strlen(rev)) < 0) {
			PV_EFIAB_RESCUE_LOG(ERROR, "couldn't set pv_try: %s",
					    strerror(errno));
			return -1;
		}
	} else {
		// pantavisor never rolls back from the factory revision, so it
		// is not tried
		if (pv_efi_var_write("pv_rev", PV_NS, rev, strlen(rev)) < 0 ||
		    pv_efi_var_unset("pv_try", PV_NS) != 0) {
			PV_EFIAB_RESCUE_LOG(ERROR, "couldn't set pv_rev: %s",
					    strerror(errno));
			return -1;
		}
	}

	if (pv_efi_var_write("BootNext", PV_EFI_NS, &boot, sizeof(boot)) < 0) {
		PV_EFIAB_RESCUE_LOG(ERROR, "couldn't set BootNext: %s",
				    strerror(errno));
		return -1;
	}

	// without this record a failed revision would be tried again for ever
	if (pv_efiab_rescue_save(r, rev) != 0) {
		PV_EFIAB_RESCUE_LOG(ERROR, "couldn't save %s: %s",
				    EFIABRESCUETXT_FNAME, strerror(errno));
		pv_efi_var_unset("BootNext", PV_EFI_NS);
		return -1;
	}

	PV_EFIAB_RESCUE_LOG(INFO, "booting revision %s from slot %c", rev,
			    pv_efi_slot_to_char(target->slot));
	sleep(2);
	sync();

	pv_bootloader_reboot_or_hang();

	return -1;
}

// the rescue image booted: pick a revision, install it and reboot into it.
// Never returns.
static void __attribute__((noreturn)) pv_efiab_rescue(void)
{
	struct pv_efiab_rescue r = { 0 };

	PV_EFIAB_RESCUE_LOG(WARN, "rescue image booted from slot %c",
			    pv_efi_slot_to_char(efiab.active->slot));

	pv_efiab_rescue_load(&r);

	// a commit that lost power after pv_rev was set leaves try= behind,
	// that revision did boot. Not "0": rescue sets pv_rev=0 itself, and a
	// factory boot that works clears the record.
	if (r.trying) {
		char *nv_rev = pv_efiab_get_env_key("pv_rev");
		char *nv_try = pv_efiab_get_env_key("pv_try");

		if (nv_rev && !strcmp(nv_rev, r.trying) &&
		    strcmp(r.trying, PV_EFIAB_FACTORY_REV) &&
		    (!nv_try || !*nv_try)) {
			PV_EFIAB_RESCUE_LOG(
				INFO,
				"revision %s was committed, booting it again",
				r.trying);
			free(r.trying);
			r.trying = NULL;
		}
		free(nv_rev);
		free(nv_try);
	}

	if (r.trying) {
		PV_EFIAB_RESCUE_LOG(
			WARN, "revision %s did not boot, marking it failed",
			r.trying);
		pv_efiab_rescue_fail(&r, r.trying);
		free(r.trying);
		r.trying = NULL;

		if (pv_efiab_rescue_save(&r, NULL) != 0) {
			PV_EFIAB_RESCUE_LOG(ERROR, "couldn't save %s: %s",
					    EFIABRESCUETXT_FNAME,
					    strerror(errno));
			pv_efiab_rescue_stop(&r);
		}
	}

	char *committed = pv_efiab_read_committed();

	for (;;) {
		char *rev = pv_efiab_rescue_next(&r, committed);
		if (!rev)
			pv_efiab_rescue_stop(&r);

		PV_EFIAB_RESCUE_LOG(INFO, "checking revision %s", rev);

		char *sha = NULL;
		struct pv_efi_esp *target = NULL;
		bool ok = pv_efiab_rescue_check(rev, &sha, &target) == 0;

		if (ok && !target) {
			target = pv_efiab_rescue_target(rev, committed);
			if (!target) {
				PV_EFIAB_RESCUE_LOG(
					WARN, "no slot to install revision %s",
					rev);
				ok = false;
			} else if (pv_efiab_install(target, rev, sha) != 0) {
				PV_EFIAB_RESCUE_LOG(
					WARN,
					"couldn't install revision %s on slot %c",
					rev, pv_efi_slot_to_char(target->slot));
				ok = false;
			}
		}
		free(sha);

		if (ok) {
			// only returns on failure: stop instead of looping
			pv_efiab_rescue_boot(&r, rev, target);
			pv_efiab_rescue_fail(&r, rev);
			pv_efiab_rescue_save(&r, NULL);
			pv_efiab_rescue_stop(&r);
		}

		pv_efiab_rescue_fail(&r, rev);
		free(rev);

		if (pv_efiab_rescue_save(&r, NULL) != 0) {
			PV_EFIAB_RESCUE_LOG(ERROR, "couldn't save %s: %s",
					    EFIABRESCUETXT_FNAME,
					    strerror(errno));
			pv_efiab_rescue_stop(&r);
		}
	}
}

int pv_efiab_validate_state(const char *pv_try, const char *pv_done,
			    char **pv_rev_out)
{
	*pv_rev_out = NULL;

	if (!efiab.active) {
		pv_log(ERROR, "active slot unknown");
		return -1;
	}

	const char *slot_rev = efiab.active->rev;
	char slot = pv_efi_slot_to_char(efiab.active->slot);

	bool trying = pv_try && *pv_try;

	if (pv_efiab_is_rescue())
		pv_efiab_rescue();

	pv_log(DEBUG,
	       "validate: slot = %c slot_rev = %s "
	       "pv_try = %s pv_done = %s",
	       slot, *slot_rev ? slot_rev : "(none)",
	       trying ? pv_try : "(none)", pv_done);

	// no pv_rev on the booted esp
	if (!*slot_rev) {
		pv_log(WARN, "slot %c has no revision, using default %s", slot,
		       pv_done);
		return 0;
	}

	// trying the new revision
	if (trying && !strcmp(slot_rev, pv_try)) {
		pv_log(INFO, "trying revision %s on slot %c", pv_try, slot);
		return pv_efiab_set_rev_out(pv_rev_out, pv_try);
	}

	// pv_try set but booted another slot. Using BootOrder
	if (trying) {
		pv_log(WARN, "rollback: revision %s failed, running %s", pv_try,
		       pv_done);
		if (strcmp(slot_rev, pv_done))
			pv_log(WARN, "slot %c rev %s != committed %s", slot,
			       slot_rev, pv_done);
		return pv_efiab_set_rev_out(pv_rev_out, pv_done);
	}

	// normal boot, but the committed revision is on the other slot: the
	// commit didn't finish (power cut before BootOrder was written, or the
	// write failed), so finish it and reboot into the committed slot
	if (strcmp(slot_rev, pv_done) &&
	    !strcmp(efiab.inactive->rev, pv_done)) {
		pv_log(ERROR,
		       "revision %s committed on slot %c, but slot %c booted",
		       pv_done, pv_efi_slot_to_char(efiab.inactive->slot),
		       slot);
		if (pv_efiab_switch_committed_esp(efiab.inactive,
						  "commit didn't finish") != 0)
			pv_log(ERROR, "couldn't fix BootOrder, running %s",
			       slot_rev);
	}

	// normal boot
	if (strcmp(slot_rev, pv_done)) {
		pv_log(WARN, "slot %c rev %s != committed %s, using slot rev",
		       slot, slot_rev, pv_done);
	} else {
		if (pv_efiab_bootorder_sync() != 0)
			pv_log(WARN,
			       "couldn't set BootOrder, slot %c may not boot first",
			       slot);

		// a factory boot started by rescue ends here
		if (pv_efiab_rescue_record_clear() != 0)
			pv_log(WARN, "couldn't remove the rescue record: %s",
			       strerror(errno));

		// keep efiab.txt right after a factory boot or a cut commit
		char *saved = pv_efiab_read_committed();
		if (!saved || strcmp(saved, slot_rev)) {
			char data[sizeof(efiab.active->rev) + 2] = { 0 };

			SNPRINTF_WTRUNC(data, sizeof(data), "%s\n", slot_rev);
			if (pv_efiab_boot_file_save(EFIABTXT_FNAME, data) != 0)
				pv_log(WARN,
				       "couldn't save the committed revision: %s",
				       strerror(errno));
		}
		free(saved);
	}

	return pv_efiab_set_rev_out(pv_rev_out, slot_rev);
}

static int pv_efiab_rearm_try(void)
{
	const char *rev = pv_bootloader_get_try();

	if (!rev || !rev[0])
		return -1;

	struct pv_efi_esp *target = NULL;
	if (!strcmp(efiab.active->rev, rev))
		target = efiab.active;
	else if (!strcmp(efiab.inactive->rev, rev))
		target = efiab.inactive;
	else {
		pv_log(ERROR,
		       "no revision found in the EFI partitions "
		       "slot A = %s; slot B = %s; pv_try = %s",
		       efiab.esp_a.rev, efiab.esp_b.rev, rev);
		pv_efi_var_unset("BootNext", PV_EFI_NS);
		return -1;
	}

	uint16_t boot = htole16(target->bootvar);
	if (pv_efi_var_write("BootNext", PV_EFI_NS, &boot, sizeof(boot)) < 0) {
		pv_log(ERROR,
		       "couldn't set BootNext to slot %c for "
		       "revision %s: %s",
		       pv_efi_slot_to_char(target->slot), rev, strerror(errno));

		return -1;
	}

	pv_log(INFO, "next reboot tries %s on slot %c", rev,
	       pv_efi_slot_to_char(target->slot));

	return 0;
}

const struct bl_ops efiab_ops = {
	.free = pv_efiab_free,
	.init = pv_efiab_init,
	.get_env_key = pv_efiab_get_env_key,
	.set_env_key = pv_efiab_set_env_key,
	.unset_env_key = pv_efiab_unset_env_key,
	.flush_env = pv_efiab_flush_env,
	.install_update = pv_efiab_install_update,
	.commit_update = pv_efiab_commit_update,
	.fail_update = NULL,
	.validate_state = pv_efiab_validate_state,
	.rearm_try = pv_efiab_rearm_try,
};
