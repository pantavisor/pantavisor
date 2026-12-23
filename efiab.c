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

#include <stdint.h>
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
#define PV_EFIAB_COMMITTED_NAME "pv_committed"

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

#define PV_EFIAB_SLOT_PATH "\\EFI\\pantavisor\\pv.efi"
#define PV_EFIAB_RESCUE_PATH "\\EFI\\BOOT\\" PV_EFIAB_FALLBACK_NAME

struct pv_efiab {
	struct pv_efi_esp esp_a;
	struct pv_efi_esp esp_b;
	struct pv_efi_esp *active;
	struct pv_efi_esp *inactive;
	bool degraded;
};

static struct pv_efiab efiab = { 0 };

static int pv_efiab_check_boot_var(struct pv_efi_esp *esp, const char *desc,
				   const char *path, uint16_t *bootvar)
{
	uint8_t boot[PV_EFI_BOOT_MAX] = { 0 };
	ssize_t size = pv_efi_boot_var_build(esp, desc, path, boot);
	if (size < 0) {
		pv_log(ERROR, "couldn't build the Boot#### for %s", desc);
		return -1;
	}

	uint16_t num = 0;
	bool exist = pv_efi_boot_var_exists(boot, size, &num);

	if (!exist && num < 1)
		return -1;

	// Boot#### + '\0'
	char var[9] = { 0 };
	snprintf(var, sizeof(var), "Boot%04X", num);

	if (exist)
		goto out;

	pv_log(DEBUG,
	       "Boot#### for %s (%s) not found, "
	       "will be created as %s ",
	       desc, esp->name, var);

	if (pv_efi_var_write(var, PV_EFI_NS, boot, size) < 0) {
		pv_log(ERROR, "couldn't write %s for %s", var, desc);
		return -1;
	}
out:
	*bootvar = num;

	return 0;
}

static int pv_efiab_check_slot_var(struct pv_efi_esp *esp)
{
	char desc[32] = { 0 };
	snprintf(desc, sizeof(desc), "Pantavisor %c",
		 pv_efi_slot_to_char(esp->slot));

	return pv_efiab_check_boot_var(esp, desc, PV_EFIAB_SLOT_PATH,
				       &esp->bootvar);
}

static void pv_efiab_check_rescue_var(struct pv_efi_esp *esp)
{
	char slot = pv_efi_slot_to_char(esp->slot);

	char desc[32] = { 0 };
	snprintf(desc, sizeof(desc), "Pantavisor %c rescue", slot);

	esp->rescue = pv_efiab_check_boot_var(esp, desc, PV_EFIAB_RESCUE_PATH,
					      &esp->rescuevar) == 0;
	if (!esp->rescue)
		pv_log(WARN, "no rescue entry for slot %c", slot);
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

	if (pv_efiab_check_slot_var(&efiab.esp_a) != 0 ||
	    pv_efiab_check_slot_var(&efiab.esp_b) != 0)
		return -1;

	pv_efiab_check_rescue_var(&efiab.esp_a);
	pv_efiab_check_rescue_var(&efiab.esp_b);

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
		pv_log(ERROR, "couldn't create a temp file for %s: %s", dst,
		       strerror(errno));
		goto out;
	}

	src_fd = open(src, O_RDONLY | O_CLOEXEC);
	if (src_fd < 0) {
		pv_log(ERROR, "couldn't open %s: %s", src, strerror(errno));
		goto out;
	}

	struct stat st = { 0 };
	if (fstat(src_fd, &st) != 0) {
		pv_log(ERROR, "couldn't stat %s: %s", src, strerror(errno));
		goto out;
	}

	ssize_t size = pv_fs_file_copy_fd(src_fd, tmp_fd, false);
	if (size != st.st_size || fsync(tmp_fd)) {
		pv_log(ERROR, "couldn't write new UKI at %s: %s", dst,
		       strerror(errno));
		goto out;
	}

	char *sha = pv_storage_calculate_sha256sum(tmp);
	bool ok = sha && !strcmp(sha, src_sha_copy);
	free(sha);

	if (!ok) {
		pv_log(ERROR, "sha256 mismatch after copying %s to %s", src,
		       dst);
		goto out;
	}

	if (pv_fs_path_rename(tmp, dst)) {
		pv_log(ERROR, "couldn't move %s to %s: %s", tmp, dst,
		       strerror(errno));
		goto out;
	}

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

	if (pv_efiab_slot_write_uki(target, rev, new) != 0)
		return -1;

	if (pv_efi_esp_write_rev(target, rev) != 0)
		return -1;

	uint16_t boot = htole16(target->bootvar);

	if (pv_efi_var_write("BootNext", PV_EFI_NS, &boot, sizeof(boot)) < 0)
		return -1;

	return 0;
}

static size_t pv_efiab_bootorder_ours(uint16_t ours[4])
{
	size_t n = 0;

	ours[n++] = efiab.active->bootvar;
	ours[n++] = efiab.inactive->bootvar;
	if (efiab.active->rescue)
		ours[n++] = efiab.active->rescuevar;
	if (efiab.inactive->rescue)
		ours[n++] = efiab.inactive->rescuevar;

	return n;
}

static bool pv_efiab_bootorder_is_ours(uint16_t b, const uint16_t *ours,
				       size_t n)
{
	for (size_t i = 0; i < n; i++) {
		if (b == ours[i])
			return true;
	}

	return false;
}

// create the new BootOrder with only our Boot####
static int pv_efiab_bootorder_repair()
{
	uint16_t ours[4] = { 0 };
	size_t n = pv_efiab_bootorder_ours(ours);

	for (size_t i = 0; i < n; i++)
		ours[i] = htole16(ours[i]);

	ssize_t total = pv_efi_var_write("BootOrder", PV_EFI_NS, ours,
					 n * sizeof(*ours));

	return total > 0 ? 0 : -1;
}

// 1. check the first entries are our Boot####'s and they are in the right order
// 2. check the others Boot####'s are different than our Boot####'s
static bool pv_efiab_bootorder_ok(const uint8_t *data, ssize_t len)
{
	uint16_t ours[4] = { 0 };
	size_t n = pv_efiab_bootorder_ours(ours);

	if (len < (ssize_t)(PV_EFI_VAR_HEADER_MAX + n * sizeof(*ours)) ||
	    (len - PV_EFI_VAR_HEADER_MAX) % 2)
		return false;

	size_t i = 0;
	for (ssize_t off = PV_EFI_VAR_HEADER_MAX; off < len;
	     off += sizeof(*ours), i++) {
		uint16_t cur = 0;
		memcpy(&cur, &data[off], sizeof(cur));
		cur = le16toh(cur);

		if (i < n) {
			if (cur != ours[i])
				return false;
		} else if (pv_efiab_bootorder_is_ours(cur, ours, n)) {
			return false;
		}
	}

	return true;
}

static int pv_efiab_bootorder_update(const uint8_t *data, ssize_t len)
{
	uint16_t ours[4] = { 0 };
	size_t n = pv_efiab_bootorder_ours(ours);

	// len - header + our Boot####
	uint8_t *order = calloc(len - PV_EFI_VAR_HEADER_MAX + n * sizeof(*ours),
				sizeof(*order));
	if (!order)
		return -1;

	uint8_t *ptr = order;
	for (size_t i = 0; i < n; i++) {
		uint16_t b = htole16(ours[i]);
		ptr = mempcpy(ptr, &b, sizeof(b));
	}

	uint16_t cur_b = 0;
	for (ssize_t i = PV_EFI_VAR_HEADER_MAX; i + 1 < len;
	     i += sizeof(cur_b)) {
		memcpy(&cur_b, &data[i], sizeof(cur_b));

		if (pv_efiab_bootorder_is_ours(le16toh(cur_b), ours, n))
			continue;

		ptr = mempcpy(ptr, &cur_b, sizeof(cur_b));
	}

	ssize_t ret =
		pv_efi_var_write("BootOrder", PV_EFI_NS, order, ptr - order);

	free(order);

	return ret < 0 ? -1 : 0;
}

static int pv_efiab_bootorder_sync(void)
{
	ssize_t len = 0;
	uint8_t *data = pv_efi_var_read("BootOrder", PV_EFI_NS, &len);

	if (!data) {
		if (errno != ENOENT && errno != EIO)
			return -1;

		return pv_efiab_bootorder_repair();
	}

	int ret = -1;

	if (pv_efiab_bootorder_ok(data, len))
		ret = 0;
	else
		ret = pv_efiab_bootorder_update(data, len);

	free(data);

	return ret;
}

static void pv_efiab_move_marker(void)
{
	// a power cut in between leaves no marker, never two.
	if (pv_efi_esp_file_remove(efiab.inactive, PV_EFIAB_COMMITTED_NAME) !=
	    0)
		goto err;
	if (pv_efi_esp_file_save(efiab.active, PV_EFIAB_COMMITTED_NAME, "") !=
	    0)
		goto err;

	return;
err:
	pv_log(WARN, "couldn't move the committed marker to slot %c",
	       pv_efi_slot_to_char(efiab.active->slot));
}

// copy the committed UKI to the slot path and to the removable-media path,
// each copy is skipped when both are already the same
static void pv_efiab_sync(void)
{
	char src[PATH_MAX] = { 0 };
	pv_paths_storage_trail_pv_file(src, PATH_MAX, efiab.active->rev,
				       PV_EFIAB_UKI_NAME);

	char *sha = pv_storage_calculate_sha256sum(src);
	if (!sha) {
		pv_log(WARN, "couldn't read the UKI of revision %s",
		       efiab.active->rev);
		return;
	}

	if (pv_efiab_slot_write_uki(efiab.active, efiab.active->rev, sha) !=
	    0) {
		pv_log(WARN, "couldn't update the UKI of slot %c",
		       pv_efi_slot_to_char(efiab.active->slot));
	}

	char dst[PATH_MAX] = { 0 };
	SNPRINTF_WTRUNC(dst, sizeof(dst), "%s/EFI/BOOT/%s", efiab.active->mount,
			PV_EFIAB_FALLBACK_NAME);

	if (pv_efiab_uki_copy(efiab.active, src, dst, sha) != 0) {
		pv_log(WARN,
		       "couldn't update the removable-media path for slot %c",
		       pv_efi_slot_to_char(efiab.active->slot));
	}

	free(sha);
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

	pv_efiab_move_marker();
	pv_efiab_sync();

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

// set before rebooting into the committed slot when a commit didn't finish;
// holds the committed revision so a leftover value from an older commit is
// ignored
#define PV_EFIAB_SWITCH_NAME "pv_switch"

static void pv_efiab_clear_switch(void)
{
	char *tried = pv_efiab_get_env_key(PV_EFIAB_SWITCH_NAME);
	if (!tried)
		return;
	free(tried);

	if (pv_efiab_unset_env_key(PV_EFIAB_SWITCH_NAME) != 0)
		pv_log(WARN, "couldn't remove %s", PV_EFIAB_SWITCH_NAME);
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

	// no pv_rev EFI variable: factory boot, or the variables were lost
	// (NVRAM reset) and the firmware booted its fallback, maybe from the
	// wrong slot. The marker tells which ESP holds the committed revision.
	char *nv_rev = pv_efiab_get_env_key("pv_rev");
	bool lost = !nv_rev;
	free(nv_rev);

	struct pv_efi_esp *good = NULL;
	if (lost) {
		if (pv_efi_esp_file_exists(efiab.active,
					   PV_EFIAB_COMMITTED_NAME))
			good = efiab.active;
		else if (pv_efi_esp_file_exists(efiab.inactive,
						PV_EFIAB_COMMITTED_NAME))
			good = efiab.inactive;
	}

	// no marker: factory boot or interrupted commit, keep going below
	if (good && *good->rev) {
		pv_log(WARN,
		       "EFI variables lost, restoring revision %s on slot %c",
		       good->rev, pv_efi_slot_to_char(good->slot));

		// on failure keep booting what started instead of failing init
		if (pv_efi_var_write("pv_rev", PV_NS, good->rev,
				     strlen(good->rev)) < 0) {
			pv_log(ERROR, "couldn't restore pv_rev");
		} else if (pv_efiab_switch_committed_esp(
				   good, "EFI variables lost") == 0) {
			return pv_efiab_set_rev_out(pv_rev_out, good->rev);
		} else {
			pv_log(ERROR, "couldn't restore slot %c",
			       pv_efi_slot_to_char(good->slot));
		}
	}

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
		if (!strcmp(slot_rev, pv_done))
			return pv_efiab_set_rev_out(pv_rev_out, pv_done);

		// the booted slot doesn't hold the committed revision: reboot
		// into the slot that does, or stop rather than run pv_done with
		// a kernel that doesn't belong to it
		char other = pv_efi_slot_to_char(efiab.inactive->slot);
		if (!strcmp(efiab.inactive->rev, pv_done)) {
			if (pv_efiab_switch_committed_esp(
				    efiab.inactive,
				    "rollback booted the wrong slot") == 0)
				return pv_efiab_set_rev_out(pv_rev_out,
							    pv_done);
			pv_log(ERROR, "rollback: couldn't reboot into slot %c",
			       other);
		} else {
			pv_log(ERROR,
			       "rollback: no slot holds committed revision %s "
			       "(slot %c: %s, slot %c: %s)",
			       pv_done, slot, slot_rev, other,
			       *efiab.inactive->rev ? efiab.inactive->rev :
						      "(none)");
		}
		return -1;
	}

	// normal boot, but the committed revision is on the other slot: the
	// commit didn't finish (power cut before BootOrder was written, or the
	// write failed), so finish it and reboot into the committed slot
	if (strcmp(slot_rev, pv_done) &&
	    !strcmp(efiab.inactive->rev, pv_done)) {
		char inac_slot = pv_efi_slot_to_char(efiab.inactive->slot);
		pv_log(ERROR,
		       "revision %s committed on slot %c, but slot %c booted",
		       pv_done, inac_slot, slot);

		// already rebooted into the committed slot for this revision
		// and the firmware fell back here: its UKI doesn't load, so
		// don't loop
		char *tried = pv_efiab_get_env_key(PV_EFIAB_SWITCH_NAME);
		bool again = tried && !strcmp(tried, pv_done);
		free(tried);

		if (again) {
			pv_log(ERROR,
			       "slot %c didn't boot after the last switch, "
			       "running %s",
			       inac_slot, slot_rev);
		} else if (pv_efiab_set_env_key(PV_EFIAB_SWITCH_NAME,
						(char *)pv_done) != 0) {
			// without the guard a reboot could loop
			pv_log(ERROR, "couldn't save %s, running %s",
			       PV_EFIAB_SWITCH_NAME, slot_rev);
		} else if (pv_efiab_switch_committed_esp(
				   efiab.inactive, "commit didn't finish") !=
			   0) {
			pv_efiab_clear_switch();
			pv_log(ERROR, "couldn't fix BootOrder, running %s",
			       slot_rev);
		}
	}

	// normal boot
	if (strcmp(slot_rev, pv_done)) {
		pv_log(WARN, "slot %c rev %s != committed %s, using slot rev",
		       slot, slot_rev, pv_done);
	} else {
		pv_efiab_clear_switch();
		if (pv_efiab_bootorder_sync() != 0)
			pv_log(WARN,
			       "couldn't set BootOrder, slot %c may not boot "
			       "first",
			       slot);
		// a UKI copy may have failed or been cut during the last
		// commit, or the slot may have booted from the rescue entry
		pv_efiab_sync();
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
