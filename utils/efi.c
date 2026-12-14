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

#include "efi.h"
#include "config.h"
#include "utils/str.h"
#include "utils/fs.h"

#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/ioctl.h>
#include <string.h>
#include <errno.h> // IWYU pragma: keep
#include <stdio.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdint.h>
#include <endian.h>
#include <dirent.h>
#include <stdlib.h>
#include <fnmatch.h>
#include <linux/fs.h>

#define MODULE_NAME "efi"
#define pv_log(level, msg, ...)                                                \
	vlog(MODULE_NAME, level, "(%s:%d) " msg, __FUNCTION__, __LINE__,       \
	     ##__VA_ARGS__)
#include "log.h"

#define PV_EFI_ESP_REV "pv_rev"

#define PV_EFI_BLOCK_DIR "/sys/class/block"
#define PV_EFI_BLOCK_PATH PV_EFI_BLOCK_DIR "/%s"
#define PV_EFI_VARS "/sys/firmware/efi/efivars"
#define PV_EFI_GUID "8be4df61-93ca-11d2-aa0d-00e098032b8c"
#define PV_EFI_LOADER_GUID "4a67b082-0a4c-41cf-b6c7-440b29bb8c4f"
#define PV_GUID "77b4c26c-05c5-4236-aa90-a264a93883bb"
#define PV_EFI_VAR_PFX "pv"
#define PV_EFI_MOUNT_FLAGS (MS_NOSUID | MS_NODEV | MS_NOEXEC)

#define PV_EFI_BOOT_VAR_PATTERN                                                \
	"Boot[0-9A-F][0-9A-F][0-9A-F][0-9A-F]-" PV_EFI_GUID

#define PV_EFI_GTP_HDR_SIG "EFI PART"
#define PV_EFI_GPT_HDR_SIZE (92)
#define PV_EFI_GPT_HDR_OFF_LBA (0x48)
#define PV_EFI_GPT_HDR_OFF_NPART (0x50)
#define PV_EFI_GPT_HDR_OFF_SIZE (0x54)

#define PV_EFI_GPT_ENTRY_SIZE (128)

// clang-format off
static const uint8_t boot_tmpl[] = {
	// 0x00 load option attributes: LOAD_OPTION_ACTIVE
	0x01, 0x00, 0x00, 0x00,
	// 0x04 FilePathListLength: 42 (HD) + 50 (File) + 4 (End) = 96
	0x60, 0x00,
	// 0x06 Description "Pantavisor ?" UTF-16LE + NUL (26 bytes)
	'P', 0, 'a', 0, 'n', 0, 't', 0, 'a', 0, 'v', 0,
	'i', 0, 's', 0, 'o', 0, 'r', 0, ' ', 0,
	'?', 0,
	0x00, 0x00,
	// 0x20 HD node: type 4, subtype 1, length 42
	// PV_EFI_TMPL_OFF_PARTNUM
	// PV_EFI_TMPL_OFF_START_LBA
	// PV_EFI_TMPL_OFF_SIZE
	// PV_EFI_TMPL_OFF_GUID
	0x04, 0x01, 0x2a, 0x00,
	0x00, 0x00, 0x00, 0x00,
	0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0,
	0x02,
	0x02,
	// 0x4A File node: type 4, subtype 4, length 50
	0x04, 0x04, 0x32, 0x00,
	// 0x4E "\EFI\pantavisor\pv.efi" UTF-16LE + NUL (46 bytes)
	'\\', 0, 'E', 0, 'F', 0, 'I', 0, '\\', 0,
	'p', 0, 'a', 0, 'n', 0, 't', 0, 'a', 0, 'v', 0, 'i', 0, 's', 0,
	'o', 0, 'r', 0, '\\', 0,
	'p', 0, 'v', 0, '.', 0, 'e', 0, 'f', 0, 'i', 0,
	0x00, 0x00,
	// 0x7C End node
	0x7f, 0xff, 0x04, 0x00,
};
// clang-format on

#define PV_EFI_TMPL_OFF_DESC (0x06)
#define PV_EFI_TMPL_OFF_SLOT (0x1C)
#define PV_EFI_TMPL_OFF_PARTNUM (0x24)
#define PV_EFI_TMPL_OFF_START_LBA (0x28)
#define PV_EFI_TMPL_OFF_SIZE (0x30)
#define PV_EFI_TMPL_OFF_GUID (0x38)

struct pv_efi_gpt_hdr {
	uint64_t entry_lba;
	uint32_t n_parts;
	uint32_t entry_sz;
};

#define PV_EFI_GPT_ENTRY_OFF_UUID (0x10)
#define PV_EFI_GPT_ENTRY_OFF_FIRST_LBA (0x20)
#define PV_EFI_GPT_ENTRY_OFF_LAST_LBA (0x28)
#define PV_EFI_GPT_ENTRY_OFF_NAME (0x38)

struct pv_efi_boot_dev {
	char guid[PV_EFI_UUID_MAX];
	char path[PATH_MAX];
	uint32_t blocksz;
	struct pv_efi_gpt_hdr hdr;
};

static struct pv_efi_boot_dev bootdev = { 0 };

void pv_efi_var_get_path(const char *name, enum pv_efi_ns ns,
			 char fname[PATH_MAX])
{
	char *guid = NULL;
	if (ns == PV_NS)
		guid = PV_GUID;
	else if (ns == PV_EFI_NS)
		guid = PV_EFI_GUID;
	else if (ns == PV_LOADER_NS)
		guid = PV_EFI_LOADER_GUID;
	else {
		pv_log(DEBUG, "unknown namespace, cannot find variable");
		memset(fname, 0, PATH_MAX);
		return;
	}

	SNPRINTF_WTRUNC(fname, PATH_MAX, "%s/%s-%s", PV_EFI_VARS, name, guid);
}

void pv_efi_boot_var_init(struct pv_efi_esp *esp, uint8_t buf[PV_EFI_BOOT_SZ])
{
	uint32_t pn = htole32(esp->partnum);
	uint64_t st = htole64(esp->start);
	uint64_t sz = htole64(esp->size);

	char slot_chr = pv_efi_slot_to_char(esp->slot);

	memcpy(buf, boot_tmpl, sizeof(boot_tmpl));
	buf[PV_EFI_TMPL_OFF_SLOT] = slot_chr;
	memcpy(buf + PV_EFI_TMPL_OFF_PARTNUM, &pn, sizeof(pn));
	memcpy(buf + PV_EFI_TMPL_OFF_START_LBA, &st, sizeof(st));
	memcpy(buf + PV_EFI_TMPL_OFF_SIZE, &sz, sizeof(sz));
	memcpy(buf + PV_EFI_TMPL_OFF_GUID, esp->guid_raw, 16);
}

static void pv_efi_umount(const char *dir)
{
	if (umount(dir) < 0)
		pv_log(WARN, "couldn't umount %s: %s", dir, strerror(errno));
}

static void pv_efi_utf16le_to_str(char *dst, size_t dst_len, const uint8_t *src,
				  size_t src_len)
{
	size_t j = 0;
	for (size_t i = 0; i + 1 < src_len && j + 1 < dst_len; i += 2) {
		if (!src[i] && !src[i + 1])
			break;
		dst[j++] = src[i];
	}
	dst[j] = '\0';
}

static int pv_efi_get_loader_uuid(char uuid[PV_EFI_UUID_MAX])
{
	int ret = -1;
	ssize_t len = 0;
	uint8_t *buf =
		pv_efi_var_read("LoaderDevicePartUUID", PV_LOADER_NS, &len);

	if (!buf || len < 72 + 4) {
		pv_log(ERROR,
		       "couldn't read LoaderDevicePartUUID (%zd bytes): %s; "
		       "is the UKI built with systemd-stub?",
		       len, strerror(errno));
		goto out;
	}

	// +4 to skip the attributes
	pv_efi_utf16le_to_str(uuid, PV_EFI_UUID_MAX, buf + 4, len - 4);
	if (!*uuid) {
		pv_log(ERROR, "couldn't convert UUID from UTF-16LE to str");
		goto out;
	}

	ret = 0;
out:
	free(buf);
	return ret;
}

static int pv_efi_gpt_header(int fd, uint32_t blocksize,
			     struct pv_efi_gpt_hdr *hdr)
{
	uint8_t buf[PV_EFI_GPT_HDR_SIZE] = { 0 };

	if (lseek(fd, blocksize, SEEK_SET) < (off_t)blocksize)
		return -1;

	if (pv_fs_file_read_nointr(fd, buf, sizeof(buf)) < (ssize_t)sizeof(buf))
		return -1;

	if (memcmp(buf, PV_EFI_GTP_HDR_SIG, strlen(PV_EFI_GTP_HDR_SIG)))
		return -1;

	memcpy(&hdr->entry_lba, &buf[PV_EFI_GPT_HDR_OFF_LBA],
	       sizeof(hdr->entry_lba));
	memcpy(&hdr->n_parts, &buf[PV_EFI_GPT_HDR_OFF_NPART],
	       sizeof(hdr->n_parts));
	memcpy(&hdr->entry_sz, &buf[PV_EFI_GPT_HDR_OFF_SIZE],
	       sizeof(hdr->entry_sz));

	hdr->entry_lba = le64toh(hdr->entry_lba);
	hdr->n_parts = le32toh(hdr->n_parts);
	hdr->entry_sz = le32toh(hdr->entry_sz);

	if (hdr->entry_sz < PV_EFI_GPT_ENTRY_SIZE || !hdr->n_parts ||
	    hdr->n_parts > 1024)
		return -1;

	return 0;
}

static void pv_efi_guid_to_str(char str[PV_EFI_UUID_MAX], const uint8_t *guid)
{
	snprintf(str, PV_EFI_UUID_MAX,
		 "%02x%02x%02x%02x-%02x%02x-%02x%02x-"
		 "%02x%02x-%02x%02x%02x%02x%02x%02x",
		 guid[3], guid[2], guid[1], guid[0], guid[5], guid[4], guid[7],
		 guid[6], guid[8], guid[9], guid[10], guid[11], guid[12],
		 guid[13], guid[14], guid[15]);
}

static bool pv_efi_disk_has_part(const char *devpath, const char *uuid)
{
	int fd = open(devpath, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return false;

	bool found = false;
	uint32_t blocksz = 0;
	struct pv_efi_gpt_hdr hdr = { 0 };

	if (ioctl(fd, BLKSSZGET, &blocksz) == -1 ||
	    pv_efi_gpt_header(fd, blocksz, &hdr) != 0)
		goto out;

	for (uint32_t i = 0; i < hdr.n_parts && !found; i++) {
		uint8_t buf[PV_EFI_GPT_ENTRY_SIZE] = { 0 };
		off_t offset = (off_t)hdr.entry_lba * blocksz +
			       (off_t)i * hdr.entry_sz;

		if (lseek(fd, offset, SEEK_SET) != offset ||
		    pv_fs_file_read_nointr(fd, buf, sizeof(buf)) <
			    (ssize_t)sizeof(buf))
			break;

		char guid[PV_EFI_UUID_MAX] = { 0 };
		pv_efi_guid_to_str(guid, &buf[PV_EFI_GPT_ENTRY_OFF_UUID]);
		found = !strcasecmp(guid, uuid);
	}

out:
	close(fd);
	return found;
}

// Reads the GPTs: the PARTUUID uevent key only exists since Linux 6.13.
static int pv_efi_search_disk(const char *uuid, char devpath[PATH_MAX])
{
	memset(devpath, 0, PATH_MAX);

	DIR *dir = opendir(PV_EFI_BLOCK_DIR);
	if (!dir) {
		pv_log(ERROR, "couldn't open %s: %s", PV_EFI_BLOCK_DIR,
		       strerror(errno));
		return -1;
	}

	struct dirent *entry = NULL;
	while ((entry = readdir(dir))) {
		if (entry->d_name[0] == '.')
			continue;

		char path[PATH_MAX] = { 0 };
		SNPRINTF_WTRUNC(path, sizeof(path),
				PV_EFI_BLOCK_PATH "/partition", entry->d_name);
		if (pv_fs_path_exist(path))
			continue;

		char size[32] = { 0 };
		SNPRINTF_WTRUNC(path, sizeof(path), PV_EFI_BLOCK_PATH "/size",
				entry->d_name);
		if (pv_fs_file_read_to_buf(path, size, sizeof(size) - 1) < 0 ||
		    strtoull(size, NULL, 10) == 0)
			continue;

		SNPRINTF_WTRUNC(path, sizeof(path), "/dev/%s", entry->d_name);
		if (pv_efi_disk_has_part(path, uuid)) {
			SNPRINTF_WTRUNC(devpath, PATH_MAX, "%s", path);
			break;
		}
	}

	closedir(dir);

	if (!*devpath) {
		pv_log(ERROR, "no disk holds the boot partition %s", uuid);
		return -1;
	}

	return 0;
}

static int pv_efi_gpt_entry_data_get(struct pv_efi_esp *esp)
{
	if (!bootdev.guid[0]) {
		pv_log(ERROR, "boot dev not initialized");
		return -1;
	}

	int ret = -1;
	int fd = open(bootdev.path, O_RDONLY | O_CLOEXEC);

	if (fd < 0) {
		pv_log(ERROR, "couldn't open %s: %s", bootdev.path,
		       strerror(errno));
		goto out;
	}

	uint32_t partn = 1;
	uint8_t buf[PV_EFI_GPT_ENTRY_SIZE] = { 0 };
	bool found = false;

	for (; partn <= bootdev.hdr.n_parts; partn++) {
		off_t offset = (off_t)bootdev.hdr.entry_lba * bootdev.blocksz +
			       (off_t)(partn - 1) * bootdev.hdr.entry_sz;

		if (lseek(fd, offset, SEEK_SET) != offset)
			continue;

		if (pv_fs_file_read_nointr(fd, buf, sizeof(buf)) <
		    (ssize_t)sizeof(buf))
			continue;

		char name[PV_EFI_GPT_ENTRY_NAME_MAX + 1] = { 0 };
		pv_efi_utf16le_to_str(name, sizeof(name),
				      &buf[PV_EFI_GPT_ENTRY_OFF_NAME],
				      PV_EFI_GPT_ENTRY_NAME_MAX * 2);

		if (esp->name && !strcmp(esp->name, name)) {
			found = true;
			break;
		}

		memset(buf, 0, sizeof(buf));
	}

	if (!found) {
		pv_log(ERROR, "entry no found for esp %s", esp->name);
		goto out;
	}

	uint8_t *guid = &buf[PV_EFI_GPT_ENTRY_OFF_UUID];
	memcpy(esp->guid_raw, guid, 16);
	pv_efi_guid_to_str(esp->guid, guid);

	memcpy(&esp->start, &buf[PV_EFI_GPT_ENTRY_OFF_FIRST_LBA],
	       sizeof(esp->start));

	esp->start = le64toh(esp->start);
	esp->partnum = partn;

	uint64_t last_lba;
	memcpy(&last_lba, &buf[PV_EFI_GPT_ENTRY_OFF_LAST_LBA],
	       sizeof(last_lba));

	esp->size = le64toh(last_lba) - esp->start + 1;
	ret = 0;

out:
	if (fd >= 0)
		close(fd);

	return ret;
}

static int pv_efi_bootdev_init()
{
	if (bootdev.guid[0])
		return 0;

	int ret = -1;
	int fd = -1;

	if (pv_efi_get_loader_uuid(bootdev.guid) != 0)
		goto out;

	if (pv_efi_search_disk(bootdev.guid, bootdev.path) != 0)
		goto out;

	fd = open(bootdev.path, O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		pv_log(ERROR, "couldn't open %s: %s", bootdev.path,
		       strerror(errno));
		goto out;
	}

	if (ioctl(fd, BLKSSZGET, &bootdev.blocksz) == -1) {
		pv_log(ERROR, "cannot get the current block size: %s\n",
		       strerror(errno));
		goto out;
	}

	if (pv_efi_gpt_header(fd, bootdev.blocksz, &bootdev.hdr) != 0) {
		pv_log(ERROR, "couldn't get the GPT header from %s",
		       bootdev.path);
		goto out;
	}

	ret = 0;

out:
	if (fd >= 0)
		close(fd);

	if (ret == -1) {
		pv_log(ERROR, "couldn't initialize boot device");
		memset(&bootdev, 0, sizeof(bootdev));
	}
	return ret;
}

static int pv_efi_esp_set_device_path(struct pv_efi_esp *esp)
{
	char base[NAME_MAX] = { 0 };
	pv_fs_basename(bootdev.path, base);

	char parent[PATH_MAX] = { 0 };
	SNPRINTF_WTRUNC(parent, sizeof(parent), PV_EFI_BLOCK_PATH, base);

	DIR *dir = opendir(parent);
	if (!dir) {
		pv_log(ERROR, "couldn't open parent device directory");
		return -1;
	}

	const char *dev = "/dev/%s";

	char partnum[32] = { 0 };
	snprintf(partnum, sizeof(partnum), "%ju", (uintmax_t)esp->partnum);

	char pn[32] = { 0 };
	struct dirent *entry = NULL;
	bool found = false;
	while ((entry = readdir(dir))) {
		if (strncmp(entry->d_name, base, strlen(base)))
			continue;

		char path[PATH_MAX] = { 0 };
		pv_fs_path_concat(path, 3, parent, entry->d_name, "partition");

		memset(pn, 0, sizeof(pn));
		if (pv_fs_file_read_to_buf(path, pn, sizeof(pn) - 1) < 1)
			continue;

		if (strtoul(pn, NULL, 10) == esp->partnum) {
			snprintf(esp->dev, sizeof(esp->dev), dev,
				 entry->d_name);
			found = true;
			break;
		}
	}

	closedir(dir);

	if (!found) {
		pv_log(ERROR, "couldn't found device path for %s", esp->name);
		return -1;
	}

	return 0;
}

int pv_efi_esp_file_save(struct pv_efi_esp *esp, const char *fname,
			 const char *data)
{
	char path[PATH_MAX] = { 0 };
	SNPRINTF_WTRUNC(path, sizeof(path), "%s/%s", esp->mount, fname);

	int ret = -1;
	int err = 0;

	if (pv_efi_esp_mount(esp, true) != 0)
		return -1;

	if (pv_fs_file_save(path, data, 0644) == -1)
		goto out;

	ret = 0;
out:
	err = errno;

	if (ret == -1) {
		pv_log(WARN, "couldn't write %s at slot %c: %s", fname,
		       pv_efi_slot_to_char(esp->slot), strerror(errno));
	}

	pv_efi_esp_umount(esp);

	errno = err;

	return ret;
}

int pv_efi_esp_file_remove(struct pv_efi_esp *esp, const char *fname)
{
	char path[PATH_MAX] = { 0 };
	SNPRINTF_WTRUNC(path, sizeof(path), "%s/%s", esp->mount, fname);

	if (pv_efi_esp_mount(esp, true) != 0)
		return -1;

	int ret = 0;
	if (pv_fs_path_remove(path, false) != 0 && errno != ENOENT) {
		pv_log(WARN, "couldn't remove %s (slot %c): %s", path,
		       pv_efi_slot_to_char(esp->slot), strerror(errno));
		ret = -1;
	}

	pv_efi_esp_umount(esp);

	return ret;
}

bool pv_efi_esp_file_exists(struct pv_efi_esp *esp, const char *fname)
{
	char path[PATH_MAX] = { 0 };
	SNPRINTF_WTRUNC(path, sizeof(path), "%s/%s", esp->mount, fname);

	if (pv_efi_esp_mount(esp, false) != 0)
		return false;

	bool ret = pv_fs_path_exist(path);

	pv_efi_esp_umount(esp);

	return ret;
}

int pv_efi_esp_write_rev(struct pv_efi_esp *esp, const char *rev)
{
	if (strlen(rev) >= sizeof(esp->rev)) {
		pv_log(DEBUG, "revision too long, max = %zu current = %zu",
		       sizeof(esp->rev), strlen(rev));

		return -1;
	}

	if (pv_efi_esp_file_save(esp, PV_EFI_ESP_REV, rev) != 0)
		return -1;

	snprintf(esp->rev, sizeof(esp->rev), "%s", rev);

	return 0;
}

int pv_efi_esp_init(struct pv_efi_esp *esp, enum pv_efi_slot slot)
{
	if (!bootdev.guid[0]) {
		if (pv_efi_bootdev_init() != 0)
			return -1;
	}

	if (slot == PV_EFI_SLOT_A) {
		esp->name = pv_config_get_str(PV_BOOTLOADER_A_PART_NAME);
		esp->mount = pv_config_get_str(PV_BOOTLOADER_A_MOUNT_POINT);
	} else if (slot == PV_EFI_SLOT_B) {
		esp->name = pv_config_get_str(PV_BOOTLOADER_B_PART_NAME);
		esp->mount = pv_config_get_str(PV_BOOTLOADER_B_MOUNT_POINT);
	} else {
		pv_log(ERROR, "cannot init esp with slot = %d. Invalid slot");
		return -1;
	}

	if (!esp->name || !esp->mount) {
		pv_log(ERROR, "slot %c: partition name or mount point not set",
		       pv_efi_slot_to_char(slot));
		return -1;
	}

	esp->slot = slot;

	if (pv_efi_gpt_entry_data_get(esp) != 0)
		return -1;

	if (!strcasecmp(esp->guid, bootdev.guid))
		esp->active = true;

	if (pv_efi_esp_set_device_path(esp) != 0)
		return -1;

	return 0;
}

int pv_efi_esp_read_rev(struct pv_efi_esp *esp)
{
	memset(esp->rev, 0, sizeof(esp->rev));

	if (pv_efi_esp_mount(esp, false) != 0) {
		pv_log(ERROR, "couldn't mount esp %s at %s", esp->name,
		       esp->mount);
		return -1;
	}

	char path[PATH_MAX] = { 0 };
	SNPRINTF_WTRUNC(path, sizeof(path), "%s/" PV_EFI_ESP_REV, esp->mount);

	if (pv_fs_file_read_to_buf(path, esp->rev, sizeof(esp->rev) - 1) < 0)
		esp->rev[0] = '\0';

	// remove trailing garbage characters
	esp->rev[strcspn(esp->rev, "\r\n \t")] = '\0';

	pv_efi_esp_umount(esp);

	return 0;
}

int pv_efi_var_mount()
{
	if (mount("none", PV_EFI_VARS, "efivarfs", PV_EFI_MOUNT_FLAGS, NULL) ==
	    0)
		return 0;

	if (errno != EBUSY) {
		pv_log(ERROR, "couldn't mount %s: %s", PV_EFI_VARS,
		       strerror(errno));
		return -1;
	}

	return 0;
}

void pv_efi_var_umount()
{
	pv_efi_umount(PV_EFI_VARS);
}

int pv_efi_esp_mount(struct pv_efi_esp *esp, bool write)
{
	unsigned long flags = PV_EFI_MOUNT_FLAGS;
	if (!write)
		flags |= MS_RDONLY;

	pv_fs_mkdir_p(esp->mount, 0775);

	int ret = mount(esp->dev, esp->mount, "vfat", flags, NULL);
	if (ret != 0)
		pv_log(WARN,
		       "mount failed, couldn't mount slot %c (%s) on %s: %s",
		       pv_efi_slot_to_char(esp->slot), esp->dev, esp->mount,
		       strerror(errno));
	return ret;
}

int pv_efi_esp_umount(struct pv_efi_esp *esp)
{
	pv_fs_path_sync(esp->mount);
	int ret = umount(esp->mount);

	if (ret != 0)
		pv_log(WARN, "couldn't umount %s (slot %c): %s", esp->dev,
		       pv_efi_slot_to_char(esp->slot), strerror(errno));
	return ret;
}

bool pv_efi_boot_var_exists(uint8_t boot[PV_EFI_BOOT_SZ], uint16_t *num)
{
	*num = 0;
	DIR *dir = opendir(PV_EFI_VARS);
	if (!dir) {
		pv_log(ERROR, "couldn't open %s: %s", PV_EFI_VARS,
		       strerror(errno));
		return false;
	}

	bool ret = false;
	uint8_t *buf = NULL;
	struct dirent *entry = NULL;
	while ((entry = readdir(dir))) {
		if (fnmatch(PV_EFI_BOOT_VAR_PATTERN, entry->d_name, 0))
			continue;

		uint16_t n = strtoul(entry->d_name + 4, NULL, 16);
		if (n > *num)
			*num = n;

		char name[NAME_MAX] = { 0 };
		// Boot + ####
		//    4 + 4
		memcpy(name, entry->d_name, 8);
		ssize_t len = 0;

		free(buf);
		buf = pv_efi_var_read(name, PV_EFI_NS, &len);
		if (!buf)
			continue;

		uint8_t *data = buf + PV_EFI_VAR_HEADER_MAX;
		ssize_t dlen = len - PV_EFI_VAR_HEADER_MAX;

		// description is "Pantavisor X" so 12 + '\0' = 13
		// on UTF-16LE is 26
		if (dlen < PV_EFI_TMPL_OFF_DESC + 26 ||
		    memcmp(&boot[PV_EFI_TMPL_OFF_DESC],
			   &data[PV_EFI_TMPL_OFF_DESC], 26))
			continue;

		ret = dlen == PV_EFI_BOOT_SZ && !memcmp(boot, data, dlen);
		*num = n;
		goto out;
	}

	(*num)++;

out:
	free(buf);
	closedir(dir);
	return ret;
}

static int pv_efi_var_clear_immutable(const char *path)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return errno == ENOENT ? 0 : -1;

	int ret = 0;
	int flags = 0;

	if (ioctl(fd, FS_IOC_GETFLAGS, &flags) != 0)
		ret = -1;
	else if (flags & FS_IMMUTABLE_FL) {
		flags &= ~FS_IMMUTABLE_FL;
		ret = ioctl(fd, FS_IOC_SETFLAGS, &flags);
	}

	int err = errno;
	close(fd);
	errno = err;

	if (ret == -1)
		pv_log(DEBUG, "couldn't clear immutable flag on %s: %s", path,
		       strerror(errno));

	return ret;
}

ssize_t pv_efi_var_write(const char *name, enum pv_efi_ns ns, const void *value,
			 size_t size)
{
	char fname[PATH_MAX] = { 0 };
	pv_efi_var_get_path(name, ns, fname);

	if (!*fname) {
		errno = EINVAL;
		return -1;
	}

	// always write with 0x07 which means NV + BS + RT
	// NV: Non-Volatile, so variable persist across reboots.
	// BS: Boot Services, the variable can be read and modified
	//     during the pre-boot phase.
	// RT: Runtime, the variable is accesible by the OS.
	uint32_t attr = htole32(0x07);

	// size + attr
	ssize_t buf_sz = size + 4;
	void *buf = malloc(buf_sz);
	if (!buf)
		return -1;

	void *ptr = mempcpy(buf, &attr, sizeof(attr));
	memcpy(ptr, value, size);

	ssize_t ret = -1;
	int fd = -1;
	if (pv_efi_var_clear_immutable(fname) != 0)
		goto out;

	fd = open(fname, O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
	if (fd < 0)
		goto out;

	ret = pv_fs_file_write_nointr(fd, buf, buf_sz);
	if (ret != buf_sz)
		ret = -1;
out:
	if (fd >= 0)
		close(fd);

	free(buf);
	return ret;
}

uint8_t *pv_efi_var_read(const char *name, enum pv_efi_ns ns, ssize_t *size)
{
	int tmp_err = 0;
	char fname[PATH_MAX] = { 0 };
	pv_efi_var_get_path(name, ns, fname);

	bool ok = false;

	if (!*fname) {
		errno = EINVAL;
		return NULL;
	}

	uint8_t *buf = NULL;

	int fd = open(fname, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		goto out;

	struct stat st = { 0 };
	if (fstat(fd, &st) != 0)
		goto out;

	// less than the header
	if (st.st_size < 4) {
		errno = EIO;
		goto out;
	}

	buf = calloc(st.st_size + 1, sizeof(*buf));
	if (!buf)
		goto out;

	ssize_t sz = pv_fs_file_read_nointr(fd, buf, st.st_size + 1);
	if (sz != st.st_size) {
		if (sz >= 0)
			errno = EIO;
		goto out;
	}

	ok = true;
	if (size)
		*size = sz;

out:
	// save errno to avoid to report a
	// problem in the next lines
	tmp_err = errno;

	if (fd >= 0)
		close(fd);

	if (!ok && buf) {
		free(buf);
		buf = NULL;
	}

	errno = tmp_err;

	return buf;
}

int pv_efi_var_unset(const char *name, enum pv_efi_ns ns)
{
	char path[PATH_MAX] = { 0 };
	pv_efi_var_get_path(name, ns, path);

	if (!path[0]) {
		errno = EINVAL;
		return -1;
	}

	if (pv_efi_var_clear_immutable(path) != 0)
		return -1;

	int ret = unlink(path);
	if (ret != 0 && errno != ENOENT) {
		pv_log(DEBUG, "an error occurred trying to delete %s: %s", path,
		       strerror(errno));
		return -1;
	}

	return 0;
}
