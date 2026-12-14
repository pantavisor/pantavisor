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

#ifndef PV_EFI_UTILS_H
#define PV_EFI_UTILS_H

#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>
#include <stdint.h>
#include <linux/limits.h>

enum pv_efi_ns {
	PV_NS,
	PV_EFI_NS,
	PV_LOADER_NS,
};

enum pv_efi_slot {
	PV_EFI_SLOT_A,
	PV_EFI_SLOT_B,
};

static inline char pv_efi_slot_to_char(enum pv_efi_slot slot)
{
	switch (slot) {
	case PV_EFI_SLOT_A:
		return 'A';
	case PV_EFI_SLOT_B:
		return 'B';
	}

	return '\0';
}

#define PV_EFI_BOOT_SZ (256)
// 72 bytes in UTF-16LE -> 36 in ASCII
#define PV_EFI_GPT_ENTRY_NAME_MAX (36)
// len + '\0'
#define PV_EFI_UUID_MAX (37)
#define PV_EFI_VAR_HEADER_MAX (4)

struct pv_efi_esp {
	const char *name;
	const char *mount;
	char dev[PATH_MAX];
	char rev[1024];
	uint16_t bootvar;
	uint16_t rescue_bootvar;
	enum pv_efi_slot slot;
	uint32_t partnum;
	uint64_t start;
	uint64_t size;
	uint8_t guid_raw[16];
	char guid[PV_EFI_UUID_MAX];
	bool active;
};

int pv_efi_esp_init(struct pv_efi_esp *esp, enum pv_efi_slot slot);
int pv_efi_esp_read_rev(struct pv_efi_esp *esp);
int pv_efi_esp_mount(struct pv_efi_esp *esp, bool write);
int pv_efi_esp_umount(struct pv_efi_esp *esp);
int pv_efi_esp_write_rev(struct pv_efi_esp *esp, const char *rev);
int pv_efi_esp_file_save(struct pv_efi_esp *esp, const char *fname,
			 const char *data);
int pv_efi_esp_file_remove(struct pv_efi_esp *esp, const char *fname);
bool pv_efi_esp_file_exists(struct pv_efi_esp *esp, const char *fname);

size_t pv_efi_boot_var_init(struct pv_efi_esp *esp, const char *desc,
			    const char *path, uint8_t buf[PV_EFI_BOOT_SZ]);
bool pv_efi_boot_var_exists(const uint8_t *boot, size_t len, uint16_t *num);
void pv_efi_var_get_path(const char *name, enum pv_efi_ns ns,
			 char fname[PATH_MAX]);

int pv_efi_var_mount();
void pv_efi_var_umount();

ssize_t pv_efi_var_write(const char *name, enum pv_efi_ns ns, const void *value,
			 size_t size);
uint8_t *pv_efi_var_read(const char *name, enum pv_efi_ns ns, ssize_t *size);
int pv_efi_var_unset(const char *name, enum pv_efi_ns ns);

#endif
